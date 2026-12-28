import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import {
  ImATeapotException,
  Logger,
  Module,
  ServiceUnavailableException,
  UnauthorizedException,
  type ArgumentsHost,
  type ExecutionContext,
  type INestApplication,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import {
  BaseWsExceptionFilter,
  MessageBody,
  SubscribeMessage,
  WebSocketGateway,
  WsException,
} from '@nestjs/websockets';
import { AuthenticationModule } from '../authentication.module';
import { AuthenticationService } from '../authentication.service';
import { CurrentUser, Public } from '../decorators';
import { JwtAuthGuard } from './jwt.guard';
import { resolveWsException, toWsDenial } from './ws-exception';
import { fromCookie } from '../verification/extractors';
import { serverOptions } from '../__fixtures__/keys';
import { claims, signRaw } from '../__fixtures__/tokens';
import { FakeWsAdapter } from '../__fixtures__/fake-ws-adapter';

const wsContext = (client: Record<string, unknown>, payload: unknown = {}) =>
  ({
    getType: () => 'ws',
    getHandler: () => () => undefined,
    getClass: () => class {},
    switchToWs: () => ({ getClient: () => client, getData: () => payload }),
  }) as unknown as ExecutionContext;

async function issuerGuard(extra: Record<string, unknown> = {}) {
  const ref = await Test.createTestingModule({
    imports: [AuthenticationModule.register({ ...serverOptions, ...extra })],
  }).compile();
  return ref.get(JwtAuthGuard);
}

async function denial(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error('expected a denial');
}

/** What Nest's default ws filter sends the client for an exception. */
function filtered(exception: unknown): unknown {
  const emitted: unknown[] = [];
  const client = { emit: (_event: string, payload: unknown) => emitted.push(payload) };
  const host = {
    switchToWs: () => ({ getClient: () => client, getPattern: () => 'm', getData: () => ({}) }),
  } as unknown as ArgumentsHost;
  new BaseWsExceptionFilter({ includeCause: false }).catch(exception, host);
  return emitted[0];
}

describe('socket.io denials with the real @nestjs/websockets', () => {
  it('no token: a real WsException that the default filter reports as Unauthorized', async () => {
    const guard = await issuerGuard();
    const error = await denial(guard.canActivate(wsContext({ handshake: { auth: {} } })));
    expect(error).toBeInstanceOf(WsException);
    expect(filtered(error)).toEqual({ status: 'error', message: 'Unauthorized' });
  });

  it('cookie token without an allowed Origin: WsException reported as Forbidden', async () => {
    const guard = await issuerGuard({
      extractors: [fromCookie('at', { allowedOrigins: ['https://app.test'] })],
    });
    const token = await signRaw(claims());
    const error = await denial(
      guard.canActivate(wsContext({ handshake: { headers: { cookie: `at=${token}` } } })),
    );
    expect(error).toBeInstanceOf(WsException);
    expect(filtered(error)).toEqual({ status: 'error', message: 'Forbidden' });
  });

  it('an outage is a WsException that says Service Unavailable, and drops the socket user', async () => {
    let down = false;
    const guard = await issuerGuard({
      revocationStore: {
        revoke: () => Promise.resolve(),
        isRevoked: () => (down ? Promise.reject(new Error('secret-detail')) : Promise.resolve(false)),
      },
    });
    const client = { data: {}, handshake: { auth: { token: await signRaw(claims()) } } };
    await guard.canActivate(wsContext(client));
    expect(client.data).toHaveProperty('user');
    vi.spyOn(Logger.prototype, 'warn').mockImplementation(() => undefined);
    down = true;
    const error = await denial(guard.canActivate(wsContext(client)));
    expect(error).toBeInstanceOf(WsException);
    expect(filtered(error)).toEqual({ status: 'error', message: 'Service Unavailable' });
    expect(client.data).not.toHaveProperty('user');
    vi.restoreAllMocks();
  });

  it('a validateUser throw that is not a 401, 403 or 503 propagates unchanged', async () => {
    const guard = await issuerGuard({
      validateUser: () => {
        throw new ImATeapotException();
      },
    });
    const client = { handshake: { auth: { token: await signRaw(claims()) } } };
    expect(await denial(guard.canActivate(wsContext(client)))).toBeInstanceOf(ImATeapotException);
  });
});

describe('toWsDenial / resolveWsException', () => {
  it('keeps the HTTP exception when @nestjs/websockets cannot be loaded', async () => {
    for (const error of [
      new UnauthorizedException('Unauthorized'),
      new ServiceUnavailableException('Service Unavailable'),
    ]) {
      expect(await toWsDenial(error, () => Promise.resolve(undefined))).toBe(error);
    }
  });

  it('is undefined when the module cannot be loaded or has no WsException class', async () => {
    expect(await resolveWsException(() => Promise.reject(new Error('missing')))).toBeUndefined();
    expect(await resolveWsException(() => Promise.resolve({}))).toBeUndefined();
    expect(await resolveWsException(() => Promise.resolve(null))).toBeUndefined();
  });

  it('finds WsException on the namespace or on default (CJS build imported from ESM)', async () => {
    expect(await resolveWsException()).toBe(WsException);
    expect(await resolveWsException(() => Promise.resolve({ default: { WsException } }))).toBe(
      WsException,
    );
  });
});

describe('a real Nest gateway (global guard on)', () => {
  @WebSocketGateway()
  class Gateway {
    @SubscribeMessage('who')
    who(@MessageBody() _body: unknown, @CurrentUser('sub') sub: string | undefined) {
      return { sub: sub ?? null };
    }

    @Public()
    @SubscribeMessage('open')
    open(@CurrentUser('sub') sub: string | undefined) {
      return { sub: sub ?? null };
    }
  }

  @Module({ imports: [AuthenticationModule.register(serverOptions)], providers: [Gateway] })
  class WsApp {}

  let app: INestApplication;
  let adapter: FakeWsAdapter;
  let token: string;
  beforeAll(async () => {
    const ref = await Test.createTestingModule({ imports: [WsApp] }).compile();
    app = ref.createNestApplication({ logger: false });
    adapter = new FakeWsAdapter(app);
    app.useWebSocketAdapter(adapter);
    await app.init();
    token = (await app.get(AuthenticationService).issueSession('u1', { amr: ['pwd'] }))
      .accessToken;
  });
  afterAll(() => app.close());

  it('@CurrentUser reads the user verified for this message (payload identity guard -> param)', async () => {
    const socket = adapter.connect({ auth: { token }, headers: {} });
    expect(await socket.send('who', { q: 1 })).toEqual({ sub: 'u1' });
  });

  it('a primitive payload is verified but carries no user', async () => {
    const socket = adapter.connect({ auth: { token }, headers: {} });
    expect(await socket.send('who', 'text')).toEqual({ sub: null });
  });

  it('a @Public message after a verified one does not see that user', async () => {
    const socket = adapter.connect({ auth: { token }, headers: {} });
    await socket.send('who', { q: 1 });
    expect(await socket.send('open', { q: 2 })).toEqual({ sub: null });
  });

  it('a denied message is reported to the client as { status: error, message: Unauthorized }', async () => {
    const socket = adapter.connect({ auth: {}, headers: {} });
    expect(await socket.send('who', { q: 1 })).toBeUndefined();
    expect(socket.emitted).toEqual([
      {
        event: 'exception',
        payload: expect.objectContaining({ status: 'error', message: 'Unauthorized' }),
      },
    ]);
  });
});
