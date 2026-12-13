import { describe, expect, it, vi } from 'vitest';
import {
  ImATeapotException,
  UnauthorizedException,
  type ExecutionContext,
} from '@nestjs/common';
import { Test } from '@nestjs/testing';
import { AuthenticationModule } from '../authentication.module';
import { JwtAuthGuard } from './jwt.guard';
import { resolveWsException } from './ws-exception';
import { fromCookie } from '../verification/extractors';
import { serverOptions } from '../__fixtures__/keys';
import { claims, signRaw } from '../__fixtures__/tokens';

// Stand-in for @nestjs/websockets (not a dependency): BaseWsExceptionFilter only reports a
// WsException (instanceof) to the client; anything else becomes "Internal server error".
vi.mock('@nestjs/websockets', () => ({
  WsException: class WsException extends Error {
    constructor(private readonly error: string | object) {
      super(typeof error === 'string' ? error : 'WsException');
    }
    getError(): string | object {
      return this.error;
    }
  },
}));

const { WsException } = (await import('@nestjs/websockets' as string)) as {
  WsException: new (e: string) => Error & { getError(): unknown };
};

const wsContext = (client: Record<string, unknown>) =>
  ({
    getType: () => 'ws',
    getHandler: () => () => undefined,
    getClass: () => class {},
    switchToWs: () => ({ getClient: () => client }),
  }) as unknown as ExecutionContext;

const httpContext = (req: Record<string, unknown>) =>
  ({
    getType: () => 'http',
    getHandler: () => () => undefined,
    getClass: () => class {},
    switchToHttp: () => ({ getRequest: () => req }),
  }) as unknown as ExecutionContext;

async function issuerGuard(extra: Record<string, unknown> = {}) {
  const ref = await Test.createTestingModule({
    imports: [AuthenticationModule.register({ ...serverOptions, ...extra })],
  }).compile();
  return ref.get(JwtAuthGuard);
}

async function denial(promise: Promise<unknown>): Promise<Error & { getError?(): unknown }> {
  try {
    await promise;
  } catch (error) {
    return error as Error;
  }
  throw new Error('expected a denial');
}

describe('socket.io denials are WsException when @nestjs/websockets is available', () => {
  it('no token: WsException("Unauthorized")', async () => {
    const guard = await issuerGuard();
    const error = await denial(guard.canActivate(wsContext({ handshake: { auth: {} } })));
    expect(error).toBeInstanceOf(WsException);
    expect(error.getError?.()).toBe('Unauthorized');
  });

  it('cookie token without an allowed Origin: WsException("Forbidden")', async () => {
    const guard = await issuerGuard({
      extractors: [fromCookie('at', { allowedOrigins: ['https://app.test'] })],
    });
    const token = await signRaw(claims());
    const client = { handshake: { headers: { cookie: `at=${token}` } } };
    const error = await denial(guard.canActivate(wsContext(client)));
    expect(error).toBeInstanceOf(WsException);
    expect(error.getError?.()).toBe('Forbidden');
  });

  it('a validateUser throw that is not a 401/403 propagates unchanged', async () => {
    const guard = await issuerGuard({
      validateUser: () => {
        throw new ImATeapotException();
      },
    });
    const client = { handshake: { auth: { token: await signRaw(claims()) } } };
    expect(await denial(guard.canActivate(wsContext(client)))).toBeInstanceOf(ImATeapotException);
  });

  it('http denials stay HTTP exceptions', async () => {
    const guard = await issuerGuard();
    const error = await denial(guard.canActivate(httpContext({ headers: {} })));
    expect(error).toBeInstanceOf(UnauthorizedException);
  });
});

describe('resolveWsException', () => {
  it('is undefined when the module cannot be loaded or has no WsException class', async () => {
    expect(await resolveWsException(() => Promise.reject(new Error('missing')))).toBeUndefined();
    expect(await resolveWsException(() => Promise.resolve({}))).toBeUndefined();
    expect(await resolveWsException(() => Promise.resolve(null))).toBeUndefined();
  });

  it('returns the module WsException class', async () => {
    expect(await resolveWsException(() => Promise.resolve({ WsException }))).toBe(WsException);
  });
});
