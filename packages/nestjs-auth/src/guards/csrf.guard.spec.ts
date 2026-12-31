import { Controller, Get, Post, UseGuards, type ExecutionContext, type INestApplication } from '@nestjs/common';
import { APP_GUARD } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { WsException } from '@nestjs/websockets';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { CsrfGuard } from '../index';

const ORIGIN = 'https://app.test';

@Controller('forms')
class FormsController {
  @Get()
  show() {
    return 'form';
  }
  @Post()
  send() {
    return 'sent';
  }
}

@Controller('plain')
@UseGuards(CsrfGuard)
class PlainController {
  @Post()
  send() {
    return 'sent';
  }
}

describe('CsrfGuard over HTTP', () => {
  let app: INestApplication;
  afterEach(() => app.close());

  async function boot(controller: new () => object, guard?: CsrfGuard) {
    const ref = await Test.createTestingModule({
      controllers: [controller],
      providers: guard ? [{ provide: APP_GUARD, useValue: guard }] : [],
    }).compile();
    app = ref.createNestApplication();
    await app.init();
    return app.getHttpServer() as Parameters<typeof request>[0];
  }

  it('refuses an unsafe request unless it comes from the same or an allowed origin', async () => {
    const server = await boot(FormsController, new CsrfGuard({ allowedOrigins: [ORIGIN] }));
    await request(server).get('/forms').expect(200);
    await request(server).post('/forms').set('Origin', ORIGIN).expect(201);
    await request(server).post('/forms').set('Sec-Fetch-Site', 'same-origin').expect(201);
    const refused = await request(server).post('/forms').expect(403);
    expect((refused.body as { message: string }).message).toBe('Forbidden');
    for (const origin of ['https://evil.test', 'null', `${ORIGIN}.evil.test`]) {
      await request(server).post('/forms').set('Origin', origin).expect(403);
    }
    await request(server).post('/forms').set('Sec-Fetch-Site', 'same-site').expect(403);
  });

  it('works as a plain class, for the same origin only', async () => {
    const server = await boot(PlainController);
    await request(server).post('/plain').set('Sec-Fetch-Site', 'same-origin').expect(201);
    await request(server).post('/plain').set('Origin', ORIGIN).expect(403);
  });
});

describe('CsrfGuard', () => {
  const guard = new CsrfGuard({ allowedOrigins: [ORIGIN] });

  it('checks a GraphQL request and every socket.io handshake', async () => {
    const graphql = (req: object) =>
      ({ getType: () => 'graphql', getArgByIndex: (i: number) => (i === 2 ? { req } : {}) }) as unknown as ExecutionContext;
    await expect(guard.canActivate(graphql({ method: 'POST', headers: { origin: ORIGIN } }))).resolves.toBe(true);
    await expect(guard.canActivate(graphql({ method: 'POST', headers: {} }))).rejects.toThrow('Forbidden');

    const ws = (headers: object) =>
      ({
        getType: () => 'ws',
        switchToWs: () => ({ getClient: () => ({ handshake: { method: 'GET', headers } }) }),
      }) as unknown as ExecutionContext;
    await expect(guard.canActivate(ws({ origin: ORIGIN }))).resolves.toBe(true);
    await expect(guard.canActivate(ws({}))).rejects.toEqual(new WsException('Forbidden'));
  });

  it('checks GraphQL over a WebSocket whatever its method, since the handshake is a GET', async () => {
    // Node exposes `headers` through a prototype getter.
    class Handshake {
      readonly method = 'GET';
      constructor(private readonly own: object) {}
      get headers() {
        return this.own;
      }
    }
    const run = (headers: object, operation = 'query') => {
      const args = [null, {}, { req: new Handshake(headers) }, { operation: { operation } }];
      return guard.canActivate({
        getType: () => 'graphql',
        getArgByIndex: (i: number) => args[i],
      } as unknown as ExecutionContext);
    };
    await expect(run({ upgrade: 'websocket', origin: 'https://evil.test' })).rejects.toThrow('Forbidden');
    await expect(run({ upgrade: 'websocket', origin: ORIGIN })).resolves.toBe(true);
    await expect(run({})).resolves.toBe(true); // a query over plain GET
    await expect(run({}, 'mutation')).rejects.toThrow('Forbidden');
    await expect(run({ origin: ORIGIN }, 'mutation')).resolves.toBe(true);
  });

  it('refuses a context it cannot read', async () => {
    const rpc = { getType: () => 'rpc' } as unknown as ExecutionContext;
    await expect(guard.canActivate(rpc)).rejects.toThrow('Forbidden');
  });

  it('rejects a bad origin and an unknown option when it is created', () => {
    expect(() => new CsrfGuard({ allowedOrigins: [`${ORIGIN}/`] })).toThrow('invalid allowed origin');
    expect(() => new CsrfGuard({ alowedOrigins: [ORIGIN] } as never)).toThrow('unknown CSRF option "alowedOrigins"');
  });
});
