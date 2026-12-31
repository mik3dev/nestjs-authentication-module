import 'reflect-metadata';
import type { ExecutionContext } from '@nestjs/common';
import { ROUTE_ARGS_METADATA } from '@nestjs/common/constants';
import { describe, expect, it } from 'vitest';
import { CurrentUser } from '../decorators/current-user.decorator';
import { forgetSocketUser, readUser, resolveTarget } from './context';

interface Stub {
  type: string;
  request?: unknown;
  response?: unknown;
  args?: unknown[];
  client?: unknown;
  rpc?: unknown;
  data?: unknown;
}

function ctx(s: Stub): ExecutionContext {
  return {
    getType: () => s.type,
    switchToHttp: () => ({ getRequest: () => s.request, getResponse: () => s.response }),
    switchToWs: () => ({ getClient: () => s.client, getData: () => s.data }),
    switchToRpc: () => ({ getContext: () => s.rpc }),
    getArgByIndex: (i: number) => s.args?.[i],
    getHandler: () => () => undefined,
    getClass: () => class {},
  } as unknown as ExecutionContext;
}

describe('resolveTarget', () => {
  it('http stores the user on request.user', () => {
    const request: Record<string, unknown> = {};
    const t = resolveTarget(ctx({ type: 'http', request }))!;
    expect(t.kind).toBe('http');
    expect(t.request).toBe(request);
    expect(t.csrfAlwaysCheck).toBe(false);
    t.setUser({ sub: 'a' });
    expect(request.user).toEqual({ sub: 'a' });
  });

  it('graphql reads args[2].req and stores there', () => {
    const req: Record<string, unknown> = { method: 'GET' };
    const t = resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req }, {}] }))!;
    expect(t.kind).toBe('graphql');
    expect(t.request).toBe(req);
    expect(t.csrfAlwaysCheck).toBe(false);
    t.setUser({ sub: 'g' });
    expect(req.user).toEqual({ sub: 'g' });
  });

  it('graphql without req is undefined', () => {
    expect(resolveTarget(ctx({ type: 'graphql', args: [null, {}, {}, {}] }))).toBeUndefined();
    expect(resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req: 'x' }, {}] }))).toBeUndefined();
    expect(resolveTarget(ctx({ type: 'graphql', args: [] }))).toBeUndefined();
  });

  it('ws uses handshake and stores on client.data.user', () => {
    const handshake = { headers: {} };
    const client: Record<string, unknown> = { handshake };
    const t = resolveTarget(ctx({ type: 'ws', client }))!;
    expect(t.kind).toBe('ws');
    expect(t.request).toBe(handshake);
    expect(t.csrfAlwaysCheck).toBe(true);
    t.setUser({ sub: 'w' });
    expect(client.data).toEqual({ user: { sub: 'w' } });
  });

  it('ws keeps an existing client.data', () => {
    const data = { keep: 1 };
    const client = { handshake: {}, data };
    resolveTarget(ctx({ type: 'ws', client }))!.setUser({ sub: 'w' });
    expect(client.data).toBe(data);
    expect(data).toEqual({ keep: 1, user: { sub: 'w' } });
  });

  it('http sets the challenge on a Fastify-like reply, but not over one already set', () => {
    // Fastify is not a dependency here: its reply lower-cases names and needs its own `this`.
    const reply = {
      headers: {} as Record<string, string>,
      header(name: string, value: string) {
        this.headers[name.toLowerCase()] = value;
        return this;
      },
      getHeader(name: string) {
        return this.headers[name.toLowerCase()];
      },
    };
    const t = resolveTarget(ctx({ type: 'http', request: {}, response: reply }))!;
    t.challenge!('Bearer realm="api"');
    t.challenge!('Bearer realm="other"');
    expect(reply.headers).toEqual({ 'www-authenticate': 'Bearer realm="api"' });
  });

  it('only http can answer with a challenge, and a response without headers is left alone', () => {
    const http = resolveTarget(ctx({ type: 'http', request: {} }))!;
    expect(() => http.challenge!('Bearer realm="api"')).not.toThrow();
    const graphql = resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req: {} }, {}] }))!;
    expect(graphql.challenge).toBeUndefined();
    const ws = resolveTarget(ctx({ type: 'ws', client: { handshake: {} } }))!;
    expect(ws.challenge).toBeUndefined();
  });

  it('graphql subscriptions (info.operation.operation) are undefined', () => {
    const req = {};
    const info = { operation: { operation: 'subscription' } };
    expect(resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req }, info] }))).toBeUndefined();
    const query = { operation: { operation: 'query' } };
    expect(resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req }, query] }))).toBeDefined();
    const inherited = Object.create({ operation: { operation: 'subscription' } });
    expect(resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req }, inherited] }))).toBeDefined();
  });

  it('graphql always gets the CSRF check for a mutation or a WebSocket handshake', () => {
    const check = (headers: object, info: unknown) =>
      resolveTarget(ctx({ type: 'graphql', args: [null, {}, { req: { method: 'GET', headers } }, info] }))!
        .csrfAlwaysCheck;
    expect(check({}, { operation: { operation: 'mutation' } })).toBe(true);
    expect(check({ upgrade: 'websocket' }, { operation: { operation: 'query' } })).toBe(true);
    expect(check({}, { operation: { operation: 'query' } })).toBe(false);
    expect(check({}, undefined)).toBe(false);
    // Any upgrade offer is checked: stricter than needed, never looser.
    expect(check({ upgrade: 'h2c' }, undefined)).toBe(true);
    expect(check({}, Object.create({ operation: { operation: 'mutation' } }))).toBe(false);
  });

  it('resolveTarget never clears a socket user; forgetSocketUser drops only one this library set', () => {
    const client: Record<string, unknown> = { handshake: {}, data: { keep: 1 } };
    resolveTarget(ctx({ type: 'ws', client }))!.setUser({ sub: 'old' });
    resolveTarget(ctx({ type: 'ws', client }));
    expect(client.data).toEqual({ keep: 1, user: { sub: 'old' } });
    forgetSocketUser(ctx({ type: 'ws', client }));
    expect(client.data).toEqual({ keep: 1 });
    const appUser = { sub: 'app' };
    const own = { handshake: {}, data: { user: appUser } };
    forgetSocketUser(ctx({ type: 'ws', client: own }));
    expect(own.data.user).toBe(appUser);
    forgetSocketUser(ctx({ type: 'http', request: {} }));
  });

  it('rpc and unknown types are undefined', () => {
    expect(resolveTarget(ctx({ type: 'rpc' }))).toBeUndefined();
    expect(resolveTarget(ctx({ type: 'other' }))).toBeUndefined();
  });
});

describe('readUser', () => {
  it('reads http, graphql and ws; rpc (unsupported by the guards) is undefined', () => {
    expect(readUser(ctx({ type: 'http', request: { user: 1 } }))).toBe(1);
    expect(readUser(ctx({ type: 'graphql', args: [0, 0, { req: { method: 'POST', user: 2 } }] }))).toBe(2);
    const payload = {};
    const client: Record<string, unknown> = { handshake: {} };
    resolveTarget(ctx({ type: 'ws', client, data: payload }))!.setUser(3);
    expect(readUser(ctx({ type: 'ws', client, data: payload }))).toBe(3);
    expect(readUser(ctx({ type: 'rpc', rpc: { user: 4 } }))).toBeUndefined();
  });

  it('ws is per message: only the payload the guard verified sees the user', () => {
    const client: Record<string, unknown> = { handshake: {} };
    const verified = { n: 1 };
    resolveTarget(ctx({ type: 'ws', client, data: verified }))!.setUser({ sub: 'a' });
    expect(client.data).toEqual({ user: { sub: 'a' } });
    expect(readUser(ctx({ type: 'ws', client, data: { n: 2 } }))).toBeUndefined();
    expect(readUser(ctx({ type: 'ws', client: { data: { user: 3 } }, data: {} }))).toBeUndefined();
    resolveTarget(ctx({ type: 'ws', client, data: 'text' }))!.setUser({ sub: 'b' });
    expect(readUser(ctx({ type: 'ws', client, data: 'text' }))).toBeUndefined();
    expect(readUser(ctx({ type: 'ws', client, data: verified }))).toEqual({ sub: 'a' });
  });

  it('ignores an inherited user', () => {
    const inherited = Object.create({ user: 'evil' });
    expect(readUser(ctx({ type: 'http', request: inherited }))).toBeUndefined();
    expect(readUser(ctx({ type: 'ws', client: { data: inherited } }))).toBeUndefined();
    expect(readUser(ctx({ type: 'rpc', rpc: inherited }))).toBeUndefined();
  });

  it('is undefined for missing or odd contexts', () => {
    expect(readUser(ctx({ type: 'http' }))).toBeUndefined();
    expect(readUser(ctx({ type: 'graphql', args: [] }))).toBeUndefined();
    expect(readUser(ctx({ type: 'ws', client: {} }))).toBeUndefined();
    expect(readUser(ctx({ type: 'rpc' }))).toBeUndefined();
    expect(readUser(ctx({ type: 'other' }))).toBeUndefined();
  });
});

describe('CurrentUser', () => {
  class Ctrl {
    me(): void {}
    sub(): void {}
  }
  CurrentUser()(Ctrl.prototype, 'me', 0);
  CurrentUser('sub')(Ctrl.prototype, 'sub', 0);

  function factoryFor(method: string): { factory: (d: unknown, c: ExecutionContext) => unknown; data: unknown } {
    const meta = Reflect.getMetadata(ROUTE_ARGS_METADATA, Ctrl, method) as Record<
      string,
      { factory: (d: unknown, c: ExecutionContext) => unknown; data: unknown }
    >;
    return Object.values(meta)[0]!;
  }

  it('returns the user, or one own property', () => {
    const c = ctx({ type: 'http', request: { user: { sub: 'u1' } } });
    const me = factoryFor('me');
    expect(me.factory(me.data, c)).toEqual({ sub: 'u1' });
    const sub = factoryFor('sub');
    expect(sub.factory(sub.data, c)).toBe('u1');
  });

  it('does not read inherited properties of the user', () => {
    const user = Object.create({ sub: 'proto' });
    const c = ctx({ type: 'http', request: { user } });
    const sub = factoryFor('sub');
    expect(sub.factory(sub.data, c)).toBeUndefined();
  });

  it('is undefined without a user', () => {
    const c = ctx({ type: 'http', request: {} });
    const sub = factoryFor('sub');
    expect(sub.factory(sub.data, c)).toBeUndefined();
  });
});
