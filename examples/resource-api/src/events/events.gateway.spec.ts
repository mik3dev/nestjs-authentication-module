import type { INestApplication } from '@nestjs/common';
import { type Socket, io } from 'socket.io-client';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from '../create-app.js';
import { configFor } from '../test-helpers.js';
import { type TestIssuer, startIssuer } from '../test-issuer.js';

describe('events gateway (socket.io)', () => {
  let issuer: TestIssuer;
  let app: INestApplication;
  let url: string;
  const sockets: Socket[] = [];

  const connect = async (auth?: { token: string }): Promise<Socket> => {
    const socket = io(url, { auth, transports: ['websocket'], reconnection: false });
    sockets.push(socket);
    await new Promise<void>((resolve, reject) => {
      socket.once('connect', resolve);
      socket.once('connect_error', reject);
    });
    return socket;
  };

  // A denied message gets no ack: BaseWsExceptionFilter sends an `exception` event instead.
  const denial = (socket: Socket): Promise<unknown> => new Promise((resolve) => socket.once('exception', resolve));

  beforeAll(async () => {
    issuer = await startIssuer();
    app = await createApp(configFor(issuer.jwksUrl), { logger: false });
    await app.listen(0, '127.0.0.1');
    url = (await app.getUrl()).replace('[::1]', '127.0.0.1');
  });
  afterEach(() => {
    for (const socket of sockets.splice(0)) socket.close();
  });
  afterAll(async () => {
    await app.close();
    await issuer.close();
  });

  it('disconnects a client that sends a frame over the 16 KiB cap; a small one is fine', async () => {
    const socket = await connect();
    expect(await socket.emitWithAck('ping', { pad: 'x'.repeat(8 * 1024) })).toBe('pong');
    const closed = new Promise<string>((resolve) => socket.once('disconnect', resolve));
    socket.emit('ping', { pad: 'x'.repeat(32 * 1024) });
    expect(await closed).toBe('transport close');
  });

  it('ping is @Public: pong without a token', async () => {
    const socket = await connect();
    expect(await socket.emitWithAck('ping', { n: 1 })).toBe('pong');
  });

  it('whoami without a token is refused with Unauthorized', async () => {
    const socket = await connect();
    const denied = denial(socket);
    socket.emit('whoami', { n: 1 });
    expect(await denied).toMatchObject({ status: 'error', message: 'Unauthorized' });
  });

  it('whoami with a handshake token returns the per-message user', async () => {
    const socket = await connect({ token: await issuer.issue('user-7') });
    expect(await socket.emitWithAck('whoami', { n: 1 })).toEqual({ sub: 'user-7' });
  });

  it('whoami with an invalid handshake token is refused', async () => {
    const socket = await connect({ token: 'not-a-jwt' });
    const denied = denial(socket);
    socket.emit('whoami', { n: 1 });
    expect(await denied).toMatchObject({ status: 'error', message: 'Unauthorized' });
  });

  it('whoami with a token but a non-object or missing payload has no user and is refused', async () => {
    const socket = await connect({ token: await issuer.issue('user-7') });
    for (const send of [() => socket.emit('whoami', 'x'), () => socket.emit('whoami')]) {
      const denied = denial(socket);
      send();
      expect(await denied).toMatchObject({ status: 'error', message: 'Unauthorized' });
    }
  });
});
