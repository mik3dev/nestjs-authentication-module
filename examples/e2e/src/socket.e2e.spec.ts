import { type Socket, io } from 'socket.io-client';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { type Stack, newUser, startStack } from './harness.js';

describe('socket.io on resource-api', () => {
  let stack: Stack;
  const sockets: Socket[] = [];
  beforeAll(async () => {
    stack = await startStack();
  });
  afterEach(() => {
    for (const socket of sockets.splice(0)) socket.close();
  });
  afterAll(() => stack.stop());

  const connect = async (options: Parameters<typeof io>[1] = {}): Promise<Socket> => {
    const socket = io(stack.apiUrl, { transports: ['websocket'], reconnection: false, ...options });
    sockets.push(socket);
    await new Promise<void>((resolve, reject) => {
      const onConnect = (): void => {
        socket.off('connect_error', onError);
        resolve();
      };
      const onError = (error: Error): void => {
        socket.off('connect', onConnect);
        reject(error);
      };
      socket.once('connect', onConnect);
      socket.once('connect_error', onError);
    });
    return socket;
  };
  // Messages carry an object payload: the per-message user is keyed by it (a primitive has none).
  // A denied message gets no ack: the gateway answers with an `exception` event.
  const denial = (socket: Socket): Promise<unknown> => new Promise((resolve) => socket.once('exception', resolve));

  it('@Public ping works either way: without, with a valid and with an invalid token', async () => {
    const user = await newUser(stack);
    for (const options of [{}, { auth: { token: user.accessToken } }, { auth: { token: 'not-a-jwt' } }]) {
      expect(await (await connect(options)).emitWithAck('ping')).toBe('pong');
    }
  });

  it('whoami without a token is refused', async () => {
    const socket = await connect();
    const denied = denial(socket);
    socket.emit('whoami', { n: 1 });
    expect(await denied).toMatchObject({ status: 'error', message: 'Unauthorized' });
  });

  it('whoami with a handshake token returns the verified user', async () => {
    const user = await newUser(stack);
    const socket = await connect({ auth: { token: user.accessToken } });
    expect(await socket.emitWithAck('whoami', { n: 1 })).toEqual({ sub: user.id });
  });

  it('whoami with an Authorization header at handshake works too', async () => {
    const user = await newUser(stack);
    const socket = await connect({ extraHeaders: { Authorization: `Bearer ${user.accessToken}` } });
    expect(await socket.emitWithAck('whoami', { n: 1 })).toEqual({ sub: user.id });
  });

  it('keeps each connection\'s user apart', async () => {
    const [a, b] = [await newUser(stack), await newUser(stack)];
    const [sa, sb] = [await connect({ auth: { token: a.accessToken } }), await connect({ auth: { token: b.accessToken } })];
    expect(await sa.emitWithAck('whoami', { n: 1 })).toEqual({ sub: a.id });
    expect(await sb.emitWithAck('whoami', { n: 1 })).toEqual({ sub: b.id });
  });

  it('whoami with an invalid or refresh token is refused', async () => {
    const user = await newUser(stack);
    for (const token of ['not-a-jwt', user.refreshToken]) {
      const socket = await connect({ auth: { token } });
      const denied = denial(socket);
      socket.emit('whoami', { n: 1 });
      expect(await denied).toMatchObject({ status: 'error', message: 'Unauthorized' });
    }
  });

  it('whoami with a token but a non-object or missing payload is refused', async () => {
    const user = await newUser(stack);
    const socket = await connect({ auth: { token: user.accessToken } });
    for (const send of [() => socket.emit('whoami', 'x'), () => socket.emit('whoami')]) {
      const denied = denial(socket);
      send();
      expect(await denied).toMatchObject({ status: 'error', message: 'Unauthorized' });
    }
  });
});
