'use strict';
// socket.io behaviour on a real gateway, without a network: an in-memory adapter hands fake
// sockets to the gateway. Nest modules are passed in so each consumer uses its own Nest copy.
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { generateKeyPairSync } = require('node:crypto');

function fakeAdapter({ websockets, rxjs }) {
  class FakeSocket {
    constructor(handshake) {
      this.handshake = handshake;
      this.data = {};
      this.emitted = [];
      this.handlers = [];
    }
    emit(event, payload) {
      this.emitted.push({ event, payload });
      return true;
    }
    once() {}
    on() {}
    /** Delivers one message; resolves to the handler's result (undefined when none). */
    send(message, payload) {
      const handler = this.handlers.find((h) => h.message === message);
      if (!handler) throw new Error(`no handler for ${message}`);
      const result = this.transform(handler.callback(payload, undefined));
      return rxjs.firstValueFrom(result.pipe(rxjs.defaultIfEmpty(undefined)));
    }
  }

  class FakeWsAdapter extends websockets.AbstractWsAdapter {
    constructor(app) {
      super(app);
      this.server = Object.assign(new EventEmitter(), { close: (done) => done() });
    }
    create() {
      return this.server;
    }
    bindMessageHandlers(client, handlers, transform) {
      // Each gateway binds its own handlers on connection; keep them all.
      client.handlers = [...client.handlers, ...handlers];
      client.transform = transform;
    }
    connect(handshake) {
      const client = new FakeSocket(handshake);
      this.server.emit('connection', client);
      return client;
    }
  }
  return FakeWsAdapter;
}

// globalGuardCoversGateways: Nest 12 runs APP_GUARD on gateway handlers; Nest 11 does not
// (its SocketModule builds GuardsContextCreator without the app config), so there the gateway
// needs @UseGuards(JwtAuthGuard) and a second gateway pins that the global guard stays out.
function registerWsCases(
  { test, before, after },
  { common, core, websockets, rxjs, auth, globalGuardCoversGateways },
) {
  let app;
  let adapter;
  let token;
  const warnings = [];

  before(async () => {
    // Generated per run: never commit key material.
    const { privateKey } = generateKeyPairSync('ed25519', {
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    class Gateway {
      who(sub) {
        return { sub: sub ?? null };
      }
      open(sub) {
        return { sub: sub ?? null };
      }
    }
    websockets.WebSocketGateway()(Gateway);
    const proto = Gateway.prototype;
    for (const [method, isPublic] of [['who', false], ['open', true]]) {
      const desc = Object.getOwnPropertyDescriptor(proto, method);
      websockets.SubscribeMessage(method)(proto, method, desc);
      if (isPublic) auth.Public()(proto, method, desc);
      // Per-route guards ignore @Public(), so only the protected handler gets one.
      else if (!globalGuardCoversGateways) common.UseGuards(auth.JwtAuthGuard)(proto, method, desc);
      auth.CurrentUser('sub')(proto, method, 0);
    }

    // No @UseGuards: protected only where the global guard reaches gateways.
    class BareGateway {
      bare(sub) {
        return { sub: sub ?? null };
      }
    }
    websockets.WebSocketGateway()(BareGateway);
    const bareDesc = Object.getOwnPropertyDescriptor(BareGateway.prototype, 'bare');
    websockets.SubscribeMessage('bare')(BareGateway.prototype, 'bare', bareDesc);
    auth.CurrentUser('sub')(BareGateway.prototype, 'bare', 0);

    class WsModule {}
    common.Module({
      imports: [
        auth.AuthenticationModule.register({
          keys: [{ privateKey }],
          issuer: 'compat-ws',
          audience: 'compat-ws',
          accessTokenExpiresIn: '5m',
          refreshTokenExpiresIn: '1d',
          refreshTokenStore: new auth.MemoryRefreshTokenStore(),
        }),
      ],
      providers: [Gateway, BareGateway],
    })(WsModule);

    const quiet = () => undefined;
    const logger = { log: quiet, error: quiet, debug: quiet, verbose: quiet, fatal: quiet };
    logger.warn = (message) => warnings.push(String(message));
    app = await core.NestFactory.create(WsModule, { logger });
    const FakeWsAdapter = fakeAdapter({ websockets, rxjs });
    adapter = new FakeWsAdapter(app);
    app.useWebSocketAdapter(adapter);
    await app.init();
    token = (await app.get(auth.AuthenticationService).issueSession('u1', { amr: ['pwd'] })).accessToken;
  });
  after(async () => app && (await app.close()));

  test('ws: @CurrentUser sees the user the guard verified for this payload', async () => {
    const socket = adapter.connect({ auth: { token }, headers: {} });
    assert.deepEqual(await socket.send('who', { q: 1 }), { sub: 'u1' });
  });

  // On Nest 11 'open' has no guard at all, so this only proves the per-message user on Nest 12.
  test('ws: a @Public message after a verified one carries no user', async () => {
    const socket = adapter.connect({ auth: { token }, headers: {} });
    await socket.send('who', { q: 1 });
    assert.deepEqual(await socket.send('open', { q: 2 }), { sub: null });
  });

  test('ws: a denial reaches the client as a WsException (Unauthorized)', async () => {
    const socket = adapter.connect({ auth: {}, headers: {} });
    assert.equal(await socket.send('who', { q: 1 }), undefined);
    assert.equal(socket.emitted.length, 1);
    assert.equal(socket.emitted[0].event, 'exception');
    assert.equal(socket.emitted[0].payload.status, 'error');
    assert.equal(socket.emitted[0].payload.message, 'Unauthorized');
  });

  test(`ws: boot ${globalGuardCoversGateways ? 'does not warn' : 'warns'} about gateways the global guard cannot reach`, () => {
    const gatewayWarnings = warnings.filter((w) => w.includes('WebSocket gateways'));
    if (globalGuardCoversGateways) {
      assert.deepEqual(gatewayWarnings, []);
    } else {
      // Gateway's only unguarded handler is @Public 'open', so only BareGateway is named.
      assert.equal(gatewayWarnings.length, 1);
      assert.match(gatewayWarnings[0], /handlers are not authenticated: BareGateway\./);
    }
  });

  test(`ws: the global guard ${globalGuardCoversGateways ? 'covers' : 'does not reach'} a gateway without @UseGuards`, async () => {
    const socket = adapter.connect({ auth: {}, headers: {} });
    const result = await socket.send('bare', { q: 1 });
    if (globalGuardCoversGateways) {
      assert.equal(result, undefined);
      assert.equal(socket.emitted[0].payload.message, 'Unauthorized');
    } else {
      assert.deepEqual(result, { sub: null });
    }
  });
}

module.exports = { registerWsCases };
