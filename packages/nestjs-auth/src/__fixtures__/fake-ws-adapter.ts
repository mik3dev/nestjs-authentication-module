import { EventEmitter } from 'node:events';
import { AbstractWsAdapter, type MessageMappingProperties } from '@nestjs/websockets';
import { firstValueFrom, type Observable, defaultIfEmpty } from 'rxjs';

/** An in-memory socket.io-like client: records what the server emits to it. */
export class FakeSocket {
  readonly emitted: { event: string; payload: unknown }[] = [];
  data: Record<string, unknown> = {};
  handlers: MessageMappingProperties[] = [];
  transform: (data: unknown) => Observable<unknown> = () => {
    throw new Error('not bound');
  };

  constructor(public handshake: Record<string, unknown>) {}

  emit(event: string, payload: unknown): boolean {
    this.emitted.push({ event, payload });
    return true;
  }

  once(): void {}
  on(): void {}

  /** Delivers one message and resolves to the handler's result (undefined when none). */
  send(message: string, payload: unknown): Promise<unknown> {
    const handler = this.handlers.find((h) => h.message === message);
    if (!handler) throw new Error(`no handler for ${message}`);
    const result = this.transform(handler.callback(payload, undefined));
    return firstValueFrom(result.pipe(defaultIfEmpty(undefined)));
  }
}

/** A Nest WebSocket adapter without a network: `connect()` hands a FakeSocket to the gateway. */
export class FakeWsAdapter extends AbstractWsAdapter {
  private readonly server = Object.assign(new EventEmitter(), {
    close: (done: () => void) => done(),
  });

  create(): unknown {
    return this.server;
  }

  bindMessageHandlers(
    client: FakeSocket,
    handlers: MessageMappingProperties[],
    transform: (data: unknown) => Observable<unknown>,
  ): void {
    client.handlers = handlers;
    client.transform = transform;
  }

  connect(handshake: Record<string, unknown>): FakeSocket {
    const client = new FakeSocket(handshake);
    this.server.emit('connection', client);
    return client;
  }
}
