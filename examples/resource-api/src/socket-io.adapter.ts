import type { INestApplicationContext } from '@nestjs/common';
import { IoAdapter } from '@nestjs/platform-socket.io';

/** Largest socket.io message accepted; a bigger frame closes the connection (default is 1 MB). */
export const MAX_SOCKET_MESSAGE_BYTES = 16 * 1024;

/**
 * socket.io with a small frame cap, like the 10 kb HTTP body cap. A tokenless handshake still
 * connects (guards run per message, not on `handleConnection`), so the cap bounds what an
 * unauthenticated client can push before every guarded message is refused.
 */
export class CappedIoAdapter extends IoAdapter {
  constructor(app: INestApplicationContext) {
    super(app);
  }

  // socket.io is not a direct dependency: its types come through IoAdapter's signature.
  override createIOServer(
    ...[port, options]: Parameters<IoAdapter['createIOServer']>
  ): ReturnType<IoAdapter['createIOServer']> {
    const capped = { ...options, maxHttpBufferSize: MAX_SOCKET_MESSAGE_BYTES } as NonNullable<typeof options>;
    return super.createIOServer(port, capped);
  }
}
