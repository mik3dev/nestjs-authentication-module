import { CurrentUser, Public, type JwtPayload } from '@mik3dev/nestjs-auth';
import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';

// No `cors` option: no cross-origin browser may use this socket. The token comes from the
// handshake (`auth: { token }`, the default ws extractor) and Nest 12's global guard checks it
// on every message, so there is no `@UseGuards` here (it would run the pipeline twice).
// Guards do not run on `handleConnection`: an unauthenticated client can connect, but every
// guarded message is refused.
@WebSocketGateway()
export class EventsGateway {
  @SubscribeMessage('whoami')
  whoami(@CurrentUser() user: JwtPayload): { sub: string | undefined } {
    return { sub: user.sub };
  }

  @Public()
  @SubscribeMessage('ping')
  ping(): string {
    return 'pong';
  }
}
