import { CurrentUser, Public, type JwtPayload } from '@mik3dev/nestjs-auth';
import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';

// CORS does not apply to the websocket transport. Safety comes from the token never being ambient:
// it is sent in the handshake (`auth.token` / bearer header), not in cookies, so a cross-site page
// holds no credentials. The missing `cors` option only blocks cross-origin long-polling.
// Nest 12's global guard checks the token on every message, so there is no `@UseGuards` here (it
// would run the pipeline twice). Guards do not run on `handleConnection`: an unauthenticated client
// can connect, but every guarded message is refused.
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
