import { createParamDecorator, type ExecutionContext } from '@nestjs/common';
import { readUser } from '../guards/context';

/**
 * Injects the authenticated user (the validated token payload), or one of its
 * own properties, over HTTP, GraphQL and socket.io contexts (rpc is unsupported). Returns
 * `undefined` where no guard has run. Type the parameter yourself.
 *
 * @example
 * @Get('profile')
 * getProfile(@CurrentUser() user: JwtPayload) {}
 *
 * @example
 * @Get('username')
 * getUsername(@CurrentUser('username') username: string) {}
 */
export const CurrentUser: (property?: string) => ParameterDecorator = createParamDecorator(
  (property: string | undefined, ctx: ExecutionContext): unknown => {
    const user = readUser(ctx);
    if (!property) return user;
    return typeof user === 'object' && user !== null && Object.hasOwn(user, property)
      ? (user as Record<string, unknown>)[property]
      : undefined;
  },
);
