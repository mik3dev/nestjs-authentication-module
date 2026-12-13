import { createParamDecorator, type ExecutionContext } from '@nestjs/common';

/**
 * Injects the authenticated user (the validated token payload), or one of its
 * properties. Returns `undefined` on routes without an auth guard.
 * Type the parameter yourself: `@GetUser() user: JwtPayload`.
 *
 * @example
 * @Get('profile')
 * getProfile(@GetUser() user: JwtPayload) {}
 *
 * @example
 * @Get('username')
 * getUsername(@GetUser('username') username: string) {}
 */
export const GetUser = createParamDecorator(
  (property: string | undefined, ctx: ExecutionContext): unknown => {
    // ponytail: HTTP only; GraphQL/WS/RPC context support lands in phase 4.
    const { user } = ctx.switchToHttp().getRequest<{ user?: Record<string, unknown> }>();
    return property ? user?.[property] : user;
  },
);
