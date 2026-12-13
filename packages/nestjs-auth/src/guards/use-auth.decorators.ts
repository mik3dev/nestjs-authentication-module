import { applyDecorators, UseGuards } from '@nestjs/common';
import { AUTH_WITH_KEY, authMetadata } from '../decorators/metadata-keys';
import { JwtAuthGuard } from './jwt.guard';
import { JwtClientAuthGuard } from './jwt-client.guard';

/** The module whose keys authenticate a route marked with `@UseClientAuth` / `@UseIssuerAuth`. */
export type AuthModuleKind = 'issuer' | 'client';

/**
 * Authenticates the route (or controller) with the resource-server module: runs
 * `JwtClientAuthGuard` and makes the issuer's global guard skip it. Combines with `@Roles`,
 * `@Scopes` and `@RequireAmr`; throws at class load with `@Public()`. A method marker
 * overrides the class marker.
 *
 * @example
 * @UseClientAuth()
 * @Roles('admin')
 * @Get('orders')
 * orders(@CurrentUser() user: JwtPayload) {}
 */
export function UseClientAuth(): ClassDecorator & MethodDecorator {
  return applyDecorators(authMetadata(AUTH_WITH_KEY, 'client'), UseGuards(JwtClientAuthGuard));
}

/**
 * Authenticates the route (or controller) with the issuer module: runs `JwtAuthGuard` and makes
 * the resource server's global guard skip it. Same rules as `@UseClientAuth()`.
 */
export function UseIssuerAuth(): ClassDecorator & MethodDecorator {
  return applyDecorators(authMetadata(AUTH_WITH_KEY, 'issuer'), UseGuards(JwtAuthGuard));
}
