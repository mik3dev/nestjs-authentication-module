import { applyDecorators, UseGuards } from '@nestjs/common';
import {
  AUTH_WITH_KEY,
  MARKER_CONFLICT_MESSAGE,
  authMetadata,
  hasOtherValue,
} from '../decorators/metadata-keys';
import { JwtAuthGuard } from './jwt.guard';
import { JwtClientAuthGuard } from './jwt-client.guard';

/** The module whose keys authenticate a route marked with `@UseClientAuth` / `@UseIssuerAuth`. */
export type AuthModuleKind = 'issuer' | 'client';

/**
 * Authenticates the route (or controller) with the resource-server module: runs
 * `JwtClientAuthGuard` and makes the issuer's global guard skip it. Combines with `@Roles`,
 * `@Scopes` and `@RequireAmr`; throws at class load with `@Public()` or with `@UseIssuerAuth()`
 * on the same method, its class or a base class.
 *
 * @example
 * @UseClientAuth()
 * @Roles('admin')
 * @Get('orders')
 * orders(@CurrentUser() user: JwtPayload) {}
 */
export function UseClientAuth(): ClassDecorator & MethodDecorator {
  return applyDecorators(marker('@UseClientAuth()', 'client'), UseGuards(JwtClientAuthGuard));
}

/**
 * Authenticates the route (or controller) with the issuer module: runs `JwtAuthGuard` and makes
 * the resource server's global guard skip it. Same rules as `@UseClientAuth()`.
 */
export function UseIssuerAuth(): ClassDecorator & MethodDecorator {
  return applyDecorators(marker('@UseIssuerAuth()', 'issuer'), UseGuards(JwtAuthGuard));
}

/** The marker metadata; a different marker on the method, its class or a base class throws. */
function marker(name: string, kind: AuthModuleKind): ClassDecorator & MethodDecorator {
  return authMetadata(name, AUTH_WITH_KEY, kind, (target, descriptor) => {
    if (hasOtherValue(AUTH_WITH_KEY, kind, target, descriptor)) {
      throw new Error(MARKER_CONFLICT_MESSAGE);
    }
  });
}
