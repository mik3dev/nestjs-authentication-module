import { ForbiddenException, type CanActivate, type ExecutionContext } from '@nestjs/common';
import { findUnknownOption, isOptionsObject, quoteOption } from '../unknown-options';
import { passesCsrf } from '../verification/csrf';
import { parseOrigins, type CookieExtractor } from '../verification/extractors';
import { resolveTarget } from './context';
import { toWsDenial } from './ws-exception';

/** Options for `CsrfGuard`. Unknown options are rejected. */
export interface CsrfGuardOptions {
  /**
   * Exact origins (`https://app.example`) that may send unsafe requests. List the app's own origin too:
   * without it, only browsers that send `Sec-Fetch-Site` pass.
   */
  allowedOrigins?: string[];
}

/** The type makes a missing or extra name a compile error. */
const CSRF_OPTIONS: Record<keyof CsrfGuardOptions, true> = { allowedOrigins: true };

/**
 * CSRF check for routes that work with a cookie of the app itself, such as a login form or a console
 * with browser sessions. The rule is the one that `fromCookie` tokens get: a safe method (`GET`, `HEAD`,
 * `OPTIONS`), `Sec-Fetch-Site: same-origin`, or an `Origin` equal to one of `allowedOrigins`. Anything
 * else is a 403.
 *
 * On socket.io it checks the handshake of each message, never the connection itself: refuse foreign
 * origins there with the `allowRequest` option of socket.io. On Nest 11 an `APP_GUARD` does not reach
 * gateways, so put it on each one with `@UseGuards`.
 *
 * It authenticates nobody. Use it with `@UseGuards(new CsrfGuard({ allowedOrigins }))` or as an
 * `APP_GUARD`.
 */
export class CsrfGuard implements CanActivate {
  private readonly rule: CookieExtractor['cookie'];

  constructor(options: CsrfGuardOptions = {}) {
    if (!isOptionsObject(options)) throw new Error('invalid CSRF options');
    const unknown = findUnknownOption(options, CSRF_OPTIONS);
    if (unknown !== undefined) throw new Error(`unknown CSRF option${quoteOption(unknown)}`);
    this.rule = Object.freeze({ csrf: true, allowedOrigins: parseOrigins(options) });
  }

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const target = resolveTarget(context);
    if (target && passesCsrf(target.request, this.rule, { alwaysCheck: target.csrfAlwaysCheck })) {
      return true;
    }
    const denial = new ForbiddenException('Forbidden');
    throw context.getType<string>() === 'ws' ? await toWsDenial(denial) : denial;
  }
}
