import { createHash } from 'node:crypto';
import { type ExecutionContext, Injectable } from '@nestjs/common';
import { ThrottlerGuard } from '@nestjs/throttler';
import { normalizeEmail } from '../users/users.repository.js';

/** The named throttler holding the per-account budget (skipped by every plain ThrottlerGuard). */
export const ACCOUNT_THROTTLER = 'account';

/**
 * Password login routes (`login`, `login-cookie`) share two budgets: one per IP (the default
 * throttler; the default key is per class + handler, so it is re-keyed here) and one per account
 * (normalized email, hashed), so guessing one account from many IPs is bounded too. Over either:
 * the same 429, with no rate-limit headers (the module turns them off: they would tell which budget
 * tripped, or how many attempts others made on an account). Trade-off: anyone can spend a victim's budget and lock their login for
 * LOGIN_ACCOUNT_TTL_MS; keep the TTL short.
 */
@Injectable()
export class LoginThrottlerGuard extends ThrottlerGuard {
  protected override generateKey(_context: ExecutionContext, suffix: string, name: string): string {
    return `login-${name}-${suffix}`;
  }

  override async canActivate(context: ExecutionContext): Promise<boolean> {
    if (!(await super.canActivate(context))) return false; // the per-IP budget first
    const throttler = this.throttlers.find((t) => t.name === ACCOUNT_THROTTLER);
    const email: unknown = context.switchToHttp().getRequest<{ body?: { email?: unknown } }>().body?.email;
    // A non-string email is refused by validation (400) right after: nothing to count.
    if (throttler === undefined || typeof email !== 'string') return true;
    const ttl = throttler.ttl as number;
    return this.handleRequest({
      context,
      limit: throttler.limit as number,
      ttl,
      blockDuration: ttl,
      throttler: { ...throttler, setHeaders: false },
      getTracker: () => createHash('sha256').update(normalizeEmail(email)).digest('hex'),
      generateKey: (ctx, tracker, name) => this.generateKey(ctx, tracker, name),
    });
  }
}
