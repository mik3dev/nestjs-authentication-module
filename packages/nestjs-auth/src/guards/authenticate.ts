import type { ExecutionContext } from '@nestjs/common';
import type { TokenVerifier } from '../verification/token-verifier';

/** Verifies the request's token and exposes the payload as `request.user`. */
export async function authenticate(
  verifier: TokenVerifier,
  context: ExecutionContext,
): Promise<true> {
  const request = context.switchToHttp().getRequest<{ user?: unknown }>();
  request.user = await verifier.verify(request);
  return true;
}
