import {
  Controller,
  Get,
  Inject,
  InternalServerErrorException,
  Logger,
  Res,
  VERSION_NEUTRAL,
} from '@nestjs/common';
import { KeyError, toPublicJwks, type KeyStore, type PublicJwk } from '@mik3dev/auth-crypto';
import { AUTH_KEY_STORE } from './tokens';
import { Public } from './decorators/public.decorator';

/** Serves the issuer's public keys (next + active + retiring) at `/.well-known/jwks.json`. */
@Public()
// Version-neutral: verifiers look at the well-known path, whatever the app's API versioning.
@Controller({ path: '.well-known', version: VERSION_NEUTRAL })
export class JwksController {
  private readonly logger = new Logger(JwksController.name);

  constructor(@Inject(AUTH_KEY_STORE) private readonly store: KeyStore) {}

  /** Not memoized: the store holds the computed JWKs, and a rotation must show up at once. */
  @Get('jwks.json')
  async getJwks(
    // The part that Express's response and Fastify's reply share.
    @Res({ passthrough: true }) response?: { header(name: string, value: string): unknown },
  ): Promise<{
    /** The public JWK of every published key (next, active, retiring). */
    keys: PublicJwk[];
  }> {
    let jwks: { keys: PublicJwk[] };
    try {
      jwks = toPublicJwks(await this.store.getVerificationKeys());
      // A cached empty set would make every verifier reject every token until it expires.
      if (jwks.keys.length === 0) throw new KeyError('keyStore returned no verification keys');
    } catch (error: unknown) {
      this.logger.error(`Error generating JWKS: ${describe(error)}`);
      // A shared cache must not keep the error.
      response?.header('Cache-Control', 'no-store');
      // An HttpException without cause: Nest neither logs nor serializes the original error.
      throw new InternalServerErrorException();
    }
    // Not @Header: Nest sets that before the interceptors run, so their errors would be cached.
    // Outside the try: if an interceptor already answered, this throws and is not a JWKS failure.
    response?.header('Cache-Control', 'public, max-age=300');
    return jwks;
  }
}

/** KeyError messages never contain key material; other errors (custom stores) may, so only their name. */
function describe(error: unknown): string {
  if (error instanceof KeyError) return `${error.name}: ${error.message}`;
  return error instanceof Error ? error.name : typeof error;
}
