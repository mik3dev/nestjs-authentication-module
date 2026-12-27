import {
  Controller,
  Get,
  Header,
  Inject,
  InternalServerErrorException,
  Logger,
  Res,
} from '@nestjs/common';
import { KeyError, toPublicJwks, type KeyStore, type PublicJwk } from '@mik3dev/auth-crypto';
import { AUTH_KEY_STORE } from './tokens';
import { Public } from './decorators/public.decorator';

/** Serves the issuer's public keys (next + active + retiring) at `/.well-known/jwks.json`. */
@Public()
@Controller('.well-known')
export class JwksController {
  private readonly logger = new Logger(JwksController.name);

  constructor(@Inject(AUTH_KEY_STORE) private readonly store: KeyStore) {}

  /** Not memoized: the store holds the computed JWKs, and a rotation must show up at once. */
  @Get('jwks.json')
  @Header('Cache-Control', 'public, max-age=300')
  async getJwks(
    // The part that Express's response and Fastify's reply share.
    @Res({ passthrough: true }) response?: { header(name: string, value: string): unknown },
  ): Promise<{
    /** The public JWK of every published key (next, active, retiring). */
    keys: PublicJwk[];
  }> {
    try {
      return toPublicJwks(await this.store.getVerificationKeys());
    } catch (error: unknown) {
      this.logger.error(`Error generating JWKS: ${describe(error)}`);
      // Nest has already set the @Header above: a shared cache must not keep the error.
      response?.header('Cache-Control', 'no-store');
      // An HttpException without cause: Nest neither logs nor serializes the original error.
      throw new InternalServerErrorException();
    }
  }
}

/** KeyError messages never contain key material; other errors (custom stores) may, so only their name. */
function describe(error: unknown): string {
  if (error instanceof KeyError) return `${error.name}: ${error.message}`;
  return error instanceof Error ? error.name : typeof error;
}
