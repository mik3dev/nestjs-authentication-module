import { createPublicKey } from 'node:crypto';
import { Controller, Get, Header, Inject, Logger } from '@nestjs/common';
import type { JwksService, SigningKey } from './jwks.service';
import { JWKS_SERVICE } from './tokens';

/** Public RSA signing key in JWK form (RFC 7517). */
export interface PublicJwk {
  kty: 'RSA';
  n: string;
  e: string;
  kid: string;
  use: 'sig';
  alg: 'RS256';
}

/** Serves the issuer's public keys at `/.well-known/jwks.json`. */
@Controller('.well-known')
export class JwksController {
  private readonly logger = new Logger(JwksController.name);
  private jwks?: Promise<{ keys: PublicJwk[] }>;

  constructor(@Inject(JWKS_SERVICE) private readonly jwksService: JwksService) {}

  @Get('jwks.json')
  @Header('Cache-Control', 'public, max-age=300')
  getJwks(): Promise<{ keys: PublicJwk[] }> {
    // ponytail: memoized for the process lifetime; phase 2 KeyStore invalidates on rotation.
    this.jwks ??= this.build().catch((error: unknown) => {
      this.jwks = undefined;
      this.logger.error(
        `Error generating JWKS: ${error instanceof Error ? error.message : String(error)}`,
      );
      throw new Error('Error generating JWKS', { cause: error });
    });
    return this.jwks;
  }

  private async build(): Promise<{ keys: PublicJwk[] }> {
    const keys = await this.jwksService.getSigningKeys();
    return { keys: keys.map(toPublicJwk) };
  }
}

function toPublicJwk({ kid, publicKey }: SigningKey): PublicJwk {
  // createPublicKey also accepts a private PEM and keeps only the public part.
  const jwk = createPublicKey(publicKey).export({ format: 'jwk' });
  if (jwk.kty !== 'RSA' || !jwk.n || !jwk.e) throw new Error(`Key ${kid} is not an RSA public key`);
  return { kty: 'RSA', n: jwk.n, e: jwk.e, kid, use: 'sig', alg: 'RS256' };
}
