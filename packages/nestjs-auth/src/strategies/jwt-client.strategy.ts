import { Injectable, Logger } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy, type SecretOrKeyProvider } from 'passport-jwt';
import { JwksClient } from 'jwks-rsa';
import type { AuthClientModuleOptions, JwtPayload } from '../interfaces';
import { assertAuthClientModuleOptions } from '../options.validation';
import { assertRequiredClaims, type TokenUseRule } from './claims';
import { JwksKeyResolver } from './jwks-key-resolver';

/**
 * Validates access tokens on a resource server, with a local public key or a
 * remote JWKS (`jwksUrl` wins when both are set).
 */
@Injectable()
export class JwtClientStrategy extends PassportStrategy(Strategy, 'jwt') {
  private readonly rule: TokenUseRule;

  constructor(options: AuthClientModuleOptions) {
    assertAuthClientModuleOptions(options);
    const common = {
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      algorithms: ['RS256' as const],
      issuer: options.issuer,
      audience: options.audience,
    };
    if (options.jwksUrl) {
      super({ ...common, secretOrKeyProvider: jwksKeyProvider(options.jwksUrl) });
    } else {
      super({ ...common, secretOrKey: options.publicKey as string });
    }
    // Third-party issuers may omit token_use; refresh tokens are never accepted.
    this.rule = options.allowMissingTokenUse ? 'not-refresh' : 'access';
  }

  validate(payload: JwtPayload): JwtPayload {
    return assertRequiredClaims(payload, this.rule);
  }
}

function jwksKeyProvider(jwksUri: string): SecretOrKeyProvider {
  // jwks-rsa only fetches; caching and rate limiting live in JwksKeyResolver.
  const client = new JwksClient({ jwksUri, cache: false, rateLimit: false });
  const logger = new Logger(JwtClientStrategy.name);
  const resolver = new JwksKeyResolver(
    async () =>
      (await client.getSigningKeys()).map(key => ({ kid: key.kid, publicKey: key.getPublicKey() })),
    {
      onRefreshError: error =>
        logger.warn(
          `JWKS refresh failed, still using cached keys: ${error instanceof Error ? error.message : String(error)}`,
        ),
    },
  );
  return (_request, rawJwtToken: string, done) => {
    resolver.resolve(rawJwtToken).then(
      key => done(null, key),
      (error: unknown) => done(error),
    );
  };
}
