import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy, type SecretOrKeyProvider } from 'passport-jwt';
import { JwksClient } from 'jwks-rsa';
import type { AuthClientModuleOptions, JwtPayload } from '../interfaces';
import { assertAuthClientModuleOptions } from '../options.validation';
import { assertRequiredClaims, type TokenUseRule } from './claims';
import { JwksKeyResolver } from './jwks-key-resolver';

// Resource servers may accept third-party tokens (no token_use), but never our refresh tokens.
const RULE: TokenUseRule = 'not-refresh';

/**
 * Validates access tokens on a resource server, with a local public key or a
 * remote JWKS (`jwksUrl` wins when both are set).
 */
@Injectable()
export class JwtClientStrategy extends PassportStrategy(Strategy, 'jwt') {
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
  }

  validate(payload: JwtPayload): JwtPayload {
    return assertRequiredClaims(payload, RULE);
  }
}

function jwksKeyProvider(jwksUri: string): SecretOrKeyProvider {
  // jwks-rsa only fetches; caching and rate limiting live in JwksKeyResolver.
  const client = new JwksClient({ jwksUri, cache: false, rateLimit: false });
  const resolver = new JwksKeyResolver(async () =>
    (await client.getSigningKeys()).map(key => ({ kid: key.kid, publicKey: key.getPublicKey() })),
  );
  return (_request, rawJwtToken: string, done) => {
    resolver.resolve(rawJwtToken).then(
      key => done(null, key),
      (error: unknown) => done(error),
    );
  };
}
