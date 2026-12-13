import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import type { AuthModuleOptions, JwtPayload } from '../interfaces';
import { assertAuthModuleOptions } from '../options.validation';
import { assertRequiredClaims, type TokenUseRule } from './claims';

const RULE: TokenUseRule = 'access';

/** Validates access tokens from the `Authorization: Bearer` header (issuer side). */
@Injectable()
export class JwtStrategy extends PassportStrategy(Strategy, 'jwt') {
  constructor(options: AuthModuleOptions) {
    assertAuthModuleOptions(options);
    super({
      jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(),
      secretOrKey: options.publicKey,
      algorithms: ['RS256'],
      issuer: options.issuer,
      audience: options.audience,
    });
  }

  validate(payload: JwtPayload): JwtPayload {
    return assertRequiredClaims(payload, RULE);
  }
}
