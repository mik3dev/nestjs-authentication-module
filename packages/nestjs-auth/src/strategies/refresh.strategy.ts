import { Injectable } from '@nestjs/common';
import { PassportStrategy } from '@nestjs/passport';
import { ExtractJwt, Strategy } from 'passport-jwt';
import type { AuthModuleOptions, JwtPayload } from '../interfaces';
import { assertAuthModuleOptions } from '../options.validation';
import { assertRequiredClaims, type TokenUseRule } from './claims';

const RULE: TokenUseRule = 'refresh';

/** Validates refresh tokens from the `refresh_token` body field. */
@Injectable()
export class RefreshStrategy extends PassportStrategy(Strategy, 'jwt-refresh') {
  constructor(options: AuthModuleOptions) {
    assertAuthModuleOptions(options);
    super({
      jwtFromRequest: ExtractJwt.fromBodyField('refresh_token'),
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
