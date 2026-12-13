import { Injectable } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';

/**
 * Protects resource-server routes with an access token, validated by
 * `JwtClientStrategy` (local public key or remote JWKS).
 *
 * @example
 * @UseGuards(JwtClientAuthGuard)
 * @Get('profile')
 * getProfile(@GetUser() user: JwtPayload) {}
 */
@Injectable()
export class JwtClientAuthGuard extends AuthGuard('jwt') {}
