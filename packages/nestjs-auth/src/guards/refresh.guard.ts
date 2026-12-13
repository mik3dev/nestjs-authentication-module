import { Injectable } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';

/** Protects the refresh route with a refresh token from the `refresh_token` body field. */
@Injectable()
export class JwtRefreshGuard extends AuthGuard('jwt-refresh') {}
