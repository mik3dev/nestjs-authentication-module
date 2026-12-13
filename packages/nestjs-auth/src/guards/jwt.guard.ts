import { Injectable } from '@nestjs/common';
import { AuthGuard } from '@nestjs/passport';

/** Protects issuer routes with an access token (`Authorization: Bearer`). */
@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {}
