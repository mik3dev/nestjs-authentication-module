import { Body, Controller, HttpCode, Post, UnauthorizedException, UseGuards } from '@nestjs/common';
import { ThrottlerGuard } from '@nestjs/throttler';
import { AuthenticationService, CurrentUser, Public, type JwtPayload, type Session } from '@mik3dev/nestjs-auth';
import { LoginThrottlerGuard } from './login-throttler.guard.js';
import { AuthService } from './auth.service.js';
import { CredentialsDto, RefreshDto } from './dto.js';

/** Runs every revoke even if one fails (a store error must not skip the others), then rethrows the first. */
async function revokeAll(revokes: ReadonlyArray<() => Promise<void>>): Promise<void> {
  const results = await Promise.allSettled(revokes.map((revoke) => revoke()));
  const failed = results.find((r): r is PromiseRejectedResult => r.status === 'rejected');
  if (failed) throw failed.reason;
}

// Strict mode guarantees `sub`; this only narrows the type.
function subjectOf(user: JwtPayload): string {
  if (!user.sub) throw new UnauthorizedException();
  return user.sub;
}

@Controller('auth')
export class AuthController {
  constructor(
    private readonly service: AuthService,
    private readonly auth: AuthenticationService,
  ) {}

  // Unauthenticated routes are rate limited per IP (argon2 is a CPU sink; refresh is guessable).
  @Public()
  @UseGuards(ThrottlerGuard)
  @Post('signup')
  signup(@Body() body: CredentialsDto): Promise<{ id: string }> {
    return this.service.signup(body.email, body.password);
  }

  @Public()
  @UseGuards(LoginThrottlerGuard)
  @HttpCode(200)
  @Post('login')
  login(@Body() body: CredentialsDto): Promise<Session> {
    return this.service.login(body.email, body.password);
  }

  @Public()
  @UseGuards(ThrottlerGuard)
  @HttpCode(200)
  @Post('refresh')
  refresh(@Body() body: RefreshDto): Promise<Session> {
    return this.auth.refreshSession(body.refreshToken);
  }

  @HttpCode(204)
  @Post('logout')
  async logout(@Body() body: RefreshDto, @CurrentUser() user: JwtPayload): Promise<void> {
    await revokeAll([() => this.auth.revokeSession(body.refreshToken), () => this.auth.revokeAccessToken(user)]);
  }

  @HttpCode(204)
  @Post('logout-all')
  async logoutAll(@CurrentUser() user: JwtPayload): Promise<void> {
    const subject = subjectOf(user);
    await revokeAll([() => this.auth.revokeAllSessions(subject), () => this.auth.revokeAccessToken(user)]);
  }
}
