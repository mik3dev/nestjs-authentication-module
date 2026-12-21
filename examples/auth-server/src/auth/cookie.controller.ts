import { Body, Controller, HttpCode, Post, Res, UseGuards } from '@nestjs/common';
import { AuthenticationService, CurrentUser, type JwtPayload, Public } from '@mik3dev/nestjs-auth';
import { AuthService } from './auth.service.js';
import { CredentialsDto } from './dto.js';
import { LoginThrottlerGuard } from './login-throttler.guard.js';

// Only the part of Express's Response used here (express itself is not a direct dependency).
type CookieResponse = {
  cookie(name: string, value: string, options: Record<string, unknown>): unknown;
  clearCookie(name: string, options: Record<string, unknown>): unknown;
};

/** `__Host-` prefix: browsers only accept it with Secure, Path=/ and no Domain, so a sibling subdomain cannot set it. */
export const ACCESS_COOKIE = '__Host-access_token';

const COOKIE = { httpOnly: true, secure: true, sameSite: 'strict', path: '/' } as const;

@Controller('auth')
export class CookieController {
  constructor(
    private readonly service: AuthService,
    private readonly auth: AuthenticationService,
  ) {}

  /**
   * Browser flow: the access token goes into an HttpOnly cookie, never into the body.
   * Access only: the refresh token is not handed to the browser (the demo keeps the cookie
   * flow short-lived), so its session is revoked at once instead of left as an orphan record.
   */
  @Public()
  @UseGuards(LoginThrottlerGuard)
  @HttpCode(204)
  @Post('login-cookie')
  async loginCookie(
    @Body() body: CredentialsDto,
    @Res({ passthrough: true }) res: CookieResponse,
  ): Promise<void> {
    const session = await this.service.login(body.email, body.password);
    await this.auth.revokeSession(session.refreshToken);
    res.cookie(ACCESS_COOKIE, session.accessToken, { ...COOKIE, maxAge: session.expiresIn * 1000 });
  }

  /** Cookie-authenticated POST: the library's CSRF origin check applies. */
  @HttpCode(204)
  @Post('logout-cookie')
  async logoutCookie(
    @CurrentUser() user: JwtPayload,
    @Res({ passthrough: true }) res: CookieResponse,
  ): Promise<void> {
    await this.auth.revokeAccessToken(user);
    res.clearCookie(ACCESS_COOKIE, COOKIE);
  }
}
