import { Body, Controller, HttpCode, Post, Res, UseGuards } from '@nestjs/common';
import { ThrottlerGuard } from '@nestjs/throttler';
import { Public } from '@mik3dev/nestjs-auth';
import { AuthService } from './auth.service.js';
import { CredentialsDto } from './dto.js';

// Only the part of Express's Response used here (express itself is not a direct dependency).
type CookieResponse = {
  cookie(name: string, value: string, options: Record<string, unknown>): unknown;
};

@Controller('auth')
export class CookieController {
  constructor(private readonly service: AuthService) {}

  /**
   * Browser flow: the access token goes into an HttpOnly cookie, never into the body.
   * Access only: the refresh token is not handed to the browser (a demo keeps the cookie
   * flow short-lived; a long-lived browser session needs its own refresh design).
   */
  @Public()
  @UseGuards(ThrottlerGuard)
  @HttpCode(204)
  @Post('login-cookie')
  async loginCookie(
    @Body() body: CredentialsDto,
    @Res({ passthrough: true }) res: CookieResponse,
  ): Promise<void> {
    const session = await this.service.login(body.email, body.password);
    res.cookie('access_token', session.accessToken, {
      httpOnly: true,
      secure: true,
      sameSite: 'strict',
      path: '/',
      maxAge: session.expiresIn * 1000,
    });
  }
}
