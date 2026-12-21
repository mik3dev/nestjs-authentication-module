import { Controller, Get } from '@nestjs/common';
import { Public, RequireAmr, Roles, Scopes } from '@mik3dev/nestjs-auth';

/** One route per authorization rule: @Roles any-of, @Scopes all-of, @RequireAmr any-of, @Public. */
@Controller('demo')
export class DemoController {
  @Roles('admin')
  @Get('admin')
  admin(): { ok: true } {
    return { ok: true };
  }

  @Scopes('reports:read')
  @Get('reports')
  reports(): { ok: true } {
    return { ok: true };
  }

  // Password logins carry amr ['pwd']: this stays 403 until an app issues an 'otp' session.
  @RequireAmr('otp')
  @Get('step-up')
  stepUp(): { ok: true } {
    return { ok: true };
  }

  @Public()
  @Get('public')
  open(): { ok: true } {
    return { ok: true };
  }
}
