import { type ArgumentsHost, Catch, ServiceUnavailableException } from '@nestjs/common';
import { BaseExceptionFilter } from '@nestjs/core';
import { PasswordQueueFullError } from '@mik3dev/nestjs-auth/password';

/** The password was not checked: a constant 503 (retry later), never a 401. */
@Catch(PasswordQueueFullError)
export class PasswordBusyFilter extends BaseExceptionFilter {
  override catch(_error: unknown, host: ArgumentsHost): void {
    super.catch(new ServiceUnavailableException(), host);
  }
}
