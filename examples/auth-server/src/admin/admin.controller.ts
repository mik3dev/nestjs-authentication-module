import {
  Controller,
  HttpCode,
  Inject,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Post,
} from '@nestjs/common';
import { AuthenticationService, Roles } from '@mik3dev/nestjs-auth';
import { invalidRequest } from '../http-errors.js';
import { SEALED_KEY_STORE } from '../keys/keys.module.js';
import type { SealedKeyStore } from '../keys/sealed-key-store.js';
import { UsersRepository } from '../users/users.repository.js';

@Roles('admin')
@Controller('admin')
export class AdminController {
  constructor(
    private readonly users: UsersRepository,
    private readonly auth: AuthenticationService,
    @Inject(SEALED_KEY_STORE) private readonly keys: SealedKeyStore,
  ) {}

  /** Idempotent. Ban + revoke every session: the access token dies at validateUser, the refresh token here. */
  @HttpCode(204)
  @Post('users/:id/ban')
  async ban(@Param('id', new ParseUUIDPipe({ exceptionFactory: invalidRequest })) id: string): Promise<void> {
    if (!(await this.users.findById(id))) throw new NotFoundException({ message: 'not found' });
    await this.users.setBanned(id, true);
    await this.auth.revokeAllSessions(id);
  }

  @HttpCode(200)
  @Post('keys/rotate')
  async rotate(): Promise<{ active: string; next: string }> {
    const active = await this.keys.rotate();
    const next = (await this.keys.getVerificationKeys()).find((k) => k.status === 'next');
    if (!next) throw new Error('no next key after rotation');
    return { active: active.kid, next: next.kid };
  }
}
