import {
  Controller,
  HttpCode,
  Inject,
  NotFoundException,
  Param,
  ParseUUIDPipe,
  Post,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { AuthenticationService, Roles } from '@mik3dev/nestjs-auth';
import { invalidRequest } from '../http-errors.js';
import { SEALED_KEY_STORE } from '../keys/keys.module.js';
import { RotationTooSoonError, type SealedKeyStore } from '../keys/sealed-key-store.js';
import { UsersRepository } from '../users/users.repository.js';

@Roles('admin')
@Controller('admin')
export class AdminController {
  constructor(
    private readonly users: UsersRepository,
    private readonly auth: AuthenticationService,
    @Inject(SEALED_KEY_STORE) private readonly keys: SealedKeyStore,
  ) {}

  /**
   * Idempotent. Ban + revoke every session. The banned user's access token dies at validateUser
   * on auth-server only: resource-api (no validateUser) accepts it until `exp`. What
   * revokeAllSessions stops is the refresh token, so no new access token is ever issued.
   */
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
    try {
      return await this.keys.rotateAndDescribe();
    } catch (error) {
      // Inside the minimum interval (see ROTATE_MIN_INTERVAL_SEC): a constant body, nothing changed.
      if (error instanceof RotationTooSoonError) {
        throw new HttpException({ message: 'rotation too soon' }, HttpStatus.TOO_MANY_REQUESTS);
      }
      throw error;
    }
  }
}
