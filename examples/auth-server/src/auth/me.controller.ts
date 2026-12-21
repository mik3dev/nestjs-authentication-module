import { Controller, Get, UnauthorizedException } from '@nestjs/common';
import { CurrentUser, type JwtPayload } from '@mik3dev/nestjs-auth';
import { UsersRepository } from '../users/users.repository.js';

@Controller('me')
export class MeController {
  constructor(private readonly users: UsersRepository) {}

  @Get()
  async me(@CurrentUser() payload: JwtPayload): Promise<{ id: string; email: string; roles: string[] }> {
    const user = payload.sub ? await this.users.findById(payload.sub) : undefined;
    if (!user) throw new UnauthorizedException();
    return { id: user.id, email: user.email, roles: user.roles };
  }
}
