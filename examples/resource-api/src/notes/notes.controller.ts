import { Controller, Get } from '@nestjs/common';
import { CurrentUser, Roles, Scopes } from '@mik3dev/nestjs-auth';

// No `@Public()` and no per-route guard: the module's global guard closes every route.
@Controller('notes')
export class NotesController {
  @Get()
  list(@CurrentUser('sub') owner: string): { owner: string } {
    return { owner };
  }

  @Roles('admin')
  @Get('admin')
  admin(@CurrentUser('sub') owner: string): { owner: string } {
    return { owner };
  }

  @Scopes('reports:read')
  @Get('reports')
  reports(@CurrentUser('sub') owner: string): { owner: string } {
    return { owner };
  }
}
