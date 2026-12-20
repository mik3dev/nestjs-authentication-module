import { type DynamicModule, Module } from '@nestjs/common';
import { MemoryRefreshTokenStore, MemoryTokenRevocationStore } from '@mik3dev/nestjs-auth';
import type { AuthServerConfig } from '../config.js';
import { MemoryUsersRepository } from '../users/memory-users.repository.js';
import { UsersRepository } from '../users/users.repository.js';
import { REFRESH_TOKEN_STORE, REVOCATION_STORE } from './tokens.js';

@Module({})
export class StorageModule {
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the pg branch reads the config
  static forRoot(_config: AuthServerConfig): DynamicModule {
    const providers = [
      { provide: UsersRepository, useClass: MemoryUsersRepository },
      { provide: REFRESH_TOKEN_STORE, useFactory: () => new MemoryRefreshTokenStore() },
      { provide: REVOCATION_STORE, useFactory: () => new MemoryTokenRevocationStore() },
    ];
    return {
      module: StorageModule,
      global: true,
      providers,
      exports: providers.map((p) => p.provide),
    };
  }
}
