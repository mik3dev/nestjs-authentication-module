import { MemoryRefreshTokenStore, MemoryTokenRevocationStore } from '@mik3dev/nestjs-auth';
import { MemoryUsersRepository } from '../users/memory-users.repository.js';
import { refreshTokenStoreContract, tokenRevocationStoreContract, usersRepositoryContract } from './store.contract.js';

refreshTokenStoreContract(async () => new MemoryRefreshTokenStore());
tokenRevocationStoreContract(async () => new MemoryTokenRevocationStore());
usersRepositoryContract(async () => new MemoryUsersRepository());
