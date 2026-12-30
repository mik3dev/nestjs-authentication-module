/**
 * `PasswordModule`: password hashing, policy and generators as a Nest module (needs the optional peer `@mik3dev/auth-password`).
 *
 * @module @mik3dev/nestjs-auth/password
 */
export { PasswordModule } from './password.module';
export type { PasswordModuleAsyncOptions } from './password.module';
export { PasswordService } from './password.service';
export type { VerifyAndRehashResult } from './password.service';
export type { PasswordModuleOptions } from './options';
export { PasswordQueueFullError } from '@mik3dev/auth-password';
export type {
  BreachChecker,
  HibpOptions,
  PassphraseGeneratorOptions,
  PasswordCheckResult,
  PasswordGeneratorOptions,
  PasswordHasher,
  PasswordHasherOptions,
  PasswordPolicyOptions,
  PasswordProblem,
  PepperInput,
} from '@mik3dev/auth-password';
