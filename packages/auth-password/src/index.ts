/**
 * Password hashing (native argon2id), policy, Have I Been Pwned breach check and generators. Needs Node >= 24.7.0.
 *
 * @module @mik3dev/auth-password
 */
export { createPasswordHasher } from './hasher';
export type { PasswordHasher, PasswordHasherOptions, PepperInput } from './hasher';
export { PasswordQueueFullError } from './semaphore';
export { checkPassword, DEFAULT_PASSWORD_POLICY } from './policy';
export type { PasswordCheckResult, PasswordPolicyOptions, PasswordProblem } from './policy';
export { hibpBreachChecker } from './hibp';
export type { BreachChecker, HibpOptions } from './hibp';
export { generatePassphrase, generatePassword } from './generate';
export type { PassphraseGeneratorOptions, PasswordGeneratorOptions } from './generate';
