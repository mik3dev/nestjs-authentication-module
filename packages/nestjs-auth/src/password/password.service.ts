import {
  checkPassword,
  DEFAULT_PASSWORD_POLICY,
  generatePassphrase,
  generatePassword,
  PasswordQueueFullError,
  type PassphraseGeneratorOptions,
  type PasswordCheckResult,
  type PasswordGeneratorOptions,
  type PasswordHasher,
  type PasswordPolicyOptions,
} from '@mik3dev/auth-password';

const SERVICE_ERROR = 'invalid password service';
const HASHER_METHODS = ['hash', 'verify', 'needsRehash', 'verifyDummy'] as const;

/**
 * True for a hasher with the four functions and an object policy. A revoked Proxy or a throwing
 * getter reads as invalid. Catches `providers: [PasswordService]` in a feature module, which Nest
 * would construct with no arguments.
 */
function isValidInput(hasher: unknown, policy: unknown): boolean {
  try {
    if (typeof hasher !== 'object' || hasher === null) return false;
    if (typeof policy !== 'object' || policy === null) return false;
    return HASHER_METHODS.every(
      m => typeof (hasher as Record<string, unknown>)[m] === 'function',
    );
  } catch {
    return false;
  }
}

/** Result of `PasswordService.verifyAndRehash`: `newHash` only when the stored hash needs upgrading. */
export type VerifyAndRehashResult =
  | {
      /** The password did not match. */
      ok: false;
    }
  | {
      /** The password matched. */
      ok: true;
      /** A fresh hash to store, present only when the stored hash needs upgrading. */
      newHash?: string;
    };

/**
 * Password hashing, policy and generators, built once by `PasswordModule` (inject it by class).
 * Holds the hasher (with its own pepper copy) and the resolved policy, never the module options.
 */
export class PasswordService {
  readonly #hasher: PasswordHasher;
  readonly #policy: PasswordPolicyOptions;

  /** The lengths `check` applies, defaults included: for messages and hints. Frozen. */
  readonly policy: Readonly<{
    /** Shortest accepted password, in code points after NFKC. */
    minLength: number;
    /** Longest accepted password, in code points after NFKC. */
    maxLength: number;
  }>;

  /** Built by `PasswordModule`; not meant to be constructed by apps (bad input throws). */
  constructor(hasher: PasswordHasher, policy: PasswordPolicyOptions) {
    if (!isValidInput(hasher, policy)) throw new Error(SERVICE_ERROR);
    this.#hasher = hasher;
    this.#policy = policy;
    const { minLength, maxLength } = DEFAULT_PASSWORD_POLICY;
    this.policy = Object.freeze({
      minLength: policy.minLength ?? minLength,
      maxLength: policy.maxLength ?? maxLength,
    });
  }

  /** Hashes a password into a PHC string; see `PasswordHasher.hash`. */
  hash(password: string): Promise<string> {
    return this.#hasher.hash(password);
  }

  /** Checks a password against a stored hash; `false` for a wrong password or a bad hash. */
  verify(hash: string, password: string): Promise<boolean> {
    return this.#hasher.verify(hash, password);
  }

  /** True when the stored hash should be replaced (weaker parameters or an older pepper). */
  needsRehash(hash: string): boolean {
    return this.#hasher.needsRehash(hash);
  }

  /** Runs a dummy verification and resolves `false`, to even out timing for unknown users. */
  verifyDummy(password: string): Promise<false> {
    return this.#hasher.verifyDummy(password);
  }

  /** Policy check (and HIBP when `breachCheck` is set); the raw `PasswordCheckResult`. */
  check(password: string): Promise<PasswordCheckResult> {
    return checkPassword(password, this.#policy);
  }

  /**
   * Login path: verify, and when ok and the hash needs rehashing, a fresh hash for the app to
   * store. Store it only if the stored hash is still `hash` (`UPDATE ... WHERE password_hash = ?`)
   * and refuse the login otherwise: a password change that landed meanwhile would be undone, and
   * the old password would work again. Never runs `verifyDummy` (the unknown-user timing path is
   * the app's).
   *
   * With `maxQueue` set, a queue that is full before the verify rejects with `PasswordQueueFullError`.
   * If it is full by the time of the fresh hash, there is no `newHash`: a later login upgrades it.
   */
  async verifyAndRehash(hash: string, password: string): Promise<VerifyAndRehashResult> {
    if (!(await this.#hasher.verify(hash, password))) return { ok: false };
    if (!this.#hasher.needsRehash(hash)) return { ok: true };
    try {
      return { ok: true, newHash: await this.#hasher.hash(password) };
    } catch (error) {
      // The password was right and the upgrade can wait.
      if (error instanceof PasswordQueueFullError) return { ok: true };
      throw error;
    }
  }

  /** Random password; see `generatePassword` in `@mik3dev/auth-password`. */
  generatePassword(options?: PasswordGeneratorOptions): string {
    return generatePassword(options);
  }

  /** Random passphrase; see `generatePassphrase` in `@mik3dev/auth-password`. */
  generatePassphrase(options?: PassphraseGeneratorOptions): string {
    return generatePassphrase(options);
  }
}
