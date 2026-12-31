import {
  Inject,
  Logger,
  Module,
  type DynamicModule,
  type OnModuleInit,
  type Provider,
} from '@nestjs/common';
import { APP_GUARD, ModulesContainer, Reflector } from '@nestjs/core';
import {
  KeyError,
  keyStoreResolver,
  SIGNING_ALGORITHMS,
  StaticKeyStore,
  type KeyInput,
  type KeyStore,
  type ManagedKey,
  type SigningAlgorithm,
  type VerifyOptions,
} from '@mik3dev/auth-crypto';
import type { AuthModuleAsyncOptions, AuthModuleOptions } from './interfaces';
import {
  assertAuthModuleAsyncOptions,
  assertAuthModuleFactoryResult,
  assertAuthModuleOptions,
} from './options.validation';
import { AuthenticationService } from './authentication.service';
import { JwtAuthGuard } from './guards';
import { JwksController } from './jwks.controller';
import { logKeyWarnings } from './verification/key-warnings';
import { ACCESS_TOKEN_TYP } from './verification/claims';
import { GlobalAuthGuard, guardSettings, type GuardSettings } from './guards/auth.guard';
import { TokenVerifier } from './verification/token-verifier';
import { MemoryRefreshTokenStore, type RefreshTokenStore } from './sessions/refresh-token-store';
import type { TokenRevocationStore } from './sessions/token-revocation-store';
import {
  assertSingleGlobalGuard,
  assertSingleRegistration,
  distinctRegistration,
  warnCookieWithoutOrigins,
  warnMlDsaCookie,
} from './single-registration';
import { nestCoreMajor, warnUnguardedGateways } from './boot-warnings';
import {
  ACCESS_TOKEN_VERIFIER,
  ISSUER_GUARD_CONFIG,
  AUTH_CLOCK,
  AUTH_KEY_STORE,
  AUTH_MODULE_OPTIONS,
  AUTH_REFRESH_TOKEN_STORE,
  AUTH_REVOCATION_STORE,
} from './tokens';

/** Boot checks for a custom store (messages never contain key material). */
async function assertKeyStore(store: KeyStore): Promise<void> {
  const verification = await store.getVerificationKeys();
  const kids = new Set<string>();
  for (const key of verification) {
    if (kids.has(key.kid)) throw new KeyError('keyStore has duplicate verification kids');
    kids.add(key.kid);
  }
  const active = await store.getActiveSigningKey();
  if (!kids.has(active.kid)) {
    throw new KeyError('keyStore active key is not among its verification keys');
  }
  if (active.privateKey === undefined) {
    throw new KeyError('keyStore active key requires a privateKey to sign');
  }
}

/**
 * Algorithms with an active key that does not sign access tokens. Logs which key does: a key left
 * `active` after a change of algorithm would otherwise go on signing unnoticed.
 */
async function otherActiveAlgs(
  store: KeyStore,
  keys: readonly ManagedKey[],
  logger: Logger,
): Promise<ReadonlySet<SigningAlgorithm>> {
  const actives = keys.filter(k => k.status === 'active');
  if (actives.length < 2) return new Set();
  const signer = await store.getActiveSigningKey();
  logger.log(
    `${actives.length} active keys: access tokens are signed with ${signer.alg} (kid ${signer.kid})`,
  );
  return new Set(actives.map(k => k.alg).filter(alg => alg !== signer.alg));
}

/** Imports the configured keys (rejecting bad ones at boot) and surfaces their warnings. */
async function createKeyStore(options: AuthModuleOptions): Promise<KeyStore> {
  const store = options.keyStore ?? (await StaticKeyStore.create(options.keys as KeyInput[]));
  if (options.keyStore !== undefined) await assertKeyStore(store);
  const keys = await store.getVerificationKeys();
  const logger = new Logger(AuthenticationModule.name);
  logKeyWarnings(logger, keys);
  const others = await otherActiveAlgs(store, keys, logger);
  // next + active + retiring on purpose: warns before a `next` ML-DSA key starts signing, and a
  // retiring ML-DSA key (after a rollback) keeps warning until it is removed.
  warnMlDsaCookie(
    options,
    options.extractors,
    keys.map(k => k.alg).filter(alg => !others.has(alg)),
    logger,
  );
  return store;
}

/** The configured refresh token store, or a process-local one with a boot warning. */
function createRefreshTokenStore(options: AuthModuleOptions): RefreshTokenStore {
  if (options.refreshTokenStore !== undefined) return options.refreshTokenStore;
  new Logger(AuthenticationModule.name).warn(
    'Using in-memory refresh token store: sessions are not shared across instances and are lost on restart',
  );
  return new MemoryRefreshTokenStore();
}

function verifyOptions(o: AuthModuleOptions): VerifyOptions {
  // Every allow-listed alg: keyStoreResolver binds the header alg to the resolved key's own
  // alg, so a key is never usable with another alg, and a rotation to a new alg just works.
  return {
    issuer: o.issuer,
    audience: o.audience,
    algorithms: SIGNING_ALGORITHMS,
    clockToleranceSec: o.clockToleranceSec,
    typ: { values: [ACCESS_TOKEN_TYP] },
  };
}

/** Issuer module: signs tokens, validates them and publishes the JWKS. */
@Module({})
export class AuthenticationModule implements OnModuleInit {
  /**
   * Fails boot when the module is registered more than once in one application. Module classes
   * are instantiated after the scan, so the container is complete and `compile()` fails too.
   */
  constructor(
    private readonly modules: ModulesContainer,
    @Inject(AUTH_MODULE_OPTIONS) private readonly options: AuthModuleOptions,
  ) {
    assertSingleRegistration(modules, AuthenticationModule);
  }

  /**
   * Boot checks that need the resolved options: one default-on global guard, cookie warning,
   * and (Nest 11, global guard on) gateways the global guard cannot reach. The ML-DSA cookie
   * warning runs in createKeyStore, which has the keys.
   */
  async onModuleInit(): Promise<void> {
    const enabled = this.options.globalGuard !== false;
    assertSingleGlobalGuard(this.modules, AuthenticationModule, enabled);
    const logger = new Logger(AuthenticationModule.name);
    warnCookieWithoutOrigins(this, this.options.extractors, logger);
    if (enabled) warnUnguardedGateways(this.modules, await nestCoreMajor(), logger);
  }

  /** Registers the module with static options (shape validated immediately, keys at boot). */
  static register(options: AuthModuleOptions): DynamicModule {
    assertAuthModuleOptions(options);
    return AuthenticationModule.build(
      { provide: AUTH_MODULE_OPTIONS, useValue: options },
      [],
      options.jwksRoute,
    );
  }

  /** Registers the module with options from a factory, resolved once and validated at boot. */
  static registerAsync(opts: AuthModuleAsyncOptions): DynamicModule {
    assertAuthModuleAsyncOptions(opts);
    return AuthenticationModule.build(
      {
        provide: AUTH_MODULE_OPTIONS,
        useFactory: async (...args: unknown[]) => {
          const options: unknown = await opts.useFactory(...args);
          assertAuthModuleFactoryResult(options);
          return options;
        },
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
      opts.jwksRoute,
    );
  }

  private static build(
    optionsProvider: Provider,
    imports: NonNullable<AuthModuleAsyncOptions['imports']>,
    jwksRoute = true,
  ): DynamicModule {
    return distinctRegistration({
      module: AuthenticationModule,
      // Global, like the Passport strategies it replaces: guards work in any feature module.
      global: true,
      imports,
      controllers: jwksRoute ? [JwksController] : [],
      providers: [
        optionsProvider,
        { provide: AUTH_KEY_STORE, useFactory: createKeyStore, inject: [AUTH_MODULE_OPTIONS] },
        {
          provide: AUTH_REFRESH_TOKEN_STORE,
          useFactory: createRefreshTokenStore,
          inject: [AUTH_MODULE_OPTIONS],
        },
        {
          provide: AUTH_REVOCATION_STORE,
          useFactory: (o: AuthModuleOptions) => o.revocationStore,
          inject: [AUTH_MODULE_OPTIONS],
        },
        { provide: AUTH_CLOCK, useValue: () => Date.now() },
        {
          // Strict: only access tokens this module issued (typ at+jwt, iat and jti set).
          provide: ACCESS_TOKEN_VERIFIER,
          useFactory: (
            store: KeyStore,
            o: AuthModuleOptions,
            revocation: TokenRevocationStore | undefined,
            clock: () => number,
          ) =>
            new TokenVerifier(
              keyStoreResolver(store),
              verifyOptions(o),
              'strict',
              new Logger(AuthenticationModule.name),
              revocation,
              clock,
            ),
          inject: [AUTH_KEY_STORE, AUTH_MODULE_OPTIONS, AUTH_REVOCATION_STORE, AUTH_CLOCK],
        },
        {
          provide: ISSUER_GUARD_CONFIG,
          useFactory: guardSettings,
          inject: [AUTH_MODULE_OPTIONS],
        },
        {
          // Always provided; a no-op when globalGuard is false (Nest cannot add it conditionally
          // for registerAsync, whose options are only known after the factory runs).
          provide: APP_GUARD,
          useFactory: (
            o: AuthModuleOptions,
            verifier: TokenVerifier,
            settings: GuardSettings,
            reflector: Reflector,
          ) =>
            new GlobalAuthGuard(
              {
                verifier,
                ...settings,
                honorPublic: true,
                enabled: o.globalGuard !== false,
                module: 'issuer',
              },
              reflector,
            ),
          inject: [AUTH_MODULE_OPTIONS, ACCESS_TOKEN_VERIFIER, ISSUER_GUARD_CONFIG, Reflector],
        },
        AuthenticationService,
        JwtAuthGuard,
      ],
      // The verifier token is exported so the guard resolves in every module's controllers.
      exports: [AuthenticationService, JwtAuthGuard, ACCESS_TOKEN_VERIFIER, ISSUER_GUARD_CONFIG],
    });
  }
}
