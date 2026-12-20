import { Inject, Logger, Module, type DynamicModule, type OnModuleInit, type Provider } from '@nestjs/common';
import { APP_GUARD, ModulesContainer, Reflector } from '@nestjs/core';
import {
  KeyError,
  keyStoreResolver,
  SIGNING_ALGORITHMS,
  StaticKeyStore,
  type KeyInput,
  type KeyStore,
  type VerifyOptions,
} from '@mik3dev/auth-crypto';
import type { AuthModuleAsyncOptions, AuthModuleOptions } from './interfaces';
import { assertAuthModuleOptions } from './options.validation';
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

/** Imports the configured keys (rejecting bad ones at boot) and surfaces their warnings. */
async function createKeyStore(options: AuthModuleOptions): Promise<KeyStore> {
  const store = options.keyStore ?? (await StaticKeyStore.create(options.keys as KeyInput[]));
  if (options.keyStore !== undefined) await assertKeyStore(store);
  logKeyWarnings(new Logger(AuthenticationModule.name), await store.getVerificationKeys());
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
    @Inject(AUTH_KEY_STORE) private readonly keyStore: KeyStore,
  ) {
    assertSingleRegistration(modules, AuthenticationModule);
  }

  /**
   * Boot checks that need the resolved options: one default-on global guard, cookie warning,
   * and (Nest 11, global guard on) gateways the global guard cannot reach.
   */
  async onModuleInit(): Promise<void> {
    const enabled = this.options.globalGuard !== false;
    assertSingleGlobalGuard(this.modules, AuthenticationModule, enabled);
    const logger = new Logger(AuthenticationModule.name);
    warnCookieWithoutOrigins(this, this.options.extractors, logger);
    await this.warnMlDsaCookie(logger);
    if (enabled) warnUnguardedGateways(this.modules, await nestCoreMajor(), logger);
  }

  /** Best effort: a store failure here must not change boot (the store's own errors surface elsewhere). */
  private async warnMlDsaCookie(logger: Logger): Promise<void> {
    try {
      const keys = await this.keyStore.getVerificationKeys();
      // next + active + retiring on purpose: warns before a `next` ML-DSA key starts signing, and a
      // retiring ML-DSA key (after a rollback) keeps warning until it is removed.
      warnMlDsaCookie(this, this.options.extractors, keys.map(k => k.alg), logger);
    } catch {
      // ignored on purpose
    }
  }

  /** Registers the module with static options (shape validated immediately, keys at boot). */
  static register(options: AuthModuleOptions): DynamicModule {
    assertAuthModuleOptions(options);
    return AuthenticationModule.build({ provide: AUTH_MODULE_OPTIONS, useValue: options }, []);
  }

  /** Registers the module with options from a factory, resolved once and validated at boot. */
  static registerAsync(opts: AuthModuleAsyncOptions): DynamicModule {
    return AuthenticationModule.build(
      {
        provide: AUTH_MODULE_OPTIONS,
        useFactory: async (...args: unknown[]) => {
          const options: unknown = await opts.useFactory(...args);
          assertAuthModuleOptions(options);
          return options;
        },
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
    );
  }

  private static build(
    optionsProvider: Provider,
    imports: NonNullable<AuthModuleAsyncOptions['imports']>,
  ): DynamicModule {
    return {
      module: AuthenticationModule,
      // Global, like the Passport strategies it replaces: guards work in any feature module.
      global: true,
      imports,
      controllers: [JwksController],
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
      exports: [
        AuthenticationService,
        JwtAuthGuard,
        ACCESS_TOKEN_VERIFIER,
        ISSUER_GUARD_CONFIG,
      ],
    };
  }
}
