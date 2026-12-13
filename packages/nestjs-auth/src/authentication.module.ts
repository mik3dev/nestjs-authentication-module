import { DynamicModule, Logger, Module, Provider } from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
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
import { JwtAuthGuard, JwtRefreshGuard } from './guards';
import { JwksController } from './jwks.controller';
import { fromBearerHeader, fromBodyField } from './verification/extractors';
import { logKeyWarnings } from './verification/key-warnings';
import { ACCESS_TOKEN_TYP } from './verification/claims';
import { TokenVerifier } from './verification/token-verifier';
import { REFRESH_TOKEN_TYP } from './authentication.service';
import { assertSingleRegistration } from './single-registration';
import {
  ACCESS_TOKEN_VERIFIER,
  AUTH_KEY_STORE,
  AUTH_MODULE_OPTIONS,
  REFRESH_TOKEN_VERIFIER,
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

function verifyOptions(o: AuthModuleOptions, typ: string): VerifyOptions {
  // Every allow-listed alg: keyStoreResolver binds the header alg to the resolved key's own
  // alg, so a key is never usable with another alg, and a rotation to a new alg just works.
  return {
    issuer: o.issuer,
    audience: o.audience,
    algorithms: SIGNING_ALGORITHMS,
    clockToleranceSec: o.clockToleranceSec,
    typ: { values: [typ] },
  };
}

/** Issuer module: signs tokens, validates them and publishes the JWKS. */
@Module({})
export class AuthenticationModule {
  /**
   * Fails boot when the module is registered more than once in one application. Module classes
   * are instantiated after the scan, so the container is complete and `compile()` fails too.
   */
  constructor(modules: ModulesContainer) {
    assertSingleRegistration(modules, AuthenticationModule);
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
    // Both verifiers are strict: they only accept tokens this module issued, told apart by typ.
    const verifier = (typ: string, extract: typeof fromBearerHeader) => ({
      useFactory: (store: KeyStore, o: AuthModuleOptions) =>
        new TokenVerifier(
          keyStoreResolver(store),
          verifyOptions(o, typ),
          'strict',
          extract,
          new Logger(AuthenticationModule.name),
        ),
      inject: [AUTH_KEY_STORE, AUTH_MODULE_OPTIONS],
    });

    return {
      module: AuthenticationModule,
      // Global, like the Passport strategies it replaces: guards work in any feature module.
      global: true,
      imports,
      controllers: [JwksController],
      providers: [
        optionsProvider,
        { provide: AUTH_KEY_STORE, useFactory: createKeyStore, inject: [AUTH_MODULE_OPTIONS] },
        { provide: ACCESS_TOKEN_VERIFIER, ...verifier(ACCESS_TOKEN_TYP, fromBearerHeader) },
        {
          provide: REFRESH_TOKEN_VERIFIER,
          ...verifier(REFRESH_TOKEN_TYP, fromBodyField('refresh_token')),
        },
        AuthenticationService,
        JwtAuthGuard,
        JwtRefreshGuard,
      ],
      // The verifier tokens are exported so the guards resolve in every module's controllers.
      exports: [
        AuthenticationService,
        JwtAuthGuard,
        JwtRefreshGuard,
        ACCESS_TOKEN_VERIFIER,
        REFRESH_TOKEN_VERIFIER,
      ],
    };
  }
}
