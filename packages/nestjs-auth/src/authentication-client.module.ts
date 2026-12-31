import { Inject, Logger, Module, type DynamicModule, type OnModuleInit, type Provider } from '@nestjs/common';
import { APP_GUARD, ModulesContainer, Reflector } from '@nestjs/core';
import {
  assertDistinctKeys,
  importKey,
  localKeyResolver,
  RemoteJwks,
  SIGNING_ALGORITHMS,
  type KeyInput,
  type KeyResolver,
  type ManagedKey,
  type TypRule,
} from '@mik3dev/auth-crypto';
import type { AuthClientModuleAsyncOptions, AuthClientModuleOptions } from './interfaces';
import {
  assertAuthClientModuleAsyncOptions,
  assertAuthClientModuleOptions,
} from './options.validation';
import { JwtClientAuthGuard } from './guards';
import { logKeyWarnings } from './verification/key-warnings';
import { ACCESS_TOKEN_TYP, type ClaimRule } from './verification/claims';
import { TokenVerifier } from './verification/token-verifier';
import {
  assertSingleGlobalGuard,
  assertSingleRegistration,
  distinctRegistration,
  warnCookieWithoutOrigins,
} from './single-registration';
import { nestCoreMajor, warnUnguardedGateways } from './boot-warnings';
import { AUTH_CLIENT_OPTIONS, CLIENT_GUARD_CONFIG, CLIENT_TOKEN_VERIFIER } from './tokens';
import { GlobalAuthGuard, guardSettings, type GuardSettings } from './guards/auth.guard';

/** Imports the configured public keys; bad keys and duplicate kids fail boot. */
async function importPublicKeys(inputs: KeyInput[], logger: Logger): Promise<ManagedKey[]> {
  const keys = await Promise.all(inputs.map(input => importKey(input)));
  assertDistinctKeys(keys);
  logKeyWarnings(logger, keys);
  return keys;
}

async function createClientVerifier(o: AuthClientModuleOptions): Promise<TokenVerifier> {
  const logger = new Logger(AuthenticationClientModule.name);
  // A copy: a later change of the app's list must not change what is accepted.
  const algorithms = [...(o.algorithms ?? SIGNING_ALGORITHMS)];
  let resolver: KeyResolver;
  if (o.jwksUrl !== undefined) {
    resolver = new RemoteJwks(o.jwksUrl, {
      algorithms,
      allowInsecureUrl: o.allowInsecureJwksUrl === true,
      onRefreshError: error =>
        logger.warn(
          `JWKS refresh failed: ${error instanceof Error ? error.message : 'unknown error'}`,
        ),
    }).resolver;
  } else {
    resolver = localKeyResolver(await importPublicKeys(o.keys as KeyInput[], logger));
  }
  // Third-party issuers may send typ JWT or none, and may omit iat / jti. Any other typ
  // (refresh+jwt among them) is rejected in both modes.
  const generic = o.allowGenericTyp === true;
  const typ: TypRule = generic
    ? { values: [ACCESS_TOKEN_TYP, 'jwt'], allowMissing: true }
    : { values: [ACCESS_TOKEN_TYP] };
  const rule: ClaimRule = generic ? 'generic' : 'strict';
  return new TokenVerifier(
    resolver,
    {
      issuer: o.issuer,
      audience: o.audience,
      algorithms,
      clockToleranceSec: o.clockToleranceSec,
      typ,
    },
    rule,
    logger,
    o.revocationStore,
  );
}

/**
 * Resource-server module: validates tokens (local public keys or remote JWKS)
 * and never issues them.
 */
@Module({})
export class AuthenticationClientModule implements OnModuleInit {
  /**
   * Fails boot when the module is registered more than once in one application. Module classes
   * are instantiated after the scan, so the container is complete and `compile()` fails too.
   */
  constructor(
    private readonly modules: ModulesContainer,
    @Inject(AUTH_CLIENT_OPTIONS) private readonly options: AuthClientModuleOptions,
  ) {
    assertSingleRegistration(modules, AuthenticationClientModule);
  }

  /**
   * Boot checks that need the resolved options: one default-on global guard, cookie warning,
   * and (Nest 11, global guard on) gateways the global guard cannot reach.
   */
  async onModuleInit(): Promise<void> {
    const enabled = this.options.globalGuard !== false;
    assertSingleGlobalGuard(this.modules, AuthenticationClientModule, enabled);
    const logger = new Logger(AuthenticationClientModule.name);
    warnCookieWithoutOrigins(this, this.options.extractors, logger);
    if (enabled) warnUnguardedGateways(this.modules, await nestCoreMajor(), logger);
  }

  /** Registers the module with static options (shape validated immediately, keys at boot). */
  static register(options: AuthClientModuleOptions): DynamicModule {
    assertAuthClientModuleOptions(options);
    return AuthenticationClientModule.build(
      { provide: AUTH_CLIENT_OPTIONS, useValue: options },
      [],
    );
  }

  /** Registers the module with options from a factory, resolved once and validated at boot. */
  static registerAsync(opts: AuthClientModuleAsyncOptions): DynamicModule {
    assertAuthClientModuleAsyncOptions(opts);
    return AuthenticationClientModule.build(
      {
        provide: AUTH_CLIENT_OPTIONS,
        useFactory: async (...args: unknown[]) => {
          const options: unknown = await opts.useFactory(...args);
          assertAuthClientModuleOptions(options);
          return options;
        },
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
    );
  }

  private static build(
    optionsProvider: Provider,
    imports: NonNullable<AuthClientModuleAsyncOptions['imports']>,
  ): DynamicModule {
    return distinctRegistration({
      module: AuthenticationClientModule,
      // Global, like the Passport strategies it replaces: the guard works in any feature module.
      global: true,
      imports,
      providers: [
        optionsProvider,
        {
          provide: CLIENT_TOKEN_VERIFIER,
          useFactory: createClientVerifier,
          inject: [AUTH_CLIENT_OPTIONS],
        },
        {
          provide: CLIENT_GUARD_CONFIG,
          useFactory: guardSettings,
          inject: [AUTH_CLIENT_OPTIONS],
        },
        {
          // Always provided; a no-op when globalGuard is false.
          provide: APP_GUARD,
          useFactory: (
            o: AuthClientModuleOptions,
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
                module: 'client',
              },
              reflector,
            ),
          inject: [AUTH_CLIENT_OPTIONS, CLIENT_TOKEN_VERIFIER, CLIENT_GUARD_CONFIG, Reflector],
        },
        JwtClientAuthGuard,
      ],
      // The verifier token is exported so the guard resolves in every module's controllers.
      exports: [JwtClientAuthGuard, CLIENT_TOKEN_VERIFIER, CLIENT_GUARD_CONFIG],
    });
  }
}
