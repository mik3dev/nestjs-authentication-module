import { DynamicModule, Module, Provider } from '@nestjs/common';
import { PassportModule } from '@nestjs/passport';
import type { AuthClientModuleAsyncOptions, AuthClientModuleOptions } from './interfaces';
import { assertAuthClientModuleOptions } from './options.validation';
import { JwtClientStrategy } from './strategies/jwt-client.strategy';
import { JwtClientAuthGuard } from './guards';
import { AUTH_CLIENT_OPTIONS } from './tokens';

/**
 * Resource-server module: validates tokens (local public key or remote JWKS)
 * and never issues them.
 */
@Module({})
export class AuthenticationClientModule {
  /** Registers the module with static options (validated immediately). */
  static register(options: AuthClientModuleOptions): DynamicModule {
    assertAuthClientModuleOptions(options);
    return AuthenticationClientModule.build(
      { provide: AUTH_CLIENT_OPTIONS, useValue: options },
      [],
    );
  }

  /** Registers the module with options from a factory, resolved once and validated at boot. */
  static registerAsync(opts: AuthClientModuleAsyncOptions): DynamicModule {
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
    return {
      module: AuthenticationClientModule,
      imports: [PassportModule, ...imports],
      providers: [
        optionsProvider,
        {
          provide: JwtClientStrategy,
          useFactory: (o: AuthClientModuleOptions) => new JwtClientStrategy(o),
          inject: [AUTH_CLIENT_OPTIONS],
        },
        JwtClientAuthGuard,
      ],
      exports: [JwtClientAuthGuard],
    };
  }
}
