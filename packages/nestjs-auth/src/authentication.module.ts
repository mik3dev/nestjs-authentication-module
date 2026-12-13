import { DynamicModule, Module, Provider } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';
import { PassportModule } from '@nestjs/passport';
import type { AuthModuleAsyncOptions, AuthModuleOptions } from './interfaces';
import { assertAuthModuleOptions } from './options.validation';
import { AuthenticationService } from './authentication.service';
import { JwtStrategy, RefreshStrategy } from './strategies';
import { JwtAuthGuard, JwtRefreshGuard } from './guards';
import { JwksController } from './jwks.controller';
import { createJwksService } from './jwks.service';
import { AUTH_MODULE_OPTIONS, JWKS_SERVICE } from './tokens';

/** Issuer module: signs tokens, validates them and publishes the JWKS. */
@Module({})
export class AuthenticationModule {
  /** Registers the module with static options (validated immediately). */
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
    const fromOptions = <T>(factory: (o: AuthModuleOptions) => T) => ({
      useFactory: factory,
      inject: [AUTH_MODULE_OPTIONS],
    });

    return {
      module: AuthenticationModule,
      imports: [PassportModule, ...imports],
      controllers: [JwksController],
      providers: [
        optionsProvider,
        {
          provide: JwtService,
          ...fromOptions(
            o =>
              new JwtService({
                privateKey: o.privateKey,
                publicKey: o.publicKey,
                signOptions: { algorithm: 'RS256', issuer: o.issuer, audience: o.audience },
              }),
          ),
        },
        { provide: JWKS_SERVICE, ...fromOptions(createJwksService) },
        {
          provide: AuthenticationService,
          useFactory: (jwt: JwtService, o: AuthModuleOptions) => new AuthenticationService(jwt, o),
          inject: [JwtService, AUTH_MODULE_OPTIONS],
        },
        { provide: JwtStrategy, ...fromOptions(o => new JwtStrategy(o)) },
        { provide: RefreshStrategy, ...fromOptions(o => new RefreshStrategy(o)) },
        JwtAuthGuard,
        JwtRefreshGuard,
      ],
      exports: [AuthenticationService, JwtAuthGuard, JwtRefreshGuard],
    };
  }
}
