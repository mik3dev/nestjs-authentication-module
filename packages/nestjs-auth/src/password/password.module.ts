import {
  Module,
  type DynamicModule,
  type InjectionToken,
  type ModuleMetadata,
  type OptionalFactoryDependency,
  type Provider,
} from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
import { assertSingleRegistration } from '../single-registration';
import { awaitFactoryResult } from '../factory-result';
import { buildPasswordService, invalidOptions, type PasswordModuleOptions } from './options';
import { PasswordService } from './password.service';

/** Async options for `PasswordModule.registerAsync`. */
export interface PasswordModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  useFactory: (...args: any[]) => Promise<PasswordModuleOptions> | PasswordModuleOptions;
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
}

/** Password hashing / policy / generators as a global `PasswordService` (class token). */
@Module({})
export class PasswordModule {
  /** Fails boot when the module is registered more than once in one application. */
  constructor(modules: ModulesContainer) {
    assertSingleRegistration(modules, PasswordModule);
  }

  /** Registers the module with static options (validated when the service is built at boot). */
  static register(options: PasswordModuleOptions): DynamicModule {
    // Closure, not a container value: only the PasswordService is ever a provider.
    return PasswordModule.build(
      { provide: PasswordService, useFactory: () => buildPasswordService(options) },
      [],
    );
  }

  /** Registers the module with options from a factory, resolved once at boot and not kept in DI. */
  static registerAsync(opts: PasswordModuleAsyncOptions): DynamicModule {
    return PasswordModule.build(
      {
        provide: PasswordService,
        // The factory result was handed to the module: its pepper secrets are zeroed once copied.
        useFactory: async (...args: unknown[]): Promise<PasswordService> =>
          buildPasswordService(await awaitFactoryResult(opts.useFactory(...args), invalidOptions), {
            zeroPeppers: true,
          }),
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
    );
  }

  private static build(
    serviceProvider: Provider,
    imports: NonNullable<PasswordModuleAsyncOptions['imports']>,
  ): DynamicModule {
    return {
      module: PasswordModule,
      global: true,
      imports,
      // One provider: the options (pepper material) never become a container value.
      providers: [serviceProvider],
      exports: [PasswordService],
    };
  }
}
