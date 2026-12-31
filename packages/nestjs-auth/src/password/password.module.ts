import {
  Module,
  type DynamicModule,
  type InjectionToken,
  type ModuleMetadata,
  type OptionalFactoryDependency,
  type Provider,
} from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
import { assertSingleRegistration, distinctRegistration } from '../single-registration';
import { awaitFactoryResult } from '../factory-result';
import { findUnknownOption } from '../unknown-options';
import { buildPasswordService, invalidOptions, type PasswordModuleOptions } from './options';
import { PasswordService } from './password.service';

/** Async options for `PasswordModule.registerAsync`. */
export interface PasswordModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  /** Factory that builds the options; it runs once at boot, with the `inject` providers as arguments. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  useFactory: (...args: any[]) => Promise<PasswordModuleOptions> | PasswordModuleOptions;
  /** Providers passed to `useFactory`. */
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
  /**
   * Default true: zero the factory result's byte-array pepper secrets once the hasher has
   * copied them, on success and on failure. `false` never mutates the factory result (e.g. when
   * the factory returns buffers the app still owns and reuses).
   */
  zeroSecrets?: boolean;
}

/** The type makes a missing or extra name a compile error. */
const ASYNC_OPTIONS: Record<keyof PasswordModuleAsyncOptions, true> = {
  imports: true,
  inject: true,
  useFactory: true,
  zeroSecrets: true,
};

/** Password hashing / policy / generators as a global `PasswordService` (class token). */
@Module({})
export class PasswordModule {
  /** Fails boot when the module is registered more than once in one application. */
  constructor(modules: ModulesContainer) {
    assertSingleRegistration(modules, PasswordModule);
  }

  /**
   * Registers the module with static options (validated when the service is built at boot);
   * no options (or `undefined`) means every default.
   */
  static register(options: PasswordModuleOptions = {}): DynamicModule {
    // Closure, not a container value: only the PasswordService is ever a provider.
    return PasswordModule.build(
      { provide: PasswordService, useFactory: () => buildPasswordService(options) },
      [],
    );
  }

  /** Registers the module with options from a factory, resolved once at boot and not kept in DI. */
  static registerAsync(opts: PasswordModuleAsyncOptions): DynamicModule {
    // Read once; validated at boot, before the factory runs.
    const zeroSecrets: unknown = opts.zeroSecrets;
    const unknown = findUnknownOption(opts, ASYNC_OPTIONS);
    return PasswordModule.build(
      {
        provide: PasswordService,
        // The factory result was handed to the module: its pepper secrets are zeroed once copied
        // (unless zeroSecrets is false).
        useFactory: async (...args: unknown[]): Promise<PasswordService> => {
          if (unknown !== undefined) return invalidOptions();
          if (zeroSecrets !== undefined && typeof zeroSecrets !== 'boolean') return invalidOptions();
          return buildPasswordService(
            await awaitFactoryResult(opts.useFactory(...args), invalidOptions),
            { zeroPeppers: zeroSecrets !== false },
          );
        },
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
    );
  }

  private static build(
    serviceProvider: Provider,
    imports: NonNullable<PasswordModuleAsyncOptions['imports']>,
  ): DynamicModule {
    return distinctRegistration({
      module: PasswordModule,
      global: true,
      imports,
      // One provider: the options (pepper material) never become a container value.
      providers: [serviceProvider],
      exports: [PasswordService],
    });
  }
}
