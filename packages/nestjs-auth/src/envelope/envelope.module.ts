import {
  Inject,
  Module,
  type DynamicModule,
  type InjectionToken,
  type ModuleMetadata,
  type OptionalFactoryDependency,
  type Provider,
} from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
import { createEnvelope, type Envelope, type EnvelopeOptions } from '@mik3dev/auth-envelope';
import { assertSingleRegistration } from '../single-registration';
import { ENVELOPE, ENVELOPE_MODULE_OPTIONS } from './tokens';

/** Same constant message auth-envelope uses for every option error. */
const OPTIONS_ERROR = 'invalid envelope options';

/** Async options for `EnvelopeModule.registerAsync`. */
export interface EnvelopeModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  useFactory: (...args: any[]) => Promise<EnvelopeOptions> | EnvelopeOptions;
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
}

/** `@Inject(ENVELOPE)`: injects the module's `Envelope`. */
export const InjectEnvelope = (): PropertyDecorator & ParameterDecorator => Inject(ENVELOPE);

/** Envelope encryption as a global provider (`ENVELOPE`); options are validated by `createEnvelope`. */
@Module({})
export class EnvelopeModule {
  /** Fails boot when the module is registered more than once in one application. */
  constructor(modules: ModulesContainer) {
    assertSingleRegistration(modules, EnvelopeModule);
  }

  /** Registers the module with static options (validated when the `Envelope` is built at boot). */
  static register(options: EnvelopeOptions): DynamicModule {
    return EnvelopeModule.build({ provide: ENVELOPE_MODULE_OPTIONS, useValue: options }, []);
  }

  /** Registers the module with options from a factory, resolved once at boot. */
  static registerAsync(opts: EnvelopeModuleAsyncOptions): DynamicModule {
    return EnvelopeModule.build(
      {
        provide: ENVELOPE_MODULE_OPTIONS,
        useFactory: async (...args: unknown[]) => {
          const options: unknown = await opts.useFactory(...args);
          if (typeof options !== 'object' || options === null) throw new Error(OPTIONS_ERROR);
          return options;
        },
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
    );
  }

  private static build(
    optionsProvider: Provider,
    imports: NonNullable<EnvelopeModuleAsyncOptions['imports']>,
  ): DynamicModule {
    return {
      module: EnvelopeModule,
      global: true,
      imports,
      providers: [
        optionsProvider,
        {
          provide: ENVELOPE,
          useFactory: (options: EnvelopeOptions): Envelope => createEnvelope(options),
          inject: [ENVELOPE_MODULE_OPTIONS],
        },
      ],
      // Only the Envelope: the options (KEK material) stay private to this module.
      exports: [ENVELOPE],
    };
  }
}
