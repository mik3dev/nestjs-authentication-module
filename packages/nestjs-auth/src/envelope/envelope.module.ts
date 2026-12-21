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
import { awaitFactoryResult } from '../factory-result';
import { assertSingleRegistration } from '../single-registration';
import { zeroSecretFields } from '../zero-secrets';
import { ENVELOPE } from './tokens';

/** Same constant message auth-envelope uses for every option error. */
const OPTIONS_ERROR = 'invalid envelope options';

const invalidOptions = (): never => {
  throw new Error(OPTIONS_ERROR);
};

/** Async options for `EnvelopeModule.registerAsync`. */
export interface EnvelopeModuleAsyncOptions extends Pick<ModuleMetadata, 'imports'> {
  /** Factory that builds the options; it runs once at boot, with the `inject` providers as arguments. */
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  useFactory: (...args: any[]) => Promise<EnvelopeOptions> | EnvelopeOptions;
  /** Providers passed to `useFactory`. */
  inject?: Array<InjectionToken | OptionalFactoryDependency>;
  /**
   * Default true: zero the factory result's byte-array `key` / `secretKey` (never `publicKey`)
   * once `createEnvelope` has copied them, on success and on failure. `false` never mutates the
   * factory result (e.g. when the factory returns buffers the app still owns and reuses).
   */
  zeroSecrets?: boolean;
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
    // Closure, not a container value: only the Envelope is ever a provider.
    return EnvelopeModule.build(
      { provide: ENVELOPE, useFactory: () => createEnvelope(options) },
      [],
    );
  }

  /** Registers the module with options from a factory, resolved once at boot and not kept in DI. */
  static registerAsync(opts: EnvelopeModuleAsyncOptions): DynamicModule {
    // Read once; validated at boot, before the factory runs.
    const zeroSecrets: unknown = opts.zeroSecrets;
    return EnvelopeModule.build(
      {
        provide: ENVELOPE,
        useFactory: async (...args: unknown[]): Promise<Envelope> => {
          if (zeroSecrets !== undefined && typeof zeroSecrets !== 'boolean') return invalidOptions();
          const options = await awaitFactoryResult(opts.useFactory(...args), invalidOptions);
          try {
            if (typeof options !== 'object' || options === null) return invalidOptions();
            return createEnvelope(options as EnvelopeOptions);
          } finally {
            // On success and on every failure: createEnvelope has copied what it keeps.
            // Every byte-array key / secretKey (never publicKey) of the factory result.
            if (zeroSecrets !== false) zeroSecretFields(options, ['keks'], ['key', 'secretKey']);
          }
        },
        inject: opts.inject ?? [],
      },
      opts.imports ?? [],
    );
  }

  private static build(
    envelopeProvider: Provider,
    imports: NonNullable<EnvelopeModuleAsyncOptions['imports']>,
  ): DynamicModule {
    return {
      module: EnvelopeModule,
      global: true,
      imports,
      // One provider: the options (KEK material) never become a container value.
      providers: [envelopeProvider],
      exports: [ENVELOPE],
    };
  }
}
