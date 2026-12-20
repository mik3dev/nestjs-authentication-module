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
import { ENVELOPE } from './tokens';

/** Same constant message auth-envelope uses for every option error. */
const OPTIONS_ERROR = 'invalid envelope options';

const invalidOptions = (): never => {
  throw new Error(OPTIONS_ERROR);
};

/**
 * Best effort: zero every byte-array `key` / `secretKey` (never `publicKey`) of a factory result
 * the module was handed. It re-reads `keks` and each field (own properties): a getter or Proxy
 * may return other objects than createEnvelope saw, and those cannot be reached.
 */
function zeroKeks(options: unknown): void {
  try {
    if (typeof options !== 'object' || options === null || !Object.hasOwn(options, 'keks')) return;
    const keks: unknown = (options as { keks?: unknown }).keks;
    if (!Array.isArray(keks)) return;
    for (const entry of Array.from(keks as unknown[])) {
      if (typeof entry !== 'object' || entry === null) continue;
      for (const field of ['key', 'secretKey'] as const) {
        if (!Object.hasOwn(entry, field)) continue;
        const bytes: unknown = (entry as Record<string, unknown>)[field];
        if (bytes instanceof Uint8Array) bytes.fill(0);
      }
    }
  } catch {
    // Best effort only: a throwing getter or Proxy trap must not mask the boot result.
  }
}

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
    // Closure, not a container value: only the Envelope is ever a provider.
    return EnvelopeModule.build(
      { provide: ENVELOPE, useFactory: () => createEnvelope(options) },
      [],
    );
  }

  /** Registers the module with options from a factory, resolved once at boot and not kept in DI. */
  static registerAsync(opts: EnvelopeModuleAsyncOptions): DynamicModule {
    return EnvelopeModule.build(
      {
        provide: ENVELOPE,
        useFactory: async (...args: unknown[]): Promise<Envelope> => {
          const options = await awaitFactoryResult(opts.useFactory(...args), invalidOptions);
          try {
            if (typeof options !== 'object' || options === null) return invalidOptions();
            return createEnvelope(options as EnvelopeOptions);
          } finally {
            // On success and on every failure: createEnvelope has copied what it keeps.
            zeroKeks(options);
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
