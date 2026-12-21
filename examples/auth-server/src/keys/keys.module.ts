import { type DynamicModule, Module } from '@nestjs/common';
import { ENVELOPE, type Envelope } from '@mik3dev/nestjs-auth/envelope';
import type { AuthServerConfig } from '../config.js';
import { SealedKeyStore } from './sealed-key-store.js';

export const SEALED_KEY_STORE = Symbol('SEALED_KEY_STORE');

/**
 * Opens the sealed signing keys once. The same instance is the issuer's keyStore and the
 * admin controller's rotation handle (global, like the storage module).
 */
@Module({})
export class KeysModule {
  static forRoot(config: AuthServerConfig): DynamicModule {
    return {
      module: KeysModule,
      global: true,
      providers: [
        {
          provide: SEALED_KEY_STORE,
          inject: [ENVELOPE],
          useFactory: (envelope: Envelope) =>
            SealedKeyStore.open(envelope, config.sealedSigningKeys, {
              retireAfterMs: (config.accessTtlSec + 300) * 1000,
              minRotateIntervalMs: config.rotateMinIntervalSec * 1000,
            }),
        },
      ],
      exports: [SEALED_KEY_STORE],
    };
  }
}
