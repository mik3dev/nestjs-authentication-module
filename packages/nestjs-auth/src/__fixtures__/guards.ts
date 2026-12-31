import { Test } from '@nestjs/testing';
import { Reflector } from '@nestjs/core';
import { AuthenticationModule } from '../authentication.module';
import { GlobalAuthGuard } from '../guards/auth.guard';
import { ACCESS_TOKEN_VERIFIER } from '../tokens';
import { extractorSet, type TokenVerifier } from '../verification/token-verifier';
import { serverOptions } from './keys';

/** Request stub of the guard specs. */
export type Request = Record<string, unknown> & { user?: unknown };

/** A class and a handler without auth metadata. */
export class NoMeta {}
export function noop(): void {}

/** The route a stub context points at. */
export interface StubTarget {
  handler?: (...args: never[]) => unknown;
  cls?: new (...args: never[]) => unknown;
}

/** The guard `guard` of an app with only `dynamicModule`. */
export async function guardFrom<T>(dynamicModule: object, guard: new (...args: never[]) => T) {
  const ref = await Test.createTestingModule({ imports: [dynamicModule as never] }).compile();
  return ref.get(guard);
}

/** The issuer's global guard, built by hand so that a test can set its options. */
export async function globalGuard(
  over: { enabled?: boolean; validateUser?: never; module?: 'issuer' | 'client' } = {},
) {
  const ref = await Test.createTestingModule({
    imports: [AuthenticationModule.register(serverOptions)],
  }).compile();
  const verifier = ref.get<TokenVerifier>(ACCESS_TOKEN_VERIFIER);
  return new GlobalAuthGuard(
    {
      verifier,
      extractors: extractorSet(),
      honorPublic: true,
      enabled: over.enabled ?? true,
      validateUser: over.validateUser,
      module: over.module ?? 'issuer',
    },
    new Reflector(),
  );
}
