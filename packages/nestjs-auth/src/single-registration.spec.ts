import { describe, expect, it, vi } from 'vitest';
import type { Logger } from '@nestjs/common';
import { warnMlDsaCookie } from './single-registration';
import { fromBearerHeader, fromCookie } from './verification/extractors';

const MESSAGE =
  'ML-DSA-65 access tokens are about 4.7 KB or more, above the 4096-byte cookie limit; prefer the Authorization header';
const loggerMock = () => {
  const warn = vi.fn();
  return { logger: { warn } as unknown as Logger, warn };
};

describe('warnMlDsaCookie', () => {
  it('warns once when the issuer has an ML-DSA-65 key and a cookie extractor', () => {
    const { logger, warn } = loggerMock();
    const owner = {};
    warnMlDsaCookie(owner, [fromCookie('at')], ['Ed25519', 'ML-DSA-65'], logger);
    warnMlDsaCookie(owner, [fromCookie('at')], ['Ed25519', 'ML-DSA-65'], logger);
    expect(warn.mock.calls).toEqual([[MESSAGE]]);
  });

  it('does not warn with bearer only, undefined extractors or no ML-DSA key', () => {
    const { logger, warn } = loggerMock();
    warnMlDsaCookie({}, [fromBearerHeader], ['ML-DSA-65'], logger);
    warnMlDsaCookie({}, undefined, ['ML-DSA-65'], logger);
    warnMlDsaCookie({}, [fromCookie('at')], ['Ed25519', 'ES256'], logger);
    expect(warn).not.toHaveBeenCalled();
  });
});
