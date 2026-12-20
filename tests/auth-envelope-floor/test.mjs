// Envelope encryption over the built auth-envelope dist on the lowest Node that supports it (24.7.0).
// Keys are generated per run and never printed.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createEnvelope, EnvelopeError, generateKek } from '@mik3dev/auth-envelope';

test('ESM: aes-kw and xwing seal/open, tamper rejected', async () => {
  // aes-kw and xwing round trips (xwing proves seed-only ML-KEM PKCS#8 import, encapsulate, SHAKE256).
  for (const mode of ['aes-kw', 'xwing']) {
    const kek = generateKek(mode);
    const envelope = createEnvelope({ keks: [
        {
          id: 'k1',
          mode,
          ...(mode === 'aes-kw' ? { key: kek.key } : { secretKey: kek.secretKey }),
          current: true,
        },
      ] });
    const sealed = await envelope.seal('top secret', 'floor:ctx');
    assert.ok(sealed.startsWith(`v1.${mode}.k1.`));
    assert.equal((await envelope.open(sealed, 'floor:ctx')).toString('utf8'), 'top secret');
    assert.equal(envelope.needsRewrap(sealed), false);

    const parts = sealed.split('.');
    const ct = Buffer.from(parts[5], 'base64url');
    ct[0] ^= 1;
    parts[5] = ct.toString('base64url');
    await assert.rejects(envelope.open(parts.join('.'), 'floor:ctx'), e => {
      assert.ok(e instanceof EnvelopeError);
      assert.equal(e.message, 'envelope open failed');
      return true;
    });
    await assert.rejects(envelope.open(sealed, 'other:ctx'), EnvelopeError);
  }
});
