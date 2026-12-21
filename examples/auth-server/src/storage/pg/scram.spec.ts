import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { scramSha256Verifier } from './scram.js';

const FORMAT = /^SCRAM-SHA-256\$4096:([A-Za-z0-9+/]{22}==)\$([A-Za-z0-9+/]{43}=):([A-Za-z0-9+/]{43}=)$/;

describe('scramSha256Verifier (RFC 5802 / 7677, the format Postgres stores)', () => {
  it('has the SCRAM-SHA-256$<iter>:<salt>$<StoredKey>:<ServerKey> shape with a random 16-byte salt', () => {
    const a = scramSha256Verifier('correct horse battery staple');
    const b = scramSha256Verifier('correct horse battery staple');
    expect(a).toMatch(FORMAT);
    expect(a).not.toBe(b);
    expect(a).not.toContain('correct horse');
  });

  it('matches the RFC 7677 test vector (user / pencil): its ServerKey signs the AuthMessage to the RFC v=', () => {
    const verifier = scramSha256Verifier('pencil', Buffer.from('W22ZaJ0SNY7soEsUEjb6gQ==', 'base64'));
    const [, salt, , serverKey] = FORMAT.exec(verifier)!;
    expect(salt).toBe('W22ZaJ0SNY7soEsUEjb6gQ==');
    const authMessage =
      'n=user,r=rOprNGfwEbeRWgbNEkqO,' +
      'r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096,' +
      'c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0';
    const signature = createHmac('sha256', Buffer.from(serverKey!, 'base64')).update(authMessage).digest('base64');
    expect(signature).toBe('6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=');
  });

  it('refuses a salt that is not 16 bytes', () => {
    expect(() => scramSha256Verifier('pencil', Buffer.alloc(8))).toThrow();
  });
});
