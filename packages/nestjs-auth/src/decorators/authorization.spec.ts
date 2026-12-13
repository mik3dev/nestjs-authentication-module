import type { ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { describe, expect, it } from 'vitest';
import type { JwtPayload } from '../interfaces';
import { isAuthorized, isPublic, readRequirements } from '../guards/authorize';
import { Public } from './public.decorator';
import { RequireAmr, Roles, Scopes } from './authorization.decorators';

const p = (v: Record<string, unknown>) => v as JwtPayload;

describe('decorator argument validation', () => {
  it('rejects bad arguments with exact messages', () => {
    expect(() => Roles()).toThrow('Roles needs at least one non-empty string');
    expect(() => Roles('')).toThrow('Roles needs at least one non-empty string');
    expect(() => Roles(1 as never)).toThrow('Roles needs at least one non-empty string');
    expect(() => Scopes()).toThrow('Scopes needs at least one non-empty string');
    expect(() => Scopes('a b')).toThrow('Scopes needs at least one non-empty string');
    expect(() => Scopes('a\tb')).toThrow('Scopes needs at least one non-empty string');
    expect(() => RequireAmr()).toThrow('RequireAmr needs at least one non-empty string');
    expect(() => RequireAmr('')).toThrow('RequireAmr needs at least one non-empty string');
  });
});

describe('isAuthorized', () => {
  it('roles: any', () => {
    expect(isAuthorized(p({ roles: ['ops'] }), { roles: ['admin', 'ops'] })).toBe(true);
    expect(isAuthorized(p({ roles: ['x'] }), { roles: ['admin', 'ops'] })).toBe(false);
    expect(isAuthorized(p({ roles: 'admin' }), { roles: ['admin'] })).toBe(false);
    expect(isAuthorized(p({}), { roles: ['admin'] })).toBe(false);
  });
  it('scopes: all', () => {
    expect(isAuthorized(p({ scope: 'read:x write:x' }), { scopes: ['read:x', 'write:x'] })).toBe(true);
    expect(isAuthorized(p({ scope: 'read:x' }), { scopes: ['read:x', 'write:x'] })).toBe(false);
    expect(isAuthorized(p({ scope: ['read:x'] }), { scopes: ['read:x'] })).toBe(false);
    expect(isAuthorized(p({ scope: ' read:x  write:x ' }), { scopes: ['write:x'] })).toBe(true);
  });
  it('amr: any', () => {
    expect(isAuthorized(p({ amr: ['pwd', 'mfa'] }), { amr: ['mfa'] })).toBe(true);
    expect(isAuthorized(p({ amr: ['pwd'] }), { amr: ['mfa'] })).toBe(false);
    expect(isAuthorized(p({ amr: 'mfa' }), { amr: ['mfa'] })).toBe(false);
  });
  it('ANDs across kinds; empty requirements pass', () => {
    expect(isAuthorized(p({ roles: ['admin'], amr: ['pwd'] }), { roles: ['admin'], amr: ['mfa'] })).toBe(false);
    expect(isAuthorized(p({ roles: ['admin'], amr: ['mfa'] }), { roles: ['admin'], amr: ['mfa'] })).toBe(true);
    expect(isAuthorized(p({}), {})).toBe(true);
  });
});

describe('reflection', () => {
  @Roles('b')
  class A {
    @Roles('a')
    m() {}
    n() {}
  }
  @Public()
  class B {
    m() {}
  }
  const ctx = (cls: new () => object, method: string) =>
    ({
      getClass: () => cls,
      getHandler: () => (cls.prototype as Record<string, () => void>)[method],
    }) as unknown as ExecutionContext;
  const reflector = new Reflector();

  it('handler overrides class', () => {
    expect(readRequirements(reflector, ctx(A, 'm'))).toEqual({ roles: ['a'] });
    expect(readRequirements(reflector, ctx(A, 'n'))).toEqual({ roles: ['b'] });
  });
  it('class @Public applies to every method', () => {
    expect(isPublic(reflector, ctx(B, 'm'))).toBe(true);
    expect(isPublic(reflector, ctx(A, 'm'))).toBe(false);
  });
});
