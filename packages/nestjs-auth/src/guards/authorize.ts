import type { ExecutionContext } from '@nestjs/common';
import type { Reflector } from '@nestjs/core';
import {
  AMR_KEY,
  ROLES_KEY,
  SCOPES_KEY,
} from '../decorators/authorization.decorators';
import { IS_PUBLIC_KEY } from '../decorators/public.decorator';
import { AUTH_WITH_KEY } from '../decorators/metadata-keys';
import type { JwtPayload } from '../interfaces';

export interface Requirements {
  roles?: string[];
  scopes?: string[];
  amr?: string[];
}

function read(
  reflector: Reflector,
  key: string,
  context: ExecutionContext,
): string[] | undefined {
  return reflector.getAllAndOverride<string[] | undefined>(key, [
    context.getHandler(),
    context.getClass(),
  ]);
}

export function readRequirements(
  reflector: Reflector,
  context: ExecutionContext,
): Requirements {
  const roles = read(reflector, ROLES_KEY, context);
  const scopes = read(reflector, SCOPES_KEY, context);
  const amr = read(reflector, AMR_KEY, context);
  return {
    ...(roles && { roles }),
    ...(scopes && { scopes }),
    ...(amr && { amr }),
  };
}

export function isPublic(reflector: Reflector, context: ExecutionContext): boolean {
  return (
    reflector.getAllAndOverride<boolean | undefined>(IS_PUBLIC_KEY, [
      context.getHandler(),
      context.getClass(),
    ]) === true
  );
}

/** The module a `@UseClientAuth` / `@UseIssuerAuth` marker names (method overrides class). */
export function authWith(reflector: Reflector, context: ExecutionContext): string | undefined {
  return reflector.getAllAndOverride<string | undefined>(AUTH_WITH_KEY, [
    context.getHandler(),
    context.getClass(),
  ]);
}

function stringArray(value: unknown): string[] | undefined {
  return Array.isArray(value) && value.every((v) => typeof v === 'string')
    ? (value as string[])
    : undefined;
}

/** A claim read as an own property only (never from the prototype chain). */
function own(payload: JwtPayload, claim: string): unknown {
  return Object.hasOwn(payload, claim) ? (payload as Record<string, unknown>)[claim] : undefined;
}

export function isAuthorized(payload: JwtPayload, req: Requirements): boolean {
  if (req.roles) {
    const have = stringArray(own(payload, 'roles'));
    if (!have || !req.roles.some((r) => have.includes(r))) return false;
  }
  if (req.scopes) {
    const scope = own(payload, 'scope');
    if (typeof scope !== 'string') return false;
    const have = scope.split(' ').filter((s) => s.length > 0);
    if (!req.scopes.every((s) => have.includes(s))) return false;
  }
  if (req.amr) {
    const have = stringArray(own(payload, 'amr'));
    if (!have || !req.amr.some((m) => have.includes(m))) return false;
  }
  return true;
}
