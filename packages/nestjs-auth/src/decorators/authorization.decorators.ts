import type { CustomDecorator } from '@nestjs/common';
import { SetMetadata } from '@nestjs/common';

export const ROLES_KEY = 'mik3dev:auth:roles';
export const SCOPES_KEY = 'mik3dev:auth:scopes';
export const AMR_KEY = 'mik3dev:auth:amr';

function validated(name: string, values: unknown[], noWhitespace = false): string[] {
  const ok =
    values.length > 0 &&
    values.every(
      (v) => typeof v === 'string' && v.length > 0 && !(noWhitespace && /\s/.test(v)),
    );
  if (!ok) throw new Error(`${name} needs at least one non-empty string`);
  return [...(values as string[])];
}

/** Any of these roles (token `roles` claim) grants access. */
export function Roles(...roles: string[]): CustomDecorator {
  return SetMetadata(ROLES_KEY, validated('Roles', roles));
}

/** All of these scopes (space-separated `scope` claim) are required. */
export function Scopes(...scopes: string[]): CustomDecorator {
  return SetMetadata(SCOPES_KEY, validated('Scopes', scopes, true));
}

/** Any of these authentication methods (`amr` claim) grants access. */
export function RequireAmr(...methods: string[]): CustomDecorator {
  return SetMetadata(AMR_KEY, validated('RequireAmr', methods));
}
