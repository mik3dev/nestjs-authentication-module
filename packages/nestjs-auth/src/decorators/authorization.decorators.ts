import { AMR_KEY, ROLES_KEY, SCOPES_KEY, authMetadata } from './metadata-keys';

export { AMR_KEY, ROLES_KEY, SCOPES_KEY };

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
export function Roles(...roles: string[]): ClassDecorator & MethodDecorator {
  return authMetadata(ROLES_KEY, validated('Roles', roles));
}

/** All of these scopes (space-separated `scope` claim) are required. */
export function Scopes(...scopes: string[]): ClassDecorator & MethodDecorator {
  return authMetadata(SCOPES_KEY, validated('Scopes', scopes, true));
}

/** Any of these authentication methods (`amr` claim) grants access. */
export function RequireAmr(...methods: string[]): ClassDecorator & MethodDecorator {
  return authMetadata(AMR_KEY, validated('RequireAmr', methods));
}
