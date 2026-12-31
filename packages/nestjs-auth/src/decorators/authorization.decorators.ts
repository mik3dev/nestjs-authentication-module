import { AMR_KEY, ROLES_KEY, SCOPES_KEY, authMetadata } from './metadata-keys';

function validated(name: string, values: unknown[], noWhitespace = false): string[] {
  const ok =
    values.length > 0 &&
    values.every(
      (v) => typeof v === 'string' && v.length > 0 && !(noWhitespace && /\s/.test(v)),
    );
  if (!ok) throw new Error(`${name} needs at least one non-empty string`);
  return [...(values as string[])];
}

const ALL = 'all of them are needed';
const ANY = 'any one of them is enough';

/**
 * Requirement metadata, once per method or class: a second one would replace the first in silence and
 * lose its requirement. A class is checked for its own metadata, so a subclass may override its base. A
 * method also for what its function inherits: a wrapper may only point its prototype at the original.
 * An overriding method is another function, so it stays allowed.
 */
function requirement(
  name: string,
  key: string,
  values: string[],
  rule: string,
): ClassDecorator & MethodDecorator {
  return authMetadata(name, key, values, (target, descriptor) => {
    const repeated = descriptor
      ? Reflect.hasMetadata(key, descriptor.value as object)
      : Reflect.hasOwnMetadata(key, target);
    if (!repeated) return;
    throw new Error(
      `${name} can be applied only once to a method or a class: put every value in one ${name} (${rule})`,
    );
  });
}

/** Any of these roles (token `roles` claim) grants access. */
export function Roles(...roles: string[]): ClassDecorator & MethodDecorator {
  return requirement('@Roles()', ROLES_KEY, validated('Roles', roles), ANY);
}

/** All of these scopes (space-separated `scope` claim) are required. */
export function Scopes(...scopes: string[]): ClassDecorator & MethodDecorator {
  return requirement('@Scopes()', SCOPES_KEY, validated('Scopes', scopes, true), ALL);
}

/** Any of these authentication methods (`amr` claim) grants access. */
export function RequireAmr(...methods: string[]): ClassDecorator & MethodDecorator {
  return requirement('@RequireAmr()', AMR_KEY, validated('RequireAmr', methods), ANY);
}
