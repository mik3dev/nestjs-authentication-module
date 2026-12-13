import {
  AMR_KEY,
  PUBLIC_CONFLICT_MESSAGE,
  ROLES_KEY,
  SCOPES_KEY,
  hasPublic,
} from './metadata-keys';

export { AMR_KEY, ROLES_KEY, SCOPES_KEY };

function metadataDecorator(key: string, value: string[]): ClassDecorator & MethodDecorator {
  return ((target: object, _key?: string | symbol, descriptor?: PropertyDescriptor) => {
    if (hasPublic(target, descriptor)) throw new Error(PUBLIC_CONFLICT_MESSAGE);
    const holder = descriptor ? descriptor.value : target;
    Reflect.defineMetadata(key, value, holder as object);
    return descriptor ?? target;
  }) as ClassDecorator & MethodDecorator;
}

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
  return metadataDecorator(ROLES_KEY, validated('Roles', roles));
}

/** All of these scopes (space-separated `scope` claim) are required. */
export function Scopes(...scopes: string[]): ClassDecorator & MethodDecorator {
  return metadataDecorator(SCOPES_KEY, validated('Scopes', scopes, true));
}

/** Any of these authentication methods (`amr` claim) grants access. */
export function RequireAmr(...methods: string[]): ClassDecorator & MethodDecorator {
  return metadataDecorator(AMR_KEY, validated('RequireAmr', methods));
}
