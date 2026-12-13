export const IS_PUBLIC_KEY = 'mik3dev:auth:public';
export const ROLES_KEY = 'mik3dev:auth:roles';
export const SCOPES_KEY = 'mik3dev:auth:scopes';
export const AMR_KEY = 'mik3dev:auth:amr';

const AUTHORIZATION_KEYS = [ROLES_KEY, SCOPES_KEY, AMR_KEY];

export const PUBLIC_CONFLICT_MESSAGE =
  '@Public() cannot be combined with @Roles, @Scopes or @RequireAmr';

/** The decorated holder (handler function) and, for a class, every prototype method. */
function holders(target: object, descriptor?: PropertyDescriptor): object[] {
  if (descriptor) return typeof descriptor.value === 'function' ? [descriptor.value as object] : [];
  const methods: object[] = [target];
  let proto: object | null = (target as { prototype?: object }).prototype ?? null;
  while (proto && proto !== Object.prototype) {
    for (const name of Reflect.ownKeys(proto)) {
      const method = Object.getOwnPropertyDescriptor(proto, name)?.value as unknown;
      if (typeof method === 'function' && name !== 'constructor') methods.push(method);
    }
    proto = Object.getPrototypeOf(proto) as object | null;
  }
  return methods;
}

/** True when any holder under `target` already carries one of `keys`. */
export function hasAnyMetadata(
  keys: readonly string[],
  target: object,
  descriptor?: PropertyDescriptor,
): boolean {
  return holders(target, descriptor).some((h) => keys.some((k) => Reflect.hasMetadata(k, h)));
}

export const hasAuthorization = (t: object, d?: PropertyDescriptor): boolean =>
  hasAnyMetadata(AUTHORIZATION_KEYS, t, d);
export const hasPublic = (t: object, d?: PropertyDescriptor): boolean =>
  hasAnyMetadata([IS_PUBLIC_KEY], t, d);
