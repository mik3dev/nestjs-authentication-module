/** Metadata key set by `@Public()`. */
export const IS_PUBLIC_KEY = 'mik3dev:auth:public';
/** Metadata key set by `@Roles()`. */
export const ROLES_KEY = 'mik3dev:auth:roles';
/** Metadata key set by `@Scopes()`. */
export const SCOPES_KEY = 'mik3dev:auth:scopes';
/** Metadata key set by `@RequireAmr()`. */
export const AMR_KEY = 'mik3dev:auth:amr';
/** Which module authenticates the route (`@UseClientAuth` / `@UseIssuerAuth`). */
export const AUTH_WITH_KEY = 'mik3dev:auth:with';
/** The module whose keys authenticate a marked route. */
export type AuthModuleKind = 'issuer' | 'client';

/** Metadata that demands authentication, so it can never be combined with `@Public()`. */
const REQUIRES_AUTH_KEYS = [ROLES_KEY, SCOPES_KEY, AMR_KEY, AUTH_WITH_KEY];

export const PUBLIC_CONFLICT_MESSAGE =
  '@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth';
export const MARKER_CONFLICT_MESSAGE = '@UseClientAuth() and @UseIssuerAuth() cannot be combined';

/**
 * The decorated holder and what it inherits from: for a method, the handler and its class
 * (class metadata is read through the prototype chain, so a base class counts); for a class,
 * the class and every prototype method up the chain.
 */
function holders(target: object, descriptor?: PropertyDescriptor): object[] {
  if (descriptor) {
    const found: object[] =
      typeof descriptor.value === 'function' ? [descriptor.value as object] : [];
    const owner = (target as { constructor?: unknown }).constructor;
    if (typeof target === 'object' && typeof owner === 'function') found.push(owner);
    return found;
  }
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
  return holders(target, descriptor).some(h => keys.some(k => Reflect.hasMetadata(k, h)));
}

export const hasAuthorization = (t: object, d?: PropertyDescriptor): boolean =>
  hasAnyMetadata(REQUIRES_AUTH_KEYS, t, d);
export const hasPublic = (t: object, d?: PropertyDescriptor): boolean =>
  hasAnyMetadata([IS_PUBLIC_KEY], t, d);

/** True when any holder under `target` carries `key` with a value other than `value`. */
export function hasOtherValue(
  key: string,
  value: unknown,
  target: object,
  descriptor?: PropertyDescriptor,
): boolean {
  return holders(target, descriptor).some(
    h => Reflect.hasMetadata(key, h) && Reflect.getMetadata(key, h) !== value,
  );
}

/**
 * Throws unless the decorator is applied to a class or a method: never a getter or setter, a
 * property (key but no descriptor) or a parameter (numeric index), where the metadata would be
 * ignored or, on a constructor parameter, land on the class.
 */
export function assertMethodOrClass(
  name: string,
  target: object,
  propertyKey: string | symbol | undefined,
  descriptor: unknown,
): void {
  const isClass =
    typeof target === 'function' && propertyKey === undefined && descriptor === undefined;
  const isMethod =
    typeof descriptor === 'object' &&
    descriptor !== null &&
    typeof (descriptor as PropertyDescriptor).value === 'function';
  if (!isClass && !isMethod) {
    throw new Error(`${name} can only decorate methods or classes`);
  }
}

/**
 * Class or method decorator `name` setting `key`; throws on an accessor, or when the target (or
 * its class) is `@Public()`. `check` adds a decorator-specific conflict check.
 */
export function authMetadata(
  name: string,
  key: string,
  value: unknown,
  check?: (target: object, descriptor?: PropertyDescriptor) => void,
): ClassDecorator & MethodDecorator {
  return ((target: object, propertyKey?: string | symbol, descriptor?: PropertyDescriptor) => {
    assertMethodOrClass(name, target, propertyKey, descriptor);
    if (hasPublic(target, descriptor)) throw new Error(PUBLIC_CONFLICT_MESSAGE);
    check?.(target, descriptor);
    const holder = descriptor ? descriptor.value : target;
    Reflect.defineMetadata(key, value, holder as object);
    return descriptor ?? target;
  }) as ClassDecorator & MethodDecorator;
}
