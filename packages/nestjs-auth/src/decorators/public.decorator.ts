import {
  IS_PUBLIC_KEY,
  PUBLIC_CONFLICT_MESSAGE,
  assertMethodOrClass,
  hasAuthorization,
} from './metadata-keys';

export { IS_PUBLIC_KEY };

/**
 * Marks a route or controller as not requiring authentication (global guard skips it).
 * Throws at class load when combined with `@Roles`, `@Scopes`, `@RequireAmr`, `@UseClientAuth`
 * or `@UseIssuerAuth` (either order, also inherited), or on a getter / setter / property / parameter.
 */
export function Public(): ClassDecorator & MethodDecorator {
  return ((target: object, propertyKey?: string | symbol, descriptor?: PropertyDescriptor) => {
    assertMethodOrClass('@Public()', target, propertyKey, descriptor);
    if (hasAuthorization(target, descriptor)) throw new Error(PUBLIC_CONFLICT_MESSAGE);
    const holder = descriptor ? descriptor.value : target;
    Reflect.defineMetadata(IS_PUBLIC_KEY, true, holder as object);
    return descriptor ?? target;
  }) as ClassDecorator & MethodDecorator;
}
