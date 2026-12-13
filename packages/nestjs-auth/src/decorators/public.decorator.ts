import { IS_PUBLIC_KEY, PUBLIC_CONFLICT_MESSAGE, hasAuthorization } from './metadata-keys';

export { IS_PUBLIC_KEY };

/**
 * Marks a route or controller as not requiring authentication (global guard skips it).
 * Throws at class load when combined with `@Roles`, `@Scopes` or `@RequireAmr` (either order).
 */
export function Public(): ClassDecorator & MethodDecorator {
  return ((target: object, _key?: string | symbol, descriptor?: PropertyDescriptor) => {
    if (hasAuthorization(target, descriptor)) throw new Error(PUBLIC_CONFLICT_MESSAGE);
    const holder = descriptor ? descriptor.value : target;
    Reflect.defineMetadata(IS_PUBLIC_KEY, true, holder as object);
    return descriptor ?? target;
  }) as ClassDecorator & MethodDecorator;
}
