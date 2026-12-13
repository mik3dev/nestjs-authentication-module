import type { Type } from '@nestjs/common';
import type { ModulesContainer } from '@nestjs/core';

/**
 * The modules are global, so a second registration would silently give modules that import
 * neither whichever one Nest scanned first (possibly the wrong issuer). `ModulesContainer` is
 * per application, so separate apps in one process are unaffected.
 */
export function assertSingleRegistration(modules: ModulesContainer, metatype: Type): void {
  let count = 0;
  for (const module of modules.values()) {
    if (module.metatype === metatype) count += 1;
  }
  if (count > 1) {
    throw new Error(
      `${metatype.name} is registered more than once in this application; register it once (it is global)`,
    );
  }
}
