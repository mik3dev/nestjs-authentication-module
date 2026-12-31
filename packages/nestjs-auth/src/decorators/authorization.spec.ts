import { applyDecorators, type ExecutionContext } from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { describe, expect, it } from 'vitest';
import type { JwtPayload } from '../interfaces';
import { isAuthorized, isPublic, readRequirements } from '../guards/authorize';
import { Public } from './public.decorator';
import { RequireAmr, Roles, Scopes } from './authorization.decorators';
import { UseClientAuth, UseIssuerAuth } from '../guards/use-auth.decorators';

const p = (v: Record<string, unknown>) => v as JwtPayload;

describe('decorator argument validation', () => {
  it('rejects bad arguments with exact messages', () => {
    expect(() => Roles()).toThrow('Roles needs at least one non-empty string');
    expect(() => Roles('')).toThrow('Roles needs at least one non-empty string');
    expect(() => Roles(1 as never)).toThrow('Roles needs at least one non-empty string');
    expect(() => Scopes()).toThrow('Scopes needs at least one non-empty string');
    expect(() => Scopes('a b')).toThrow('Scopes needs at least one non-empty string');
    expect(() => Scopes('a\tb')).toThrow('Scopes needs at least one non-empty string');
    expect(() => RequireAmr()).toThrow('RequireAmr needs at least one non-empty string');
    expect(() => RequireAmr('')).toThrow('RequireAmr needs at least one non-empty string');
  });
});

describe('isAuthorized', () => {
  it('roles: any', () => {
    expect(isAuthorized(p({ roles: ['ops'] }), { roles: ['admin', 'ops'] })).toBe(true);
    expect(isAuthorized(p({ roles: ['x'] }), { roles: ['admin', 'ops'] })).toBe(false);
    expect(isAuthorized(p({ roles: 'admin' }), { roles: ['admin'] })).toBe(false);
    expect(isAuthorized(p({}), { roles: ['admin'] })).toBe(false);
  });
  it('scopes: all', () => {
    expect(isAuthorized(p({ scope: 'read:x write:x' }), { scopes: ['read:x', 'write:x'] })).toBe(true);
    expect(isAuthorized(p({ scope: 'read:x' }), { scopes: ['read:x', 'write:x'] })).toBe(false);
    expect(isAuthorized(p({ scope: ['read:x'] }), { scopes: ['read:x'] })).toBe(false);
    expect(isAuthorized(p({ scope: ' read:x  write:x ' }), { scopes: ['write:x'] })).toBe(true);
  });
  it('amr: any', () => {
    expect(isAuthorized(p({ amr: ['pwd', 'mfa'] }), { amr: ['mfa'] })).toBe(true);
    expect(isAuthorized(p({ amr: ['pwd'] }), { amr: ['mfa'] })).toBe(false);
    expect(isAuthorized(p({ amr: 'mfa' }), { amr: ['mfa'] })).toBe(false);
  });
  it('reads roles, scope and amr as own properties only', () => {
    const inherited = (v: Record<string, unknown>) => Object.create(v) as JwtPayload;
    expect(isAuthorized(inherited({ roles: ['admin'] }), { roles: ['admin'] })).toBe(false);
    expect(isAuthorized(inherited({ scope: 'read:x' }), { scopes: ['read:x'] })).toBe(false);
    expect(isAuthorized(inherited({ amr: ['mfa'] }), { amr: ['mfa'] })).toBe(false);
  });

  it('ANDs across kinds; empty requirements pass', () => {
    expect(isAuthorized(p({ roles: ['admin'], amr: ['pwd'] }), { roles: ['admin'], amr: ['mfa'] })).toBe(false);
    expect(isAuthorized(p({ roles: ['admin'], amr: ['mfa'] }), { roles: ['admin'], amr: ['mfa'] })).toBe(true);
    expect(isAuthorized(p({}), {})).toBe(true);
  });
});

describe('reflection', () => {
  @Roles('b')
  class A {
    @Roles('a')
    m() {}
    n() {}
  }
  @Public()
  class B {
    m() {}
  }
  const ctx = (cls: new () => object, method: string) =>
    ({
      getClass: () => cls,
      getHandler: () => (cls.prototype as Record<string, () => void>)[method],
    }) as unknown as ExecutionContext;
  const reflector = new Reflector();

  it('handler overrides class', () => {
    expect(readRequirements(reflector, ctx(A, 'm'))).toEqual({ roles: ['a'] });
    expect(readRequirements(reflector, ctx(A, 'n'))).toEqual({ roles: ['b'] });
  });
  it('class @Public applies to every method', () => {
    expect(isPublic(reflector, ctx(B, 'm'))).toBe(true);
    expect(isPublic(reflector, ctx(A, 'm'))).toBe(false);
  });
});

describe('@Public() cannot be combined with authorization decorators', () => {
  const message =
    '@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth';

  it('@Public on a method that already has @Roles/@Scopes/@RequireAmr throws', () => {
    for (const auth of [Roles('a'), Scopes('a'), RequireAmr('a')]) {
      expect(() => {
        class C {
          @Public()
          @auth
          m(): void {}
        }
        return C;
      }).toThrow(message);
    }
  });

  it('@Roles/@Scopes/@RequireAmr on a method that already has @Public throws', () => {
    for (const auth of [Roles('a'), Scopes('a'), RequireAmr('a')]) {
      expect(() => {
        class C {
          @auth
          @Public()
          m(): void {}
        }
        return C;
      }).toThrow(message);
    }
  });

  it('@Public on a class with an authorized method throws', () => {
    expect(() => {
      @Public()
      class C {
        @Roles('a')
        m(): void {}
      }
      return C;
    }).toThrow(message);
  });

  it('@Roles on a class with a @Public method throws', () => {
    expect(() => {
      @Roles('a')
      class C {
        @Public()
        m(): void {}
      }
      return C;
    }).toThrow(message);
  });

  it('@Public and @Roles on the same class throw in either order', () => {
    expect(() => {
      @Public()
      @Roles('a')
      class C {}
      return C;
    }).toThrow(message);
    expect(() => {
      @Roles('a')
      @Public()
      class C {}
      return C;
    }).toThrow(message);
  });

  it('@Public on a subclass of a base with an authorized method throws', () => {
    class Base {
      @Roles('a')
      m(): void {}
    }
    expect(() => {
      @Public()
      class Sub extends Base {}
      return Sub;
    }).toThrow(message);
  });

  it('@Roles/@Scopes/@RequireAmr on a method of a subclass of a @Public base throws', () => {
    for (const auth of [Roles('a'), Scopes('a'), RequireAmr('a')]) {
      @Public()
      class Base {}
      expect(() => {
        class Sub extends Base {
          @auth
          m(): void {}
        }
        return Sub;
      }).toThrow(message);
    }
  });

  it('@Public on a method of a subclass of an authorized base throws', () => {
    for (const auth of [Roles('a'), Scopes('a'), RequireAmr('a')]) {
      @auth
      class Base {}
      expect(() => {
        class Sub extends Base {
          @Public()
          m(): void {}
        }
        return Sub;
      }).toThrow(message);
    }
  });

  it('different methods of one class may be public and authorized independently', () => {
    expect(() => {
      class C {
        @Public()
        open(): void {}
        @Roles('a')
        closed(): void {}
      }
      return C;
    }).not.toThrow();
  });
});

describe('the same authorization decorator twice', () => {
  const pairs = [
    ['@Roles()', Roles, 'any one of them is enough'],
    ['@Scopes()', Scopes, 'all of them are needed'],
    ['@RequireAmr()', RequireAmr, 'any one of them is enough'],
  ] as const;

  it.each(pairs)('%s twice on one method or one class throws', (name, decorator, rule) => {
    const message = `${name} can be applied only once to a method or a class: put every value in one ${name} (${rule})`;
    expect(() => {
      class C {
        @decorator('a')
        @decorator('b')
        m(): void {}
      }
      return C;
    }).toThrow(message);
    expect(() => {
      @decorator('a')
      @decorator('b')
      class C {}
      return C;
    }).toThrow(message);
  });

  it.each(pairs)('%s inside a composed decorator counts too, in either order', (name, decorator) => {
    const composed = applyDecorators(decorator('a'));
    expect(() => {
      class C {
        @composed
        @decorator('b')
        m(): void {}
      }
      return C;
    }).toThrow(`${name} can be applied only once`);
    expect(() => {
      class C {
        @decorator('b')
        @composed
        m(): void {}
      }
      return C;
    }).toThrow(`${name} can be applied only once`);
  });

  it.each(pairs)('%s may override the class, a base class or an overridden method', (_, decorator) => {
    expect(() => {
      @decorator('a')
      class Base {
        @decorator('b')
        m(): void {}
        @decorator('b')
        other(): void {}
      }
      @decorator('c')
      class Sub extends Base {
        @decorator('d')
        override m(): void {}
      }
      return Sub;
    }).not.toThrow();
  });

  it.each(pairs)('%s below a wrapper that inherits its metadata throws', (name, decorator) => {
    const wrap: MethodDecorator = (_target, _key, descriptor) => {
      const original = descriptor.value as unknown as () => void;
      const wrapper = () => original();
      Object.setPrototypeOf(wrapper, original);
      return { ...descriptor, value: wrapper as never };
    };
    expect(() => {
      class C {
        @decorator('a')
        @wrap
        @decorator('b')
        m(): void {}
      }
      return C;
    }).toThrow(`${name} can be applied only once`);
  });

  it('different kinds still combine', () => {
    expect(() => {
      class C {
        @Roles('a')
        @Scopes('b')
        @RequireAmr('c')
        m(): void {}
      }
      return C;
    }).not.toThrow();
  });
});

describe('@UseClientAuth() / @UseIssuerAuth() markers', () => {
  const message =
    '@Public() cannot be combined with @Roles, @Scopes, @RequireAmr, @UseClientAuth or @UseIssuerAuth';
  const markers = [UseClientAuth, UseIssuerAuth];

  it('combine with @Roles/@Scopes/@RequireAmr on a method or class', () => {
    for (const marker of markers) {
      expect(() => {
        @marker()
        @Roles('a')
        class C {
          @marker()
          @Scopes('s')
          @RequireAmr('mfa')
          m(): void {}
        }
        return C;
      }).not.toThrow();
    }
  });

  it('throw with @Public in either order, on a method, a class or through inheritance', () => {
    for (const marker of markers) {
      expect(() => {
        class C {
          @Public()
          @marker()
          m(): void {}
        }
        return C;
      }).toThrow(message);
      expect(() => {
        class C {
          @marker()
          @Public()
          m(): void {}
        }
        return C;
      }).toThrow(message);
      expect(() => {
        @Public()
        class C {
          @marker()
          m(): void {}
        }
        return C;
      }).toThrow(message);
      expect(() => {
        @marker()
        class C {
          @Public()
          m(): void {}
        }
        return C;
      }).toThrow(message);
      @Public()
      class Base {}
      expect(() => {
        class Sub extends Base {
          @marker()
          m(): void {}
        }
        return Sub;
      }).toThrow(message);
    }
  });
});

describe('conflicting @UseClientAuth() / @UseIssuerAuth() markers', () => {
  const message = '@UseClientAuth() and @UseIssuerAuth() cannot be combined';

  it('a method marker different from the class marker throws (either order)', () => {
    expect(() => {
      @UseClientAuth()
      class C {
        @UseIssuerAuth()
        m(): void {}
      }
      return C;
    }).toThrow(message);
    expect(() => {
      @UseIssuerAuth()
      class C {
        @UseClientAuth()
        m(): void {}
      }
      return C;
    }).toThrow(message);
  });

  it('a method marker different from an inherited class marker throws', () => {
    @UseClientAuth()
    class Base {}
    expect(() => {
      class Sub extends Base {
        @UseIssuerAuth()
        m(): void {}
      }
      return Sub;
    }).toThrow(message);
  });

  it('a class marker different from a (base class) method marker throws', () => {
    class Base {
      @UseIssuerAuth()
      m(): void {}
    }
    expect(() => {
      @UseClientAuth()
      class Sub extends Base {}
      return Sub;
    }).toThrow(message);
  });

  it('both markers on one method throw; the same marker twice does not', () => {
    expect(() => {
      class C {
        @UseClientAuth()
        @UseIssuerAuth()
        m(): void {}
      }
      return C;
    }).toThrow(message);
    expect(() => {
      @UseClientAuth()
      class C {
        @UseClientAuth()
        m(): void {}
      }
      return C;
    }).not.toThrow();
  });
});

describe('accessors are refused with a clear error', () => {
  const decorators = [
    ['@Roles()', Roles('a')],
    ['@Scopes()', Scopes('a')],
    ['@RequireAmr()', RequireAmr('a')],
    ['@Public()', Public()],
    ['@UseClientAuth()', UseClientAuth()],
    ['@UseIssuerAuth()', UseIssuerAuth()],
  ] as const;

  it.each(decorators)('%s on a getter throws', (name, decorator) => {
    expect(() => {
      class C {
        @(decorator as MethodDecorator)
        get value(): number {
          return 1;
        }
      }
      return C;
    }).toThrow(`${name} can only decorate methods or classes`);
  });

  it.each(decorators)('%s on a property throws', (name, decorator) => {
    expect(() => {
      class C {
        @(decorator as unknown as PropertyDecorator)
        value = 1;
      }
      return C;
    }).toThrow(`${name} can only decorate methods or classes`);
  });

  it.each(decorators)('%s on a parameter throws (a constructor index would mark the class)', (name, decorator) => {
    class C {
      m() {}
    }
    const asAny = decorator as unknown as (t: object, k: string | undefined, i: number) => void;
    expect(() => asAny(C, undefined, 0)).toThrow(`${name} can only decorate methods or classes`);
    expect(() => asAny(C.prototype, 'm', 0)).toThrow(`${name} can only decorate methods or classes`);
  });

  it('a setter is refused too', () => {
    expect(() => {
      class C {
        @Roles('a')
        set value(_v: number) {}
      }
      return C;
    }).toThrow('@Roles() can only decorate methods or classes');
  });
});
