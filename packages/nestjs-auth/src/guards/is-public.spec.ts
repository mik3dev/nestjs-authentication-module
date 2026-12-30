import {
  applyDecorators,
  Controller,
  ForbiddenException,
  Get,
  Injectable,
  SetMetadata,
  UseGuards,
  type CanActivate,
  type ExecutionContext,
  type INestApplication,
  type Provider,
} from '@nestjs/common';
import { APP_GUARD, Reflector } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import request from 'supertest';
import { afterEach, describe, expect, it } from 'vitest';
import { serverOptions } from '../__fixtures__/keys';
import { claims, signRaw } from '../__fixtures__/tokens';
import {
  AuthenticationModule,
  isPublic,
  JwtAuthGuard,
  Public,
  RequireAmr,
  Roles,
  Scopes,
  UseClientAuth,
  UseIssuerAuth,
} from '../index';

/**
 * A subclass whose `m` carries `decorator`, on a base class that becomes `@Public()` afterwards:
 * the check at class load cannot see that combination.
 */
function latePublic(decorator?: MethodDecorator) {
  class Base {}
  class Sub extends Base {
    m() {
      return 'reached';
    }
    @Public()
    own() {
      return 'reached';
    }
  }
  if (decorator) {
    decorator(Sub.prototype, 'm', Object.getOwnPropertyDescriptor(Sub.prototype, 'm')!);
  }
  Public()(Base);
  return Sub;
}

describe('isPublic', () => {
  const ask = (cls: { prototype: object }, method: string) =>
    isPublic(new Reflector(), {
      getHandler: () => (cls.prototype as Record<string, unknown>)[method],
      getClass: () => cls,
    } as unknown as ExecutionContext);

  it('reads the mark on the method, the class and a base class', () => {
    class Plain {
      @Public()
      open(): void {}
      closed(): void {}
    }
    @Public()
    class Open {
      m(): void {}
    }
    class Inherits extends Open {
      n(): void {}
    }
    expect(ask(Plain, 'open')).toBe(true);
    expect(ask(Plain, 'closed')).toBe(false);
    expect(ask(Open, 'm')).toBe(true);
    expect(ask(Inherits, 'n')).toBe(true);
    expect(ask(latePublic(), 'm')).toBe(true);
  });

  it.each([
    ['@Roles', Roles('admin')],
    ['@Scopes', Scopes('read')],
    ['@RequireAmr', RequireAmr('mfa')],
    ['@UseClientAuth', UseClientAuth()],
    ['@UseIssuerAuth', UseIssuerAuth()],
  ])('is false where %s applies, even with an inherited @Public()', (_name, decorator) => {
    expect(ask(latePublic(decorator), 'm')).toBe(false);
  });
});

describe('isPublic in a guard of the app', () => {
  const apps: INestApplication[] = [];
  afterEach(async () => {
    await Promise.all(apps.splice(0).map(app => app.close()));
  });

  const BEARER = 'app:bearer';
  const BearerAuth = () => applyDecorators(SetMetadata(BEARER, true), UseGuards(JwtAuthGuard));

  /** The guard of the README. */
  @Injectable()
  class OwnGuard implements CanActivate {
    constructor(private readonly reflector: Reflector) {}
    canActivate(context: ExecutionContext): boolean {
      if (isPublic(this.reflector, context)) return true;
      const targets = [context.getHandler(), context.getClass()];
      if (this.reflector.getAllAndOverride<boolean>(BEARER, targets)) return true;
      throw new ForbiddenException();
    }
  }

  /** The same routes on every call; new classes, because Nest keeps metadata on them. */
  function controllers() {
    const route = (path: string, cls: ReturnType<typeof latePublic>) => {
      for (const name of ['m', 'own']) {
        Get(name)(cls.prototype, name, Object.getOwnPropertyDescriptor(cls.prototype, name)!);
      }
      Controller(path)(cls);
      return cls;
    };
    @Controller('plain')
    class Plain {
      @Get('closed')
      closed() {
        return 'reached';
      }
      @BearerAuth()
      @Get('bearer')
      bearer() {
        return 'reached';
      }
      @SetMetadata(BEARER, true)
      @UseIssuerAuth()
      @Get('marked')
      marked() {
        return 'reached';
      }
      @Public()
      @Get('open')
      open() {
        return 'reached';
      }
    }
    return [Plain, route('inherited', latePublic()), route('roles', latePublic(Roles('admin')))];
  }

  async function boot(globalGuard: boolean, providers: Provider[]) {
    const ref = await Test.createTestingModule({
      imports: [AuthenticationModule.register({ ...serverOptions, globalGuard })],
      controllers: controllers(),
      providers,
    }).compile();
    const app = ref.createNestApplication({ logger: false });
    await app.init();
    apps.push(app);
    return app;
  }

  it('opens the routes that the global guard of the library opens, the JWKS included', async () => {
    const library = await boot(true, []);
    const own = await boot(false, [{ provide: APP_GUARD, useClass: OwnGuard }]);
    const status = async (app: INestApplication, path: string) =>
      (await request(app.getHttpServer() as never).get(path)).status;

    const paths = {
      '/.well-known/jwks.json': true,
      '/plain/open': true,
      '/plain/closed': false,
      '/inherited/m': true,
      '/roles/m': false,
      '/roles/own': true,
    };
    for (const [path, open] of Object.entries(paths)) {
      expect([path, await status(library, path)]).toEqual([path, open ? 200 : 401]);
      expect([path, await status(own, path)]).toEqual([path, open ? 200 : 403]);
    }
  });

  it.each(['bearer', 'marked'])('leaves the token route /plain/%s to the per-route guard', async name => {
    const own = await boot(false, [{ provide: APP_GUARD, useClass: OwnGuard }]);
    const get = () => request(own.getHttpServer() as never).get(`/plain/${name}`);
    expect((await get()).status).toBe(401);
    const token = await signRaw(claims());
    expect((await get().set('Authorization', `Bearer ${token}`)).status).toBe(200);
  });
});
