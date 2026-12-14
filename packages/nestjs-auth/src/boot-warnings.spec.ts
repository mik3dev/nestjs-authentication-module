import { createRequire } from 'node:module';
import { describe, expect, it, vi } from 'vitest';
import { Logger, Module, UseGuards, type Type } from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';
import { nestCoreMajor, warnUnguardedGateways } from './boot-warnings';
import { AuthenticationModule } from './authentication.module';
import { JwtAuthGuard } from './guards/jwt.guard';
import { JwtClientAuthGuard } from './guards/jwt-client.guard';
import { Public } from './decorators';
import { serverOptions } from './__fixtures__/keys';

/** A guard that does not authenticate (a throttler, a logger): it must not count. */
class OtherGuard {
  canActivate(): boolean {
    return true;
  }
}
class CustomAuthGuard extends JwtAuthGuard {}

@WebSocketGateway()
class OpenGateway {
  @SubscribeMessage('a')
  a() {}
}

@WebSocketGateway()
@UseGuards(JwtAuthGuard)
class ClassGuardedGateway {
  @SubscribeMessage('b')
  b() {}
}

@WebSocketGateway()
class MethodGuardedGateway {
  @SubscribeMessage('c')
  // A guard instance counts too (and needs no client module here).
  @UseGuards(Object.create(JwtClientAuthGuard.prototype) as JwtClientAuthGuard)
  c() {}
  @Public()
  @SubscribeMessage('c2')
  c2() {}
}

@WebSocketGateway()
@UseGuards(CustomAuthGuard)
class SubclassGuardedGateway {
  @SubscribeMessage('s')
  s() {}
}

@WebSocketGateway()
@UseGuards(OtherGuard)
class OtherGuardGateway {
  @SubscribeMessage('o')
  o() {}
}

@WebSocketGateway()
@Public()
class PublicGateway {
  @SubscribeMessage('p')
  p() {}
}

@WebSocketGateway()
class PartlyGuardedGateway {
  @SubscribeMessage('d')
  @UseGuards(JwtAuthGuard)
  d() {}
  @SubscribeMessage('e')
  e() {}
}

class BaseGateway {
  @SubscribeMessage('f')
  f() {}
}
@WebSocketGateway()
class InheritedGateway extends BaseGateway {}

@WebSocketGateway()
class OverridingGateway extends BaseGateway {
  @SubscribeMessage('f')
  @UseGuards(JwtAuthGuard)
  override f() {}
}

class NotAGateway {
  @SubscribeMessage('g')
  g() {}
}

async function containerWith(providers: Type[]): Promise<ModulesContainer> {
  @Module({ imports: [AuthenticationModule.register(serverOptions)], providers })
  class AppModule {}
  const ref = await Test.createTestingModule({ imports: [AppModule] }).compile();
  return ref.get(ModulesContainer);
}

const spyLogger = () => {
  const logger = new Logger('test');
  const warn = vi.spyOn(logger, 'warn').mockImplementation(() => undefined);
  return { logger, warn };
};

describe('warnUnguardedGateways', () => {
  it('on Nest 11 names gateways with a handler neither @Public nor behind an auth guard, once per app', async () => {
    const modules = await containerWith([
      OpenGateway,
      ClassGuardedGateway,
      MethodGuardedGateway,
      SubclassGuardedGateway,
      OtherGuardGateway,
      PublicGateway,
      PartlyGuardedGateway,
      InheritedGateway,
      OverridingGateway,
      NotAGateway,
    ]);
    const { logger, warn } = spyLogger();
    warnUnguardedGateways(modules, 11, logger);
    warnUnguardedGateways(modules, 11, logger);
    expect(warn).toHaveBeenCalledTimes(1);
    const message = String(warn.mock.calls[0]?.[0]);
    expect(message).toMatch(/^NestJS 11 does not run global guards on WebSocket gateways/);
    expect(message).toContain(
      'not authenticated: OpenGateway, OtherGuardGateway, PartlyGuardedGateway, InheritedGateway.',
    );
  });

  it('an unreadable version still warns, saying so', async () => {
    const { logger, warn } = spyLogger();
    warnUnguardedGateways(await containerWith([OpenGateway]), undefined, logger);
    expect(String(warn.mock.calls[0]?.[0])).toMatch(
      /^Could not read the @nestjs\/core version; .* not authenticated: OpenGateway\./,
    );
  });

  it('stays quiet on Nest 12 and when every gateway is guarded or public', async () => {
    const { logger, warn } = spyLogger();
    warnUnguardedGateways(await containerWith([OpenGateway]), 12, logger);
    warnUnguardedGateways(
      await containerWith([ClassGuardedGateway, MethodGuardedGateway, PublicGateway]),
      11,
      logger,
    );
    expect(warn).not.toHaveBeenCalled();
  });

  it('nestCoreMajor reads the running @nestjs/core', async () => {
    const { version } = createRequire(import.meta.url)('@nestjs/core/package.json') as {
      version: string;
    };
    expect(await nestCoreMajor()).toBe(Number.parseInt(version, 10));
  });
});
