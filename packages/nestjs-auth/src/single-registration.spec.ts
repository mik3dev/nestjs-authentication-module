import { describe, expect, it, vi } from 'vitest';
import { Logger, Module, UseGuards, type Type } from '@nestjs/common';
import { ModulesContainer } from '@nestjs/core';
import { Test } from '@nestjs/testing';
import { SubscribeMessage, WebSocketGateway } from '@nestjs/websockets';
import { nestCoreMajor, warnUnguardedGateways } from './single-registration';

/** Any guard counts; a trivial one keeps the module free of the auth providers. */
class AppGuard {
  canActivate(): boolean {
    return true;
  }
}

@WebSocketGateway()
class OpenGateway {
  @SubscribeMessage('a')
  a() {}
}

@WebSocketGateway()
@UseGuards(AppGuard)
class ClassGuardedGateway {
  @SubscribeMessage('b')
  b() {}
}

@WebSocketGateway()
class MethodGuardedGateway {
  @SubscribeMessage('c')
  @UseGuards(AppGuard)
  c() {}
}

@WebSocketGateway()
class PartlyGuardedGateway {
  @SubscribeMessage('d')
  @UseGuards(AppGuard)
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

class NotAGateway {
  @SubscribeMessage('g')
  g() {}
}

async function containerWith(providers: Type[]): Promise<ModulesContainer> {
  @Module({ providers })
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
  it('on Nest 11 names only gateways with an unguarded message handler, once per app', async () => {
    const modules = await containerWith([
      OpenGateway,
      ClassGuardedGateway,
      MethodGuardedGateway,
      PartlyGuardedGateway,
      InheritedGateway,
      NotAGateway,
    ]);
    const { logger, warn } = spyLogger();
    warnUnguardedGateways(modules, 11, logger);
    warnUnguardedGateways(modules, 11, logger);
    expect(warn).toHaveBeenCalledTimes(1);
    const message = String(warn.mock.calls[0]?.[0]);
    expect(message).toContain('NestJS 11 does not run global guards on WebSocket gateways');
    expect(message).toContain('OpenGateway, PartlyGuardedGateway, InheritedGateway');
    expect(message).not.toContain('ClassGuardedGateway');
    expect(message).not.toContain('MethodGuardedGateway');
    expect(message).not.toContain('NotAGateway');
  });

  it('stays quiet on Nest 12, with an unknown version, or when every gateway is guarded', async () => {
    const open = await containerWith([OpenGateway]);
    const guarded = await containerWith([ClassGuardedGateway, MethodGuardedGateway]);
    const { logger, warn } = spyLogger();
    warnUnguardedGateways(open, 12, logger);
    warnUnguardedGateways(open, undefined, logger);
    warnUnguardedGateways(guarded, 11, logger);
    expect(warn).not.toHaveBeenCalled();
  });

  it('nestCoreMajor reads the running @nestjs/core', async () => {
    expect(await nestCoreMajor()).toBe(12);
  });
});
