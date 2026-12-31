import { describe, expect, it, vi } from 'vitest';
import { ForbiddenException, UnauthorizedException, type ExecutionContext } from '@nestjs/common';
import { JwtAuthGuard } from '.';
import { readUser } from './context';
import { AuthenticationModule } from '../authentication.module';
import { Public, Roles } from '../decorators';
import { fromCookie } from '../verification/extractors';
import {
  NoMeta,
  globalGuard,
  guardFrom,
  noop,
  type Request,
  type StubTarget,
} from '../__fixtures__/guards';
import { serverOptions } from '../__fixtures__/keys';
import { bearer, claims, signRaw } from '../__fixtures__/tokens';

/** A resolver call: the same `info.variableValues` object means the same GraphQL operation. */
const gqlContext = (req: Request, info: Record<string, unknown>, target: StubTarget = {}) =>
  ({
    getType: () => 'graphql',
    getHandler: () => target.handler ?? noop,
    getClass: () => target.cls ?? NoMeta,
    getArgByIndex: (i: number) => [undefined, {}, { req }, info][i],
  }) as unknown as ExecutionContext;

class Routes {
  @Roles('admin')
  admin(): void {}
}
const adminRoute = { handler: Routes.prototype.admin, cls: Routes };

@Public()
class PublicRoutes {
  open(): void {}
}
const publicRoute = { handler: PublicRoutes.prototype.open, cls: PublicRoutes };

const issuerGuard = (extra: Record<string, unknown> = {}) =>
  guardFrom(AuthenticationModule.register({ ...serverOptions, ...extra }), JwtAuthGuard);
const tokenFor = (extra: Record<string, unknown> = {}) => signRaw(claims(extra));

describe('graphql context', () => {
  const publicOp = (req: Request, info: object) => gqlContext(req, { ...info }, publicRoute);
  const operation = { operation: 'query' };
  /** A new execution: graphql-js makes the variables object, a cached document shares `operation`. */
  const execution = () => ({ operation, variableValues: {} });
  const handshake = (token: string): Request => ({
    headers: { ...bearer(token).headers, upgrade: 'websocket' },
  });

  /**
   * What Nest passes as `req` without a `context` option, or with `({ req }) => ({ req })`: the context
   * of the connection, which is no HTTP request.
   */
  const connection = (token: string): Request => ({ ...bearer(token), connectionParams: {}, extra: {} });

  it.each([
    ['the upgrade request', handshake],
    ['the connection context', connection],
  ])('graphql-ws, req is %s: the user belongs to one operation', async (_, reqOf) => {
    const guard = await globalGuard();
    const req = reqOf(await tokenFor());
    const verified = execution();
    await guard.canActivate(gqlContext(req, verified));
    expect(readUser(gqlContext(req, verified))).toMatchObject({ sub: 'u1' });
    // A child resolver gets another `info` with the same variables object.
    expect(readUser(gqlContext(req, { ...verified }))).toMatchObject({ sub: 'u1' });
    const open = execution();
    await guard.canActivate(publicOp(req, open));
    expect(readUser(publicOp(req, open))).toBeUndefined();
    // Connection level: the last verified user, not proof for an operation.
    expect(req.user).toMatchObject({ sub: 'u1' });
  });

  it.each([
    ['the upgrade request', handshake],
    ['the connection context', connection],
  ])('graphql-ws, req is %s: a refused operation drops only a user this library set', async (_, reqOf) => {
    let active = true;
    const validateUser = () => active;
    const guard = await globalGuard({ validateUser: validateUser as never });
    const req = reqOf(await tokenFor());
    await guard.canActivate(gqlContext(req, execution()));
    active = false;
    const refused = execution();
    await expect(guard.canActivate(gqlContext(req, refused))).rejects.toBeInstanceOf(
      UnauthorizedException,
    );
    expect(req).not.toHaveProperty('user');
    expect(readUser(gqlContext(req, refused))).toBeUndefined();
    const appUser = { sub: 'app' };
    const own: Request = { ...reqOf('bad'), user: appUser };
    await expect(guard.canActivate(gqlContext(own, execution()))).rejects.toThrow('Unauthorized');
    expect(own.user).toBe(appUser);
  });

  it('graphql-ws: concurrent operations do not affect each other', async () => {
    const gates = new Map<object, (ok: boolean) => void>();
    const validateUser = (_: unknown, c: ExecutionContext) =>
      new Promise<unknown>(resolve => {
        const info = c.getArgByIndex<{ variableValues: { id: string } }>(3);
        gates.set(info.variableValues, ok => resolve(ok && { id: info.variableValues.id }));
      });
    const guard = await globalGuard({ validateUser: validateUser as never });
    const req = handshake(await tokenFor());
    const [a, b, c] = ['a', 'b', 'c'].map(id => ({ operation, variableValues: { id } }));
    const runs = [a!, b!, c!].map(info => guard.canActivate(gqlContext(req, info)));
    const settled = Promise.allSettled(runs);
    await vi.waitFor(() => expect(gates.size).toBe(3));
    gates.get(b!.variableValues)!(true);
    gates.get(a!.variableValues)!(true);
    gates.get(c!.variableValues)!(false);
    expect((await settled).map(r => r.status)).toEqual(['fulfilled', 'fulfilled', 'rejected']);
    expect(readUser(gqlContext(req, a!))).toEqual({ id: 'a' });
    expect(readUser(gqlContext(req, b!))).toEqual({ id: 'b' });
    expect(readUser(gqlContext(req, c!))).toBeUndefined();
  });

  it('graphql-ws: without an own variables object there is no user', async () => {
    const guard = await globalGuard();
    const token = await tokenFor();
    const inherited = Object.create({ variableValues: {} }) as Record<string, unknown>;
    for (const info of [{ operation }, { operation, variableValues: 'x' }, inherited]) {
      const req = handshake(token);
      await guard.canActivate(gqlContext(req, info));
      expect(readUser(gqlContext(req, info))).toBeUndefined();
    }
  });

  it('over plain HTTP the fields of a request share request.user, also after a refused field', async () => {
    const guard = await globalGuard();
    const req: Request = { method: 'POST', ...bearer(await tokenFor({ roles: ['user'] })) };
    const info = execution();
    await guard.canActivate(gqlContext(req, info));
    await expect(guard.canActivate(gqlContext(req, info, adminRoute))).rejects.toThrow('Forbidden');
    expect(req.user).toMatchObject({ sub: 'u1' });
    expect(readUser(gqlContext(req, {}, publicRoute))).toMatchObject({ sub: 'u1' });
  });

  it('a plain HTTP request that offers another protocol keeps the user the app set', () => {
    const user = { sub: 'app' };
    const req: Request = { method: 'POST', headers: { upgrade: 'h2c' }, user };
    expect(readUser(publicOp(req, execution()))).toBe(user);
  });

  it('a cookie-borne mutation over GET needs an allowed Origin, a query does not', async () => {
    const extractors = [fromCookie('at', { allowedOrigins: ['https://app.test'] })];
    const guard = await issuerGuard({ extractors });
    const token = await tokenFor();
    const send = (kind: string, headers: object = {}) =>
      guard.canActivate(
        gqlContext(
          { method: 'GET', headers: { cookie: `at=${token}`, ...headers } },
          { operation: { operation: kind }, variableValues: {} },
        ),
      );
    await expect(send('query')).resolves.toBe(true);
    await expect(send('mutation')).rejects.toBeInstanceOf(ForbiddenException);
    await expect(send('mutation', { origin: 'https://app.test' })).resolves.toBe(true);
  });
});
