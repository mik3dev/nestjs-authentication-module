import type { ExecutionContext } from '@nestjs/common';

/** Where a guard reads the credentials from and stores the verified user. */
export interface AuthTarget {
  kind: 'http' | 'graphql' | 'ws';
  /** HTTP request, GraphQL `req`, or the socket.io handshake. */
  request: unknown;
  setUser(user: unknown): void;
  /** A WebSocket handshake is a GET, so it gets the CSRF origin check whatever its method. */
  csrfAlwaysCheck: boolean;
  /** Sets `WWW-Authenticate` on the response of a 401. Only plain HTTP has one of its own. */
  challenge?(value: string): void;
}

type Bag = Record<string, unknown>;

function isObject(value: unknown): value is Bag {
  return typeof value === 'object' && value !== null;
}

function ownValue(source: unknown, key: string): unknown {
  return isObject(source) && Object.hasOwn(source, key) ? source[key] : undefined;
}

/** Socket users stored by this library; only these are ever cleared (never an app-set user). */
const storedUsers = new WeakSet<object>();

/**
 * socket.io: the user verified for each message, keyed by the message payload (the same
 * `args[1]` object reaches the guards and the param decorators). `@CurrentUser()` reads only
 * this, so concurrent or `@Public()` messages never see another message's user.
 */
const messageUsers = new WeakMap<object, unknown>();

/** True for a GraphQL subscription (resolver `info.operation.operation`, own properties only). */
function isSubscription(context: ExecutionContext): boolean {
  const operation = ownValue(context.getArgByIndex(3), 'operation');
  return ownValue(operation, 'operation') === 'subscription';
}

/**
 * After a failed message, drops a user this library set on the socket for an earlier one (an
 * app-set user is kept). Never called before verifying, so concurrent messages keep their user.
 */
export function forgetSocketUser(context: ExecutionContext): void {
  if (context.getType<string>() !== 'ws') return;
  const data = ownValue(context.switchToWs().getClient<unknown>(), 'data');
  if (isObject(data) && isObject(data.user) && storedUsers.has(data.user)) delete data.user;
}

function graphqlRequest(context: ExecutionContext): Bag | undefined {
  const gqlContext: unknown = context.getArgByIndex(2);
  const req = ownValue(gqlContext, 'req');
  return isObject(req) ? req : undefined;
}

/** Express's response and Fastify's reply both have these two methods. */
interface HeaderResponse {
  header(name: string, value: string): unknown;
  getHeader(name: string): unknown;
}

/** Keeps a challenge that the app has set itself, for example in `validateUser` (step-up). */
function setChallenge(response: unknown, value: string): void {
  const { header, getHeader } = (response ?? {}) as Partial<HeaderResponse>;
  if (typeof header !== 'function' || typeof getHeader !== 'function') return;
  if (getHeader.call(response, 'WWW-Authenticate') !== undefined) return;
  header.call(response, 'WWW-Authenticate', value);
}

/** Resolves the request and user slot for http, graphql and ws; other types are unsupported. */
export function resolveTarget(context: ExecutionContext): AuthTarget | undefined {
  switch (context.getType<string>()) {
    case 'http': {
      const http = context.switchToHttp();
      const request = http.getRequest<Bag>();
      return {
        kind: 'http',
        request,
        csrfAlwaysCheck: false,
        challenge: value => setChallenge(http.getResponse(), value),
        setUser: (user) => {
          request.user = user;
        },
      };
    }
    case 'graphql': {
      // Subscriptions bypass per-request auth (the connection is long-lived): always denied.
      if (isSubscription(context)) return undefined;
      const request = graphqlRequest(context);
      if (!request) return undefined;
      return {
        kind: 'graphql',
        request,
        // graphql-ws: `req` is the handshake, and it carries mutations too.
        csrfAlwaysCheck: ownValue(request.headers, 'upgrade') !== undefined,
        setUser: (user) => {
          request.user = user;
        },
      };
    }
    case 'ws': {
      const client: unknown = context.switchToWs().getClient();
      if (!isObject(client)) return undefined;
      return {
        kind: 'ws',
        request: ownValue(client, 'handshake'),
        csrfAlwaysCheck: true,
        setUser: (user) => {
          // Connection level: the last verified user of the socket, not proof for a message.
          if (!isObject(client.data)) client.data = {};
          (client.data as Bag).user = user;
          if (isObject(user)) storedUsers.add(user);
          const payload: unknown = context.switchToWs().getData();
          if (isObject(payload)) messageUsers.set(payload, user);
        },
      };
    }
    default:
      return undefined;
  }
}

/**
 * Reads the verified user: http / graphql `request.user` (own property), ws the user verified for
 * this message's payload. rpc is unsupported.
 */
export function readUser(context: ExecutionContext): unknown {
  switch (context.getType<string>()) {
    case 'http':
      return ownValue(context.switchToHttp().getRequest<unknown>(), 'user');
    case 'graphql':
      return ownValue(graphqlRequest(context), 'user');
    case 'ws': {
      const payload: unknown = context.switchToWs().getData();
      return isObject(payload) ? messageUsers.get(payload) : undefined;
    }
    default:
      return undefined;
  }
}
