// Intentionally duplicated in auth-server and resource-api: they are separate deployables and
// share no code beyond the library (keep the two copies in step).
import { type ArgumentsHost, BadRequestException, Catch, HttpException } from '@nestjs/common';
import { type AbstractHttpAdapter, BaseExceptionFilter } from '@nestjs/core';

export const INVALID_REQUEST = { message: 'invalid request' } as const;

/** Validation failures say nothing about which constraint failed. */
export const invalidRequest = (): BadRequestException => new BadRequestException(INVALID_REQUEST);

// body-parser's error types (http-errors `type`): parse / size / verify failures, but also an
// unsupported encoding or charset, an aborted or mis-sized request. Their messages echo request
// headers ("unsupported content encoding \"br-x\""), so every one gets the constant body.
const PARSER_ERROR_TYPES = new Set([
  'charset.unsupported',
  'encoding.unsupported',
  'request.aborted',
  'request.size.invalid',
  'stream.encoding.set',
  'stream.not.readable',
]);

type ParserError = { statusCode: number };
const isParserError = (e: unknown): e is ParserError =>
  typeof e === 'object' &&
  e !== null &&
  'type' in e &&
  typeof e.type === 'string' &&
  (e.type.startsWith('entity.') || PARSER_ERROR_TYPES.has(e.type)) &&
  'statusCode' in e &&
  typeof e.statusCode === 'number';

// Keys that could reach an object's prototype if a body is ever spread or merged into one. They
// are refused at the parser (a constant 400), before validation or any handler sees them.
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

/** The only body parser: JSON, 10 kb, no prototype-shaped keys at any depth. */
export const JSON_BODY_OPTIONS = {
  limit: '10kb',
  reviver: (key: string, value: unknown): unknown => {
    if (FORBIDDEN_KEYS.has(key)) throw new SyntaxError('forbidden key');
    return value;
  },
};

/**
 * body-parser errors (invalid JSON, body too large, bad encoding...) carry messages that echo
 * parser detail or request headers: answer with the status and a constant body instead. Everything else goes to
 * Nest's default handling (unknown errors stay a 500).
 */
@Catch()
export class BodyParserErrorFilter extends BaseExceptionFilter {
  constructor(private readonly adapter: AbstractHttpAdapter) {
    super(adapter);
  }

  override catch(exception: unknown, host: ArgumentsHost): void {
    // The Express adapter wraps body-parser's error as an HttpException with it as `cause`.
    const cause = exception instanceof HttpException ? exception.cause : undefined;
    if (!isParserError(cause)) return super.catch(exception, host);
    this.adapter.reply(host.switchToHttp().getResponse(), INVALID_REQUEST, cause.statusCode);
  }
}
