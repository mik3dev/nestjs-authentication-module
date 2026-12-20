import { type ArgumentsHost, BadRequestException, Catch, HttpException } from '@nestjs/common';
import { type AbstractHttpAdapter, BaseExceptionFilter } from '@nestjs/core';

export const INVALID_REQUEST = { message: 'invalid request' } as const;

/** Validation failures say nothing about which constraint failed. */
export const invalidRequest = (): BadRequestException => new BadRequestException(INVALID_REQUEST);

type ParserError = { statusCode: number };
const isParserError = (e: unknown): e is ParserError =>
  typeof e === 'object' &&
  e !== null &&
  'type' in e &&
  typeof e.type === 'string' &&
  e.type.startsWith('entity.') &&
  'statusCode' in e &&
  typeof e.statusCode === 'number';

/**
 * body-parser errors (invalid JSON, body too large) carry messages that echo
 * parser detail: answer with the status and a constant body instead. Everything else goes to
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
