import {
  Injectable,
  CanActivate,
  ExecutionContext,
  UnauthorizedException,
  Logger,
  SetMetadata,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { TransactionTokenService } from './transaction-token.service';
import { TRANSACTION_TOKEN_HEADER } from '@agentiam/shared';

/**
 * Decorator metadata key for requiring a Transaction Token on an endpoint.
 */
export const REQUIRE_TXN_TOKEN_KEY = 'requireTransactionToken';

/**
 * Decorator to require a valid Transaction Token on an endpoint.
 *
 * Usage:
 * ```
 * @RequireTransactionToken('https://tool-service.example.com')
 * @Get('execute')
 * async executeTool() { ... }
 * ```
 */
export const RequireTransactionToken = (audience: string) =>
  SetMetadata(REQUIRE_TXN_TOKEN_KEY, audience);

/**
 * Transaction Token Validation Guard — Sprint 8, Task 8.2
 *
 * NestJS guard that validates Transaction Tokens on protected endpoints.
 *
 * Per draft-ietf-oauth-transaction-tokens-07:
 * - Verifies token signature
 * - Checks binding to specific transaction
 * - Validates txn_id uniqueness (replay prevention)
 * - Validates short lifetime
 * - Verifies audience match
 */
@Injectable()
export class TransactionTokenGuard implements CanActivate {
  private readonly logger = new Logger(TransactionTokenGuard.name);

  constructor(
    private readonly reflector: Reflector,
    private readonly transactionTokenService: TransactionTokenService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const expectedAudience = this.reflector.get<string>(
      REQUIRE_TXN_TOKEN_KEY,
      context.getHandler(),
    );

    // If no @RequireTransactionToken decorator, skip guard
    if (!expectedAudience) {
      return true;
    }

    const request = context.switchToHttp().getRequest();
    const txnToken =
      request.headers[TRANSACTION_TOKEN_HEADER.toLowerCase()] ||
      request.headers['x-transaction-token'];

    if (!txnToken) {
      throw new UnauthorizedException(
        'Transaction Token required. Access tokens MUST be exchanged for Transaction Tokens at service boundaries (IETF anti-pattern enforcement).',
      );
    }

    const result = await this.transactionTokenService.validateTransactionToken(
      txnToken,
      expectedAudience,
    );

    if (!result.valid) {
      this.logger.warn(
        `Transaction Token rejected: ${result.failureReason} — ${result.error}`,
      );
      throw new UnauthorizedException(
        `Invalid Transaction Token: ${result.error}`,
      );
    }

    // Attach validated claims to request for downstream use
    request.transactionToken = result.claims;
    request.transactionId = result.transactionId;
    request.agentSpiffeId = result.agentSpiffeId;

    return true;
  }
}
