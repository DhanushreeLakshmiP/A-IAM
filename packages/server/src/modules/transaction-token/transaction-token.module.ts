import { Module } from '@nestjs/common';
import { TransactionTokenController } from './transaction-token.controller';
import { TransactionTokenService } from './transaction-token.service';
import { TransactionTokenGuard } from './transaction-token.guard';

/**
 * TransactionTokenModule — Sprint 8: Transaction Tokens & Anti-Pattern Enforcement
 *
 * Implements IETF draft-ietf-oauth-transaction-tokens-07 for AIMS Layer 6 (Authorization).
 *
 * Tasks covered:
 * - 8.1: Transaction Token Issuer service
 * - 8.2: Transaction Token validation middleware (guard)
 * - 8.3: Gateway-mediated token exchange at tool/service boundaries
 * - 8.4: Anti-pattern enforcement (access token forwarding detection & blocking)
 *
 * PrismaModule, AuditModule, and RedisModule are @Global() and available without import.
 */
@Module({
  controllers: [TransactionTokenController],
  providers: [TransactionTokenService, TransactionTokenGuard],
  exports: [TransactionTokenService, TransactionTokenGuard],
})
export class TransactionTokenModule {}
