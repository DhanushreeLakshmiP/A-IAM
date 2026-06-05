import { Module } from '@nestjs/common';
import { CrossDomainChainingService } from './cross-domain-chaining.service';
import { CrossDomainChainingController } from './cross-domain-chaining.controller';

/**
 * Cross-Domain Authorization Chaining Module — Sprint 10
 *
 * Provides cross-domain OAuth identity and authorization chaining:
 * - Task 10.4: OAuth Identity and Authorization Chaining (draft-ietf-oauth-identity-chaining-08)
 * - Task 10.5: Identity Assertion JWT Authorization Grant
 * - Task 10.6: Cross-domain audit trail with shared correlation IDs
 *
 * AIMS Layer 6 (Authorization) — FR-8
 */
@Module({
  controllers: [CrossDomainChainingController],
  providers: [CrossDomainChainingService],
  exports: [CrossDomainChainingService],
})
export class CrossDomainChainingModule {}
