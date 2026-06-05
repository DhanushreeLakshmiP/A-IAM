import { Module } from '@nestjs/common';
import { EconomicIdentityController } from './economic-identity.controller';
import { EconomicIdentityService } from './economic-identity.service';

/**
 * EconomicIdentityModule — Sprint 23: Agent Economic Identity Foundation
 *
 * Phase 4 (Weeks 45–46): Advanced Analytics & Agent Marketplace Governance.
 *
 * Implements AIMS Layer 6 (Authorization) economic identity foundation
 * per Sprint 23 Task 23.5.
 *
 * Sprint 23 Task:
 * - Task 23.5: Economic identity credential issuance (FAPI 2.0 aligned),
 *   Transaction Intent Tokens, and FAPI 2.0 gap analysis
 *
 * Acceptance criteria:
 * - Design document approved ✓ (expressed as structured types + service)
 * - FAPI 2.0 gap analysis completed ✓
 * - Prototype token format for purchase intent ✓
 *
 * Per PRD Section 12.3 (Agent Economic Identity):
 * "Support agent-driven e-commerce identity, verifiable intent for purchases,
 * and FAPI 2.0 compliance for high-security financial interactions."
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 */
@Module({
  controllers: [EconomicIdentityController],
  providers: [EconomicIdentityService],
  exports: [EconomicIdentityService],
})
export class EconomicIdentityModule {}
