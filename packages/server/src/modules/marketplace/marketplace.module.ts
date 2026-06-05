import { Module } from '@nestjs/common';
import { MarketplaceController } from './marketplace.controller';
import { MarketplaceService } from './marketplace.service';

/**
 * MarketplaceModule — Sprint 23: Agent Marketplace Governance
 *
 * Phase 4 (Weeks 45–46): Advanced Analytics & Agent Marketplace Governance.
 *
 * Implements AIMS Layer 8 (Policy) marketplace governance per Sprint 23
 * Tasks 23.3 & 23.4.
 *
 * Sprint 23 Tasks:
 * - Task 23.3: Approval workflow, security assessment, sandbox testing, monitoring
 * - Task 23.4: Marketplace catalog with security ratings and one-click provisioning
 *
 * Acceptance criteria:
 * - Third-party agents require approval workflow ✓
 * - Sandbox testing before production access ✓
 * - Ongoing monitoring with anomaly detection ✓
 * - Catalog shows approved agents with security ratings, attestation levels ✓
 * - One-click provisioning with pre-configured policies ✓
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 */
@Module({
  controllers: [MarketplaceController],
  providers: [MarketplaceService],
  exports: [MarketplaceService],
})
export class MarketplaceModule {}
