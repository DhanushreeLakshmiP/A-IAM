import { Module } from '@nestjs/common';
import { FairRiskController } from './fair-risk.controller';
import { FairRiskService } from './fair-risk.service';

/**
 * FairRiskModule — Sprint 23: FAIR Risk Quantification
 *
 * Phase 4 (Weeks 45–46): Advanced Analytics & Agent Marketplace Governance.
 *
 * Implements AIMS Layer 9 (Compliance) risk quantification using the FAIR
 * (Factor Analysis of Information Risk) model per Sprint 23 Tasks 23.1 & 23.2.
 *
 * Sprint 23 Tasks:
 * - Task 23.1: FAIR risk model (LEF, LM, Monte Carlo) per agent (FairRiskService)
 * - Task 23.2: Risk dashboard — top-10 riskiest agents + remediation (FairRiskService)
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 * - ConfigModule: @Global() — available without explicit import
 */
@Module({
  controllers: [FairRiskController],
  providers: [FairRiskService],
  exports: [FairRiskService],
})
export class FairRiskModule {}
