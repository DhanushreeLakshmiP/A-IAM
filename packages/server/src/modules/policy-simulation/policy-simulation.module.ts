import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { PolicyVersioningModule } from '../policy-versioning/policy-versioning.module';
import { PolicySimulationService } from './policy-simulation.service';
import { PolicySimulationController } from './policy-simulation.controller';

/**
 * Policy Simulation Module — Sprint 18 Task 18.3
 *
 * "What-if" analysis for policy changes:
 * - Accepts proposed policy content and a target policy ID
 * - Replays the last N days of historical audit decisions against both the
 *   current (baseline) and proposed policies
 * - Returns a diff report showing which decisions would change (and in
 *   which direction) with per-agent and per-resource impact summaries
 *
 * Acceptance criteria (18.3):
 *  - Simulation runs against 30-day history
 *  - Shows which decisions would change (ALLOW→DENY or DENY→ALLOW)
 *  - Diff report generated with top affected agents/resources
 *
 * Per FR-10 (AIMS Layer 8): Policy simulation before deployment.
 */
@Module({
  imports: [AuditModule, PolicyVersioningModule],
  providers: [PolicySimulationService],
  controllers: [PolicySimulationController],
  exports: [PolicySimulationService],
})
export class PolicySimulationModule {}
