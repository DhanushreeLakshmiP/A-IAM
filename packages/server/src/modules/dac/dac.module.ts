import { Module } from '@nestjs/common';
import { DacService } from './dac.service';
import { DacSignalAggregatorService } from './dac-signal-aggregator.service';
import { DacController } from './dac.controller';
import { AuditModule } from '../audit/audit.module';

/**
 * DAC Module — Dynamic Access Control — Sprint 29/30 (Phase 5)
 *
 * Sprint 29: Foundation — signal aggregation, evaluate(), decision cache.
 * Sprint 30: Integration — gateway/A2A/MCP wired to DAC; override API; dashboard.
 *
 * Architecture (§2.5 of AgentIAM-Uber-Pattern-Enhancement-Plan.md):
 *
 *   ┌─────────────────────────────────────────────────────────────┐
 *   │              DYNAMIC ACCESS CONTROL (DAC)                   │
 *   │  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
 *   │  │  Anomaly     │  │    CAEP      │  │  JIT Grant State │  │
 *   │  │  Score       │  │   Signals    │  │  & Risk Tier     │  │
 *   │  └──────────────┘  └──────────────┘  └──────────────────┘  │
 *   │          ALLOW / DENY / ESCALATE decisions                  │
 *   └─────────────────────────────────────────────────────────────┘
 *
 * Sprint 30 tasks delivered:
 * - 30.1: GatewayPipelineService wired to DacService.evaluate()
 * - 30.2: A2AService wired to DacService.evaluate()
 * - 30.3: McpSecurityService wired to DacService.evaluate()
 * - 30.4: DAC ESCALATE → single CIBA escalation path (gateway no longer triggers CIBA directly)
 * - 30.5: DacController — /v1/dac/agents/:id/state + /history (dashboard backend)
 * - 30.6: DacController — /v1/dac/overrides (admin override CRUD)
 *
 * AIMS Layers: L6 (Authorization), L7 (Observability)
 */
@Module({
  imports: [AuditModule],
  controllers: [DacController],
  providers: [DacSignalAggregatorService, DacService],
  exports: [DacService, DacSignalAggregatorService],
})
export class DacModule {}
