import { Module } from '@nestjs/common';
import { Phase5GateController } from './phase5-gate.controller';
import { Phase5GateService } from './phase5-gate.service';
import { StsModule } from '../sts/sts.module';
import { ActorChainModule } from '../actor-chain/actor-chain.module';
import { AgentMeshModule } from '../agent-mesh/agent-mesh.module';

/**
 * Phase 5 Gate Module — Sprint 34, Task 34.7
 *
 * Final gate review for Phase 5 (Uber-Pattern Enhancements, Weeks 49–68, Sprints S25–S34).
 *
 * Imports StsModule, ActorChainModule, and AgentMeshModule to provide runtime introspection
 * of the live Phase 5 modules for the gate review endpoints.
 *
 * API surface:
 *   GET /v1/phase5-gate/status    — Full Phase 5 completion status
 *   GET /v1/phase5-gate/checklist — Definition of Done checklist
 *   GET /v1/phase5-gate/themes    — Per-theme acceptance criteria
 *   GET /v1/phase5-gate/nfr       — NFR verification (P99, RPS, replicas)
 *   GET /v1/phase5-gate/platform  — Full 68-week platform status
 *
 * AIMS Layers: ALL (Phase 5 holistic gate)
 */
@Module({
  imports: [
    StsModule,
    ActorChainModule,
    AgentMeshModule,
  ],
  controllers: [Phase5GateController],
  providers:   [Phase5GateService],
  exports:     [Phase5GateService],
})
export class Phase5GateModule {}
