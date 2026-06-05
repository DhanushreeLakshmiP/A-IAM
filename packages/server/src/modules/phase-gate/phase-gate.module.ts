import { Module } from '@nestjs/common';
import { Phase3GateController } from './phase3-gate.controller';

/**
 * Phase Gate Module — Sprint 18 Task 18.6
 *
 * Phase 3 gate review endpoint for demonstrating completion of all
 * Phase 3 acceptance criteria (AIMS Layers 7–9).
 *
 * GET /v1/phase3-gate/status   — Full Phase 3 status + module inventory
 * GET /v1/phase3-gate/checklist — Definition of Done checklist
 */
@Module({
  controllers: [Phase3GateController],
})
export class PhaseGateModule {}
