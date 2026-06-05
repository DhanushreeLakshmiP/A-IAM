import { Module } from '@nestjs/common';
import { A2AController } from './a2a.controller';
import { A2AService } from './a2a.service';
import { A2AAgentCardService } from './a2a-agent-card.service';
import { A2ATaskTokenService } from './a2a-task-token.service';
import { A2ADelegationTrackerService } from './a2a-delegation-tracker.service';
import { A2AGatewayService } from './a2a-gateway.service';
// Sprint 30: DAC integration — A2A task submission enforcement (Task 30.2)
import { DacModule } from '../dac/dac.module';
// Sprint 32: UPEP integration — unified policy enforcement for A2A (Task 32.3)
import { UpepModule } from '../upep/upep.module';
// Sprint 33: Agent Mesh — inject AgentMeshService @Optional() into A2AService (Task 33.1)
import { AgentMeshModule } from '../agent-mesh/agent-mesh.module';

/**
 * A2AModule — Sprint 19: A2A Protocol Support / Sprint 32: UPEP Integration
 *
 * Phase 4 (Weeks 37–38): Enterprise & Multi-Agent Scale.
 *
 * Implements agent-to-agent communication security per the Google A2A v0.3
 * specification (Linux Foundation) and IETF draft-klrc-aiagent-auth-00 AIMS
 * Layers 5–7 requirements for cross-agent interactions.
 *
 * Sprint 19 Tasks:
 * - Task 19.1: A2A Agent Card validation (A2AAgentCardService)
 * - Task 19.2: A2A signed security cards (v0.3) (A2AAgentCardService)
 * - Task 19.3: Task-scoped tokens for A2A interactions (A2ATaskTokenService)
 * - Task 19.4: Cross-agent delegation tracking (A2ADelegationTrackerService)
 * - Task 19.5: A2A gateway plugin (A2AGatewayService)
 * - Task 19.6: A2A integration test (A2AService.runIntegrationTest)
 *
 * Sprint 32 (Task 32.3):
 * - UpepModule imported; UpepService + A2APolicyAdapter injected @Optional() into A2AService.
 * - UPEP enforcement runs before DAC at task submission time.
 * - A2A task authorization flows through canonical PolicyEvaluationRequest for
 *   cross-protocol consistency with gateway and MCP paths.
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 * - ConfigModule: @Global() — available without explicit import
 *
 * Redis is intentionally NOT injected here: A2ATaskTokenService uses an
 * in-memory JTI map for replay prevention (Redis optional enhancement for production).
 */
@Module({
  imports: [
    DacModule,        // Sprint 30: DAC evaluation at A2A task submission (Task 30.2)
    UpepModule,       // Sprint 32: UPEP evaluation at A2A task submission (Task 32.3)
    AgentMeshModule,  // Sprint 33: Agent Mesh instrumentation at A2A calls (Task 33.1)
  ],
  controllers: [A2AController],
  providers: [
    A2AService,
    A2AAgentCardService,
    A2ATaskTokenService,
    A2ADelegationTrackerService,
    A2AGatewayService,
  ],
  exports: [
    A2AService,
    A2AAgentCardService,
    A2ATaskTokenService,
    A2ADelegationTrackerService,
    A2AGatewayService,
  ],
})
export class A2AModule {}
