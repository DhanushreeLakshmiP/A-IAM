import { Module } from '@nestjs/common';
import { UpepService } from './upep.service';
import { UpepBackendRegistryService } from './upep-backend-registry.service';
import { UpepController } from './upep.controller';
import { GatewayPolicyAdapter } from './protocol-adapters/gateway-policy.adapter';
import { A2APolicyAdapter } from './protocol-adapters/a2a-policy.adapter';
import { McpPolicyAdapter } from './protocol-adapters/mcp-policy.adapter';
import { PolicyEngineModule } from '../policy-engine/policy-engine.module';
import { CedarPolicyModule } from '../cedar-policy/cedar-policy.module';
import { AuthZENModule } from '../authzen/authzen.module';
import { AuditModule } from '../audit/audit.module';

/**
 * UPEP Module — Unified Policy Enforcement Plane — Sprint 31 (Phase 5) / Sprint 32 (Integration)
 *
 * Implements the Uber-pattern UPEP:
 *
 *   ╔════════════════════════════════════════════════════════════════╗
 *   ║           UNIFIED POLICY ENFORCEMENT PLANE (UPEP)             ║
 *   ║  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐  ║
 *   ║  │  OPA Backend │ │ Cedar Backend│ │  AuthZEN Backend     │  ║
 *   ║  └──────────────┘ └──────────────┘ └──────────────────────┘  ║
 *   ║     Business rules · Purpose binding · Data classification    ║
 *   ╚════════════════════════════════════════════════════════════════╝
 *
 * Components:
 *   - UpepBackendRegistryService: Backend plugin registry with hot-reload (Task 31.6)
 *     - OpaBackend: Wraps PolicyEngineService (Task 31.3)
 *     - CedarBackend: Wraps CedarPolicyService (Task 31.4)
 *     - AuthZENBackend: Wraps AuthZENService (Task 31.5)
 *   - UpepService: Core enforcement — dispatch, first-DENY-wins, audit (Tasks 31.2, 31.7)
 *   - UpepController: Dashboard REST endpoints (Task 32.7) — GET /v1/upep/decisions/:id, etc.
 *   - Protocol adapters (Tasks 32.1–32.4):
 *     - GatewayPolicyAdapter: gateway → canonical request (integrated in Sprint 32)
 *     - A2APolicyAdapter: A2A → canonical request (integrated in Sprint 32)
 *     - McpPolicyAdapter: MCP → canonical request (integrated in Sprint 32)
 *
 * Sprint 31 Tasks delivered:
 * - 31.1: PolicyEvaluationRequest / PolicyEvaluationResponse types (@agentiam/shared)
 * - 31.2: UpepService.enforce() with priority ordering + first DENY wins
 * - 31.3: OPA backend adapter (wraps PolicyEngineService)
 * - 31.4: Cedar backend adapter (wraps CedarPolicyService)
 * - 31.5: AuthZEN backend adapter (wraps AuthZENService)
 * - 31.6: UpepBackendRegistryService with hot-reload on policy file change (< 30s)
 * - 31.7: Every UPEP decision logged (policy version, input hash, output, latency)
 * - 31.8: Performance test (upep.service.spec.ts) — P99 < 20ms target
 *
 * Sprint 32 Tasks delivered:
 * - 32.1: Protocol adapters fully integrated (gateway, A2A, MCP)
 * - 32.2: GatewayPipelineService migrated to UPEP — zero direct backend calls
 * - 32.3: A2AService migrated to UPEP for task authorization
 * - 32.4: McpSecurityService migrated to UPEP for tool scope validation
 * - 32.5: Business-level OPA/Rego policies (purpose-binding, PHI/PCI, session caps)
 * - 32.6: Cross-protocol consistency E2E test (tests/e2e/upep-cross-protocol.spec.ts)
 * - 32.7: UpepController — unified policy decision dashboard REST API
 *
 * AIMS Layer: L8 (Policy) + L7 (Observability — dashboard)
 * Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.6, Theme 5
 */
@Module({
  imports: [
    PolicyEngineModule,
    CedarPolicyModule,
    AuthZENModule,
    AuditModule,
  ],
  controllers: [
    UpepController,  // Sprint 32 Task 32.7: Dashboard REST API
  ],
  providers: [
    UpepBackendRegistryService,
    UpepService,
    // Protocol adapters — fully integrated in Sprint 32 (Tasks 32.1–32.4)
    GatewayPolicyAdapter,
    A2APolicyAdapter,
    McpPolicyAdapter,
  ],
  exports: [
    UpepService,
    UpepBackendRegistryService,
    GatewayPolicyAdapter,
    A2APolicyAdapter,
    McpPolicyAdapter,
  ],
})
export class UpepModule {}
