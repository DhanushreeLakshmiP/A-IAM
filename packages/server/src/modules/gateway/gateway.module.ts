import { Module } from '@nestjs/common';
import { GatewayController } from './gateway.controller';
import { WellKnownController } from './well-known.controller';
import { GatewayService } from './gateway.service';
import { GatewayPipelineService } from './gateway-pipeline.service';
import { McpSecurityService } from './mcp-security.service';
import { OAuthDiscoveryService } from './oauth-discovery.service';
import { DynamicClientRegistrationService } from './dynamic-client-registration.service';
import { GatewayRateLimitService } from './gateway-rate-limit.service';
import { GatewayMetricsService } from './gateway-metrics.service';
import { MtlsAuthModule } from '../mtls-auth/mtls-auth.module';
import { WptModule } from '../wpt/wpt.module';
import { TransactionTokenModule } from '../transaction-token/transaction-token.module';
import { CibaModule } from '../ciba/ciba.module';
import { DelegationManagerModule } from '../delegation-manager/delegation-manager.module';
import { CrossDomainChainingModule } from '../cross-domain-chaining/cross-domain-chaining.module';
// Sprint 25: STS per-hop JWT integration in gateway pipeline
import { StsModule } from '../sts/sts.module';
// Sprint 30: DAC integration — gateway enforcement point (Tasks 30.1, 30.4)
import { DacModule } from '../dac/dac.module';
// Sprint 32: UPEP unified policy enforcement — replaces direct OPA/Cedar calls (Task 32.2)
import { UpepModule } from '../upep/upep.module';
// Sprint 33: Agent Mesh instrumentation — emit MeshEdgeEvent per gateway hop (Task 33.1)
import { AgentMeshModule } from '../agent-mesh/agent-mesh.module';
// Sprint 35: AI-Native Security Controls — model governance, injection detection, token budgets
import { AiSecurityModule } from '../ai-security/ai-security.module';

/**
 * GatewayModule — Sprint 11 / Sprint 25 (STS) / Sprint 30 (DAC) / Sprint 32 (UPEP)
 *
 * AIMS Layer 5–6 (Authentication & Authorization) enforcement point.
 *
 * Sprint 11 Tasks:
 * - Task 11.1: Full gateway pipeline (auth → policy → token exchange → audit)
 * - Task 11.2: MCP server security integration
 * - Task 11.3: OAuth 2.0 Discovery (RFC 8414, RFC 9728)
 * - Task 11.4: Dynamic Client Registration (RFC 7591)
 * - Task 11.5: Gateway rate limiting per agent identity/risk tier
 * - Task 11.6: Gateway observability (Prometheus + Grafana)
 *
 * Sprint 25 (Task 25.6):
 * - StsModule imported; StsService @Optional() injected into GatewayPipelineService.
 *   When a workload SVID is present in the request, the pipeline mints a per-hop JWT
 *   via STS and attaches X-STS-Token + X-Actor-Chain to enriched downstream headers.
 *
 * Sprint 30 (Tasks 30.1, 30.4):
 * - DacModule imported; DacService @Optional() injected into GatewayPipelineService
 *   and McpSecurityService.
 * - DAC evaluate() called after UPEP evaluation for every gateway request.
 * - DENY → 403; ESCALATE → CIBA (single escalation path, replacing direct CIBA check).
 *
 * Sprint 32 (Tasks 32.2, 32.4):
 * - UpepModule imported; UpepService + GatewayPolicyAdapter injected into
 *   GatewayPipelineService (Task 32.2).
 * - UpepService + McpPolicyAdapter injected into McpSecurityService (Task 32.4).
 * - PolicyEngineModule removed from gateway imports — OPA is now an UPEP backend.
 *   GatewayPipelineService has ZERO direct OPA/Cedar calls (CI linting rule).
 *
 * AuditModule and PrismaModule are @Global() and available without explicit import.
 */
@Module({
  imports: [
    MtlsAuthModule,
    WptModule,
    TransactionTokenModule,
    CibaModule,
    DelegationManagerModule,
    CrossDomainChainingModule,
    StsModule,
    DacModule,         // Sprint 30: DAC enforcement at gateway (Tasks 30.1, 30.3, 30.4)
    UpepModule,        // Sprint 32: UPEP unified policy enforcement (Tasks 32.2, 32.4)
    AgentMeshModule,   // Sprint 33: Agent Mesh instrumentation at gateway hops (Task 33.1)
    AiSecurityModule,  // Sprint 35: AI-Native Security Controls at gateway (Task 35.6)
  ],
  controllers: [GatewayController, WellKnownController],
  providers: [
    GatewayService,
    GatewayPipelineService,
    McpSecurityService,
    OAuthDiscoveryService,
    DynamicClientRegistrationService,
    GatewayRateLimitService,
    GatewayMetricsService,
  ],
  exports: [
    GatewayService,
    GatewayPipelineService,
    McpSecurityService,
    OAuthDiscoveryService,
    DynamicClientRegistrationService,
    GatewayRateLimitService,
    GatewayMetricsService,
  ],
})
export class GatewayModule {}
