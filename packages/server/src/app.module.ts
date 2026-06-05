import { Module, NestModule, MiddlewareConsumer } from '@nestjs/common';
import { CsrfMiddleware } from './middleware/csrf.middleware';
import { TenantContextModule } from './common/tenant/tenant-context.module';
import { ConfigModule } from '@nestjs/config';
import { AgentRegistryModule } from './modules/agent-registry/agent-registry.module';
import { AuditModule } from './modules/audit/audit.module';
import { HealthModule } from './modules/health/health.module';
import { KeycloakModule } from './modules/keycloak/keycloak.module';
import { PrismaModule } from './prisma/prisma.module';
import { RedisModule } from './config/redis.module';
import { SpireModule } from './modules/spire/spire.module';
// Sprint 36 (Phase 6 — OpenFGA): Fine-Grained Authorization Engine
import { OpenFgaModule } from './modules/openfga/openfga.module';
import { CredentialManagerModule } from './modules/credential-manager/credential-manager.module';
import { AttestationModule } from './modules/attestation/attestation.module';
import { ProvisioningModule } from './modules/provisioning/provisioning.module';
import { HardwareKeyModule } from './modules/hardware-key/hardware-key.module';
import { SidecarInjectorModule } from './modules/sidecar-injector/sidecar-injector.module';
import { MtlsAuthModule } from './modules/mtls-auth/mtls-auth.module';
import { WptModule } from './modules/wpt/wpt.module';
import { GatewayModule } from './modules/gateway/gateway.module';
import { OAuthClientCredentialsModule } from './modules/oauth-client-credentials/oauth-client-credentials.module';
import { PolicyEngineModule } from './modules/policy-engine/policy-engine.module';
import { OAuthAuthorizationModule } from './modules/oauth-authorization/oauth-authorization.module';
import { TransactionTokenModule } from './modules/transaction-token/transaction-token.module';
import { DelegationManagerModule } from './modules/delegation-manager/delegation-manager.module';
import { JitAccessModule } from './modules/jit-access/jit-access.module';
import { CibaModule } from './modules/ciba/ciba.module';
import { CrossDomainChainingModule } from './modules/cross-domain-chaining/cross-domain-chaining.module';
import { ReBACModule } from './modules/rebac/rebac.module';
import { PurposeBoundAuthModule } from './modules/purpose-bound-auth/purpose-bound-auth.module';
import { MissionModule } from './modules/mission/mission.module';
import { TieredAutonomyModule } from './modules/tiered-autonomy/tiered-autonomy.module';
import { CedarPolicyModule } from './modules/cedar-policy/cedar-policy.module';
import { AuthZENModule } from './modules/authzen/authzen.module';
import { PolicyVersioningModule } from './modules/policy-versioning/policy-versioning.module';
import { SsfModule } from './modules/ssf/ssf.module';
import { BehavioralAnomalyModule } from './modules/behavioral-anomaly/behavioral-anomaly.module';
import { ShadowAgentDiscoveryModule } from './modules/shadow-agent-discovery/shadow-agent-discovery.module';
import { SiemModule } from './modules/siem/siem.module';
import { GuardianModule } from './modules/guardian/guardian.module';
import { ForensicModule } from './modules/forensic/forensic.module';
import { ComplianceModule } from './modules/compliance/compliance.module';
// Sprint 18: Access Reviews, Policy Engine & Phase 3 Gate
import { AccessReviewModule } from './modules/access-review/access-review.module';
import { PolicySimulationModule } from './modules/policy-simulation/policy-simulation.module';
import { PolicyGitModule } from './modules/policy-git/policy-git.module';
import { PhaseGateModule } from './modules/phase-gate/phase-gate.module';
// Sprint 19: A2A Protocol Support (Phase 4 — Enterprise & Multi-Agent Scale)
import { A2AModule } from './modules/a2a/a2a.module';
// Sprint 20: Cross-Organizational Federation (AIMS Layers 3,5,6,7,8)
import { FederationModule } from './modules/federation/federation.module';
// Sprint 21: Multi-Tenant SaaS & Data Isolation (Phase 4 — Enterprise Scale)
import { MultiTenantModule } from './modules/multi-tenant/multi-tenant.module';
// Sprint 22: Security Hardening & Certification Prep (Phase 4 — AIMS Layer 9)
import { SecurityHardeningModule } from './modules/security-hardening/security-hardening.module';
// Sprint 23: Advanced Analytics & Agent Marketplace Governance (Phase 4)
import { FairRiskModule } from './modules/fair-risk/fair-risk.module';
import { MarketplaceModule } from './modules/marketplace/marketplace.module';
import { EconomicIdentityModule } from './modules/economic-identity/economic-identity.module';
import { RateLimitingModule } from './modules/rate-limiting/rate-limiting.module';
// Sprint 24: Production Hardening, FedRAMP, Documentation & Phase 4 Gate
import { ProductionReadinessModule } from './modules/production-readiness/production-readiness.module';
import { FedRampModule } from './modules/fedramp/fedramp.module';
import { Phase4GateModule } from './modules/phase4-gate/phase4-gate.module';
// Sprint 25 (Phase 5 — Uber-pattern): Security Token Service (STS)
import { StsModule } from './modules/sts/sts.module';
// Sprint 26 (Phase 5 — Uber-pattern): Actor Chain JWT Claims
import { ActorChainModule } from './modules/actor-chain/actor-chain.module';
// Sprint 29 (Phase 5 — Uber-pattern): Dynamic Access Control (DAC)
import { DacModule } from './modules/dac/dac.module';
// Sprint 31 (Phase 5 — Uber-pattern): Unified Policy Enforcement Plane (UPEP)
import { UpepModule } from './modules/upep/upep.module';
// Sprint 33 (Phase 5 — Uber-pattern): Agent Mesh Management
import { AgentMeshModule } from './modules/agent-mesh/agent-mesh.module';
// Sprint 34 (Phase 5 Gate): Integration, Performance Hardening & Gate Review
import { Phase5GateModule } from './modules/phase5-gate/phase5-gate.module';
// Sprint 35 (Phase 6 Sprint 1): AI-Native Security Controls
import { AiSecurityModule } from './modules/ai-security/ai-security.module';
import appConfig from './config/app.config';

@Module({
  imports: [
    ConfigModule.forRoot({
      isGlobal: true,
      load: [appConfig],
    }),
    PrismaModule,
    RedisModule,
    // Global tenant context propagation — must load before feature modules
    TenantContextModule,
    // Global modules (available across all feature modules)
    KeycloakModule,
    AuditModule,
    // Sprint 36 (Phase 6): OpenFGA fine-grained authorization engine
    // @Global() — injected into ReBAC, AuthZEN, PurposeBoundAuth, Guardian, AgentRegistry
    OpenFgaModule,
    // Feature modules — Sprint 1–2
    AgentRegistryModule,
    // Feature modules — Sprint 3: Credential Management & SPIRE Integration
    SpireModule,
    CredentialManagerModule,
    // Feature modules — Sprint 4: Attestation, Provisioning, Hardware Key Storage
    AttestationModule,
    ProvisioningModule,
    HardwareKeyModule,
    SidecarInjectorModule,
    // Feature modules — Sprint 5: mTLS, WPT Authentication, Agent Identity Gateway
    MtlsAuthModule,
    WptModule,
    GatewayModule,
    // Feature modules — Sprint 6: OAuth Client Credentials, Policy Engine
    OAuthClientCredentialsModule,
    PolicyEngineModule,
    // Feature modules — Sprint 7: Three-Scenario OAuth 2.0 Authorization (AIMS Layer 6)
    OAuthAuthorizationModule,
    // Feature modules — Sprint 8: Transaction Tokens & Anti-Pattern Enforcement (AIMS Layer 6)
    TransactionTokenModule,
    // Feature modules — Sprint 9: Delegation Chains & On-Behalf-Of (AIMS Layer 6)
    DelegationManagerModule,
    JitAccessModule,
    // Feature modules — Sprint 10: CIBA Human-in-the-Loop & Cross-Domain Chaining (AIMS Layer 6)
    CibaModule,
    CrossDomainChainingModule,
    // Feature modules — Sprint 12: ReBAC, Policy Engine & Phase 2 Gate (AIMS Layer 6/8)
    ReBACModule,
    PurposeBoundAuthModule,
    MissionModule,
    TieredAutonomyModule,
    CedarPolicyModule,
    AuthZENModule,
    PolicyVersioningModule,
    // Feature modules — Sprint 13: OpenID SSF — Shared Signals Framework (AIMS Layer 7)
    SsfModule,
    // Feature modules — Sprint 14: Behavioral Anomaly Detection (AIMS Layer 7)
    BehavioralAnomalyModule,
    // Feature modules — Sprint 15: Shadow Agent Discovery (AIMS Layer 7)
    ShadowAgentDiscoveryModule,
    // Feature modules — Sprint 16: SIEM Integration & Guardian Agent API (AIMS Layer 7)
    SiemModule,
    GuardianModule,
    ForensicModule,
    // Feature modules — Sprint 17: Compliance Automation & Privacy Controls (AIMS Layer 8–9)
    ComplianceModule,
    // Feature modules — Sprint 18: Access Reviews, Policy Simulation, Policy Git & Phase 3 Gate
    AccessReviewModule,
    PolicySimulationModule,
    PolicyGitModule,
    PhaseGateModule,
    // Feature modules — Sprint 19: A2A Protocol Support (AIMS Layers 5–7)
    A2AModule,
    // Feature modules — Sprint 20: Cross-Organizational Federation (AIMS Layers 3,5,6,7,8)
    FederationModule,
    // Feature modules — Sprint 21: Multi-Tenant SaaS & Data Isolation (Phase 4)
    MultiTenantModule,
    // Feature modules — Sprint 22: Security Hardening & Certification Prep (Phase 4)
    SecurityHardeningModule,
    // Feature modules — Sprint 23: Advanced Analytics & Agent Marketplace Governance (Phase 4)
    FairRiskModule,
    MarketplaceModule,
    EconomicIdentityModule,
    RateLimitingModule,
    // Feature modules — Sprint 24: Production Hardening, FedRAMP & Phase 4 Gate
    ProductionReadinessModule,
    FedRampModule,
    Phase4GateModule,
    // Feature modules — Sprint 25 (Phase 5 — Uber-pattern): Security Token Service (STS)
    StsModule,
    // Feature modules — Sprint 26 (Phase 5 — Uber-pattern): Actor Chain JWT Claims
    ActorChainModule,
    // Feature modules — Sprint 29 (Phase 5 — Uber-pattern): Dynamic Access Control (DAC)
    DacModule,
    // Feature modules — Sprint 31 (Phase 5 — Uber-pattern): Unified Policy Enforcement Plane (UPEP)
    UpepModule,
    // Feature modules — Sprint 33 (Phase 5 — Uber-pattern): Agent Mesh Management
    AgentMeshModule,
    // Feature modules — Sprint 34 (Phase 5 Gate): Integration + Performance Hardening + Gate
    Phase5GateModule,
    // Feature modules — Sprint 35 (Phase 6 Sprint 1): AI-Native Security Controls
    AiSecurityModule,
    HealthModule,
  ],
})
export class AppModule implements NestModule {
  /**
   * Apply CSRF double-submit cookie middleware to all routes.
   * Exempt safe HTTP methods (GET/HEAD/OPTIONS) and health probes
   * are skipped inside the middleware itself.
   */
  configure(consumer: MiddlewareConsumer) {
    consumer.apply(CsrfMiddleware).forRoutes('*');
  }
}
