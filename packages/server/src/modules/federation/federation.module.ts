import { Module } from '@nestjs/common';
import { FederationController } from './federation.controller';
import { FederationService } from './federation.service';
import { SpireFederationService } from './spire-federation.service';
import { FederatedIdentityChainService } from './federated-identity-chain.service';
import { FederatedPolicyService } from './federated-policy.service';
import { CrossDomainAuditService } from './cross-domain-audit.service';
import { HttpMessageSignatureService } from './http-message-signature.service';

/**
 * FederationModule — Sprint 20: Cross-Organizational Federation
 *
 * Phase 4 (Weeks 39–40): Enterprise & Multi-Agent Scale.
 *
 * Implements cross-organizational federation per IETF draft-klrc-aiagent-auth-00
 * AIMS Layers 3, 5, 6, 7, 8 for multi-organization deployments.
 *
 * Sprint 20 Tasks:
 * - Task 20.1: SPIRE trust bundle exchange (SpireFederationService)
 * - Task 20.2: Cross-domain OAuth Identity Chaining (FederatedIdentityChainService)
 * - Task 20.3: Federated policy evaluation (FederatedPolicyService)
 * - Task 20.4: Cross-domain audit correlation (CrossDomainAuditService)
 * - Task 20.5: HTTP Message Signatures / WIMSE (HttpMessageSignatureService)
 * - Task 20.6: Federation admin console (FederationController + FederationDashboard.tsx)
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 * - ConfigModule: @Global() — available without explicit import
 */
@Module({
  controllers: [FederationController],
  providers: [
    FederationService,
    SpireFederationService,
    FederatedIdentityChainService,
    FederatedPolicyService,
    CrossDomainAuditService,
    HttpMessageSignatureService,
  ],
  exports: [
    FederationService,
    SpireFederationService,
    FederatedIdentityChainService,
    FederatedPolicyService,
    CrossDomainAuditService,
    HttpMessageSignatureService,
  ],
})
export class FederationModule {}
