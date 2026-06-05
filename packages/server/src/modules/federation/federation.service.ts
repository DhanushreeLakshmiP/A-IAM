import {
  Injectable,
  Logger,
} from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireFederationService } from './spire-federation.service';
import { FederatedIdentityChainService } from './federated-identity-chain.service';
import { FederatedPolicyService } from './federated-policy.service';
import { CrossDomainAuditService } from './cross-domain-audit.service';
import { HttpMessageSignatureService } from './http-message-signature.service';
import type {
  EstablishFederationRequest,
  FederatedTokenExchangeRequest,
  FederatedPolicyContext,
  HttpMessageSignatureRequest,
  HttpMessageSignatureVerificationRequest,
  FederationAdminStats,
  FederatedAgentSummary,
  FederationTrustLevel,
} from '@agentiam/shared';

/**
 * FederationService — Sprint 20
 *
 * Central orchestration service for all federation features.
 * Delegates to specialized services for each Sprint 20 task:
 * - Task 20.1: SpireFederationService (SPIRE trust bundle exchange)
 * - Task 20.2: FederatedIdentityChainService (cross-domain OAuth)
 * - Task 20.3: FederatedPolicyService (federated policy evaluation)
 * - Task 20.4: CrossDomainAuditService (distributed audit correlation)
 * - Task 20.5: HttpMessageSignatureService (WIMSE HTTP signatures)
 *
 * Also provides the integration test (Task 20.6 — admin-callable) and
 * aggregated statistics for the Federation Admin Console.
 */
@Injectable()
export class FederationService {
  private readonly logger = new Logger(FederationService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    readonly spireFederation: SpireFederationService,
    readonly identityChain: FederatedIdentityChainService,
    readonly policyEngine: FederatedPolicyService,
    readonly crossDomainAudit: CrossDomainAuditService,
    readonly httpSig: HttpMessageSignatureService,
  ) {}

  // ─── Task 20.1: SPIRE Federation ─────────────────────────────────────────────

  async establishFederation(request: EstablishFederationRequest, systemAgentId: string) {
    return this.spireFederation.establishFederation(request, systemAgentId);
  }

  async refreshTrustBundle(trustDomain: string, systemAgentId: string) {
    return this.spireFederation.refreshTrustBundle(trustDomain, systemAgentId);
  }

  async verifyFederatedSpiffeId(spiffeId: string, verifyingDomain: string) {
    return this.spireFederation.verifyFederatedSpiffeId(spiffeId, verifyingDomain);
  }

  async listFederations(params: { page?: number; limit?: number; status?: string; trustLevel?: string }) {
    return this.spireFederation.listFederations(params);
  }

  async getFederation(trustDomain: string) {
    return this.spireFederation.getFederation(trustDomain);
  }

  async updateFederationStatus(trustDomain: string, status: string, systemAgentId: string) {
    return this.spireFederation.updateFederationStatus(trustDomain, status, systemAgentId);
  }

  // ─── Task 20.2: Cross-Domain OAuth Identity Chaining ─────────────────────────

  async exchangeFederatedToken(request: FederatedTokenExchangeRequest, systemAgentId: string) {
    return this.identityChain.exchangeToken(request, systemAgentId);
  }

  async listCrossDomainExchanges(params: {
    agentSpiffeId?: string;
    sourceDomain?: string;
    targetDomain?: string;
    page?: number;
    limit?: number;
  }) {
    return this.identityChain.listExchanges(params);
  }

  // ─── Task 20.3: Federated Policy Engine ──────────────────────────────────────

  async evaluateFederatedPolicy(context: FederatedPolicyContext, systemAgentId: string) {
    return this.policyEngine.evaluate(context, systemAgentId);
  }

  async getCrossDomainPolicyStats(since: Date) {
    return this.policyEngine.getCrossDomainPolicyStats(since);
  }

  // ─── Task 20.4: Cross-Domain Audit Correlation ───────────────────────────────

  async createCrossDomainAuditEntry(params: Parameters<CrossDomainAuditService['createEntry']>[0]) {
    return this.crossDomainAudit.createEntry(params);
  }

  async getAuditChainByCorrelationId(correlationId: string) {
    return this.crossDomainAudit.getChainByCorrelationId(correlationId);
  }

  async getAuditChainByChainId(chainId: string) {
    return this.crossDomainAudit.getChainByChainId(chainId);
  }

  async verifyAuditChain(crossDomainChainId: string, systemAgentId: string) {
    return this.crossDomainAudit.verifyChain(crossDomainChainId, systemAgentId);
  }

  async listCrossDomainAuditEntries(params: Parameters<CrossDomainAuditService['listEntries']>[0]) {
    return this.crossDomainAudit.listEntries(params);
  }

  // ─── Task 20.5: HTTP Message Signatures ──────────────────────────────────────

  async signHttpMessage(request: HttpMessageSignatureRequest, systemAgentId: string, correlationId?: string) {
    return this.httpSig.sign(request, systemAgentId, correlationId);
  }

  async verifyHttpMessageSignature(request: HttpMessageSignatureVerificationRequest, systemAgentId: string) {
    return this.httpSig.verify(request, systemAgentId);
  }

  async listSignatureRecords(params: { agentSpiffeId?: string; operationType?: string; page?: number; limit?: number }) {
    return this.httpSig.listSignatureRecords(params);
  }

  // ─── Admin Console Statistics (Task 20.6) ────────────────────────────────────

  /**
   * Get aggregated federation statistics for the admin console.
   *
   * Used by FederationDashboard to populate metrics cards.
   */
  async getAdminStats(): Promise<FederationAdminStats> {
    const since24h = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [
      federations,
      exchangesLast24h,
      policyStats,
      sigVerifications,
      trustBundleRefreshes,
    ] = await Promise.all([
      this.prisma.federationTrustDomain.findMany({
        select: { status: true },
      }),
      this.prisma.crossDomainExchangeRecord.findMany({
        where: { createdAt: { gte: since24h } },
        select: { agentSpiffeId: true },
      }),
      this.policyEngine.getCrossDomainPolicyStats(since24h),
      this.prisma.httpMessageSignatureRecord.findMany({
        where: {
          createdAt: { gte: since24h },
          operationType: 'VERIFY',
        },
        select: { verificationSuccess: true },
      }),
      this.prisma.auditEvent.count({
        where: {
          action: { in: ['TRUST_BUNDLE_REFRESHED'] as any },
          timestamp: { gte: since24h },
        },
      }),
    ]);

    const totalFederations = federations.length;
    const activeFederations = federations.filter((f: any) => f.status === 'ACTIVE').length;
    const pendingFederations = federations.filter((f: any) => f.status === 'PENDING').length;

    const crossDomainExchangesLast24h = exchangesLast24h.length;
    const uniqueFederatedAgentsLast24h = new Set(exchangesLast24h.map((e: any) => e.agentSpiffeId)).size;

    const httpSigVerificationsLast24h = sigVerifications.length;
    const httpSigVerificationFailuresLast24h = sigVerifications.filter(
      (v: any) => v.verificationSuccess === false,
    ).length;

    return {
      totalFederations,
      activeFederations,
      pendingFederations,
      crossDomainExchangesLast24h,
      uniqueFederatedAgentsLast24h,
      crossDomainPolicyDecisionsLast24h: policyStats.total,
      crossDomainDenialsLast24h: policyStats.denials,
      httpSigVerificationsLast24h,
      httpSigVerificationFailuresLast24h,
      trustBundleRefreshesLast24h: trustBundleRefreshes,
    };
  }

  /**
   * Get federated agents visible to the admin console.
   *
   * Lists agents from foreign trust domains that have performed
   * cross-domain token exchanges in the platform.
   */
  async getFederatedAgents(params: { page?: number; limit?: number }): Promise<{
    data: FederatedAgentSummary[];
    meta: { total: number; page: number; limit: number };
  }> {
    const { page = 1, limit = 20 } = params;

    // Aggregate unique agents from cross-domain exchange records
    const exchanges = await this.prisma.crossDomainExchangeRecord.findMany({
      select: {
        agentSpiffeId: true,
        sourceDomain: true,
        grantedScopes: true,
        createdAt: true,
        federation: {
          select: {
            organizationName: true,
            trustLevel: true,
          },
        },
      },
      orderBy: { createdAt: 'desc' },
    });

    // Group by agent SPIFFE ID
    const agentMap = new Map<string, FederatedAgentSummary>();
    for (const exchange of exchanges) {
      if (!agentMap.has(exchange.agentSpiffeId)) {
        agentMap.set(exchange.agentSpiffeId, {
          spiffeId: exchange.agentSpiffeId,
          trustDomain: exchange.sourceDomain,
          organizationName: exchange.federation.organizationName,
          trustLevel: exchange.federation.trustLevel as FederationTrustLevel,
          lastSeenAt: exchange.createdAt,
          crossDomainExchangeCount: 1,
          currentScopes: exchange.grantedScopes,
        });
      } else {
        const existing = agentMap.get(exchange.agentSpiffeId)!;
        existing.crossDomainExchangeCount++;
        if (exchange.createdAt > existing.lastSeenAt) {
          existing.lastSeenAt = exchange.createdAt;
          existing.currentScopes = exchange.grantedScopes;
        }
      }
    }

    const allAgents = Array.from(agentMap.values());
    const total = allAgents.length;
    const paginated = allAgents.slice((page - 1) * limit, page * limit);

    return {
      data: paginated,
      meta: { total, page, limit },
    };
  }

  // ─── Integration Test (Sprint 20 acceptance criteria validation) ──────────────

  /**
   * Run the Sprint 20 integration test.
   *
   * Validates the full cross-organizational federation pipeline:
   * 1. Establish federation between org-A and org-B (Task 20.1)
   * 2. Verify cross-domain SPIFFE identity (Task 20.1)
   * 3. Exchange token across domain boundary (Task 20.2)
   * 4. Evaluate federated policy (Task 20.3)
   * 5. Create and verify cross-domain audit chain (Task 20.4)
   * 6. Sign and verify HTTP message with WIMSE signatures (Task 20.5)
   */
  async runIntegrationTest(systemAgentId: string): Promise<{
    success: boolean;
    steps: Array<{ step: string; success: boolean; durationMs: number; details?: any; error?: string }>;
    totalDurationMs: number;
    correlationId: string;
    crossDomainChainId: string;
  }> {
    const testStartTime = Date.now();
    const correlationId = uuidv4();
    const crossDomainChainId = this.crossDomainAudit.newCrossDomainChainId();
    const steps: Array<{ step: string; success: boolean; durationMs: number; details?: any; error?: string }> = [];

    const testOrgA = 'org-a.agentiam-test.local';
    const testOrgB = 'org-b.agentiam-test.local';
    const testAgentSpiffeId = `spiffe://${testOrgA}/test/federation/agent/${correlationId.slice(0, 8)}`;

    try {
      // Step 1: Establish federation (Task 20.1)
      const step1Start = Date.now();
      let federationId: string;
      try {
        const result = await this.spireFederation.establishFederation(
          {
            trustDomain: testOrgB,
            organizationName: 'Test Organization B',
            bundleEndpointUrl: `https://${testOrgB}/spiffe/bundle`,
            bundleEndpointProfile: 'https_web',
            trustLevel: 'PARTIAL',
            allowedPaths: ['/test/'],
            maxCrossDomainDelegationDepth: 2,
          },
          systemAgentId,
        );
        federationId = result.federation.id;
        steps.push({
          step: 'establish_federation',
          success: true,
          durationMs: Date.now() - step1Start,
          details: {
            trustDomain: testOrgB,
            trustLevel: result.federation.trustLevel,
            status: result.federation.status,
            spireConfigured: result.spireConfigured,
            bundleFingerprint: result.remoteBundle.fingerprint,
          },
        });
      } catch (error: any) {
        steps.push({ step: 'establish_federation', success: false, durationMs: Date.now() - step1Start, error: error.message });
        throw error;
      }

      // Step 2: Verify cross-domain SPIFFE identity (Task 20.1)
      const step2Start = Date.now();
      try {
        const verification = await this.spireFederation.verifyFederatedSpiffeId(
          testAgentSpiffeId,
          testOrgB,
        );
        steps.push({
          step: 'verify_cross_domain_spiffe_identity',
          success: verification.verified,
          durationMs: Date.now() - step2Start,
          details: {
            spiffeId: testAgentSpiffeId,
            verifyingDomain: testOrgB,
            verified: verification.verified,
            trustLevel: verification.trustLevel,
          },
        });
        if (!verification.verified) {
          throw new Error(`SPIFFE verification failed: ${verification.failureReason}`);
        }
      } catch (error: any) {
        steps.push({ step: 'verify_cross_domain_spiffe_identity', success: false, durationMs: Date.now() - step2Start, error: error.message });
        throw error;
      }

      // Step 3: Cross-domain token exchange (Task 20.2)
      const step3Start = Date.now();
      let crossDomainToken: string;
      try {
        const exchangeResult = await this.identityChain.exchangeToken(
          {
            sourceAccessToken: 'test-source-token-org-a',
            agentSpiffeId: testAgentSpiffeId,
            sourceDomain: testOrgA,
            targetDomain: testOrgB,
            requestedScopes: ['read:resources', 'write:reports'],
            audience: `https://api.${testOrgB}/v1`,
            correlationId,
            exchangeType: 'cross_domain',
          },
          systemAgentId,
        );
        crossDomainToken = exchangeResult.accessToken;
        steps.push({
          step: 'cross_domain_token_exchange',
          success: true,
          durationMs: Date.now() - step3Start,
          details: {
            sourceDomain: exchangeResult.sourceDomain,
            targetDomain: exchangeResult.targetDomain,
            trustLevel: exchangeResult.federationTrustLevel,
            grantedScopes: exchangeResult.scope.split(' '),
            crossDomainChainId: exchangeResult.crossDomainChainId,
            expiresAt: exchangeResult.expiresAt.toISOString(),
          },
        });
      } catch (error: any) {
        steps.push({ step: 'cross_domain_token_exchange', success: false, durationMs: Date.now() - step3Start, error: error.message });
        throw error;
      }

      // Step 4: Federated policy evaluation (Task 20.3)
      const step4Start = Date.now();
      try {
        const policyDecision = await this.policyEngine.evaluate(
          {
            agentSpiffeId: testAgentSpiffeId,
            sourceDomain: testOrgA,
            resource: `https://api.${testOrgB}/v1/data`,
            action: 'read:data',
            requestedScopes: ['read:resources'],
            federationTrustLevel: 'PARTIAL',
            isCrossDomain: true,
            attestationLevel: 'STANDARD',
            correlationId,
          },
          systemAgentId,
        );
        steps.push({
          step: 'federated_policy_evaluation',
          success: policyDecision.allowed,
          durationMs: Date.now() - step4Start,
          details: {
            decision: policyDecision.decision,
            reason: policyDecision.reason,
            appliedPolicies: policyDecision.appliedPolicies,
            grantedScopes: policyDecision.grantedScopes,
            policyScope: policyDecision.policyScope,
            effectiveTrustLevel: policyDecision.effectiveTrustLevel,
          },
        });
        if (!policyDecision.allowed) {
          throw new Error(`Policy denied: ${policyDecision.reason}`);
        }
      } catch (error: any) {
        steps.push({ step: 'federated_policy_evaluation', success: false, durationMs: Date.now() - step4Start, error: error.message });
        throw error;
      }

      // Step 5: Cross-domain audit correlation (Task 20.4)
      const step5Start = Date.now();
      try {
        await this.crossDomainAudit.createEntry({
          correlationId,
          crossDomainChainId,
          sourceDomain: testOrgA,
          targetDomain: testOrgB,
          federationId,
          agentSpiffeId: testAgentSpiffeId,
          action: 'READ_RESOURCE',
          resource: `https://api.${testOrgB}/v1/data`,
          decision: 'ALLOW',
          federationTrustLevel: 'PARTIAL',
          metadata: { integrationTest: true },
          systemAgentId,
        });

        const verifyResult = await this.crossDomainAudit.verifyChain(crossDomainChainId, systemAgentId);
        steps.push({
          step: 'cross_domain_audit_correlation',
          success: verifyResult.chainIntact,
          durationMs: Date.now() - step5Start,
          details: {
            crossDomainChainId,
            correlationId,
            totalEntries: verifyResult.totalEntries,
            intactEntries: verifyResult.intactEntries,
            chainIntact: verifyResult.chainIntact,
          },
        });
        if (!verifyResult.chainIntact) {
          throw new Error('Cross-domain audit chain integrity check failed');
        }
      } catch (error: any) {
        steps.push({ step: 'cross_domain_audit_correlation', success: false, durationMs: Date.now() - step5Start, error: error.message });
        throw error;
      }

      // Step 6: HTTP Message Signatures (Task 20.5)
      const step6Start = Date.now();
      try {
        const signResult = await this.httpSig.sign(
          {
            method: 'GET',
            url: `https://api.${testOrgB}/v1/data`,
            headers: {
              'content-type': 'application/json',
              'x-agent-spiffe-id': testAgentSpiffeId,
              'x-correlation-id': correlationId,
            },
            agentSpiffeId: testAgentSpiffeId,
            signingCredential: crossDomainToken,
          },
          systemAgentId,
          correlationId,
        );

        const verifyResult = await this.httpSig.verify(
          {
            method: 'GET',
            url: `https://api.${testOrgB}/v1/data`,
            headers: signResult.signedHeaders,
            verifyingDomain: testOrgB,
          },
          systemAgentId,
        );

        steps.push({
          step: 'http_message_signatures',
          success: verifyResult.verified,
          durationMs: Date.now() - step6Start,
          details: {
            agentSpiffeId: verifyResult.agentSpiffeId,
            agentTrustDomain: verifyResult.agentTrustDomain,
            federationTrustLevel: verifyResult.federationTrustLevel,
            verifiedComponents: verifyResult.verifiedComponents,
            identityPreservedAcrossDomainBoundary: verifyResult.verified,
          },
        });
        if (!verifyResult.verified) {
          throw new Error(`HTTP Message Signature verification failed: ${verifyResult.failureReason}`);
        }
      } catch (error: any) {
        steps.push({ step: 'http_message_signatures', success: false, durationMs: Date.now() - step6Start, error: error.message });
        throw error;
      }

      // Emit integration test completion audit event
      await this.auditService.emit({
        agentId: systemAgentId,
        resource: `federation:integration-test:${correlationId}`,
        action: 'FEDERATION_INTEGRATION_TEST_COMPLETED',
        authorizationDecision: 'ALLOW',
        correlationId,
        metadata: {
          success: true,
          steps: steps.length,
          successfulSteps: steps.filter((s) => s.success).length,
          totalDurationMs: Date.now() - testStartTime,
          testOrgA,
          testOrgB,
          crossDomainChainId,
        },
      });

      this.logger.log(
        `Sprint 20 integration test PASSED: ${steps.length}/${steps.length} steps, ` +
          `duration=${Date.now() - testStartTime}ms`,
      );

      return {
        success: true,
        steps,
        totalDurationMs: Date.now() - testStartTime,
        correlationId,
        crossDomainChainId,
      };
    } catch (error: any) {
      this.logger.error(`Sprint 20 integration test FAILED: ${error.message}`);

      return {
        success: false,
        steps,
        totalDurationMs: Date.now() - testStartTime,
        correlationId,
        crossDomainChainId,
      };
    }
  }

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }
}
