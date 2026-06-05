import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHmac, timingSafeEqual } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';
import { AttestationService } from '../attestation/attestation.service';

/**
 * Supported CI/CD platforms for auto-provisioning webhooks.
 */
export enum CiCdPlatform {
  GITHUB_ACTIONS = 'GITHUB_ACTIONS',
  GITLAB_CI = 'GITLAB_CI',
}

/**
 * GitHub Actions deployment webhook payload.
 */
export interface GitHubActionsPayload {
  action: 'created' | 'completed' | 'deleted';
  deployment?: {
    id: number;
    sha: string;
    ref: string;
    environment: string;
    description: string;
    creator: {
      login: string;
      id: number;
    };
  };
  repository: {
    full_name: string;
    owner: {
      login: string;
    };
  };
  /** Agent metadata embedded in deployment payload */
  agentConfig?: {
    name: string;
    agentType: string;
    organization: string;
    team: string;
    humanSponsorId: string;
    riskTier?: string;
    capabilities?: string[];
    namespace?: string;
    serviceAccountName?: string;
    imageDigest?: string;
  };
}

/**
 * GitLab CI webhook payload (simplified).
 */
export interface GitLabCiPayload {
  object_kind: 'deployment';
  status: 'created' | 'running' | 'success' | 'failed' | 'canceled';
  deployment_id: number;
  environment: string;
  project: {
    name: string;
    path_with_namespace: string;
  };
  user: {
    username: string;
    email: string;
  };
  commit_sha: string;
  /** Agent metadata embedded in deployment payload */
  agentConfig?: GitHubActionsPayload['agentConfig'];
}

/**
 * Result of a provisioning webhook processing.
 */
export interface ProvisioningWebhookResult {
  action: 'provisioned' | 'deprovisioned' | 'ignored';
  platform: CiCdPlatform;
  agentId?: string;
  spiffeId?: string;
  environment?: string;
  reason?: string;
}

/**
 * ProvisioningWebhookService — AIMS Layer 4 (Provisioning).
 *
 * Sprint 4 Task 4.4: CI/CD provisioning webhook.
 *
 * Integrates with GitHub Actions and GitLab CI to automatically
 * register agents when deployment pipelines trigger, and deprovision
 * them on undeploy.
 *
 * Acceptance criteria (Task 4.4):
 * - Agent auto-registered when deployment pipeline triggers webhook
 * - Deprovisioned on undeploy
 */
@Injectable()
export class ProvisioningWebhookService {
  private readonly logger = new Logger(ProvisioningWebhookService.name);
  private readonly trustDomain: string;
  private readonly webhookSecret: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly auditService: AuditService,
    private readonly spireService: SpireService,
    private readonly attestationService: AttestationService,
  ) {
    this.trustDomain = this.configService.get<string>('app.trustDomain', 'agentiam.local');
    this.webhookSecret = this.configService.get<string>('app.provisioning.webhookSecret', '');
  }

  // ─── GitHub Actions Webhook ────────────────────────────────────────────────

  /**
   * Process a GitHub Actions deployment webhook.
   *
   * On `created`: auto-register the agent in the registry with SPIRE entry.
   * On `deleted`: deprovision the agent and remove SPIRE entry.
   *
   * Sprint 4 Task 4.4.
   */
  async processGitHubActionsWebhook(
    payload: GitHubActionsPayload,
    signature?: string,
  ): Promise<ProvisioningWebhookResult> {
    // Verify webhook signature if secret is configured
    if (this.webhookSecret) {
      this.verifyGitHubSignature(JSON.stringify(payload), signature);
    }

    if (!payload.deployment) {
      return {
        action: 'ignored',
        platform: CiCdPlatform.GITHUB_ACTIONS,
        reason: 'No deployment object in payload',
      };
    }

    const { action, deployment, repository, agentConfig } = payload;

    if (action === 'created' && agentConfig) {
      return this.provisionAgentFromCiCd({
        platform: CiCdPlatform.GITHUB_ACTIONS,
        agentConfig,
        environment: deployment.environment,
        commitSha: deployment.sha,
        ref: deployment.ref,
        repository: repository.full_name,
        triggeredBy: deployment.creator.login,
      });
    }

    if (action === 'deleted') {
      return this.deprovisionAgentFromCiCd({
        platform: CiCdPlatform.GITHUB_ACTIONS,
        environment: deployment.environment,
        repository: repository.full_name,
      });
    }

    return {
      action: 'ignored',
      platform: CiCdPlatform.GITHUB_ACTIONS,
      reason: `Deployment action "${action}" does not require provisioning`,
    };
  }

  // ─── GitLab CI Webhook ─────────────────────────────────────────────────────

  /**
   * Process a GitLab CI deployment webhook.
   *
   * Sprint 4 Task 4.4.
   */
  async processGitLabCiWebhook(
    payload: GitLabCiPayload,
    token?: string,
  ): Promise<ProvisioningWebhookResult> {
    if (this.webhookSecret && token !== this.webhookSecret) {
      throw new UnauthorizedException('Invalid GitLab webhook token');
    }

    if (payload.object_kind !== 'deployment') {
      return {
        action: 'ignored',
        platform: CiCdPlatform.GITLAB_CI,
        reason: `Event type "${payload.object_kind}" is not a deployment`,
      };
    }

    if (payload.status === 'success' && payload.agentConfig) {
      return this.provisionAgentFromCiCd({
        platform: CiCdPlatform.GITLAB_CI,
        agentConfig: payload.agentConfig,
        environment: payload.environment,
        commitSha: payload.commit_sha,
        repository: payload.project.path_with_namespace,
        triggeredBy: payload.user.username,
      });
    }

    if (payload.status === 'canceled' || payload.status === 'failed') {
      return this.deprovisionAgentFromCiCd({
        platform: CiCdPlatform.GITLAB_CI,
        environment: payload.environment,
        repository: payload.project.path_with_namespace,
      });
    }

    return {
      action: 'ignored',
      platform: CiCdPlatform.GITLAB_CI,
      reason: `Deployment status "${payload.status}" does not require provisioning`,
    };
  }

  // ─── Core Provisioning Logic ──────────────────────────────────────────────

  private async provisionAgentFromCiCd(params: {
    platform: CiCdPlatform;
    agentConfig: NonNullable<GitHubActionsPayload['agentConfig']>;
    environment: string;
    commitSha: string;
    ref?: string;
    repository: string;
    triggeredBy: string;
  }): Promise<ProvisioningWebhookResult> {
    const { platform, agentConfig, environment, commitSha, repository, triggeredBy } = params;
    const { v4: uuidv4 } = require('uuid') as typeof import('uuid');

    // Map CI/CD environment to deployment environment
    const deployEnv = this.mapEnvironment(environment);

    // Generate instance ID from commit SHA for deterministic identity
    const instanceId = commitSha.slice(0, 8);
    const agentTypePath = agentConfig.agentType.toLowerCase();

    const spiffeId =
      `spiffe://${this.trustDomain}/${agentConfig.organization}/${agentConfig.team}/${agentTypePath}/${instanceId}`;

    // Check if agent already exists (idempotent)
    const existing = await this.prisma.agent.findUnique({ where: { spiffeId } });
    if (existing) {
      this.logger.log(`Agent already provisioned: ${spiffeId} (idempotent)`);
      return {
        action: 'ignored',
        platform,
        agentId: existing.id,
        spiffeId,
        environment,
        reason: 'Agent already provisioned (idempotent)',
      };
    }

    // Verify sponsor exists
    const sponsor = await this.prisma.humanSponsor.findUnique({
      where: { id: agentConfig.humanSponsorId },
    });
    if (!sponsor) {
      throw new BadRequestException(
        `Human sponsor ${agentConfig.humanSponsorId} not found. CI/CD provisioning requires a valid sponsor.`,
      );
    }

    // Create agent in a transaction
    const agent = await this.prisma.$transaction(async (tx: any) => {
      const newAgent = await tx.agent.create({
        data: {
          spiffeId,
          name: agentConfig.name,
          description: `Auto-provisioned from ${platform} (${repository})`,
          agentType: agentConfig.agentType as any,
          status: 'PENDING_ATTESTATION',
          autonomyLevel: 'SEMI_AUTONOMOUS',
          deploymentEnvironment: deployEnv,
          humanSponsorId: agentConfig.humanSponsorId,
          trustDomain: this.trustDomain,
          organization: agentConfig.organization,
          team: agentConfig.team,
          instanceId,
          sourceRepository: repository,
        },
      });

      await tx.capabilityManifest.create({
        data: {
          agentId: newAgent.id,
          capabilities: agentConfig.capabilities || [],
          allowedTools: [],
          allowedResources: [],
          maxDelegationDepth: 3,
          riskTier: (agentConfig.riskTier as any) || 'MEDIUM',
        },
      });

      return newAgent;
    });

    // Create SPIRE registration entry
    const namespace = agentConfig.namespace || `${agentConfig.organization.toLowerCase()}-agents`;
    const serviceAccountName =
      agentConfig.serviceAccountName || agentConfig.name.toLowerCase().replace(/[^a-z0-9-]/g, '-');

    const selectors = this.spireService.buildK8sSelectors({
      namespace,
      serviceAccountName,
      imageDigest: agentConfig.imageDigest,
    });

    try {
      const spireEntry = await this.spireService.createRegistrationEntry(spiffeId, selectors);
      await this.prisma.attestationRecord.create({
        data: {
          agentId: agent.id,
          attestationType: 'KUBERNETES',
          status: 'VERIFIED',
          evidence: {
            spireEntryId: spireEntry.id,
            selectors,
            namespace,
            serviceAccountName,
            provisionedBy: platform,
            commitSha,
            repository,
            triggeredBy,
          },
          attestedAt: new Date(),
          expiresAt: new Date(Date.now() + 365 * 24 * 3600 * 1000),
        },
      });
    } catch (error) {
      this.logger.error(
        `SPIRE registration failed during CI/CD provisioning for ${spiffeId}: ` +
          `${error instanceof Error ? error.message : error}`,
      );
    }

    // Run binary hash attestation if image digest provided
    if (agentConfig.imageDigest) {
      try {
        await this.attestationService.attestBinaryHash(agent.id, agentConfig.imageDigest);
      } catch (error) {
        this.logger.warn(
          `Binary hash attestation failed during CI/CD provisioning: ` +
            `${error instanceof Error ? error.message : error}`,
        );
      }
    }

    await this.auditService.emit({
      agentId: agent.id,
      resource: 'provisioning-webhook',
      action: 'AGENT_REGISTERED',
      attestationState: `CI_CD:${platform}`,
      metadata: {
        platform,
        repository,
        environment,
        commitSha,
        triggeredBy,
        provisioningType: 'CI_CD_WEBHOOK',
      },
    });

    this.logger.log(
      `Agent auto-provisioned via ${platform}: ${agent.name} (${spiffeId}) from ${repository}`,
    );

    return {
      action: 'provisioned',
      platform,
      agentId: agent.id,
      spiffeId,
      environment,
    };
  }

  private async deprovisionAgentFromCiCd(params: {
    platform: CiCdPlatform;
    environment: string;
    repository: string;
  }): Promise<ProvisioningWebhookResult> {
    const { platform, environment, repository } = params;

    // Find agents provisioned from this repository+environment
    const agents = await this.prisma.agent.findMany({
      where: {
        sourceRepository: repository,
        deploymentEnvironment: this.mapEnvironment(environment) as any,
        status: { not: 'DEPROVISIONED' },
        deletedAt: null,
      },
    });

    if (agents.length === 0) {
      return {
        action: 'ignored',
        platform,
        environment,
        reason: `No active agents found for ${repository} in ${environment}`,
      };
    }

    // Deprovision all matching agents
    for (const agent of agents) {
      await this.prisma.agent.update({
        where: { id: agent.id },
        data: { status: 'DEPROVISIONED', deletedAt: new Date() },
      });

      // Revoke credentials
      await this.prisma.agentCredential.updateMany({
        where: { agentId: agent.id, status: 'ACTIVE' },
        data: { status: 'REVOKED', revokedAt: new Date() },
      });

      // Remove SPIRE entry
      const attestation = await this.prisma.attestationRecord.findFirst({
        where: { agentId: agent.id, attestationType: 'KUBERNETES' },
        orderBy: { createdAt: 'desc' },
      });
      if (attestation) {
        const evidence = attestation.evidence as Record<string, unknown>;
        const entryId = evidence?.spireEntryId as string;
        if (entryId) {
          await this.spireService.deleteRegistrationEntry(entryId, agent.spiffeId);
        }
      }

      await this.auditService.emit({
        agentId: agent.id,
        resource: 'provisioning-webhook',
        action: 'AGENT_DEPROVISIONED',
        remediationEvent: 'CI_CD_UNDEPLOY',
        metadata: { platform, repository, environment },
      });

      this.logger.log(`Agent deprovisioned via ${platform} undeploy: ${agent.name} (${agent.spiffeId})`);
    }

    return {
      action: 'deprovisioned',
      platform,
      environment,
      reason: `${agents.length} agent(s) deprovisioned`,
    };
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  private mapEnvironment(env: string): string {
    const normalized = env.toLowerCase();
    if (normalized.includes('prod')) return 'PRODUCTION';
    if (normalized.includes('stag')) return 'STAGING';
    return 'DEVELOPMENT';
  }

  /**
   * Verify GitHub webhook signature (HMAC-SHA256).
   */
  private verifyGitHubSignature(body: string, signature?: string): void {
    if (!signature) {
      throw new UnauthorizedException('Missing X-Hub-Signature-256 header');
    }

    const expected = 'sha256=' + createHmac('sha256', this.webhookSecret)
      .update(body)
      .digest('hex');

    const sigBuf = Buffer.from(signature);
    const expectedBuf = Buffer.from(expected);

    if (sigBuf.length !== expectedBuf.length || !timingSafeEqual(sigBuf, expectedBuf)) {
      throw new UnauthorizedException('Invalid webhook signature');
    }
  }
}
