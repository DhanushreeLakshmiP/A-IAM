/**
 * ProvisioningWebhookService Unit Tests — Sprint 4
 *
 * Tests covering:
 * - Task 4.4: CI/CD provisioning webhook for GitHub Actions / GitLab CI
 *
 * Acceptance criteria:
 * - Agent auto-registered when deployment pipeline triggers webhook
 * - Deprovisioned on undeploy
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { BadRequestException, UnauthorizedException } from '@nestjs/common';
import {
  ProvisioningWebhookService,
  CiCdPlatform,
  GitHubActionsPayload,
  GitLabCiPayload,
} from './provisioning-webhook.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';
import { AttestationService } from '../attestation/attestation.service';

describe('ProvisioningWebhookService', () => {
  let service: ProvisioningWebhookService;

  const sponsorId = 'sponsor-uuid-1';

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
      findMany: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
    },
    humanSponsor: {
      findUnique: jest.fn(),
    },
    capabilityManifest: {
      create: jest.fn(),
    },
    attestationRecord: {
      create: jest.fn().mockResolvedValue({}),
      findFirst: jest.fn(),
    },
    agentCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
    },
    $transaction: jest.fn((fn: (tx: any) => Promise<any>) =>
      fn({
        agent: { create: jest.fn().mockResolvedValue({ id: 'new-agent-id', name: 'ci-agent', spiffeId: 'spiffe://agentiam.local/acme/team/autonomous/abc12345' }) },
        capabilityManifest: { create: jest.fn().mockResolvedValue({}) },
      }),
    ),
  };

  const mockAuditService = { emit: jest.fn().mockResolvedValue({}) };

  const mockSpireService = {
    buildK8sSelectors: jest.fn().mockReturnValue([
      { type: 'k8s', value: 'ns:acme-agents' },
      { type: 'k8s', value: 'sa:ci-agent' },
    ]),
    createRegistrationEntry: jest.fn().mockResolvedValue({ id: 'spire-entry-1' }),
    deleteRegistrationEntry: jest.fn().mockResolvedValue(undefined),
  };

  const mockAttestationService = {
    attestBinaryHash: jest.fn().mockResolvedValue({ verified: true }),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      const config: Record<string, any> = {
        'app.trustDomain': 'agentiam.local',
        'app.provisioning.webhookSecret': '',
      };
      return config[key] ?? defaultValue;
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ProvisioningWebhookService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: SpireService, useValue: mockSpireService },
        { provide: AttestationService, useValue: mockAttestationService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<ProvisioningWebhookService>(ProvisioningWebhookService);
    jest.clearAllMocks();

    // Default mocks
    mockPrisma.agent.findUnique.mockResolvedValue(null); // No existing agent
    mockPrisma.humanSponsor.findUnique.mockResolvedValue({
      id: sponsorId,
      email: 'sponsor@acme.com',
      isActive: true,
    });
  });

  // ─── Task 4.4: GitHub Actions Webhook ─────────────────────────────────────

  describe('processGitHubActionsWebhook (Task 4.4)', () => {
    const validPayload: GitHubActionsPayload = {
      action: 'created',
      deployment: {
        id: 1234,
        sha: 'abc12345def67890',
        ref: 'main',
        environment: 'production',
        description: 'Deploy code review agent',
        creator: { login: 'developer', id: 42 },
      },
      repository: { full_name: 'acme-corp/agents', owner: { login: 'acme-corp' } },
      agentConfig: {
        name: 'code-review-agent',
        agentType: 'AUTONOMOUS',
        organization: 'acme',
        team: 'platform',
        humanSponsorId: sponsorId,
        riskTier: 'MEDIUM',
        capabilities: ['code-review'],
      },
    };

    it('should auto-register agent on deployment created', async () => {
      const result = await service.processGitHubActionsWebhook(validPayload);

      expect(result.action).toBe('provisioned');
      expect(result.platform).toBe(CiCdPlatform.GITHUB_ACTIONS);
      expect(result.agentId).toBeDefined();
      expect(result.spiffeId).toBeDefined();
    });

    it('should create SPIRE registration entry during provisioning', async () => {
      await service.processGitHubActionsWebhook(validPayload);

      expect(mockSpireService.createRegistrationEntry).toHaveBeenCalled();
    });

    it('should ignore payload without deployment object', async () => {
      const noDeployPayload: GitHubActionsPayload = {
        action: 'created',
        repository: { full_name: 'acme-corp/agents', owner: { login: 'acme-corp' } },
      };

      const result = await service.processGitHubActionsWebhook(noDeployPayload);

      expect(result.action).toBe('ignored');
      expect(result.reason).toContain('No deployment object');
    });

    it('should ignore non-create/delete actions', async () => {
      const completedPayload = { ...validPayload, action: 'completed' as const };

      const result = await service.processGitHubActionsWebhook(completedPayload);

      expect(result.action).toBe('ignored');
    });

    it('should be idempotent for existing agents', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        id: 'existing-id',
        spiffeId: 'spiffe://agentiam.local/acme/platform/autonomous/abc12345',
      });

      const result = await service.processGitHubActionsWebhook(validPayload);

      expect(result.action).toBe('ignored');
      expect(result.reason).toContain('idempotent');
    });

    it('should reject when human sponsor not found', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(null);

      await expect(
        service.processGitHubActionsWebhook(validPayload),
      ).rejects.toThrow(BadRequestException);
    });

    it('should deprovision agents on deployment deleted', async () => {
      const deletePayload: GitHubActionsPayload = {
        ...validPayload,
        action: 'deleted',
      };

      mockPrisma.agent.findMany.mockResolvedValue([
        { id: 'agent-1', name: 'agent-1', spiffeId: 'spiffe://test/agent-1' },
      ]);
      mockPrisma.attestationRecord.findFirst.mockResolvedValue({
        evidence: { spireEntryId: 'entry-1' },
      });

      const result = await service.processGitHubActionsWebhook(deletePayload);

      expect(result.action).toBe('deprovisioned');
      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: 'DEPROVISIONED' }),
        }),
      );
    });

    it('should emit audit event on provisioning', async () => {
      await service.processGitHubActionsWebhook(validPayload);

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'AGENT_REGISTERED',
          attestationState: expect.stringContaining('GITHUB_ACTIONS'),
        }),
      );
    });

    it('should run binary hash attestation if imageDigest provided', async () => {
      const payloadWithDigest = {
        ...validPayload,
        agentConfig: {
          ...validPayload.agentConfig!,
          imageDigest: 'sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4',
        },
      };

      await service.processGitHubActionsWebhook(payloadWithDigest);

      expect(mockAttestationService.attestBinaryHash).toHaveBeenCalled();
    });
  });

  // ─── Task 4.4: GitLab CI Webhook ──────────────────────────────────────────

  describe('processGitLabCiWebhook (Task 4.4)', () => {
    const validPayload: GitLabCiPayload = {
      object_kind: 'deployment',
      status: 'success',
      deployment_id: 5678,
      environment: 'staging',
      project: { name: 'agents', path_with_namespace: 'acme-corp/agents' },
      user: { username: 'dev', email: 'dev@acme.com' },
      commit_sha: 'def67890abc12345',
      agentConfig: {
        name: 'data-agent',
        agentType: 'DELEGATED',
        organization: 'acme',
        team: 'data',
        humanSponsorId: sponsorId,
      },
    };

    it('should auto-register agent on successful GitLab deployment', async () => {
      const result = await service.processGitLabCiWebhook(validPayload);

      expect(result.action).toBe('provisioned');
      expect(result.platform).toBe(CiCdPlatform.GITLAB_CI);
    });

    it('should ignore non-deployment events', async () => {
      const nonDeploy = { ...validPayload, object_kind: 'push' as any };

      const result = await service.processGitLabCiWebhook(nonDeploy);

      expect(result.action).toBe('ignored');
    });

    it('should deprovision on failed deployment', async () => {
      const failedPayload = { ...validPayload, status: 'failed' as const };
      mockPrisma.agent.findMany.mockResolvedValue([]);

      const result = await service.processGitLabCiWebhook(failedPayload);

      expect(result.action).toBe('ignored'); // No agents to deprovision
    });
  });
});
