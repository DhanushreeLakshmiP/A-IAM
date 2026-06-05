/**
 * AttestationService Unit Tests — Sprint 4
 *
 * Tests covering:
 * - Task 4.1: K8s workload attestation with pod-level selectors
 * - Task 4.2: Binary hash attestation for container image digest verification
 * - Task 4.3: Multi-attestation engine combining K8s + binary hash + TEE
 *
 * Sprint 4 acceptance criteria:
 * - Agents attested by K8s metadata; unauthorized pods fail attestation
 * - Only agents with approved image digests receive SVIDs; tampered images rejected
 * - High-risk agents require 2+ attestation signals; attestation level recorded
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { NotFoundException } from '@nestjs/common';
import { AttestationService, AttestationLevel } from './attestation.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';

describe('AttestationService', () => {
  let service: AttestationService;

  const agentId = 'agent-uuid-sprint4';
  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/test456';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'test-agent-s4',
    status: 'PENDING_ATTESTATION',
    deletedAt: null,
    organization: 'acme-corp',
  };

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
      update: jest.fn(),
    },
    attestationRecord: {
      create: jest.fn().mockResolvedValue({}),
      findMany: jest.fn(),
    },
    capabilityManifest: {
      findUnique: jest.fn(),
    },
    approvedImageDigest: {
      upsert: jest.fn().mockResolvedValue({}),
      delete: jest.fn().mockResolvedValue({}),
      findMany: jest.fn().mockResolvedValue([]),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockSpireService = {
    buildK8sSelectors: jest.fn().mockReturnValue([
      { type: 'k8s', value: 'ns:platform-agents' },
      { type: 'k8s', value: 'sa:code-review-agent' },
    ]),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => defaultValue),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AttestationService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: SpireService, useValue: mockSpireService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<AttestationService>(AttestationService);
    jest.clearAllMocks();

    mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
    mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, status: 'ACTIVE' });
    mockPrisma.attestationRecord.create.mockResolvedValue({});
    mockPrisma.capabilityManifest.findUnique.mockResolvedValue({
      agentId,
      riskTier: 'MEDIUM',
    });
  });

  // ─── Task 4.1: K8s Workload Attestation ──────────────────────────────────

  describe('attestK8sWorkload (Task 4.1)', () => {
    it('should verify K8s attestation with valid metadata', async () => {
      const result = await service.attestK8sWorkload(agentId, {
        namespace: 'platform-agents',
        serviceAccountName: 'code-review-agent',
      });

      expect(result.verified).toBe(true);
      expect(result.namespace).toBe('platform-agents');
      expect(result.serviceAccountName).toBe('code-review-agent');
      expect(result.selectors).toHaveLength(2);
    });

    it('should fail attestation when namespace is missing', async () => {
      const result = await service.attestK8sWorkload(agentId, {
        namespace: '',
        serviceAccountName: 'code-review-agent',
      });

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('Missing required');
    });

    it('should fail attestation when serviceAccountName is missing', async () => {
      const result = await service.attestK8sWorkload(agentId, {
        namespace: 'platform-agents',
        serviceAccountName: '',
      });

      expect(result.verified).toBe(false);
    });

    it('should include pod labels in selectors when provided', async () => {
      const labels = { 'app.kubernetes.io/name': 'code-review-agent' };
      mockSpireService.buildK8sSelectors.mockReturnValue([
        { type: 'k8s', value: 'ns:platform-agents' },
        { type: 'k8s', value: 'sa:code-review-agent' },
        { type: 'k8s', value: 'pod-label:app.kubernetes.io/name:code-review-agent' },
      ]);

      const result = await service.attestK8sWorkload(agentId, {
        namespace: 'platform-agents',
        serviceAccountName: 'code-review-agent',
        podLabels: labels,
      });

      expect(result.verified).toBe(true);
      expect(result.podLabels).toEqual(labels);
    });

    it('should record attestation result in database', async () => {
      await service.attestK8sWorkload(agentId, {
        namespace: 'platform-agents',
        serviceAccountName: 'code-review-agent',
      });

      expect(mockPrisma.attestationRecord.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentId,
            attestationType: 'KUBERNETES',
            status: 'VERIFIED',
          }),
        }),
      );
    });

    it('should throw NotFoundException for missing agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(
        service.attestK8sWorkload(agentId, {
          namespace: 'test',
          serviceAccountName: 'test',
        }),
      ).rejects.toThrow(NotFoundException);
    });
  });

  // ─── Task 4.2: Binary Hash Attestation ────────────────────────────────────

  describe('attestBinaryHash (Task 4.2)', () => {
    const approvedDigest = 'sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4';
    const tamperedDigest = 'sha256:0000000000000000000000000000000000000000000000000000000000000000';

    it('should verify approved image digest', async () => {
      await service.registerApprovedDigest(approvedDigest);

      const result = await service.attestBinaryHash(agentId, approvedDigest);

      expect(result.verified).toBe(true);
      expect(result.imageDigest).toBe(approvedDigest);
    });

    it('should reject unapproved image digest (tampered image)', async () => {
      const result = await service.attestBinaryHash(agentId, tamperedDigest);

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('not in the approved digest list');
    });

    it('should reject invalid digest format', async () => {
      const result = await service.attestBinaryHash(agentId, 'invalid-digest');

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('Invalid image digest format');
    });

    it('should register and list approved digests', async () => {
      mockPrisma.approvedImageDigest.findMany.mockResolvedValue([{ digest: approvedDigest }]);
      await service.registerApprovedDigest(approvedDigest);
      const digests = await service.getApprovedDigests();

      expect(digests).toContain(approvedDigest);
    });

    it('should remove approved digests', async () => {
      await service.registerApprovedDigest(approvedDigest);
      const removed = await service.removeApprovedDigest(approvedDigest);

      expect(removed).toBe(true);
    });

    it('should record binary hash attestation in database', async () => {
      await service.registerApprovedDigest(approvedDigest);
      await service.attestBinaryHash(agentId, approvedDigest);

      expect(mockPrisma.attestationRecord.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentId,
            attestationType: 'BINARY_HASH',
            status: 'VERIFIED',
          }),
        }),
      );
    });
  });

  // ─── Task 4.3: Multi-Attestation Engine ──────────────────────────────────

  describe('performMultiAttestation (Task 4.3)', () => {
    const approvedDigest = 'sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4';

    it('should return BASIC level with K8s attestation only', async () => {
      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
      });

      expect(result.attestationLevel).toBe(AttestationLevel.BASIC);
      expect(result.verifiedSignalCount).toBe(1);
      expect(result.signals.kubernetes?.verified).toBe(true);
    });

    it('should return STANDARD level with K8s + binary hash', async () => {
      await service.registerApprovedDigest(approvedDigest);

      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
        imageDigest: approvedDigest,
      });

      expect(result.attestationLevel).toBe(AttestationLevel.STANDARD);
      expect(result.verifiedSignalCount).toBe(2);
      expect(result.signals.kubernetes?.verified).toBe(true);
      expect(result.signals.binaryHash?.verified).toBe(true);
    });

    it('should return HIGH level with K8s + binary hash + TEE', async () => {
      await service.registerApprovedDigest(approvedDigest);

      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
        imageDigest: approvedDigest,
        teeEvidence: {
          platform: 'NITRO',
          quote: 'SGVsbG8gV29ybGQ=valid_attestation_quote',
        },
      });

      expect(result.attestationLevel).toBe(AttestationLevel.HIGH);
      expect(result.verifiedSignalCount).toBe(3);
      expect(result.signals.tee?.verified).toBe(true);
    });

    it('should enforce 2+ signals for HIGH risk tier agents', async () => {
      mockPrisma.capabilityManifest.findUnique.mockResolvedValue({
        agentId,
        riskTier: 'HIGH',
      });

      // Only K8s attestation = 1 signal, but HIGH requires 2
      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
      });

      expect(result.meetsRequirements).toBe(false);
      expect(result.verifiedSignalCount).toBe(1);
    });

    it('should meet requirements for HIGH risk tier with 2 signals', async () => {
      mockPrisma.capabilityManifest.findUnique.mockResolvedValue({
        agentId,
        riskTier: 'HIGH',
      });

      await service.registerApprovedDigest(approvedDigest);

      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
        imageDigest: approvedDigest,
      });

      expect(result.meetsRequirements).toBe(true);
      expect(result.verifiedSignalCount).toBe(2);
    });

    it('should activate agent on successful attestation', async () => {
      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
      });

      expect(result.meetsRequirements).toBe(true);
      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: agentId },
          data: expect.objectContaining({ status: 'ACTIVE', attestationLevel: 'BASIC' }),
        }),
      );
    });

    it('should emit ATTESTATION_VERIFIED audit event on success', async () => {
      await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId,
          action: 'ATTESTATION_VERIFIED',
          attestationState: expect.stringContaining('BASIC'),
        }),
      );
    });

    it('should emit ATTESTATION_FAILED for unmet requirements', async () => {
      mockPrisma.capabilityManifest.findUnique.mockResolvedValue({
        agentId,
        riskTier: 'CRITICAL',
      });

      await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ATTESTATION_FAILED',
        }),
      );
    });

    it('should record attestation level in result', async () => {
      const result = await service.performMultiAttestation(agentId, {
        kubernetes: {
          namespace: 'platform-agents',
          serviceAccountName: 'code-review-agent',
        },
      });

      expect(result.attestationLevel).toBeDefined();
      expect(['BASIC', 'STANDARD', 'HIGH']).toContain(result.attestationLevel);
    });
  });

  // ─── Attestation Level ────────────────────────────────────────────────────

  describe('getAttestationLevel', () => {
    it('should return BASIC for single verified attestation type', async () => {
      mockPrisma.attestationRecord.findMany.mockResolvedValue([
        { attestationType: 'KUBERNETES', status: 'VERIFIED' },
      ]);

      const result = await service.getAttestationLevel(agentId);
      expect(result.level).toBe(AttestationLevel.BASIC);
      expect(result.verifiedTypes).toEqual(['KUBERNETES']);
    });

    it('should return STANDARD for two verified attestation types', async () => {
      mockPrisma.attestationRecord.findMany.mockResolvedValue([
        { attestationType: 'KUBERNETES', status: 'VERIFIED' },
        { attestationType: 'BINARY_HASH', status: 'VERIFIED' },
      ]);

      const result = await service.getAttestationLevel(agentId);
      expect(result.level).toBe(AttestationLevel.STANDARD);
    });

    it('should return HIGH for three verified attestation types', async () => {
      mockPrisma.attestationRecord.findMany.mockResolvedValue([
        { attestationType: 'KUBERNETES', status: 'VERIFIED' },
        { attestationType: 'BINARY_HASH', status: 'VERIFIED' },
        { attestationType: 'TEE', status: 'VERIFIED' },
      ]);

      const result = await service.getAttestationLevel(agentId);
      expect(result.level).toBe(AttestationLevel.HIGH);
    });
  });
});
