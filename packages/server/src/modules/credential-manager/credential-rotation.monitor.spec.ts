/**
 * CredentialRotationMonitor Unit Tests — Sprint 4
 *
 * Tests covering:
 * - Task 4.6: Credential rotation monitor with alerts and auto-retry
 *
 * Acceptance criteria:
 * - Failed rotations trigger alerts
 * - Retry succeeds within 3 attempts
 * - Dead-letter queue for persistent failures
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { CredentialRotationMonitor } from './credential-rotation.monitor';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';

describe('CredentialRotationMonitor', () => {
  let monitor: CredentialRotationMonitor;

  const agentId = 'agent-uuid-rotation';
  const spiffeId = 'spiffe://agentiam.local/acme/team/autonomous/rottest';

  const mockPrisma: any = {
    agentCredential: {
      findMany: jest.fn(),
      findUnique: jest.fn(),
      create: jest.fn().mockResolvedValue({ id: 'new-cred-id' }),
      update: jest.fn().mockResolvedValue({}),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockSpireService = {
    buildX509SvidMetadata: jest.fn().mockReturnValue({
      spiffeId,
      fingerprint: 'new-fingerprint-abc',
      expiresAt: new Date(Date.now() + 3600 * 1000),
      ttlSeconds: 3600,
      entryId: 'rotated-entry',
    }),
    issueJwtSvid: jest.fn().mockResolvedValue({
      spiffeId,
      token: 'new.jwt.token',
      fingerprint: 'new-jwt-fingerprint',
      audience: ['https://api.local'],
      expiresAt: new Date(Date.now() + 900 * 1000),
      ttlSeconds: 900,
    }),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.credential.retryBaseDelayMs') return 0; // No delay in tests
      return defaultValue;
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        CredentialRotationMonitor,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: SpireService, useValue: mockSpireService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    monitor = module.get<CredentialRotationMonitor>(CredentialRotationMonitor);
    jest.clearAllMocks();
  });

  afterEach(() => {
    monitor.onModuleDestroy();
  });

  describe('checkAndRotateExpiring', () => {
    it('should return empty array when no credentials are expiring', async () => {
      mockPrisma.agentCredential.findMany.mockResolvedValue([]);

      const results = await monitor.checkAndRotateExpiring();

      expect(results).toEqual([]);
    });

    it('should rotate X509_SVID credentials approaching expiration', async () => {
      mockPrisma.agentCredential.findMany.mockResolvedValue([
        {
          id: 'cred-expiring',
          agentId,
          credentialType: 'X509_SVID',
          status: 'ACTIVE',
          fingerprint: 'old-fingerprint',
          expiresAt: new Date(Date.now() + 60 * 1000), // expires in 60s
          metadata: {},
          agent: { id: agentId, spiffeId, status: 'ACTIVE' },
        },
      ]);

      const results = await monitor.checkAndRotateExpiring();

      expect(results).toHaveLength(1);
      expect(results[0].status).toBe('ROTATED');
      expect(results[0].previousFingerprint).toBe('old-fingerprint');
      expect(results[0].newFingerprint).toBeDefined();
    });

    it('should rotate JWT_SVID credentials approaching expiration', async () => {
      mockPrisma.agentCredential.findMany.mockResolvedValue([
        {
          id: 'jwt-cred-expiring',
          agentId,
          credentialType: 'JWT_SVID',
          status: 'ACTIVE',
          fingerprint: 'old-jwt-fp',
          expiresAt: new Date(Date.now() + 30 * 1000),
          metadata: { audience: ['https://api.local'] },
          agent: { id: agentId, spiffeId, status: 'ACTIVE' },
        },
      ]);

      const results = await monitor.checkAndRotateExpiring();

      expect(results).toHaveLength(1);
      expect(results[0].status).toBe('ROTATED');
      expect(results[0].credentialType).toBe('JWT_SVID');
    });

    it('should emit audit event on successful rotation', async () => {
      mockPrisma.agentCredential.findMany.mockResolvedValue([
        {
          id: 'cred-audit',
          agentId,
          credentialType: 'X509_SVID',
          status: 'ACTIVE',
          fingerprint: 'old-fp',
          expiresAt: new Date(Date.now() + 60 * 1000),
          metadata: {},
          agent: { id: agentId, spiffeId, status: 'ACTIVE' },
        },
      ]);

      await monitor.checkAndRotateExpiring();

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'CREDENTIAL_ROTATED',
        }),
      );
    });
  });

  describe('dead letter queue', () => {
    it('should dead-letter credentials after max retry attempts', async () => {
      // Make SPIRE fail to trigger retries
      mockSpireService.buildX509SvidMetadata.mockImplementation(() => {
        throw new Error('SPIRE unavailable');
      });

      mockPrisma.agentCredential.findMany.mockResolvedValue([
        {
          id: 'cred-failing',
          agentId,
          credentialType: 'X509_SVID',
          status: 'ACTIVE',
          fingerprint: 'old-fp',
          expiresAt: new Date(Date.now() + 60 * 1000),
          metadata: {},
          agent: { id: agentId, spiffeId, status: 'ACTIVE' },
        },
      ]);

      const results = await monitor.checkAndRotateExpiring();

      expect(results).toHaveLength(1);
      expect(results[0].status).toBe('DEAD_LETTERED');
      expect(results[0].error).toContain('SPIRE unavailable');

      // Verify dead-letter queue
      const dlq = monitor.getDeadLetterQueue();
      expect(dlq).toHaveLength(1);
      expect(dlq[0].credentialId).toBe('cred-failing');

      // Restore mock
      mockSpireService.buildX509SvidMetadata.mockReturnValue({
        spiffeId,
        fingerprint: 'new-fingerprint-abc',
        expiresAt: new Date(Date.now() + 3600 * 1000),
        ttlSeconds: 3600,
        entryId: 'rotated-entry',
      });
    });

    it('should mark credential as ROTATION_PENDING when dead-lettered', async () => {
      mockSpireService.buildX509SvidMetadata.mockImplementation(() => {
        throw new Error('SPIRE unavailable');
      });

      mockPrisma.agentCredential.findMany.mockResolvedValue([
        {
          id: 'cred-pending',
          agentId,
          credentialType: 'X509_SVID',
          status: 'ACTIVE',
          fingerprint: 'old-fp',
          expiresAt: new Date(Date.now() + 60 * 1000),
          metadata: {},
          agent: { id: agentId, spiffeId, status: 'ACTIVE' },
        },
      ]);

      await monitor.checkAndRotateExpiring();

      expect(mockPrisma.agentCredential.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'ROTATION_PENDING' },
        }),
      );

      mockSpireService.buildX509SvidMetadata.mockReturnValue({
        spiffeId,
        fingerprint: 'new-fingerprint-abc',
        expiresAt: new Date(Date.now() + 3600 * 1000),
        ttlSeconds: 3600,
        entryId: 'rotated-entry',
      });
    });
  });

  describe('getStatus', () => {
    it('should return monitor status', () => {
      const status = monitor.getStatus();

      expect(status.running).toBe(true);
      expect(status.maxRetryAttempts).toBe(3);
      expect(status.deadLetterQueueSize).toBe(0);
      expect(status.rotationThresholdSeconds).toBe(300);
    });
  });
});
