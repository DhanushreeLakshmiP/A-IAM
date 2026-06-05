/**
 * CibaService Unit Tests — Sprint 10
 *
 * Tests covering:
 * - Task 10.1: CIBA flow initiation and polling
 * - Task 10.2: Risk-based CIBA escalation policy evaluation
 * - Task 10.3: CIBA timeout and fallback handling
 *
 * Acceptance criteria:
 * - CIBA request sent; human receives push; approve/deny propagated
 * - Low-risk actions proceed without CIBA; high-risk actions trigger CIBA
 * - Timeout triggers denial; retry available; timeout duration configurable
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UnauthorizedException, BadRequestException } from '@nestjs/common';
import { CibaService } from './ciba.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

describe('CibaService', () => {
  let service: CibaService;

  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/ciba-test-1';
  const agentId = 'agent-uuid-ciba-test';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'ciba-test-agent',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    autonomyLevel: 'FULLY_AUTONOMOUS',
    deploymentEnvironment: 'PRODUCTION',
    humanSponsor: { email: 'sponsor@acme.com' },
    capabilityManifest: { riskTier: 'HIGH' },
  };

  const mockPrisma: any = {
    agent: {
      findFirst: jest.fn(),
      findUnique: jest.fn(),
    },
    cibaRequest: {
      create: jest.fn().mockResolvedValue({}),
      findUnique: jest.fn(),
      update: jest.fn().mockResolvedValue({}),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.keycloak.baseUrl') return 'http://localhost:8080';
      if (key === 'app.keycloak.realm') return 'agentiam';
      if (key === 'app.keycloak.clientId') return 'agentiam-server';
      if (key === 'app.keycloak.clientSecret') return 'test-secret';
      if (key === 'app.trustDomain') return 'agentiam.local';
      return defaultValue;
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        CibaService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<CibaService>(CibaService);
    jest.clearAllMocks();
    mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
    mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
  });

  // ─── Task 10.1: CIBA Flow Integration ──────────────────────────────────

  describe('initiateCibaRequest (Task 10.1)', () => {
    it('should initiate a CIBA request and return auth_req_id', async () => {
      const result = await service.initiateCibaRequest({
        agentSpiffeId: spiffeId,
        agentId,
        loginHint: 'sponsor@acme.com',
        bindingMessage: 'Agent requests access to financial database',
        requestedScopes: ['data:read', 'data:write'],
        resource: 'financial-db',
        action: 'write',
        correlationId: 'corr-123',
      });

      expect(result.authReqId).toBeDefined();
      expect(result.interval).toBeGreaterThan(0);
      expect(result.expiresIn).toBeGreaterThan(0);
      expect(result.issuedAt).toBeInstanceOf(Date);
      expect(result.expiresAt).toBeInstanceOf(Date);
    });

    it('should persist the CIBA request in the database', async () => {
      await service.initiateCibaRequest({
        agentSpiffeId: spiffeId,
        agentId,
        loginHint: 'sponsor@acme.com',
        bindingMessage: 'Test action',
        requestedScopes: ['data:read'],
        resource: 'test-resource',
        action: 'read',
        correlationId: 'corr-456',
      });

      expect(mockPrisma.cibaRequest.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentSpiffeId: spiffeId,
            loginHint: 'sponsor@acme.com',
            status: 'PENDING',
          }),
        }),
      );
    });

    it('should emit CIBA_AUTH_INITIATED audit event', async () => {
      await service.initiateCibaRequest({
        agentSpiffeId: spiffeId,
        agentId,
        loginHint: 'sponsor@acme.com',
        bindingMessage: 'Test action',
        requestedScopes: ['data:read'],
        resource: 'test-resource',
        action: 'read',
        correlationId: 'corr-789',
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId,
          action: 'CIBA_AUTH_INITIATED',
          authorizationDecision: 'ESCALATE',
        }),
      );
    });

    it('should reject request for inactive agent', async () => {
      mockPrisma.agent.findFirst.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(
        service.initiateCibaRequest({
          agentSpiffeId: spiffeId,
          agentId,
          loginHint: 'sponsor@acme.com',
          bindingMessage: 'Test',
          requestedScopes: ['data:read'],
          resource: 'test',
          action: 'read',
          correlationId: 'corr-xyz',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject request for unregistered agent', async () => {
      mockPrisma.agent.findFirst.mockResolvedValue(null);

      await expect(
        service.initiateCibaRequest({
          agentSpiffeId: 'spiffe://unknown/agent',
          agentId: 'unknown',
          loginHint: 'sponsor@acme.com',
          bindingMessage: 'Test',
          requestedScopes: ['data:read'],
          resource: 'test',
          action: 'read',
          correlationId: 'corr-xyz',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });
  });

  describe('approveCibaRequest (Task 10.1)', () => {
    it('should approve a pending CIBA request and return access token', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue({
        authReqId: 'ciba-test-123',
        agentId,
        agentSpiffeId: spiffeId,
        loginHint: 'sponsor@acme.com',
        bindingMessage: 'Test',
        requestedScopes: ['data:read'],
        resource: 'test-resource',
        action: 'read',
        status: 'PENDING',
        correlationId: 'corr-123',
        expiresAt: new Date(Date.now() + 60000),
      });

      const result = await service.approveCibaRequest('ciba-test-123');

      expect(result.status).toBe('APPROVED');
      expect(result.accessToken).toBeDefined();
      expect(result.tokenType).toBe('Bearer');
      expect(result.expiresIn).toBe(900);
    });

    it('should reject approval of already-resolved request', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue({
        authReqId: 'ciba-resolved',
        status: 'DENIED',
      });

      await expect(
        service.approveCibaRequest('ciba-resolved'),
      ).rejects.toThrow(BadRequestException);
    });

    it('should emit CIBA_AUTH_APPROVED audit event', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue({
        authReqId: 'ciba-test-456',
        agentId,
        agentSpiffeId: spiffeId,
        loginHint: 'sponsor@acme.com',
        requestedScopes: ['data:read'],
        resource: 'test-resource',
        action: 'read',
        status: 'PENDING',
        correlationId: 'corr-456',
        expiresAt: new Date(Date.now() + 60000),
      });

      await service.approveCibaRequest('ciba-test-456');

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'CIBA_AUTH_APPROVED',
          authorizationDecision: 'ALLOW',
        }),
      );
    });
  });

  describe('denyCibaRequest (Task 10.1)', () => {
    it('should deny a pending CIBA request', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue({
        authReqId: 'ciba-deny-123',
        agentId,
        agentSpiffeId: spiffeId,
        loginHint: 'sponsor@acme.com',
        requestedScopes: ['data:read'],
        resource: 'test-resource',
        action: 'read',
        status: 'PENDING',
        correlationId: 'corr-123',
        expiresAt: new Date(Date.now() + 60000),
      });

      const result = await service.denyCibaRequest('ciba-deny-123');

      expect(result.status).toBe('DENIED');
      expect(result.error).toContain('denied');
    });
  });

  // ─── Task 10.2: Risk-Based CIBA Escalation ─────────────────────────────

  describe('evaluateEscalation (Task 10.2)', () => {
    it('should require CIBA for CRITICAL action sensitivity', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'financial-db',
        'delete',
        { actionSensitivity: 'CRITICAL' },
      );

      expect(result.escalationRequired).toBe(true);
      expect(result.triggeredPolicy).toBeDefined();
      expect(result.triggeredPolicy!.id).toBe('critical-action-sensitivity');
    });

    it('should require CIBA for HIGH action sensitivity', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'financial-db',
        'write',
        { actionSensitivity: 'HIGH' },
      );

      expect(result.escalationRequired).toBe(true);
      expect(result.triggeredPolicy!.id).toBe('high-action-sensitivity');
    });

    it('should require CIBA for high-value transactions (>= $10,000)', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'payment-api',
        'transfer',
        { transactionValue: 15000 },
      );

      expect(result.escalationRequired).toBe(true);
      expect(result.triggeredPolicy!.id).toBe('high-value-transaction');
    });

    it('should NOT require CIBA for low-value transactions (< $10,000)', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'payment-api',
        'transfer',
        { transactionValue: 500 },
      );

      expect(result.escalationRequired).toBe(false);
    });

    it('should require CIBA for CRITICAL risk tier agents', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'any-resource',
        'any-action',
        { agentRiskTier: 'CRITICAL' },
      );

      expect(result.escalationRequired).toBe(true);
      expect(result.triggeredPolicy!.id).toBe('critical-risk-tier');
    });

    it('should require CIBA for RESTRICTED data classification', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'pii-database',
        'read',
        { dataClassification: 'RESTRICTED' },
      );

      expect(result.escalationRequired).toBe(true);
      expect(result.triggeredPolicy!.id).toBe('restricted-data-classification');
    });

    it('should NOT require CIBA for LOW sensitivity actions', async () => {
      const result = await service.evaluateEscalation(
        spiffeId,
        'logs-api',
        'read',
        { actionSensitivity: 'LOW' },
      );

      expect(result.escalationRequired).toBe(false);
    });

    it('should emit CIBA_ESCALATION_EVALUATED audit event', async () => {
      await service.evaluateEscalation(
        spiffeId,
        'test-resource',
        'test-action',
        { actionSensitivity: 'CRITICAL' },
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'CIBA_ESCALATION_EVALUATED',
        }),
      );
    });
  });

  describe('escalation policy management (Task 10.2)', () => {
    it('should list default escalation policies', () => {
      const policies = service.listEscalationPolicies();

      expect(policies.length).toBeGreaterThanOrEqual(6);
      expect(policies[0].priority).toBeLessThanOrEqual(policies[1].priority);
    });

    it('should register a custom escalation policy', () => {
      service.registerEscalationPolicy({
        id: 'custom-test-policy',
        name: 'Custom Test Policy',
        description: 'Test policy for unit tests',
        conditions: [
          { attribute: 'action_type' as any, operator: 'equals', value: 'custom_action' },
        ],
        enabled: true,
        priority: 50,
      });

      const policies = service.listEscalationPolicies();
      expect(policies.find((p) => p.id === 'custom-test-policy')).toBeDefined();
    });

    it('should remove an escalation policy', () => {
      service.registerEscalationPolicy({
        id: 'temp-policy',
        name: 'Temporary',
        description: 'Will be removed',
        conditions: [],
        enabled: true,
        priority: 99,
      });

      const removed = service.removeEscalationPolicy('temp-policy');
      expect(removed).toBe(true);

      const policies = service.listEscalationPolicies();
      expect(policies.find((p) => p.id === 'temp-policy')).toBeUndefined();
    });
  });

  // ─── Task 10.3: CIBA Timeout and Fallback ───────────────────────────────

  describe('timeout configuration (Task 10.3)', () => {
    it('should return default timeout config', () => {
      const config = service.getTimeoutConfig();

      expect(config.defaultTimeoutSeconds).toBe(120);
      expect(config.maxTimeoutSeconds).toBe(600);
      expect(config.maxRetries).toBe(3);
      expect(config.timeoutFallback).toBe('DENY');
    });

    it('should allow updating timeout configuration', () => {
      const updated = service.setTimeoutConfig({
        defaultTimeoutSeconds: 60,
        maxRetries: 5,
      });

      expect(updated.defaultTimeoutSeconds).toBe(60);
      expect(updated.maxRetries).toBe(5);
      expect(updated.timeoutFallback).toBe('DENY');
    });

    it('should clamp timeout to max allowed', () => {
      const updated = service.setTimeoutConfig({
        defaultTimeoutSeconds: 9999,
      });

      expect(updated.defaultTimeoutSeconds).toBeLessThanOrEqual(updated.maxTimeoutSeconds);
    });
  });

  describe('pollCibaResult with timeout (Task 10.3)', () => {
    it('should return EXPIRED for timed-out requests', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue({
        authReqId: 'ciba-expired',
        agentId,
        correlationId: 'corr-expired',
        resource: 'test-resource',
        action: 'read',
        status: 'PENDING',
        retryCount: 0,
        expiresAt: new Date(Date.now() - 10000), // Already expired
      });

      const result = await service.pollCibaResult('ciba-expired');

      expect(result.status).toBe('EXPIRED');
      expect(result.error).toContain('expired');
    });

    it('should return already-resolved status without re-polling', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue({
        authReqId: 'ciba-already-approved',
        status: 'APPROVED',
      });

      const result = await service.pollCibaResult('ciba-already-approved');

      expect(result.status).toBe('APPROVED');
    });

    it('should throw for non-existent CIBA request', async () => {
      mockPrisma.cibaRequest.findUnique.mockResolvedValue(null);

      await expect(
        service.pollCibaResult('non-existent'),
      ).rejects.toThrow(BadRequestException);
    });
  });
});
