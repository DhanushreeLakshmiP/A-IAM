/**
 * Compliance Module Spec — Sprint 17
 *
 * Tests for all compliance automation services:
 * - SOX SoD enforcement (Task 17.1)
 * - HIPAA PHI tracking (Task 17.2)
 * - GDPR/DPDPA consent & DSAR (Task 17.3)
 * - EU AI Act classification (Task 17.4)
 * - Privacy controls (Task 17.5)
 * - Compliance dashboard (Task 17.6)
 */

import { Test, TestingModule } from '@nestjs/testing';
import { NotFoundException, BadRequestException } from '@nestjs/common';
import { SoxComplianceService } from './sox-compliance.service';
import { HipaaComplianceService } from './hipaa-compliance.service';
import { GdprComplianceService } from './gdpr-compliance.service';
import { EuAiActService } from './eu-ai-act.service';
import { PrivacyControlsService } from './privacy-controls.service';
import { ComplianceDashboardService } from './compliance-dashboard.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';

// ─── Shared Mocks ────────────────────────────────────────────────────────────

const mockPrisma = {
  agent: {
    findFirst: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
    update: jest.fn(),
  },
  sodViolation: {
    create: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
    groupBy: jest.fn(),
    findFirst: jest.fn(),
  },
  soxEvidencePackage: {
    findUnique: jest.fn(),
    upsert: jest.fn(),
  },
  auditEvent: {
    findMany: jest.fn(),
    count: jest.fn(),
    groupBy: jest.fn(),
  },
  phiAccessRecord: {
    create: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
    groupBy: jest.fn(),
  },
  hipaaBreachNotification: {
    create: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
    groupBy: jest.fn(),
  },
  delegationChain: {
    findFirst: jest.fn(),
  },
  dataSubjectConsent: {
    create: jest.fn(),
    findUnique: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
    update: jest.fn(),
  },
  dataSubjectAccessRequest: {
    create: jest.fn(),
    findUnique: jest.fn(),
    update: jest.fn(),
    count: jest.fn(),
  },
  euAiActClassification: {
    create: jest.fn(),
    findFirst: jest.fn(),
    findMany: jest.fn(),
    updateMany: jest.fn(),
    count: jest.fn(),
    groupBy: jest.fn(),
  },
  cibaRequest: {
    count: jest.fn(),
  },
  privacyTokenRecord: {
    create: jest.fn(),
    findMany: jest.fn(),
  },
  revocationEvent: {
    findMany: jest.fn(),
  },
  siemForwardEvent: {
    groupBy: jest.fn(),
  },
  guardianAgent: {
    count: jest.fn(),
  },
  behavioralBaseline: {
    count: jest.fn(),
  },
  shadowAgent: {
    count: jest.fn(),
  },
};

const mockAuditService = { emit: jest.fn() };

const mockRedis = {
  set: jest.fn(),
  setex: jest.fn(),
  get: jest.fn(),
  del: jest.fn(),
  publish: jest.fn(),
};

// ─── SOX Compliance Service Tests (Task 17.1) ─────────────────────────────────

describe('SoxComplianceService', () => {
  let service: SoxComplianceService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        SoxComplianceService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<SoxComplianceService>(SoxComplianceService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('checkSod', () => {
    it('should allow action when no SoD rules match the resource', async () => {
      const result = await service.checkSod({
        agentSpiffeId: 'spiffe://test/agent',
        resource: 'non-financial-resource',
        action: 'READ',
        correlationId: 'corr-1',
      });

      expect(result.allowed).toBe(true);
      expect(result.violation).toBeUndefined();
    });

    it('should allow action when no conflicting prior actions exist', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue([]);

      const result = await service.checkSod({
        agentSpiffeId: 'spiffe://test/agent',
        resource: 'finance:payments',
        action: 'INITIATE_PAYMENT',
        correlationId: 'corr-2',
      });

      expect(result.allowed).toBe(true);
    });

    it('should block action when SoD violation detected (BLOCK enforcement)', async () => {
      // Agent previously approved a payment
      mockPrisma.auditEvent.findMany.mockResolvedValue([
        { action: 'APPROVE_PAYMENT' },
      ]);

      const mockAgent = { id: 'agent-uuid', name: 'Finance Agent' };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      mockPrisma.sodViolation.create.mockResolvedValue({ id: 'violation-1' });

      const result = await service.checkSod({
        agentSpiffeId: 'spiffe://test/finance-agent',
        resource: 'finance:payments',
        action: 'INITIATE_PAYMENT',
        correlationId: 'corr-3',
      });

      expect(result.allowed).toBe(false);
      expect(result.violation).toBeDefined();
      expect(result.violation!.ruleId).toBe('SOX-SOD-001');
      expect(mockPrisma.sodViolation.create).toHaveBeenCalledTimes(1);
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SOX_SOD_VIOLATION' }),
      );
    });
  });

  describe('getSodRules', () => {
    it('should return all built-in SoD rules', () => {
      const rules = service.getSodRules();
      expect(rules.length).toBeGreaterThan(0);
      expect(rules[0].ruleId).toBe('SOX-SOD-001');
      expect(rules[0].enforcement).toBe('BLOCK');
    });
  });

  describe('generateEvidencePackage', () => {
    it('should return existing READY package without regenerating', async () => {
      const existingPackage = {
        id: 'pkg-1', quarter: '2026-Q1', status: 'READY',
        violationCount: 5, transactionCount: 100,
      };
      mockPrisma.soxEvidencePackage.findUnique.mockResolvedValue(existingPackage);

      const result = await service.generateEvidencePackage({ quarter: '2026-Q1' });

      expect(result).toEqual(existingPackage);
      expect(mockPrisma.sodViolation.count).not.toHaveBeenCalled();
    });

    it('should generate a new evidence package for the given quarter', async () => {
      mockPrisma.soxEvidencePackage.findUnique.mockResolvedValue(null);
      mockPrisma.sodViolation.count.mockResolvedValue(3);
      mockPrisma.sodViolation.groupBy.mockResolvedValue([
        { ruleId: 'SOX-SOD-001', ruleName: 'Payment Initiation and Approval Separation', _count: { id: 3 } },
      ]);
      mockPrisma.auditEvent.count.mockResolvedValue(50);
      mockPrisma.agent.findFirst.mockResolvedValue({ id: 'system-id' });
      mockPrisma.agent.findMany.mockResolvedValue([]);
      const generatedPackage = {
        id: 'pkg-new', quarter: '2026-Q2', status: 'READY',
        violationCount: 3, transactionCount: 50,
      };
      mockPrisma.soxEvidencePackage.upsert.mockResolvedValue(generatedPackage);

      const result = await service.generateEvidencePackage({ quarter: '2026-Q2' });

      expect(result.quarter).toBe('2026-Q2');
      expect(result.status).toBe('READY');
      expect(result.violationCount).toBe(3);
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SOX_EVIDENCE_PACKAGE_GENERATED' }),
      );
    });
  });

  describe('getAgentSoxStatus', () => {
    it('should return compliant status for agent with no current quarter violations', async () => {
      mockPrisma.sodViolation.count
        .mockResolvedValueOnce(2)  // total
        .mockResolvedValueOnce(0); // current quarter
      mockPrisma.sodViolation.findFirst.mockResolvedValue(null);

      const status = await service.getAgentSoxStatus('spiffe://test/agent');

      expect(status.compliant).toBe(true);
      expect(status.violationCount).toBe(2);
      expect(status.currentQuarterViolations).toBe(0);
    });
  });
});

// ─── HIPAA Compliance Service Tests (Task 17.2) ───────────────────────────────

describe('HipaaComplianceService', () => {
  let service: HipaaComplianceService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        HipaaComplianceService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<HipaaComplianceService>(HipaaComplianceService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('logPhiAccess', () => {
    it('should log PHI access with minimum-necessary enforcement applied', async () => {
      const mockAgent = { id: 'agent-id', name: 'Health Agent', humanSponsor: { email: 'sponsor@example.com' } };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      mockPrisma.delegationChain.findFirst.mockResolvedValue(null);
      const createdRecord = {
        id: 'record-1',
        agentSpiffeId: 'spiffe://test/health-agent',
        agentId: 'agent-id',
        phiCategory: 'PATIENT_RECORD',
        resourceId: 'patient-123',
        requestedScopes: ['phi:read:name', 'phi:read:dob', 'phi:write:diagnosis'],
        grantedScopes: ['phi:read:name', 'phi:read:dob'],
        minimumNecessaryApplied: true,
        accessedAt: new Date(),
        correlationId: 'corr-1',
      };
      mockPrisma.phiAccessRecord.create.mockResolvedValue(createdRecord);

      const result = await service.logPhiAccess({
        agentSpiffeId: 'spiffe://test/health-agent',
        phiCategory: 'PATIENT_RECORD',
        resourceId: 'patient-123',
        requestedScopes: ['phi:read:name', 'phi:read:dob', 'phi:write:diagnosis'],
        correlationId: 'corr-1',
      });

      expect(result.record.minimumNecessaryApplied).toBe(true);
      expect(result.minimumNecessary.minimizationApplied).toBe(true);
      expect(result.minimumNecessary.removedScopes).toContain('phi:write:diagnosis');
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'HIPAA_PHI_ACCESS' }),
      );
    });

    it('should not apply minimum necessary when all scopes are within bounds', async () => {
      const mockAgent = { id: 'agent-id', name: 'Health Agent', humanSponsor: { email: 'sponsor@example.com' } };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      mockPrisma.delegationChain.findFirst.mockResolvedValue(null);
      const createdRecord = {
        id: 'record-2',
        minimumNecessaryApplied: false,
        accessedAt: new Date(),
      };
      mockPrisma.phiAccessRecord.create.mockResolvedValue(createdRecord);

      const result = await service.logPhiAccess({
        agentSpiffeId: 'spiffe://test/health-agent',
        phiCategory: 'PRESCRIPTION',
        resourceId: 'rx-456',
        requestedScopes: ['phi:read:medication', 'phi:read:dosage'],
        correlationId: 'corr-2',
      });

      expect(result.minimumNecessary.minimizationApplied).toBe(false);
      expect(result.minimumNecessary.removedScopes).toHaveLength(0);
    });
  });

  describe('getPhiCategories', () => {
    it('should return all defined PHI categories', () => {
      const categories = service.getPhiCategories();
      expect(Object.keys(categories)).toContain('PATIENT_RECORD');
      expect(Object.keys(categories)).toContain('PRESCRIPTION');
      expect(Object.keys(categories)).toContain('LAB_RESULT');
    });
  });
});

// ─── GDPR/DPDPA Compliance Service Tests (Task 17.3) ─────────────────────────

describe('GdprComplianceService', () => {
  let service: GdprComplianceService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        GdprComplianceService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<GdprComplianceService>(GdprComplianceService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('recordConsent', () => {
    it('should record consent and emit audit event', async () => {
      const mockAgent = { id: 'agent-id', name: 'Data Agent' };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      const createdConsent = {
        id: 'consent-1',
        subjectId: 'subject-abc',
        agentSpiffeId: 'spiffe://test/data-agent',
        legalBasis: 'CONSENT',
        active: true,
        grantedAt: new Date(),
        correlationId: 'corr-consent-1',
      };
      mockPrisma.dataSubjectConsent.create.mockResolvedValue(createdConsent);

      const result = await service.recordConsent({
        subjectId: 'subject-abc',
        agentSpiffeId: 'spiffe://test/data-agent',
        legalBasis: 'CONSENT',
        purposes: ['marketing', 'analytics'],
        dataCategories: ['BEHAVIORAL_DATA'],
        consentVersion: '1.0',
      });

      expect(result.id).toBe('consent-1');
      expect(result.active).toBe(true);
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'GDPR_CONSENT_RECORDED' }),
      );
    });

    it('should throw NotFoundException when agent not found', async () => {
      mockPrisma.agent.findFirst.mockResolvedValue(null);

      await expect(service.recordConsent({
        subjectId: 'subject-xyz',
        agentSpiffeId: 'spiffe://nonexistent/agent',
        legalBasis: 'CONSENT',
        purposes: ['test'],
        dataCategories: ['CONTACT_DATA'],
        consentVersion: '1.0',
      })).rejects.toThrow(NotFoundException);
    });
  });

  describe('checkDataResidency', () => {
    it('should allow when current residency matches required', async () => {
      const result = await service.checkDataResidency({
        agentSpiffeId: 'spiffe://test/agent',
        requiredResidency: 'EU',
        currentResidency: 'EU',
        dataCategories: ['CONTACT_DATA'],
      });

      expect(result.allowed).toBe(true);
    });

    it('should deny when special category data crosses regions', async () => {
      const result = await service.checkDataResidency({
        agentSpiffeId: 'spiffe://test/agent',
        requiredResidency: 'EU',
        currentResidency: 'US',
        dataCategories: ['HEALTH_DATA'],
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('Special category data');
    });

    it('should allow when no current residency constraint', async () => {
      const result = await service.checkDataResidency({
        agentSpiffeId: 'spiffe://test/agent',
        requiredResidency: 'EU',
      });

      expect(result.allowed).toBe(true);
    });
  });

  describe('submitDsar', () => {
    it('should create DSAR with 30-day SLA', async () => {
      const dsar = {
        id: 'dsar-1',
        subjectId: 'subject-test',
        requestType: 'ACCESS',
        status: 'RECEIVED',
        dueAt: new Date(Date.now() + 30 * 24 * 60 * 60 * 1000),
        agentAccessIds: [],
        receivedAt: new Date(),
      };
      mockPrisma.dataSubjectAccessRequest.create.mockResolvedValue(dsar);
      mockPrisma.dataSubjectAccessRequest.findUnique.mockResolvedValue(dsar);
      mockPrisma.phiAccessRecord.findMany.mockResolvedValue([]);
      mockPrisma.dataSubjectConsent.findMany.mockResolvedValue([]);
      mockPrisma.dataSubjectAccessRequest.update.mockResolvedValue({
        ...dsar, status: 'COMPLETED', agentAccessIds: [], completedAt: new Date(),
      });
      mockPrisma.agent.findFirst.mockResolvedValue({ id: 'system-id' });

      const result = await service.submitDsar({ subjectId: 'subject-test', requestType: 'ACCESS' });

      expect(result.status).toBe('COMPLETED'); // processDsar is called automatically
      expect(result.subjectId).toBe('subject-test');
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'GDPR_DSAR_SUBMITTED' }),
      );
    });
  });
});

// ─── EU AI Act Service Tests (Task 17.4) ──────────────────────────────────────

describe('EuAiActService', () => {
  let service: EuAiActService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        EuAiActService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
      ],
    }).compile();

    service = module.get<EuAiActService>(EuAiActService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('classifyAgent', () => {
    it('should classify HIGH-risk agent with CIBA escalation required', async () => {
      const mockAgent = { id: 'agent-id', name: 'HR Agent', humanSponsor: { email: 'sponsor@example.com' } };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      mockPrisma.euAiActClassification.updateMany.mockResolvedValue({ count: 0 });
      const classification = {
        id: 'class-1',
        agentSpiffeId: 'spiffe://test/hr-agent',
        agentId: 'agent-id',
        riskTier: 'HIGH',
        requiresCibaEscalation: true,
        humanOversightMechanisms: ['CIBA_ESCALATION', 'HUMAN_REVIEW_BEFORE_DEPLOYMENT', 'REAL_TIME_MONITORING', 'OVERRIDE_CAPABILITY'],
        classifiedAt: new Date(),
        active: true,
      };
      mockPrisma.euAiActClassification.create.mockResolvedValue(classification);
      mockPrisma.agent.update.mockResolvedValue({});

      const result = await service.classifyAgent({
        agentSpiffeId: 'spiffe://test/hr-agent',
        riskTier: 'HIGH',
        rationale: 'Used in employment decisions',
        useCaseCategory: 'EMPLOYMENT',
      });

      expect(result.riskTier).toBe('HIGH');
      expect(result.requiresCibaEscalation).toBe(true);
      // All required HIGH-risk mechanisms should be present
      expect(result.humanOversightMechanisms).toContain('CIBA_ESCALATION');
      expect(result.humanOversightMechanisms).toContain('OVERRIDE_CAPABILITY');
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'EU_AI_ACT_CLASSIFICATION' }),
      );
    });

    it('should classify MINIMAL-risk agent without CIBA escalation', async () => {
      const mockAgent = { id: 'agent-id', name: 'FAQ Agent', humanSponsor: { email: 'sponsor@example.com' } };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      mockPrisma.euAiActClassification.updateMany.mockResolvedValue({ count: 0 });
      const classification = {
        id: 'class-2',
        riskTier: 'MINIMAL',
        requiresCibaEscalation: false,
        classifiedAt: new Date(),
        active: true,
        agentSpiffeId: 'spiffe://test/faq-agent',
        agentId: 'agent-id',
        humanOversightMechanisms: [],
      };
      mockPrisma.euAiActClassification.create.mockResolvedValue(classification);

      const result = await service.classifyAgent({
        agentSpiffeId: 'spiffe://test/faq-agent',
        riskTier: 'MINIMAL',
        rationale: 'Simple FAQ chatbot with no consequential decisions',
      });

      expect(result.riskTier).toBe('MINIMAL');
      expect(result.requiresCibaEscalation).toBe(false);
    });

    it('should throw NotFoundException when agent not found', async () => {
      mockPrisma.agent.findFirst.mockResolvedValue(null);

      await expect(service.classifyAgent({
        agentSpiffeId: 'spiffe://nonexistent/agent',
        riskTier: 'HIGH',
        rationale: 'Test',
      })).rejects.toThrow(NotFoundException);
    });
  });
});

// ─── Privacy Controls Service Tests (Task 17.5) ───────────────────────────────

describe('PrivacyControlsService', () => {
  let service: PrivacyControlsService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        PrivacyControlsService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<PrivacyControlsService>(PrivacyControlsService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('minimizeClaims', () => {
    it('should strip PII fields from cross-domain exchange', () => {
      const result = service.minimizeClaims({
        agentSpiffeId: 'spiffe://test/agent',
        targetAudience: 'external-service',
        requestedClaims: {
          sub: 'agent-spiffe-id',
          iss: 'https://agentiam.local',
          iat: Date.now(),
          exp: Date.now() + 3600,
          email: 'user@example.com',
          phone_number: '+1234567890',
          scope: 'read:data',
          spiffe_id: 'spiffe://test/agent',
        },
        isCrossDomain: true,
        correlationId: 'corr-1',
      });

      expect(result.piiStripped).toBe(true);
      expect(result.strippedClaims).toContain('email');
      expect(result.strippedClaims).toContain('phone_number');
      expect(result.minimizedClaims).not.toHaveProperty('email');
      expect(result.minimizedClaims).not.toHaveProperty('phone_number');
      expect(result.minimizedClaims).toHaveProperty('sub');
      expect(result.minimizedClaims).toHaveProperty('scope');
      expect(result.opaqueTokenRecommended).toBe(true);
    });

    it('should strip PII even in same-domain context', () => {
      const result = service.minimizeClaims({
        agentSpiffeId: 'spiffe://test/agent',
        targetAudience: 'internal-service',
        requestedClaims: {
          sub: 'user-id',
          email: 'user@example.com',
          name: 'John Doe',
          scope: 'read:audit',
        },
        isCrossDomain: false,
      });

      expect(result.strippedClaims).toContain('email');
      expect(result.strippedClaims).toContain('name');
      expect(result.minimizedClaims).toHaveProperty('sub');
      expect(result.minimizedClaims).toHaveProperty('scope');
    });

    it('should keep all required claims (sub, iss, iat, exp, jti, aud)', () => {
      const result = service.minimizeClaims({
        agentSpiffeId: 'spiffe://test/agent',
        targetAudience: 'external-service',
        requestedClaims: {
          sub: 'agent',
          iss: 'https://agentiam.local',
          iat: 1234567890,
          exp: 1234571490,
          jti: 'unique-token-id',
          aud: 'external-service',
        },
        isCrossDomain: true,
      });

      expect(result.minimizedClaims).toHaveProperty('sub');
      expect(result.minimizedClaims).toHaveProperty('iss');
      expect(result.minimizedClaims).toHaveProperty('iat');
      expect(result.minimizedClaims).toHaveProperty('exp');
      expect(result.minimizedClaims).toHaveProperty('jti');
      expect(result.minimizedClaims).toHaveProperty('aud');
      expect(result.piiStripped).toBe(false);
    });
  });

  describe('issueOpaqueToken', () => {
    it('should issue an opaque token and store in Redis', async () => {
      const mockAgent = { id: 'agent-id' };
      mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
      mockPrisma.privacyTokenRecord.create.mockResolvedValue({ id: 'token-record-1' });

      const result = await service.issueOpaqueToken({
        agentSpiffeId: 'spiffe://test/agent',
        scopes: ['read:data'],
        audience: 'resource-server',
        ttlSeconds: 3600,
        correlationId: 'corr-opaque',
      });

      expect(result.token).toBeTruthy();
      expect(result.tokenId).toBeTruthy();
      expect(result.tokenType).toBe('opaque');
      expect(result.expiresIn).toBe(3600);
      expect(result.introspectionEndpoint).toBe('/v1/privacy/tokens/introspect');
      expect(mockRedis.setex).toHaveBeenCalled();
    });
  });

  describe('stripPiiForCrossDomainExchange', () => {
    it('should strip all PII fields from claim set', () => {
      const { sanitizedClaims, strippedFields } = service.stripPiiForCrossDomainExchange({
        sub: 'agent-id',
        email: 'agent@example.com',
        given_name: 'AI',
        family_name: 'Agent',
        scope: 'read:data',
        spiffe_id: 'spiffe://test/agent',
      });

      expect(strippedFields).toContain('email');
      expect(strippedFields).toContain('given_name');
      expect(strippedFields).toContain('family_name');
      expect(sanitizedClaims).toHaveProperty('sub');
      expect(sanitizedClaims).toHaveProperty('scope');
      expect(sanitizedClaims).toHaveProperty('spiffe_id');
      expect(sanitizedClaims).not.toHaveProperty('email');
    });

    it('should return unchanged claims when no PII present', () => {
      const { sanitizedClaims, strippedFields } = service.stripPiiForCrossDomainExchange({
        sub: 'agent-id',
        scope: 'read:data',
        iat: 1234567890,
        exp: 1234571490,
      });

      expect(strippedFields).toHaveLength(0);
      expect(Object.keys(sanitizedClaims)).toHaveLength(4);
    });
  });

  describe('introspectOpaqueToken', () => {
    it('should return inactive for expired/missing token', async () => {
      mockRedis.get.mockResolvedValue(null);

      const result = await service.introspectOpaqueToken('invalid-token');

      expect(result.active).toBe(false);
    });
  });
});
