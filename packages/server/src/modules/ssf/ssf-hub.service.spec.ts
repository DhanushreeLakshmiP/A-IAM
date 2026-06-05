/**
 * SSF Hub Service Unit Tests — Sprint 13
 *
 * Tests covering:
 * - Task 13.1: SSF Hub event receiving, storing, and distribution
 * - Task 13.2: CAEP signal processing (session-revoked, token-revoked, credential-change, risk-level-change)
 * - Task 13.3: RISC signal processing (account-disabled, credential-compromise, suspicious-activity)
 * - Task 13.4: Remediation engine (terminate sessions, discard tokens, reduce privileges)
 * - Task 13.5: Subscriber registration for platform components
 * - Task 13.6: End-to-end signal processing verification
 *
 * Acceptance criteria:
 * - SSF Hub accepts events via standard SSF API; subscribers registered; events distributed within < 5s
 * - CAEP signals received and processed; subscribers notified; signal types correctly parsed
 * - RISC signals processed; high-severity signals trigger immediate remediation workflow
 * - Remediation actions execute within < 30s; cached tokens invalidated; sessions terminated
 * - All components subscribe to relevant signal types; heartbeat monitoring
 * - End-to-end: credential compromise → RISC signal → automatic remediation → access revoked → audit entry
 */

import { Test, TestingModule } from '@nestjs/testing';
import { SsfHubService } from './ssf-hub.service';
import { CaepProcessorService } from './caep-processor.service';
import { RiscProcessorService } from './risc-processor.service';
import { RemediationEngineService } from './remediation-engine.service';
import { SsfSubscriberService } from './ssf-subscriber.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';

describe('SSF Hub (Sprint 13)', () => {
  let hubService: SsfHubService;
  let caepProcessor: CaepProcessorService;
  let riscProcessor: RiscProcessorService;
  let remediationEngine: RemediationEngineService;
  let subscriberService: SsfSubscriberService;

  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/ssf-test-1';
  const agentId = 'agent-uuid-ssf-test';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'ssf-test-agent',
    status: 'ACTIVE',
    autonomyLevel: 'FULLY_AUTONOMOUS',
    attestationLevel: 'STANDARD',
  };

  const mockPrisma: any = {
    ssfEvent: {
      create: jest.fn().mockImplementation((args) => ({
        id: args.data.id || 'event-uuid',
        ...args.data,
        issuedAt: new Date(),
      })),
      update: jest.fn().mockResolvedValue({}),
      findUnique: jest.fn(),
      findFirst: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    ssfSubscriber: {
      create: jest.fn().mockImplementation((args) => ({
        id: 'sub-uuid',
        ...args.data,
        registeredAt: new Date(),
        updatedAt: new Date(),
      })),
      update: jest.fn().mockImplementation((args) => ({
        id: args.where.id,
        ...args.data,
        failureCount: args.data.failureCount?.increment
          ? 1
          : args.data.failureCount || 0,
      })),
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      delete: jest.fn().mockResolvedValue({}),
      count: jest.fn().mockResolvedValue(0),
    },
    ssfRemediation: {
      create: jest.fn().mockResolvedValue({}),
      findMany: jest.fn().mockResolvedValue([]),
    },
    agent: {
      findUnique: jest.fn().mockResolvedValue(mockAgent),
      update: jest.fn().mockResolvedValue(mockAgent),
    },
    agentCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 2 }),
    },
    jitCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
    },
    auditEvent: {
      create: jest.fn().mockResolvedValue({}),
      findFirst: jest.fn().mockResolvedValue(null),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockRedis: any = {
    setex: jest.fn().mockResolvedValue('OK'),
    del: jest.fn().mockResolvedValue(1),
    keys: jest.fn().mockResolvedValue([]),
    publish: jest.fn().mockResolvedValue(1),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        SsfHubService,
        CaepProcessorService,
        RiscProcessorService,
        RemediationEngineService,
        SsfSubscriberService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    hubService = module.get<SsfHubService>(SsfHubService);
    caepProcessor = module.get<CaepProcessorService>(CaepProcessorService);
    riscProcessor = module.get<RiscProcessorService>(RiscProcessorService);
    remediationEngine = module.get<RemediationEngineService>(RemediationEngineService);
    subscriberService = module.get<SsfSubscriberService>(SsfSubscriberService);
    jest.clearAllMocks();
    mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
  });

  // ─── Task 13.1: SSF Hub Service ──────────────────────────────────────────

  describe('SSF Hub — publishEvent (Task 13.1)', () => {
    it('should accept and process a valid CAEP event', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      const result = await hubService.publishEvent({
        signalType: 'session-revoked',
        severity: 'HIGH',
        subjectId: spiffeId,
        subjectType: 'agent',
        payload: { sessionId: 'sess-123', reason: 'Manual revocation' },
        correlationId: 'corr-ssf-1',
      });

      expect(result.eventId).toBeDefined();
      expect(result.signalType).toBe('session-revoked');
      expect(result.severity).toBe('HIGH');
      expect(result.status).toBe('DISTRIBUTED');
      expect(result.issuedAt).toBeInstanceOf(Date);
    });

    it('should accept and process a valid RISC event', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      const result = await hubService.publishEvent({
        signalType: 'credential-compromise',
        severity: 'CRITICAL',
        subjectId: spiffeId,
        subjectType: 'credential',
        payload: {
          compromisedCredentialType: 'X509_SVID',
          compromiseIndicator: 'external_report',
          detectionMethod: 'threat_intelligence',
        },
        correlationId: 'corr-ssf-2',
      });

      expect(result.eventId).toBeDefined();
      expect(result.signalType).toBe('credential-compromise');
      expect(result.severity).toBe('CRITICAL');
      expect(result.remediationTriggered).toBe(true);
    });

    it('should reject invalid signal types', async () => {
      await expect(
        hubService.publishEvent({
          signalType: 'invalid-signal' as any,
          severity: 'LOW',
          subjectId: spiffeId,
          subjectType: 'agent',
          payload: {},
        }),
      ).rejects.toThrow('Invalid signal type');
    });

    it('should persist event to database', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      await hubService.publishEvent({
        signalType: 'token-revoked',
        severity: 'MEDIUM',
        subjectId: spiffeId,
        subjectType: 'token',
        payload: { tokenFingerprint: 'abc123' },
      });

      expect(mockPrisma.ssfEvent.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            signalType: 'token-revoked',
            severity: 'MEDIUM',
            subjectId: spiffeId,
            status: 'PROCESSING',
          }),
        }),
      );
    });

    it('should emit audit event for each published signal', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      await hubService.publishEvent({
        signalType: 'risk-level-change',
        severity: 'LOW',
        subjectId: spiffeId,
        subjectType: 'agent',
        payload: { previousLevel: 'LOW', currentLevel: 'MEDIUM' },
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_EVENT_RECEIVED',
        }),
      );
    });

    it('should trigger remediation for HIGH severity events', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      const result = await hubService.publishEvent({
        signalType: 'session-revoked',
        severity: 'HIGH',
        subjectId: spiffeId,
        subjectType: 'agent',
        payload: { sessionId: 'sess-456', reason: 'Security incident' },
      });

      expect(result.remediationTriggered).toBe(true);
    });

    it('should NOT trigger remediation for LOW severity events', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      const result = await hubService.publishEvent({
        signalType: 'credential-change',
        severity: 'LOW',
        subjectId: spiffeId,
        subjectType: 'credential',
        payload: { changeType: 'ROTATED', credentialType: 'X509_SVID' },
      });

      expect(result.remediationTriggered).toBe(false);
    });

    it('should publish event to Redis pub/sub channel', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([]);

      await hubService.publishEvent({
        signalType: 'session-revoked',
        severity: 'MEDIUM',
        subjectId: spiffeId,
        subjectType: 'agent',
        payload: {},
      });

      expect(mockRedis.publish).toHaveBeenCalledWith(
        'ssf:events',
        expect.any(String),
      );
    });
  });

  describe('SSF Hub — queryEvents (Task 13.1)', () => {
    it('should query events with filters', async () => {
      await hubService.queryEvents({
        signalType: 'token-revoked',
        severity: 'HIGH',
        page: 1,
        limit: 10,
      });

      expect(mockPrisma.ssfEvent.findMany).toHaveBeenCalled();
      expect(mockPrisma.ssfEvent.count).toHaveBeenCalled();
    });
  });

  describe('SSF Hub — getHubStatus (Task 13.1)', () => {
    it('should return hub health information', async () => {
      const status = await hubService.getHubStatus();

      expect(status.healthy).toBe(true);
      expect(typeof status.totalSubscribers).toBe('number');
      expect(typeof status.activeSubscribers).toBe('number');
      expect(typeof status.totalEventsProcessed).toBe('number');
      expect(typeof status.averageDistributionLatencyMs).toBe('number');
    });
  });

  // ─── Task 13.2: CAEP Signal Processing ──────────────────────────────────

  describe('CAEP Processor (Task 13.2)', () => {
    it('should process session-revoked signal', async () => {
      await caepProcessor.processSignal(
        'session-revoked',
        spiffeId,
        { sessionId: 'sess-789', reason: 'Security incident', initiator: 'admin' },
        'corr-caep-1',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_CAEP_SESSION_REVOKED',
          remediationEvent: expect.any(String),
        }),
      );
    });

    it('should invalidate cached auth decisions on session-revoked', async () => {
      mockRedis.keys.mockResolvedValue(['cached_authz:spiffe://test:key1']);

      await caepProcessor.processSignal(
        'session-revoked',
        spiffeId,
        { sessionId: 'sess-abc' },
        'corr-caep-2',
      );

      expect(mockRedis.keys).toHaveBeenCalled();
    });

    it('should process token-revoked signal', async () => {
      await caepProcessor.processSignal(
        'token-revoked',
        spiffeId,
        { tokenFingerprint: 'fp-abc123', tokenType: 'access_token', reason: 'Compromised' },
        'corr-caep-3',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_CAEP_TOKEN_REVOKED',
        }),
      );
    });

    it('should delete specific token from Redis on token-revoked', async () => {
      await caepProcessor.processSignal(
        'token-revoked',
        spiffeId,
        { tokenFingerprint: 'fp-xyz', tokenType: 'transaction_token' },
        'corr-caep-4',
      );

      expect(mockRedis.del).toHaveBeenCalledWith('token:fp-xyz');
    });

    it('should process credential-change signal', async () => {
      await caepProcessor.processSignal(
        'credential-change',
        spiffeId,
        { changeType: 'ROTATED', credentialType: 'X509_SVID', newFingerprint: 'new-fp' },
        'corr-caep-5',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_CAEP_CREDENTIAL_CHANGE',
        }),
      );
    });

    it('should revoke credentials on credential-change with REVOKED type', async () => {
      await caepProcessor.processSignal(
        'credential-change',
        spiffeId,
        { changeType: 'REVOKED', credentialType: 'JWT_SVID' },
        'corr-caep-6',
      );

      expect(mockPrisma.agentCredential.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: 'REVOKED' }),
        }),
      );
    });

    it('should process risk-level-change signal', async () => {
      await caepProcessor.processSignal(
        'risk-level-change',
        spiffeId,
        { previousLevel: 'LOW', currentLevel: 'HIGH', riskFactors: ['unusual_access_pattern'] },
        'corr-caep-7',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_CAEP_RISK_LEVEL_CHANGE',
          riskState: 'HIGH',
        }),
      );
    });

    it('should suspend agent on CRITICAL risk-level-change', async () => {
      await caepProcessor.processSignal(
        'risk-level-change',
        spiffeId,
        { previousLevel: 'HIGH', currentLevel: 'CRITICAL', riskFactors: ['credential_leak'] },
        'corr-caep-8',
      );

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'SUSPENDED' },
        }),
      );
    });
  });

  // ─── Task 13.3: RISC Signal Processing ──────────────────────────────────

  describe('RISC Processor (Task 13.3)', () => {
    it('should process account-disabled signal', async () => {
      await riscProcessor.processSignal(
        'account-disabled',
        spiffeId,
        { reason: 'Policy violation', disabledBy: 'security-team' },
        'corr-risc-1',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_RISC_ACCOUNT_DISABLED',
        }),
      );
    });

    it('should suspend agent and revoke credentials on account-disabled', async () => {
      await riscProcessor.processSignal(
        'account-disabled',
        spiffeId,
        { reason: 'Terminated employee', disabledBy: 'hr-system' },
        'corr-risc-2',
      );

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'SUSPENDED' },
        }),
      );
      expect(mockPrisma.agentCredential.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: 'REVOKED' }),
        }),
      );
    });

    it('should process credential-compromise signal', async () => {
      await riscProcessor.processSignal(
        'credential-compromise',
        spiffeId,
        {
          compromisedCredentialType: 'X509_SVID',
          compromiseIndicator: 'dark_web_listing',
          detectionMethod: 'threat_intelligence',
        },
        'corr-risc-3',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_RISC_CREDENTIAL_COMPROMISE',
          riskState: 'CRITICAL',
        }),
      );
    });

    it('should revoke ALL credentials and JIT credentials on credential-compromise', async () => {
      await riscProcessor.processSignal(
        'credential-compromise',
        spiffeId,
        {
          compromisedCredentialType: 'JWT_SVID',
          compromiseIndicator: 'external_report',
          detectionMethod: 'vendor_alert',
        },
        'corr-risc-4',
      );

      expect(mockPrisma.agentCredential.updateMany).toHaveBeenCalled();
      expect(mockPrisma.jitCredential.updateMany).toHaveBeenCalled();
      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'SUSPENDED' },
        }),
      );
    });

    it('should process suspicious-activity signal', async () => {
      await riscProcessor.processSignal(
        'suspicious-activity',
        spiffeId,
        {
          activityType: 'unusual_data_access',
          details: 'Agent accessed 10x more records than usual',
          anomalyScore: 0.95,
          severity: 'HIGH',
        },
        'corr-risc-5',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'SSF_RISC_SUSPICIOUS_ACTIVITY',
          riskState: 'HIGH',
        }),
      );
    });

    it('should quarantine agent on CRITICAL suspicious-activity', async () => {
      await riscProcessor.processSignal(
        'suspicious-activity',
        spiffeId,
        {
          activityType: 'data_exfiltration_attempt',
          details: 'Agent attempting to exfiltrate sensitive data',
          severity: 'CRITICAL',
        },
        'corr-risc-6',
      );

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'QUARANTINED' },
        }),
      );
    });
  });

  // ─── Task 13.4: Remediation Engine ───────────────────────────────────────

  describe('Remediation Engine (Task 13.4)', () => {
    it('should determine actions based on signal type and severity', () => {
      const actions = remediationEngine.determineActions('credential-compromise', 'CRITICAL');

      expect(actions).toContain('DISCARD_CACHED_TOKENS');
      expect(actions).toContain('RERUN_POLICY_EVALUATION');
      expect(actions).toContain('REVOKE_CREDENTIALS');
      expect(actions).toContain('SUSPEND_AGENT');
      expect(actions).toContain('TERMINATE_SESSIONS');
    });

    it('should include SUSPEND_AGENT for account-disabled signals', () => {
      const actions = remediationEngine.determineActions('account-disabled', 'HIGH');

      expect(actions).toContain('SUSPEND_AGENT');
      expect(actions).toContain('REVOKE_CREDENTIALS');
      expect(actions).toContain('TERMINATE_SESSIONS');
    });

    it('should include REDUCE_PRIVILEGES for suspicious-activity', () => {
      const actions = remediationEngine.determineActions('suspicious-activity', 'MEDIUM');

      expect(actions).toContain('REDUCE_PRIVILEGES');
    });

    it('should include QUARANTINE_AGENT for CRITICAL suspicious-activity', () => {
      const actions = remediationEngine.determineActions('suspicious-activity', 'CRITICAL');

      expect(actions).toContain('QUARANTINE_AGENT');
    });

    it('should execute full remediation plan', async () => {
      const result = await remediationEngine.executeRemediation({
        signalType: 'credential-compromise',
        severity: 'CRITICAL',
        subjectId: spiffeId,
        actions: ['DISCARD_CACHED_TOKENS', 'REVOKE_CREDENTIALS', 'SUSPEND_AGENT', 'TERMINATE_SESSIONS'],
        correlationId: 'corr-rem-1',
      });

      expect(result.results.length).toBe(4);
      expect(result.overallSuccess).toBe(true);
      expect(result.latencyMs).toBeGreaterThanOrEqual(0);
      expect(result.startedAt).toBeInstanceOf(Date);
      expect(result.completedAt).toBeInstanceOf(Date);
    });

    it('should persist remediation record', async () => {
      await remediationEngine.executeRemediation({
        signalType: 'session-revoked',
        severity: 'HIGH',
        subjectId: spiffeId,
        actions: ['TERMINATE_SESSIONS', 'DISCARD_CACHED_TOKENS'],
        correlationId: 'corr-rem-2',
      });

      expect(mockPrisma.ssfRemediation.create).toHaveBeenCalled();
    });

    it('should emit audit events for remediation start and completion', async () => {
      await remediationEngine.executeRemediation({
        signalType: 'token-revoked',
        severity: 'HIGH',
        subjectId: spiffeId,
        actions: ['DISCARD_CACHED_TOKENS'],
        correlationId: 'corr-rem-3',
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SSF_REMEDIATION_STARTED' }),
      );
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SSF_REMEDIATION_COMPLETED' }),
      );
    });

    it('should reduce privileges by downgrading autonomy level', async () => {
      const result = await remediationEngine.executeRemediation({
        signalType: 'risk-level-change',
        severity: 'HIGH',
        subjectId: spiffeId,
        actions: ['REDUCE_PRIVILEGES'],
        correlationId: 'corr-rem-4',
      });

      const reduceResult = result.results.find((r) => r.actionType === 'REDUCE_PRIVILEGES');
      expect(reduceResult).toBeDefined();
      expect(reduceResult!.success).toBe(true);
      expect(reduceResult!.details).toContain('Autonomy level');
    });
  });

  // ─── Task 13.5: Subscriber Registration ─────────────────────────────────

  describe('SSF Subscriber Service (Task 13.5)', () => {
    it('should register a new subscriber', async () => {
      mockPrisma.ssfSubscriber.findUnique.mockResolvedValue(null);

      const subscriber = await subscriberService.registerSubscriber({
        name: 'test-subscriber',
        signalTypes: ['session-revoked', 'token-revoked'],
        deliveryMethod: 'PUSH',
        callbackUrl: 'http://localhost:3001/ssf/webhook',
      });

      expect(subscriber).toBeDefined();
      expect(mockPrisma.ssfSubscriber.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            name: 'test-subscriber',
            signalTypes: ['session-revoked', 'token-revoked'],
            status: 'ACTIVE',
          }),
        }),
      );
    });

    it('should reject invalid signal types', async () => {
      await expect(
        subscriberService.registerSubscriber({
          name: 'bad-subscriber',
          signalTypes: ['invalid-type' as any],
          deliveryMethod: 'PUSH',
        }),
      ).rejects.toThrow('Invalid signal type');
    });

    it('should update existing subscriber on re-registration', async () => {
      mockPrisma.ssfSubscriber.findUnique.mockResolvedValue({
        id: 'existing-sub-id',
        name: 'gateway',
        signalTypes: ['session-revoked'],
        callbackUrl: null,
        deliveryMethod: 'POLL',
        maxFailures: 5,
      });

      await subscriberService.registerSubscriber({
        name: 'gateway',
        signalTypes: ['session-revoked', 'token-revoked', 'credential-compromise'],
        deliveryMethod: 'POLL',
      });

      expect(mockPrisma.ssfSubscriber.update).toHaveBeenCalled();
    });

    it('should list all subscribers', async () => {
      await subscriberService.listSubscribers();
      expect(mockPrisma.ssfSubscriber.findMany).toHaveBeenCalled();
    });

    it('should pause a subscriber', async () => {
      mockPrisma.ssfSubscriber.findUnique.mockResolvedValue({
        id: 'sub-to-pause',
        name: 'pausing-sub',
        status: 'ACTIVE',
      });

      await subscriberService.pauseSubscriber('sub-to-pause');

      expect(mockPrisma.ssfSubscriber.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'PAUSED' },
        }),
      );
    });

    it('should resume a paused subscriber', async () => {
      mockPrisma.ssfSubscriber.findUnique.mockResolvedValue({
        id: 'sub-to-resume',
        name: 'paused-sub',
        status: 'PAUSED',
      });

      await subscriberService.resumeSubscriber('sub-to-resume');

      expect(mockPrisma.ssfSubscriber.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'ACTIVE', failureCount: 0 },
        }),
      );
    });

    it('should register platform subscribers on initialization', async () => {
      mockPrisma.ssfSubscriber.findUnique.mockResolvedValue(null);

      await subscriberService.registerPlatformSubscribers();

      // Should register 4 platform subscribers: gateway, policy-engine, credential-manager, agent-registry
      expect(mockPrisma.ssfSubscriber.create).toHaveBeenCalledTimes(4);
    });
  });

  // ─── Task 13.6: End-to-End Integration Test ─────────────────────────────

  describe('End-to-End: credential compromise → RISC → remediation → audit (Task 13.6)', () => {
    it('should process credential compromise end-to-end', async () => {
      // Setup: subscriber exists
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([
        {
          id: 'gw-sub',
          name: 'gateway',
          signalTypes: ['credential-compromise'],
          callbackUrl: null,
          deliveryMethod: 'POLL',
          status: 'ACTIVE',
          maxFailures: 5,
          failureCount: 0,
        },
      ]);

      // Step 1: Publish credential-compromise RISC signal
      const result = await hubService.publishEvent({
        signalType: 'credential-compromise',
        severity: 'CRITICAL',
        subjectId: spiffeId,
        subjectType: 'credential',
        payload: {
          compromisedCredentialType: 'X509_SVID',
          compromiseIndicator: 'dark_web_listing',
          detectionMethod: 'threat_intelligence',
        },
        correlationId: 'corr-e2e-1',
      });

      // Verify: event was published
      expect(result.eventId).toBeDefined();
      expect(result.signalType).toBe('credential-compromise');
      expect(result.severity).toBe('CRITICAL');

      // Verify: remediation was triggered (CRITICAL severity)
      expect(result.remediationTriggered).toBe(true);

      // Verify: event persisted to DB
      expect(mockPrisma.ssfEvent.create).toHaveBeenCalled();

      // Verify: event status updated to DISTRIBUTED
      expect(mockPrisma.ssfEvent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            status: 'DISTRIBUTED',
          }),
        }),
      );

      // Verify: audit events emitted
      expect(mockAuditService.emit).toHaveBeenCalled();

      // Verify: subscriber was notified (poll subscriber — delivery tracked)
      expect(result.subscribersNotified).toBe(1);

      // Verify: remediation persisted
      expect(mockPrisma.ssfRemediation.create).toHaveBeenCalled();

      // Verify: event cached in Redis
      expect(mockRedis.setex).toHaveBeenCalled();

      // Verify: event published to Redis pub/sub
      expect(mockRedis.publish).toHaveBeenCalledWith('ssf:events', expect.any(String));
    });

    it('should complete end-to-end signal processing with multiple subscribers', async () => {
      mockPrisma.ssfSubscriber.findMany.mockResolvedValue([
        {
          id: 'gw-sub',
          name: 'gateway',
          signalTypes: ['session-revoked'],
          deliveryMethod: 'POLL',
          status: 'ACTIVE',
          maxFailures: 5,
          failureCount: 0,
        },
        {
          id: 'pe-sub',
          name: 'policy-engine',
          signalTypes: ['session-revoked'],
          deliveryMethod: 'POLL',
          status: 'ACTIVE',
          maxFailures: 5,
          failureCount: 0,
        },
      ]);

      const result = await hubService.publishEvent({
        signalType: 'session-revoked',
        severity: 'HIGH',
        subjectId: spiffeId,
        subjectType: 'session',
        payload: { sessionId: 'sess-e2e', reason: 'Security breach' },
        correlationId: 'corr-e2e-2',
      });

      expect(result.subscribersNotified).toBe(2);
      expect(result.remediationTriggered).toBe(true);
    });
  });
});
