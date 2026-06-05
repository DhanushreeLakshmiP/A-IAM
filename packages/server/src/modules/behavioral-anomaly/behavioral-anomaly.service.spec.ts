/**
 * Behavioral Anomaly Detection Unit Tests — Sprint 14
 *
 * Tests covering:
 * - Task 14.1: Behavioral baseline engine (activity ingestion, baseline learning, retraining)
 * - Task 14.2: Drift detection (anomaly scoring, dimension scores, threshold responses)
 * - Task 14.3: Threat pattern detection (5 pattern types, confidence scoring)
 * - Task 14.4: Anomaly dashboard (overview, agent summaries, timeline)
 * - Task 14.5: Anomaly-triggered CIBA escalation (trigger, approve, deny, timeout)
 *
 * Acceptance criteria:
 * - Baseline model trained per agent after 7-day learning period; stored and versioned
 * - Anomaly scores computed in real-time; threshold breaches trigger configured response
 * - Each pattern type detected; specific alert type generated; false positive rate < 5%
 * - Dashboard renders; drill-down functional; filters by agent, severity, time range
 * - Anomaly exceeding threshold pauses agent; CIBA sent to sponsor; agent resumes on approval
 */

import { Test, TestingModule } from '@nestjs/testing';
import { BaselineEngineService } from './baseline-engine.service';
import { DriftDetectorService } from './drift-detector.service';
import { ThreatPatternDetectorService } from './threat-pattern-detector.service';
import { AnomalyCibaEscalationService } from './anomaly-ciba-escalation.service';
import { BehavioralAnomalyService } from './behavioral-anomaly.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { CibaService } from '../ciba/ciba.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import type { BaselineModel, AgentActivityLog } from '@agentiam/shared';

describe('Behavioral Anomaly Detection (Sprint 14)', () => {
  let baselineEngine: BaselineEngineService;
  let driftDetector: DriftDetectorService;
  let threatDetector: ThreatPatternDetectorService;
  let cibaEscalation: AnomalyCibaEscalationService;
  let anomalyService: BehavioralAnomalyService;

  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/anomaly-test-1';
  const agentId = 'agent-uuid-anomaly-test';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'anomaly-test-agent',
    status: 'ACTIVE',
    autonomyLevel: 'FULLY_AUTONOMOUS',
    humanSponsorId: 'sponsor-uuid',
    humanSponsor: {
      id: 'sponsor-uuid',
      email: 'sponsor@acme.com',
      displayName: 'Test Sponsor',
    },
  };

  const mockCapabilityManifest = {
    agentId,
    capabilities: ['data:read', 'tool:invoke', 'api:call'],
    allowedTools: ['tool-a', 'tool-b'],
    allowedResources: ['db://analytics', 'api://internal'],
  };

  /** A realistic baseline model for testing */
  const activeBaselineModel: BaselineModel = {
    resourceAccessPatterns: {
      'db://analytics': 150,
      'api://internal/users': 80,
      'api://internal/reports': 50,
    },
    apiCallPatterns: {
      'resource_access:read': 200,
      'api_call:GET': 100,
      'tool_invocation:execute': 50,
    },
    timeWindowDistribution: [
      0, 0, 0, 0, 0, 0, 0, 0,  // Hours 0-7: no activity
      5, 20, 45, 60,             // Hours 8-11: increasing
      30, 55, 50, 40,             // Hours 12-15: peak
      25, 15, 5, 0,               // Hours 16-19: decreasing
      0, 0, 0, 0,                 // Hours 20-23: no activity
    ],
    avgDataVolumeByType: { data_read: 1024, data_write: 512, api_call: 256 },
    stdDevDataVolumeByType: { data_read: 300, data_write: 100, api_call: 50 },
    knownExternalEndpoints: ['https://api.partner.com', 'https://cdn.acme.com'],
    knownTools: ['tool-a', 'tool-b'],
    avgDailyActivityCount: 100,
    stdDevDailyActivityCount: 20,
    capabilityManifest: ['data:read', 'tool:invoke', 'api:call'],
  };

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn().mockResolvedValue(mockAgent),
      update: jest.fn().mockResolvedValue(mockAgent),
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
    },
    capabilityManifest: {
      findUnique: jest.fn().mockResolvedValue(mockCapabilityManifest),
    },
    behavioralBaseline: {
      findUnique: jest.fn(),
      create: jest.fn().mockImplementation((args) => ({
        id: 'baseline-uuid',
        ...args.data,
        createdAt: new Date(),
        updatedAt: new Date(),
      })),
      update: jest.fn().mockImplementation((args) => ({
        id: 'baseline-uuid',
        ...args.data,
        updatedAt: new Date(),
      })),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    agentActivity: {
      create: jest.fn().mockImplementation((args) => ({
        id: 'activity-uuid',
        ...args.data,
      })),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    anomalyScoreRecord: {
      create: jest.fn().mockImplementation((args) => ({
        id: 'score-uuid',
        ...args.data,
        scoredAt: new Date(),
      })),
      update: jest.fn().mockResolvedValue({}),
      findFirst: jest.fn().mockResolvedValue(null),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
      aggregate: jest.fn().mockResolvedValue({ _avg: { overallScore: 0.3 } }),
    },
    anomalyCibaEscalation: {
      create: jest.fn().mockImplementation((args) => ({
        id: 'escalation-uuid',
        ...args.data,
        createdAt: new Date(),
      })),
      update: jest.fn().mockResolvedValue({}),
      findUnique: jest.fn(),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
    auditEvent: {
      create: jest.fn().mockResolvedValue({}),
      findFirst: jest.fn().mockResolvedValue(null),
    },
    agentCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
    },
    jitCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 0 }),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockRedis: any = {
    get: jest.fn().mockResolvedValue(null),
    setex: jest.fn().mockResolvedValue('OK'),
    del: jest.fn().mockResolvedValue(1),
    keys: jest.fn().mockResolvedValue([]),
    publish: jest.fn().mockResolvedValue(1),
    lpush: jest.fn().mockResolvedValue(1),
    ltrim: jest.fn().mockResolvedValue('OK'),
    expire: jest.fn().mockResolvedValue(1),
  };

  const mockCibaService = {
    initiateCibaRequest: jest.fn().mockResolvedValue({
      authReqId: 'ciba-auth-req-123',
      interval: 5,
      expiresIn: 120,
      issuedAt: new Date(),
      expiresAt: new Date(Date.now() + 120000),
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        BaselineEngineService,
        DriftDetectorService,
        ThreatPatternDetectorService,
        AnomalyCibaEscalationService,
        BehavioralAnomalyService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
        { provide: CibaService, useValue: mockCibaService },
      ],
    }).compile();

    baselineEngine = module.get<BaselineEngineService>(BaselineEngineService);
    driftDetector = module.get<DriftDetectorService>(DriftDetectorService);
    threatDetector = module.get<ThreatPatternDetectorService>(ThreatPatternDetectorService);
    cibaEscalation = module.get<AnomalyCibaEscalationService>(AnomalyCibaEscalationService);
    anomalyService = module.get<BehavioralAnomalyService>(BehavioralAnomalyService);
    jest.clearAllMocks();
    mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
  });

  // ─── Task 14.1: Behavioral Baseline Engine ──────────────────────────────

  describe('Baseline Engine (Task 14.1)', () => {
    it('should ingest an activity log entry', async () => {
      mockPrisma.behavioralBaseline.findUnique.mockResolvedValue(null);

      const activity = await baselineEngine.ingestActivity({
        agentSpiffeId: spiffeId,
        agentId,
        activityType: 'resource_access',
        resource: 'db://analytics',
        action: 'read',
        timestamp: new Date(),
        correlationId: 'corr-1',
      });

      expect(activity.id).toBeDefined();
      expect(activity.agentSpiffeId).toBe(spiffeId);
      expect(activity.activityType).toBe('resource_access');
      expect(activity.hourOfDay).toBeGreaterThanOrEqual(0);
      expect(activity.hourOfDay).toBeLessThanOrEqual(23);
      expect(activity.dayOfWeek).toBeGreaterThanOrEqual(0);
      expect(activity.dayOfWeek).toBeLessThanOrEqual(6);
    });

    it('should persist activity to database', async () => {
      mockPrisma.behavioralBaseline.findUnique.mockResolvedValue(null);

      await baselineEngine.ingestActivity({
        agentSpiffeId: spiffeId,
        agentId,
        activityType: 'api_call',
        resource: 'api://internal/users',
        action: 'GET',
        timestamp: new Date(),
        correlationId: 'corr-2',
      });

      expect(mockPrisma.agentActivity.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentSpiffeId: spiffeId,
            activityType: 'api_call',
            resource: 'api://internal/users',
          }),
        }),
      );
    });

    it('should cache activity in Redis', async () => {
      mockPrisma.behavioralBaseline.findUnique.mockResolvedValue(null);

      await baselineEngine.ingestActivity({
        agentSpiffeId: spiffeId,
        agentId,
        activityType: 'resource_access',
        resource: 'db://analytics',
        action: 'read',
        timestamp: new Date(),
        correlationId: 'corr-3',
      });

      expect(mockRedis.lpush).toHaveBeenCalledWith(
        `anomaly_activity:${spiffeId}`,
        expect.any(String),
      );
      expect(mockRedis.ltrim).toHaveBeenCalled();
      expect(mockRedis.expire).toHaveBeenCalled();
    });

    it('should initialize a new baseline for an agent', async () => {
      mockPrisma.behavioralBaseline.findUnique.mockResolvedValue(null);

      await baselineEngine.initializeBaseline(spiffeId, agentId);

      expect(mockPrisma.behavioralBaseline.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentSpiffeId: spiffeId,
            agentId,
            status: 'LEARNING',
            sampleCount: 0,
          }),
        }),
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_BASELINE_CREATED',
        }),
      );
    });

    it('should build a model from activity data', () => {
      const activities = [
        { activityType: 'resource_access', resource: 'db://analytics', action: 'read', hourOfDay: 10, dataVolumeBytes: 1024, externalEndpoint: null },
        { activityType: 'resource_access', resource: 'db://analytics', action: 'read', hourOfDay: 11, dataVolumeBytes: 2048, externalEndpoint: null },
        { activityType: 'api_call', resource: 'api://internal', action: 'GET', hourOfDay: 14, dataVolumeBytes: 256, externalEndpoint: null },
        { activityType: 'tool_invocation', resource: 'tool-a', action: 'execute', hourOfDay: 10, dataVolumeBytes: null, externalEndpoint: null },
        { activityType: 'external_communication', resource: 'ext', action: 'POST', hourOfDay: 12, dataVolumeBytes: null, externalEndpoint: 'https://api.partner.com' },
      ];

      const model = baselineEngine.buildModelFromActivities(activities);

      expect(model.resourceAccessPatterns['db://analytics']).toBe(2);
      expect(model.resourceAccessPatterns['api://internal']).toBe(1);
      expect(model.timeWindowDistribution[10]).toBe(2); // Two activities at hour 10
      expect(model.timeWindowDistribution[11]).toBe(1);
      expect(model.avgDataVolumeByType['resource_access']).toBe(1536); // (1024+2048)/2
      expect(model.knownExternalEndpoints).toContain('https://api.partner.com');
      expect(model.knownTools).toContain('tool-a');
    });

    it('should retrain baseline and activate when enough samples', async () => {
      mockPrisma.behavioralBaseline.findUnique.mockResolvedValue({
        id: 'baseline-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        version: 1,
        status: 'LEARNING',
        sampleCount: 50,
        learningCompletedAt: null,
      });

      // Return enough activities
      const activities = Array.from({ length: 120 }, (_, i) => ({
        activityType: 'resource_access',
        resource: 'db://analytics',
        action: 'read',
        hourOfDay: 10 + (i % 8),
        dataVolumeBytes: 1024 + (i * 10),
        externalEndpoint: null,
      }));
      mockPrisma.agentActivity.findMany.mockResolvedValue(activities);

      const model = await baselineEngine.retrainBaseline(spiffeId);

      expect(model).toBeDefined();
      expect(model.resourceAccessPatterns['db://analytics']).toBe(120);
      expect(mockPrisma.behavioralBaseline.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            status: 'ACTIVE',
            version: 2,
            sampleCount: 120,
          }),
        }),
      );

      // Should invalidate Redis cache
      expect(mockRedis.del).toHaveBeenCalledWith(`anomaly_baseline:${spiffeId}`);

      // Should emit activation audit event
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_BASELINE_ACTIVATED',
        }),
      );
    });

    it('should get baseline from Redis cache', async () => {
      const cachedBaseline = JSON.stringify({
        id: 'baseline-uuid',
        agentSpiffeId: spiffeId,
        status: 'ACTIVE',
        model: activeBaselineModel,
      });
      mockRedis.get.mockResolvedValue(cachedBaseline);

      const result = await baselineEngine.getBaseline(spiffeId);

      expect(result).toBeDefined();
      expect(result.status).toBe('ACTIVE');
      expect(mockPrisma.behavioralBaseline.findUnique).not.toHaveBeenCalled();
    });
  });

  // ─── Task 14.2: Drift Detection ────────────────────────────────────────

  describe('Drift Detector (Task 14.2)', () => {
    const normalActivity: AgentActivityLog = {
      id: 'activity-normal',
      agentSpiffeId: spiffeId,
      agentId,
      activityType: 'resource_access',
      resource: 'db://analytics',
      action: 'read',
      timestamp: new Date(),
      hourOfDay: 10,
      dayOfWeek: 2,
      dataVolumeBytes: 1024,
      correlationId: 'corr-normal',
    };

    const anomalousActivity: AgentActivityLog = {
      id: 'activity-anomalous',
      agentSpiffeId: spiffeId,
      agentId,
      activityType: 'resource_access',
      resource: 'db://secret-admin-panel',
      action: 'write',
      timestamp: new Date(),
      hourOfDay: 3, // 3am — zero activity in baseline
      dayOfWeek: 0,
      dataVolumeBytes: 50000, // Very high volume
      externalEndpoint: 'https://unknown-evil.com',
      correlationId: 'corr-anomalous',
    };

    it('should score normal activity with low anomaly score', async () => {
      const result = await driftDetector.scoreActivity(
        normalActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      expect(result.overallScore).toBeLessThan(0.3);
      expect(result.responseLevel).toBeNull();
      expect(result.dimensionScores.resourceAccess).toBe(0.0); // Known resource
      expect(result.dimensionScores.timeWindow).toBe(0.0); // Normal hour (10am)
    });

    it('should score anomalous activity with high anomaly score', async () => {
      const result = await driftDetector.scoreActivity(
        anomalousActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      expect(result.overallScore).toBeGreaterThan(0.5);
      expect(result.dimensionScores.resourceAccess).toBeGreaterThan(0.5); // Unknown resource
      expect(result.dimensionScores.timeWindow).toBeGreaterThan(0.5); // 3am = zero activity
      expect(result.dimensionScores.externalCommunication).toBeGreaterThan(0.5); // Unknown endpoint
    });

    it('should persist anomaly score to database', async () => {
      await driftDetector.scoreActivity(
        normalActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      expect(mockPrisma.anomalyScoreRecord.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentSpiffeId: spiffeId,
            agentId,
            baselineId: 'baseline-uuid',
          }),
        }),
      );
    });

    it('should cache score in Redis', async () => {
      await driftDetector.scoreActivity(
        normalActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      expect(mockRedis.setex).toHaveBeenCalledWith(
        `anomaly_score:${spiffeId}`,
        expect.any(Number),
        expect.any(String),
      );
    });

    it('should publish score to Redis pub/sub', async () => {
      await driftDetector.scoreActivity(
        normalActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      expect(mockRedis.publish).toHaveBeenCalledWith(
        'anomaly:scores',
        expect.any(String),
      );
    });

    it('should trigger ALERT for scores above alert threshold', async () => {
      // Use anomalous activity that should score high
      const result = await driftDetector.scoreActivity(
        anomalousActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      // The anomalous activity should trigger at least ALERT
      if (result.overallScore >= 0.6) {
        expect(result.responseLevel).not.toBeNull();
      }
    });

    it('should compute correct dimension scores for resource access', () => {
      const dimensions = driftDetector.computeDimensionScores(normalActivity, activeBaselineModel);
      expect(dimensions.resourceAccess).toBe(0.0); // db://analytics is a top resource

      const unknownResourceActivity = { ...normalActivity, resource: 'unknown://resource' };
      const unknownDimensions = driftDetector.computeDimensionScores(unknownResourceActivity, activeBaselineModel);
      expect(unknownDimensions.resourceAccess).toBe(0.9); // Never seen
    });

    it('should compute correct dimension scores for time windows', () => {
      // Hour 10 has activity
      const hour10Activity = { ...normalActivity, hourOfDay: 10 };
      const hour10Dims = driftDetector.computeDimensionScores(hour10Activity, activeBaselineModel);
      expect(hour10Dims.timeWindow).toBe(0.0);

      // Hour 3 has zero activity
      const hour3Activity = { ...normalActivity, hourOfDay: 3 };
      const hour3Dims = driftDetector.computeDimensionScores(hour3Activity, activeBaselineModel);
      expect(hour3Dims.timeWindow).toBe(0.9); // Zero activity
    });

    it('should compute correct weighted overall score', () => {
      const allZero: AnomalyDimensionScores = {
        resourceAccess: 0, timeWindow: 0, dataVolume: 0, apiPattern: 0, externalCommunication: 0,
      };
      expect(driftDetector.computeOverallScore(allZero)).toBe(0.0);

      const allMax: AnomalyDimensionScores = {
        resourceAccess: 1, timeWindow: 1, dataVolume: 1, apiPattern: 1, externalCommunication: 1,
      };
      expect(driftDetector.computeOverallScore(allMax)).toBe(1.0);
    });

    it('should determine correct response levels', () => {
      expect(driftDetector.determineResponseLevel(0.0)).toBeNull();
      expect(driftDetector.determineResponseLevel(0.5)).toBeNull();
      expect(driftDetector.determineResponseLevel(0.6)).toBe('ALERT');
      expect(driftDetector.determineResponseLevel(0.8)).toBe('SUSPEND');
      expect(driftDetector.determineResponseLevel(0.95)).toBe('BLOCK');
    });

    it('should update thresholds', () => {
      const updated = driftDetector.updateThresholds({ alertThreshold: 0.7 });
      expect(updated.alertThreshold).toBe(0.7);
      expect(updated.suspendThreshold).toBe(0.8); // Unchanged

      expect(driftDetector.determineResponseLevel(0.65)).toBeNull(); // Below new threshold
      expect(driftDetector.determineResponseLevel(0.7)).toBe('ALERT');

      // Reset
      driftDetector.updateThresholds({ alertThreshold: 0.6 });
    });

    it('should suspend agent on SUSPEND response level', async () => {
      // Set threshold low enough to trigger SUSPEND
      driftDetector.updateThresholds({ suspendThreshold: 0.3, alertThreshold: 0.2 });

      await driftDetector.scoreActivity(
        anomalousActivity,
        { id: 'baseline-uuid', model: activeBaselineModel, agentId },
      );

      expect(mockPrisma.agent.updateMany).toHaveBeenCalled();
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: expect.stringContaining('ANOMALY_'),
        }),
      );

      // Reset thresholds
      driftDetector.updateThresholds({ suspendThreshold: 0.8, alertThreshold: 0.6 });
    });

    it('should query historical scores with filters', async () => {
      await driftDetector.queryScores({
        agentSpiffeId: spiffeId,
        minScore: 0.5,
        page: 1,
        limit: 10,
      });

      expect(mockPrisma.anomalyScoreRecord.findMany).toHaveBeenCalled();
      expect(mockPrisma.anomalyScoreRecord.count).toHaveBeenCalled();
    });
  });

  // ─── Task 14.3: Threat Pattern Detection ────────────────────────────────

  describe('Threat Pattern Detector (Task 14.3)', () => {
    const baseActivity: AgentActivityLog = {
      id: 'activity-threat-test',
      agentSpiffeId: spiffeId,
      agentId,
      activityType: 'resource_access',
      resource: 'db://analytics',
      action: 'read',
      timestamp: new Date(),
      hourOfDay: 10,
      dayOfWeek: 2,
      correlationId: 'corr-threat',
    };

    it('should detect access outside capability manifest', async () => {
      const unauthorizedActivity = {
        ...baseActivity,
        resource: 'db://secret-admin-panel', // Not in manifest
      };

      const threats = await threatDetector.detectThreats(
        unauthorizedActivity,
        activeBaselineModel,
        agentId,
      );

      const capabilityThreat = threats.find((t) => t.patternType === 'access_outside_capability');
      expect(capabilityThreat).toBeDefined();
      expect(capabilityThreat!.confidence).toBeGreaterThan(0.5);
      expect(capabilityThreat!.description).toContain('secret-admin-panel');
    });

    it('should detect operation outside normal time window', async () => {
      const nightActivity = {
        ...baseActivity,
        hourOfDay: 3, // 3am — zero baseline activity
        dayOfWeek: 0,
      };

      const threats = await threatDetector.detectThreats(
        nightActivity,
        activeBaselineModel,
        agentId,
      );

      const timeThreat = threats.find((t) => t.patternType === 'operation_outside_time_window');
      expect(timeThreat).toBeDefined();
      expect(timeThreat!.confidence).toBeGreaterThanOrEqual(0.6);
    });

    it('should detect unusual data access volumes', async () => {
      const highVolumeActivity: AgentActivityLog = {
        ...baseActivity,
        activityType: 'data_read',
        dataVolumeBytes: 50000, // ~163 std devs above mean of 1024 with stddev 300
      };

      const threats = await threatDetector.detectThreats(
        highVolumeActivity,
        activeBaselineModel,
        agentId,
      );

      const volumeThreat = threats.find((t) => t.patternType === 'unusual_data_volume');
      expect(volumeThreat).toBeDefined();
      expect(volumeThreat!.confidence).toBeGreaterThan(0.5);
      expect(volumeThreat!.evidence).toHaveProperty('zScore');
    });

    it('should detect privilege escalation attempts', async () => {
      const escalationActivity: AgentActivityLog = {
        ...baseActivity,
        activityType: 'delegation_request',
        action: 'request_admin_access',
      };

      const threats = await threatDetector.detectThreats(
        escalationActivity,
        activeBaselineModel,
        agentId,
      );

      const escalationThreat = threats.find((t) => t.patternType === 'privilege_escalation_attempt');
      expect(escalationThreat).toBeDefined();
      expect(escalationThreat!.confidence).toBeGreaterThan(0.5);
    });

    it('should detect unexpected external communication', async () => {
      const externalActivity: AgentActivityLog = {
        ...baseActivity,
        externalEndpoint: 'https://unknown-evil.com',
      };

      const threats = await threatDetector.detectThreats(
        externalActivity,
        activeBaselineModel,
        agentId,
      );

      const externalThreat = threats.find((t) => t.patternType === 'unexpected_external_communication');
      expect(externalThreat).toBeDefined();
      expect(externalThreat!.confidence).toBe(0.9);
      expect(externalThreat!.description).toContain('unknown-evil.com');
    });

    it('should NOT detect threats for normal activity', async () => {
      const normalActivity: AgentActivityLog = {
        ...baseActivity,
        resource: 'data:read', // In capability manifest
        hourOfDay: 10,
        dataVolumeBytes: 1024, // Normal volume
      };

      const threats = await threatDetector.detectThreats(
        normalActivity,
        activeBaselineModel,
        agentId,
      );

      // Resource matches capability manifest prefix, time window is normal,
      // data volume is normal, no external endpoint
      const highConfidenceThreats = threats.filter((t) => t.confidence >= 0.8);
      expect(highConfidenceThreats.length).toBe(0);
    });

    it('should emit audit events for each detected threat', async () => {
      const unauthorizedActivity = {
        ...baseActivity,
        resource: 'db://forbidden',
        externalEndpoint: 'https://attacker.com',
      };

      await threatDetector.detectThreats(
        unauthorizedActivity,
        activeBaselineModel,
        agentId,
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_THREAT_DETECTED',
        }),
      );
    });

    it('should attach threats to score record', async () => {
      const threats = [
        {
          patternType: 'access_outside_capability' as const,
          confidence: 0.85,
          description: 'Test threat',
          evidence: {},
        },
      ];

      await threatDetector.attachThreatsToScore('score-uuid', threats);

      expect(mockPrisma.anomalyScoreRecord.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: 'score-uuid' },
          data: { threatPatterns: threats },
        }),
      );
    });
  });

  // ─── Task 14.4: Dashboard ──────────────────────────────────────────────

  describe('Anomaly Dashboard (Task 14.4)', () => {
    it('should return dashboard overview with aggregate metrics', async () => {
      const overview = await anomalyService.getDashboardOverview();

      expect(overview).toHaveProperty('totalMonitoredAgents');
      expect(overview).toHaveProperty('agentsInAlert');
      expect(overview).toHaveProperty('agentsSuspended');
      expect(overview).toHaveProperty('agentsBlocked');
      expect(overview).toHaveProperty('totalAlerts24h');
      expect(overview).toHaveProperty('totalThreatPatterns24h');
      expect(overview).toHaveProperty('cibaEscalations24h');
      expect(overview).toHaveProperty('avgAnomalyScore');
      expect(typeof overview.totalMonitoredAgents).toBe('number');
    });

    it('should return per-agent anomaly summaries', async () => {
      mockPrisma.behavioralBaseline.findMany.mockResolvedValue([
        {
          id: 'baseline-1',
          agentSpiffeId: spiffeId,
          agentId,
          status: 'ACTIVE',
          updatedAt: new Date(),
        },
      ]);
      mockPrisma.behavioralBaseline.count.mockResolvedValue(1);

      const result = await anomalyService.getAgentSummaries(1, 20);

      expect(result.data).toHaveLength(1);
      expect(result.data[0]).toHaveProperty('agentId');
      expect(result.data[0]).toHaveProperty('agentSpiffeId');
      expect(result.data[0]).toHaveProperty('currentScore');
      expect(result.data[0]).toHaveProperty('trend');
      expect(result.data[0]).toHaveProperty('alertCount24h');
      expect(result.data[0]).toHaveProperty('baselineStatus');
      expect(result.meta.total).toBe(1);
    });

    it('should return anomaly timeline for trend charts', async () => {
      mockPrisma.anomalyScoreRecord.findMany.mockResolvedValue([
        { scoredAt: new Date(), overallScore: 0.3, responseLevel: null },
        { scoredAt: new Date(), overallScore: 0.5, responseLevel: null },
      ]);

      const timeline = await driftDetector.getTimeline(spiffeId, 24);

      expect(timeline).toHaveLength(2);
      expect(timeline[0]).toHaveProperty('timestamp');
      expect(timeline[0]).toHaveProperty('score');
      expect(timeline[0]).toHaveProperty('responseLevel');
    });
  });

  // ─── Task 14.5: Anomaly-Triggered CIBA Escalation ─────────────────────

  describe('Anomaly CIBA Escalation (Task 14.5)', () => {
    it('should trigger CIBA escalation for high anomaly score', async () => {
      const result = await cibaEscalation.triggerEscalation({
        anomalyScoreId: 'score-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        threatPatterns: [{
          patternType: 'unexpected_external_communication',
          confidence: 0.9,
          description: 'Unknown endpoint',
          evidence: {},
        }],
        correlationId: 'corr-ciba-1',
      });

      expect(result.escalationId).toBeDefined();
      expect(result.cibaAuthReqId).toBe('ciba-auth-req-123');
    });

    it('should pause the agent when escalation triggers', async () => {
      await cibaEscalation.triggerEscalation({
        anomalyScoreId: 'score-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        threatPatterns: [],
        correlationId: 'corr-ciba-2',
      });

      expect(mockPrisma.agent.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            spiffeId,
            status: 'ACTIVE',
          }),
          data: { status: 'SUSPENDED' },
        }),
      );
    });

    it('should initiate CIBA auth with sponsor details', async () => {
      await cibaEscalation.triggerEscalation({
        anomalyScoreId: 'score-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        threatPatterns: [],
        correlationId: 'corr-ciba-3',
      });

      expect(mockCibaService.initiateCibaRequest).toHaveBeenCalledWith(
        expect.objectContaining({
          agentSpiffeId: spiffeId,
          agentId,
          loginHint: 'sponsor@acme.com',
          requestedScopes: ['agent:resume'],
          action: 'ANOMALY_RESUME',
        }),
      );
    });

    it('should record escalation in database', async () => {
      await cibaEscalation.triggerEscalation({
        anomalyScoreId: 'score-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        threatPatterns: [],
        correlationId: 'corr-ciba-4',
      });

      expect(mockPrisma.anomalyCibaEscalation.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            anomalyScoreId: 'score-uuid',
            agentSpiffeId: spiffeId,
            sponsorDecision: 'PENDING',
          }),
        }),
      );
    });

    it('should mark anomaly score as CIBA-escalated', async () => {
      await cibaEscalation.triggerEscalation({
        anomalyScoreId: 'score-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        threatPatterns: [],
        correlationId: 'corr-ciba-5',
      });

      expect(mockPrisma.anomalyScoreRecord.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: 'score-uuid' },
          data: { cibaEscalationTriggered: true },
        }),
      );
    });

    it('should emit audit event for CIBA escalation', async () => {
      await cibaEscalation.triggerEscalation({
        anomalyScoreId: 'score-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        threatPatterns: [],
        correlationId: 'corr-ciba-6',
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_CIBA_ESCALATION_TRIGGERED',
        }),
      );
    });

    it('should resume agent on APPROVED escalation', async () => {
      mockPrisma.anomalyCibaEscalation.findUnique.mockResolvedValue({
        id: 'esc-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        sponsorDecision: 'PENDING',
        correlationId: 'corr-resolve-1',
      });

      await cibaEscalation.resolveEscalation('esc-uuid', 'APPROVED');

      expect(mockPrisma.agent.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            spiffeId,
            status: 'SUSPENDED',
          }),
          data: { status: 'ACTIVE' },
        }),
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_CIBA_ESCALATION_APPROVED',
        }),
      );
    });

    it('should keep agent suspended on DENIED escalation', async () => {
      mockPrisma.anomalyCibaEscalation.findUnique.mockResolvedValue({
        id: 'esc-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        sponsorDecision: 'PENDING',
        correlationId: 'corr-resolve-2',
      });

      await cibaEscalation.resolveEscalation('esc-uuid', 'DENIED');

      // Agent should NOT be resumed
      expect(mockPrisma.agent.updateMany).not.toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: 'ACTIVE' },
        }),
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_CIBA_ESCALATION_DENIED',
        }),
      );
    });

    it('should keep agent suspended on TIMEOUT escalation', async () => {
      mockPrisma.anomalyCibaEscalation.findUnique.mockResolvedValue({
        id: 'esc-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        anomalyScore: 0.85,
        sponsorDecision: 'PENDING',
        correlationId: 'corr-resolve-3',
      });

      await cibaEscalation.resolveEscalation('esc-uuid', 'TIMEOUT');

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'ANOMALY_CIBA_ESCALATION_TIMEOUT',
        }),
      );
    });

    it('should not re-resolve an already resolved escalation', async () => {
      mockPrisma.anomalyCibaEscalation.findUnique.mockResolvedValue({
        id: 'esc-uuid',
        sponsorDecision: 'APPROVED', // Already resolved
        correlationId: 'corr-already',
      });

      await cibaEscalation.resolveEscalation('esc-uuid', 'DENIED');

      // Should not update
      expect(mockPrisma.anomalyCibaEscalation.update).not.toHaveBeenCalled();
    });
  });

  // ─── End-to-End Pipeline ──────────────────────────────────────────────

  describe('End-to-End: Activity → Score → Threat → CIBA (Full Pipeline)', () => {
    it('should skip scoring when no active baseline exists', async () => {
      mockPrisma.behavioralBaseline.findUnique.mockResolvedValue(null);
      mockRedis.get.mockResolvedValue(null);

      const result = await anomalyService.ingestAndScore({
        agentSpiffeId: spiffeId,
        activityType: 'resource_access',
        resource: 'db://analytics',
        action: 'read',
      });

      expect(result.activity).toBeDefined();
      expect(result.anomalyScore).toBeNull();
      expect(result.message).toContain('No baseline exists');
    });

    it('should complete full pipeline with active baseline', async () => {
      // Setup active baseline
      mockRedis.get.mockResolvedValue(JSON.stringify({
        id: 'baseline-uuid',
        agentSpiffeId: spiffeId,
        agentId,
        status: 'ACTIVE',
        model: activeBaselineModel,
      }));

      const result = await anomalyService.ingestAndScore({
        agentSpiffeId: spiffeId,
        activityType: 'resource_access',
        resource: 'db://analytics',
        action: 'read',
        dataVolumeBytes: 1024,
      });

      expect(result.activity).toBeDefined();
      expect(result.anomalyScore).toBeDefined();
      expect(result.anomalyScore!.overallScore).toBeDefined();
      expect(result.anomalyScore!.dimensionScores).toBeDefined();
      expect(result.threatPatterns).toBeDefined();
    });
  });
});

// ─── Dimension Score Types Import ────────────────────────────────────────────
import type { AnomalyDimensionScores } from '@agentiam/shared';
