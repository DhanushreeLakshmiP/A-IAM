import { Test, TestingModule } from '@nestjs/testing';
import { ForensicService } from './forensic.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';

describe('ForensicService', () => {
  let service: ForensicService;

  const correlationId = '550e8400-e29b-41d4-a716-446655440000';

  const mockAuditEvents = [
    {
      id: 'audit-1',
      agentId: 'agent-1',
      correlationId,
      timestamp: new Date('2026-03-06T10:00:00Z'),
      action: 'AGENT_AUTONOMOUS_AUTH_COMPLETED',
      resource: 'oauth:token',
      authorizationDecision: 'ALLOW',
      riskState: 'LOW',
      attestationState: 'VERIFIED',
      remediationEvent: null,
      delegatedSubject: null,
      metadata: {},
      agent: {
        spiffeId: 'spiffe://agentiam.local/org1/team1/agent/inst1',
        name: 'Test Agent',
        humanSponsor: { email: 'sponsor@example.com' },
      },
    },
    {
      id: 'audit-2',
      agentId: 'agent-1',
      correlationId,
      timestamp: new Date('2026-03-06T10:00:05Z'),
      action: 'AUTHORIZATION_GRANTED',
      resource: 'database://production/records',
      authorizationDecision: 'ALLOW',
      riskState: 'LOW',
      attestationState: 'VERIFIED',
      remediationEvent: null,
      delegatedSubject: null,
      metadata: {},
      agent: {
        spiffeId: 'spiffe://agentiam.local/org1/team1/agent/inst1',
        name: 'Test Agent',
        humanSponsor: { email: 'sponsor@example.com' },
      },
    },
  ];

  const mockPrisma = {
    auditEvent: {
      findMany: jest.fn(),
      count: jest.fn(),
    },
    delegationChain: {
      findMany: jest.fn().mockResolvedValue([]),
    },
    ssfEvent: {
      findMany: jest.fn().mockResolvedValue([]),
    },
    revocationEvent: {
      findMany: jest.fn().mockResolvedValue([]),
    },
    crossDomainExchange: {
      findMany: jest.fn().mockResolvedValue([]),
    },
    cibaRequest: {
      findMany: jest.fn().mockResolvedValue([]),
    },
    agent: {
      findFirst: jest.fn().mockResolvedValue({ id: 'system-agent-id' }),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
    verifyChainIntegrity: jest.fn().mockResolvedValue({ valid: true, eventsChecked: 2 }),
  };

  const mockRedis = {
    get: jest.fn().mockResolvedValue(null),
    setex: jest.fn().mockResolvedValue('OK'),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ForensicService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<ForensicService>(ForensicService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('reconstructChain', () => {
    it('should reconstruct a complete execution chain', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue(mockAuditEvents);

      const chain = await service.reconstructChain(correlationId);

      expect(chain.correlationId).toBe(correlationId);
      expect(chain.totalSteps).toBe(2);
      expect(chain.timeline).toHaveLength(2);
      expect(chain.integrityVerified).toBe(true);
      expect(chain.isComplete).toBe(true);
      expect(chain.agentsInvolved).toHaveLength(1);
      expect(chain.agentsInvolved[0].role).toBe('initiator');
    });

    it('should return cached chain on second call', async () => {
      const cachedChain = { correlationId, totalSteps: 5, timeline: [] };
      mockRedis.get.mockResolvedValueOnce(JSON.stringify(cachedChain));

      const chain = await service.reconstructChain(correlationId);

      expect(chain.totalSteps).toBe(5);
      expect(mockPrisma.auditEvent.findMany).not.toHaveBeenCalled();
    });

    it('should include SSF events in timeline', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue(mockAuditEvents);
      mockPrisma.ssfEvent.findMany.mockResolvedValue([{
        id: 'ssf-1',
        signalType: 'session-revoked',
        severity: 'HIGH',
        subjectId: 'spiffe://agentiam.local/org1/team1/agent/inst1',
        issuedAt: new Date('2026-03-06T10:00:10Z'),
        payload: {},
        correlationId,
      }]);

      const chain = await service.reconstructChain(correlationId);

      expect(chain.totalSteps).toBe(3);
      expect(chain.ssfEvents).toHaveLength(1);
      expect(chain.timeline.find(s => s.eventType.startsWith('SSF:'))).toBeDefined();
    });

    it('should include delegation hops when present', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue(mockAuditEvents);
      mockPrisma.delegationChain.findMany.mockResolvedValue([{
        depth: 0,
        delegatorId: 'spiffe://agentiam.local/user/alice',
        delegateeId: 'spiffe://agentiam.local/org1/team1/agent/inst1',
        scopes: ['read', 'write'],
        createdAt: new Date('2026-03-06T09:59:00Z'),
        correlationId,
      }]);

      const chain = await service.reconstructChain(correlationId);

      expect(chain.delegationChain).toBeDefined();
      expect(chain.delegationChain).toHaveLength(1);
      expect(chain.delegationChain![0].delegateeId).toContain('inst1');
    });

    it('should assess HIGH risk when revocation events are present', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue(mockAuditEvents);
      mockPrisma.revocationEvent.findMany.mockResolvedValue([{
        id: 'rev-1',
        agentSpiffeId: 'spiffe://agentiam.local/org1/team1/agent/inst1',
        reason: 'SECURITY_INCIDENT',
        justification: 'Incident detected',
        scope: 'ALL',
        status: 'COMPLETED',
        initiatedAt: new Date('2026-03-06T10:00:15Z'),
        correlationId,
      }]);

      const chain = await service.reconstructChain(correlationId);

      // Revocation events add CRITICAL risk state
      expect(chain.riskAssessment.overallRisk).toBe('HIGH');
    });

    it('should mark chain as incomplete when no audit events found', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue([]);

      const chain = await service.reconstructChain(correlationId);

      expect(chain.isComplete).toBe(false);
      expect(chain.totalSteps).toBe(0);
    });
  });

  describe('exportChain', () => {
    it('should export chain as JSON', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue(mockAuditEvents);

      const result = await service.exportChain(correlationId, 'JSON');

      expect(result.contentType).toBe('application/json');
      expect(result.filename).toContain('.json');
      const parsed = JSON.parse(result.data);
      expect(parsed.correlationId).toBe(correlationId);
    });

    it('should export chain as CSV', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue(mockAuditEvents);

      const result = await service.exportChain(correlationId, 'CSV');

      expect(result.contentType).toBe('text/csv');
      expect(result.filename).toContain('.csv');
      expect(result.data).toContain('stepIndex,timestamp,eventType');
      expect(result.data).toContain('AGENT_AUTONOMOUS_AUTH_COMPLETED');
    });
  });

  describe('listAgentChains', () => {
    it('should list unique correlation IDs for an agent', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue([
        { correlationId: 'corr-1', timestamp: new Date(), action: 'AUTH_SUCCESS', resource: 'test' },
        { correlationId: 'corr-2', timestamp: new Date(), action: 'AUTH_SUCCESS', resource: 'test2' },
      ]);
      mockPrisma.auditEvent.count.mockResolvedValue(2);

      const result = await service.listAgentChains(
        'spiffe://agentiam.local/test',
        { page: 1, limit: 20 },
      );

      expect(result.data).toHaveLength(2);
      expect(result.meta.total).toBe(2);
    });
  });
});
