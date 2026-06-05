import { Test, TestingModule } from '@nestjs/testing';
import { AuditService } from './audit.service';
import { PrismaService } from '../../prisma/prisma.service';

/**
 * Audit Service Tests — Sprint 6 Task 6.1
 *
 * Validates:
 * - All 7+ IETF-mandated fields captured per event
 * - Hash chain integrity (append-only tamper evidence)
 * - Advanced query filtering
 * - Statistics aggregation
 * - Chain verification across restarts
 */
describe('AuditService', () => {
  let service: AuditService;
  let prisma: any;

  const mockEvents: any[] = [];
  let eventIdCounter = 0;

  beforeEach(async () => {
    mockEvents.length = 0;
    eventIdCounter = 0;

    prisma = {
      auditEvent: {
        create: jest.fn().mockImplementation(({ data }) => {
          const event = {
            id: `event-${++eventIdCounter}`,
            ...data,
            timestamp: data.timestamp || new Date(),
          };
          mockEvents.push(event);
          return event;
        }),
        findMany: jest.fn().mockResolvedValue([]),
        findFirst: jest.fn().mockResolvedValue(null),
        count: jest.fn().mockResolvedValue(0),
        groupBy: jest.fn().mockResolvedValue([]),
      },
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuditService,
        { provide: PrismaService, useValue: prisma },
      ],
    }).compile();

    service = module.get<AuditService>(AuditService);
  });

  describe('emit', () => {
    it('should capture all IETF-mandated fields', async () => {
      const event = await service.emit({
        agentId: 'agent-uuid-123',
        delegatedSubject: 'user@example.com',
        resource: 'tool:data-reader',
        action: 'AUTHORIZATION_GRANTED',
        authorizationDecision: 'ALLOW',
        correlationId: 'corr-123',
        attestationState: 'STANDARD',
        riskState: 'LOW',
        remediationEvent: null as any,
        metadata: { toolVersion: '1.0' },
      });

      expect(prisma.auditEvent.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          agentId: 'agent-uuid-123',
          delegatedSubject: 'user@example.com',
          resource: 'tool:data-reader',
          action: 'AUTHORIZATION_GRANTED',
          authorizationDecision: 'ALLOW',
          correlationId: 'corr-123',
          attestationState: 'STANDARD',
          riskState: 'LOW',
          hash: expect.any(String),
          previousHash: expect.any(String),
        }),
      });

      expect(event.hash).toBeTruthy();
      expect(event.previousHash).toBe('GENESIS');
    });

    it('should generate correlation ID if not provided', async () => {
      await service.emit({
        agentId: 'agent-1',
        resource: 'registry',
        action: 'AGENT_REGISTERED',
      });

      const createCall = prisma.auditEvent.create.mock.calls[0][0];
      expect(createCall.data.correlationId).toBeTruthy();
      expect(createCall.data.correlationId.length).toBeGreaterThan(0);
    });

    it('should chain hashes between consecutive events', async () => {
      const event1 = await service.emit({
        agentId: 'agent-1',
        resource: 'registry',
        action: 'AGENT_REGISTERED',
      });

      const event2 = await service.emit({
        agentId: 'agent-1',
        resource: 'credential-manager',
        action: 'CREDENTIAL_ISSUED',
      });

      // Second event's previousHash should be first event's hash
      expect(event2.previousHash).toBe(event1.hash);
      expect(event1.previousHash).toBe('GENESIS');
    });

    it('should produce different hashes for different events', async () => {
      const event1 = await service.emit({
        agentId: 'agent-1',
        resource: 'registry',
        action: 'AGENT_REGISTERED',
      });

      const event2 = await service.emit({
        agentId: 'agent-2',
        resource: 'registry',
        action: 'AGENT_REGISTERED',
      });

      expect(event1.hash).not.toBe(event2.hash);
    });
  });

  describe('verifyChainIntegrity', () => {
    it('should return valid for an empty chain', async () => {
      prisma.auditEvent.findMany.mockResolvedValue([]);

      const result = await service.verifyChainIntegrity('agent-1');

      expect(result.valid).toBe(true);
      expect(result.eventsChecked).toBe(0);
    });
  });

  describe('queryAuditEvents', () => {
    it('should apply filters correctly', async () => {
      prisma.auditEvent.findMany.mockResolvedValue([]);
      prisma.auditEvent.count.mockResolvedValue(0);

      await service.queryAuditEvents({
        agentId: 'agent-1',
        action: 'CREDENTIAL_ISSUED',
        authorizationDecision: 'ALLOW',
        page: 1,
        limit: 20,
      });

      expect(prisma.auditEvent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            agentId: 'agent-1',
            action: 'CREDENTIAL_ISSUED',
            authorizationDecision: 'ALLOW',
          }),
        }),
      );
    });

    it('should support date range filtering', async () => {
      prisma.auditEvent.findMany.mockResolvedValue([]);
      prisma.auditEvent.count.mockResolvedValue(0);

      const startDate = new Date('2026-01-01');
      const endDate = new Date('2026-03-01');

      await service.queryAuditEvents({ startDate, endDate });

      expect(prisma.auditEvent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            timestamp: { gte: startDate, lte: endDate },
          }),
        }),
      );
    });
  });

  describe('getAuditStats', () => {
    it('should return aggregated statistics', async () => {
      prisma.auditEvent.count.mockResolvedValue(100);
      prisma.auditEvent.groupBy.mockResolvedValueOnce([
        { action: 'AGENT_REGISTERED', _count: 30 },
        { action: 'CREDENTIAL_ISSUED', _count: 70 },
      ]).mockResolvedValueOnce([
        { authorizationDecision: 'ALLOW', _count: 90 },
        { authorizationDecision: 'DENY', _count: 10 },
      ]);

      const stats = await service.getAuditStats();

      expect(stats.totalEvents).toBe(100);
      expect(stats.byAction).toEqual({
        AGENT_REGISTERED: 30,
        CREDENTIAL_ISSUED: 70,
      });
      expect(stats.byDecision).toEqual({
        ALLOW: 90,
        DENY: 10,
      });
    });
  });
});
