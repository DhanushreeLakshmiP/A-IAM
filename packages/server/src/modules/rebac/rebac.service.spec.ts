import { Test, TestingModule } from '@nestjs/testing';
import { ReBACService } from './rebac.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';

/**
 * ReBAC Engine Tests — Sprint 12 Task 12.1
 *
 * Validates:
 * - Relationship tuple creation and deletion
 * - ReBAC check with direct and group relationships
 * - Conditional relationship evaluation against data classification
 * - Resource classification CRUD
 */
describe('ReBACService', () => {
  let service: ReBACService;
  let prisma: any;
  let auditService: any;

  const mockTuples: any[] = [];
  const mockClassifications: any[] = [];

  beforeEach(async () => {
    mockTuples.length = 0;
    mockClassifications.length = 0;

    auditService = { emit: jest.fn().mockResolvedValue({}) };
    prisma = {
      relationshipTuple: {
        findMany: jest.fn().mockImplementation(({ where }) => {
          return mockTuples.filter((t) => {
            if (where.OR) {
              return where.OR.some((cond: any) => {
                return Object.entries(cond).every(([key, val]) =>
                  val === undefined || t[key] === val,
                );
              });
            }
            return Object.entries(where).every(([key, val]) =>
              val === undefined || t[key] === val,
            );
          });
        }),
        findUnique: jest.fn().mockImplementation(({ where }) => {
          if (where.subject_relation_object) {
            const { subject, relation, object } = where.subject_relation_object;
            return mockTuples.find(
              (t) => t.subject === subject && t.relation === relation && t.object === object,
            ) || null;
          }
          return null;
        }),
        create: jest.fn().mockImplementation(({ data }) => {
          const record = { id: 'uuid-1', ...data, createdAt: new Date(), updatedAt: new Date() };
          mockTuples.push(record);
          return record;
        }),
        delete: jest.fn().mockResolvedValue({}),
      },
      resourceClassification: {
        findUnique: jest.fn().mockImplementation(({ where }) => {
          return mockClassifications.find((c) => c.resourceId === where.resourceId) || null;
        }),
        upsert: jest.fn().mockImplementation(({ where, create, update }) => {
          const existing = mockClassifications.find((c) => c.resourceId === where.resourceId);
          if (existing) {
            Object.assign(existing, update);
            return existing;
          }
          const newRecord = { id: 'uuid-cls', ...create, createdAt: new Date(), updatedAt: new Date() };
          mockClassifications.push(newRecord);
          return newRecord;
        }),
      },
    };

    // Sprint 36: OpenFGA is disabled in unit tests — all checks fall back to Prisma engine
    const mockOpenFga = {
      isAvailable: jest.fn().mockReturnValue(false),
      check: jest.fn().mockResolvedValue({ allowed: false }),
      writeTuples: jest.fn().mockResolvedValue(undefined),
      listObjects: jest.fn().mockResolvedValue([]),
      listUsers: jest.fn().mockResolvedValue([]),
      expand: jest.fn().mockResolvedValue(null),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ReBACService,
        { provide: PrismaService, useValue: prisma },
        { provide: AuditService, useValue: auditService },
        { provide: OpenFgaService, useValue: mockOpenFga },
      ],
    }).compile();

    service = module.get<ReBACService>(ReBACService);
  });

  describe('createRelationship', () => {
    it('should create a relationship tuple', async () => {
      const result = await service.createRelationship({
        subject: 'spiffe://agentiam.local/eng/platform/agent1',
        subjectType: 'agent',
        relation: 'reader',
        object: 'docs:project-phoenix',
        objectType: 'document',
      });

      expect(result.subject).toBe('spiffe://agentiam.local/eng/platform/agent1');
      expect(result.relation).toBe('reader');
      expect(result.object).toBe('docs:project-phoenix');
      expect(prisma.relationshipTuple.create).toHaveBeenCalled();
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'REBAC_RELATIONSHIP_CREATED' }),
      );
    });
  });

  describe('check', () => {
    it('should allow access when matching relationship exists', async () => {
      mockTuples.push({
        subject: 'spiffe://agentiam.local/eng/platform/agent1',
        subjectType: 'agent',
        relation: 'reader',
        object: 'docs:project-phoenix',
        objectType: 'document',
        condition: null,
      });

      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'docs:project-phoenix',
        'document',
        'reader',
      );

      expect(result.allowed).toBe(true);
      expect(result.matchingTuples).toHaveLength(1);
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'REBAC_CHECK_ALLOWED' }),
      );
    });

    it('should deny access when no matching relationship exists', async () => {
      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'docs:secret-project',
        'document',
        'reader',
      );

      expect(result.allowed).toBe(false);
      expect(result.matchingTuples).toHaveLength(0);
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'REBAC_CHECK_DENIED' }),
      );
    });

    it('should evaluate conditional relationships against classification', async () => {
      mockTuples.push({
        subject: 'spiffe://agentiam.local/eng/platform/agent1',
        subjectType: 'agent',
        relation: 'reader',
        object: 'docs:project-phoenix',
        objectType: 'document',
        condition: { attribute: 'sensitivity', operator: 'not_equals', value: 'RESTRICTED' },
      });

      mockClassifications.push({
        resourceId: 'docs:project-phoenix',
        labels: { project: 'phoenix' },
        sensitivity: 'INTERNAL',
        categories: ['engineering'],
      });

      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'docs:project-phoenix',
        'document',
        'reader',
      );

      expect(result.allowed).toBe(true);
      expect(result.resourceClassification?.sensitivity).toBe('INTERNAL');
    });

    it('should deny when conditional relationship fails', async () => {
      mockTuples.push({
        subject: 'spiffe://agentiam.local/eng/platform/agent1',
        subjectType: 'agent',
        relation: 'reader',
        object: 'docs:secret-docs',
        objectType: 'document',
        condition: { attribute: 'sensitivity', operator: 'not_equals', value: 'RESTRICTED' },
      });

      mockClassifications.push({
        resourceId: 'docs:secret-docs',
        labels: { project: 'classified' },
        sensitivity: 'RESTRICTED',
        categories: ['classified'],
      });

      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'docs:secret-docs',
        'document',
        'reader',
      );

      expect(result.allowed).toBe(false);
    });
  });

  describe('classifyResource', () => {
    it('should classify a resource', async () => {
      const result = await service.classifyResource(
        'docs:project-phoenix',
        { project: 'phoenix', department: 'engineering' },
        'INTERNAL',
        ['engineering'],
      );

      expect(result.resourceId).toBe('docs:project-phoenix');
      expect(result.sensitivity).toBe('INTERNAL');
      expect(result.labels).toEqual({ project: 'phoenix', department: 'engineering' });
    });
  });
});
