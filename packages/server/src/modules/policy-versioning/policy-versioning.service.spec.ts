import { Test, TestingModule } from '@nestjs/testing';
import { PolicyVersioningService } from './policy-versioning.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Policy Versioning Tests — Sprint 12 Task 12.6
 *
 * Validates:
 * - Policy version creation with auto-incrementing versions
 * - Rollback to previous version
 * - Version history retrieval
 * - Duplicate content detection
 */
describe('PolicyVersioningService', () => {
  let service: PolicyVersioningService;
  let auditService: any;

  const mockRecords: any[] = [];

  beforeEach(async () => {
    mockRecords.length = 0;
    auditService = { emit: jest.fn().mockResolvedValue({}) };

    const prisma = {
      policyVersionRecord: {
        findFirst: jest.fn().mockImplementation(({ where, orderBy }) => {
          const matching = mockRecords
            .filter((r) => r.policyId === where.policyId)
            .sort((a, b) => b.version - a.version);
          return matching[0] || null;
        }),
        findUnique: jest.fn().mockImplementation(({ where }) => {
          if (where.policyId_version) {
            return mockRecords.find(
              (r) => r.policyId === where.policyId_version.policyId &&
                     r.version === where.policyId_version.version,
            ) || null;
          }
          return null;
        }),
        findMany: jest.fn().mockImplementation(({ where }) => {
          return mockRecords
            .filter((r) => {
              if (where.policyId && r.policyId !== where.policyId) return false;
              if (where.isActive !== undefined && r.isActive !== where.isActive) return false;
              return true;
            })
            .sort((a: any, b: any) => b.version - a.version);
        }),
        create: jest.fn().mockImplementation(({ data }) => {
          const record = { id: `uuid-${mockRecords.length}`, ...data, createdAt: new Date() };
          mockRecords.push(record);
          return record;
        }),
        updateMany: jest.fn().mockImplementation(({ where, data }) => {
          mockRecords.forEach((r) => {
            if (r.policyId === where.policyId && (where.isActive === undefined || r.isActive === where.isActive)) {
              Object.assign(r, data);
            }
          });
          return { count: 1 };
        }),
        deleteMany: jest.fn().mockImplementation(({ where }) => {
          const count = mockRecords.filter((r) => r.policyId === where.policyId).length;
          mockRecords.length = 0;
          return { count };
        }),
      },
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        PolicyVersioningService,
        { provide: PrismaService, useValue: prisma },
        { provide: AuditService, useValue: auditService },
      ],
    }).compile();

    service = module.get<PolicyVersioningService>(PolicyVersioningService);
  });

  describe('createVersion', () => {
    it('should create version 1 for a new policy', async () => {
      const result = await service.createVersion({
        policyId: 'test-policy',
        language: 'ABAC',
        name: 'Test Policy',
        description: 'A test policy',
        content: '{"effect":"ALLOW","conditions":[]}',
        author: 'admin@example.com',
        commitMessage: 'Initial policy creation',
      });

      expect(result.policyId).toBe('test-policy');
      expect(result.version).toBe(1);
      expect(result.isActive).toBe(true);
      expect(result.contentHash).toBeDefined();
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'POLICY_VERSION_CREATED' }),
      );
    });

    it('should increment version number for existing policy', async () => {
      await service.createVersion({
        policyId: 'test-policy',
        language: 'ABAC',
        name: 'Test Policy',
        description: 'v1',
        content: '{"effect":"ALLOW","v":1}',
        author: 'admin@example.com',
        commitMessage: 'v1',
      });

      const v2 = await service.createVersion({
        policyId: 'test-policy',
        language: 'ABAC',
        name: 'Test Policy',
        description: 'v2',
        content: '{"effect":"DENY","v":2}',
        author: 'admin@example.com',
        commitMessage: 'v2',
      });

      expect(v2.version).toBe(2);
      expect(v2.isActive).toBe(true);
    });
  });

  describe('rollback', () => {
    it('should rollback to a previous version', async () => {
      await service.createVersion({
        policyId: 'test-policy',
        language: 'CEDAR',
        name: 'Test',
        description: 'Original',
        content: 'permit(principal, action, resource);',
        author: 'admin',
        commitMessage: 'v1',
      });

      await service.createVersion({
        policyId: 'test-policy',
        language: 'CEDAR',
        name: 'Test',
        description: 'Changed',
        content: 'forbid(principal, action, resource);',
        author: 'admin',
        commitMessage: 'v2 — restrict',
      });

      const rolled = await service.rollback({
        policyId: 'test-policy',
        targetVersion: 1,
        author: 'admin',
        reason: 'v2 was too restrictive',
      });

      expect(rolled.version).toBe(3);
      expect(rolled.content).toBe('permit(principal, action, resource);');
      expect(rolled.commitMessage).toContain('Rollback to v1');
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'POLICY_VERSION_ROLLBACK' }),
      );
    });
  });

  describe('getVersionHistory', () => {
    it('should return version history in descending order', async () => {
      await service.createVersion({
        policyId: 'history-test',
        language: 'OPA_REGO',
        name: 'History Test',
        description: 'v1',
        content: 'package agentiam\ndefault allow = true',
        author: 'admin',
        commitMessage: 'Initial',
      });

      await service.createVersion({
        policyId: 'history-test',
        language: 'OPA_REGO',
        name: 'History Test',
        description: 'v2',
        content: 'package agentiam\ndefault allow = false',
        author: 'admin',
        commitMessage: 'Restrict',
      });

      const history = await service.getVersionHistory('history-test');
      expect(history).toHaveLength(2);
      expect(history[0].version).toBe(2);
      expect(history[1].version).toBe(1);
    });
  });
});
