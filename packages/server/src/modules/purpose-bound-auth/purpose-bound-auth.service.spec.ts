import { Test, TestingModule } from '@nestjs/testing';
import { PurposeBoundAuthService } from './purpose-bound-auth.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';

/**
 * Purpose-Bound Authorization Tests — Sprint 12 Task 12.2
 *
 * Validates:
 * - Purpose-bound checks allow aligned access
 * - Violations detected for mismatched purpose/resource/action
 * - Purpose mapping registration and removal
 */
describe('PurposeBoundAuthService', () => {
  let service: PurposeBoundAuthService;
  let auditService: any;

  beforeEach(async () => {
    auditService = { emit: jest.fn().mockResolvedValue({}) };

    const mockOpenFga = {
      isAvailable: jest.fn().mockReturnValue(false),
      check: jest.fn().mockResolvedValue({ allowed: true }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        PurposeBoundAuthService,
        { provide: AuditService, useValue: auditService },
        { provide: OpenFgaService, useValue: mockOpenFga },
      ],
    }).compile();

    service = module.get<PurposeBoundAuthService>(PurposeBoundAuthService);
  });

  describe('check', () => {
    it('should allow access when purpose aligns with resource and action', async () => {
      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'data-analysis',
        'database:sales-data',
        'read',
      );

      expect(result.allowed).toBe(true);
      expect(result.violations).toHaveLength(0);
      expect(result.declaredPurpose).toBe('data-analysis');
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'PURPOSE_BOUND_CHECK' }),
      );
    });

    it('should detect violation when action mismatches purpose', async () => {
      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'data-analysis',
        'database:sales-data',
        'delete',
      );

      expect(result.allowed).toBe(false);
      expect(result.violations.length).toBeGreaterThan(0);
      expect(result.violations[0]).toContain('Action');
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'PURPOSE_BOUND_VIOLATION' }),
      );
    });

    it('should detect violation when resource mismatches purpose', async () => {
      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'data-analysis',
        'payment:credit-card-processor',
        'read',
      );

      expect(result.allowed).toBe(false);
      expect(result.violations.length).toBeGreaterThan(0);
      expect(result.violations[0]).toContain('Resource');
    });

    it('should detect violation for unknown purpose', async () => {
      const result = await service.check(
        'spiffe://agentiam.local/eng/platform/agent1',
        'unknown-purpose',
        'database:users',
        'read',
      );

      expect(result.allowed).toBe(false);
      expect(result.violations[0]).toContain('Unknown purpose');
    });
  });

  describe('purpose mapping management', () => {
    it('should register and retrieve a custom purpose mapping', () => {
      service.registerPurposeMapping({
        purposeId: 'custom-etl',
        name: 'ETL Pipeline',
        description: 'Extract, transform, load data',
        allowedResources: ['database:*', 'etl:*'],
        allowedActions: ['read', 'write', 'create'],
        allowedScopes: ['etl:read', 'etl:write'],
      });

      const mapping = service.getPurposeMapping('custom-etl');
      expect(mapping).toBeDefined();
      expect(mapping!.name).toBe('ETL Pipeline');
    });

    it('should list default purpose mappings', () => {
      const mappings = service.listPurposeMappings();
      expect(mappings.length).toBeGreaterThanOrEqual(5);
      expect(mappings.map((m) => m.purposeId)).toContain('data-analysis');
      expect(mappings.map((m) => m.purposeId)).toContain('financial-transaction');
    });

    it('should remove a purpose mapping', () => {
      const removed = service.removePurposeMapping('data-analysis');
      expect(removed).toBe(true);
      expect(service.getPurposeMapping('data-analysis')).toBeUndefined();
    });
  });
});
