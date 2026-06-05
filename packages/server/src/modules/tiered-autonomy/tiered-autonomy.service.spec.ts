import { Test, TestingModule } from '@nestjs/testing';
import { TieredAutonomyService } from './tiered-autonomy.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Tiered Autonomy Tests — Sprint 12 Task 12.3
 *
 * Validates:
 * - OBSERVATION_ONLY tier restricts to read operations
 * - HUMAN_APPROVED tier requires CIBA for write/execute
 * - SEMI_AUTONOMOUS allows basic writes but requires CIBA for deletes
 * - FULLY_AUTONOMOUS allows all actions
 * - Tier configurations can be listed and updated
 */
describe('TieredAutonomyService', () => {
  let service: TieredAutonomyService;
  let auditService: any;

  beforeEach(async () => {
    auditService = { emit: jest.fn().mockResolvedValue({}) };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        TieredAutonomyService,
        {
          provide: PrismaService,
          useValue: {
            agent: { findUnique: jest.fn().mockResolvedValue(null) },
          },
        },
        { provide: AuditService, useValue: auditService },
      ],
    }).compile();

    service = module.get<TieredAutonomyService>(TieredAutonomyService);
  });

  describe('evaluate', () => {
    it('should allow read for OBSERVATION_ONLY tier', async () => {
      const result = await service.evaluate(
        'spiffe://test/agent1', 'database:users', 'read', 'OBSERVATION_ONLY',
      );

      expect(result.allowed).toBe(true);
      expect(result.cibaRequired).toBe(false);
      expect(result.tier).toBe('OBSERVATION_ONLY');
    });

    it('should deny write for OBSERVATION_ONLY tier', async () => {
      const result = await service.evaluate(
        'spiffe://test/agent1', 'database:users', 'write', 'OBSERVATION_ONLY',
      );

      expect(result.allowed).toBe(false);
      expect(result.tier).toBe('OBSERVATION_ONLY');
    });

    it('should require CIBA for write at HUMAN_APPROVED tier', async () => {
      const result = await service.evaluate(
        'spiffe://test/agent1', 'database:users', 'write', 'HUMAN_APPROVED',
      );

      expect(result.allowed).toBe(true);
      expect(result.cibaRequired).toBe(true);
    });

    it('should allow write without CIBA at SEMI_AUTONOMOUS tier', async () => {
      const result = await service.evaluate(
        'spiffe://test/agent1', 'database:users', 'write', 'SEMI_AUTONOMOUS',
      );

      expect(result.allowed).toBe(true);
      expect(result.cibaRequired).toBe(false);
    });

    it('should require CIBA for delete at SEMI_AUTONOMOUS tier', async () => {
      const result = await service.evaluate(
        'spiffe://test/agent1', 'database:users', 'delete', 'SEMI_AUTONOMOUS',
      );

      expect(result.allowed).toBe(true);
      expect(result.cibaRequired).toBe(true);
    });

    it('should allow all actions at FULLY_AUTONOMOUS tier without CIBA', async () => {
      const result = await service.evaluate(
        'spiffe://test/agent1', 'database:users', 'execute', 'FULLY_AUTONOMOUS',
      );

      expect(result.allowed).toBe(true);
      expect(result.cibaRequired).toBe(false);
    });
  });

  describe('tier configuration', () => {
    it('should list all 4 default tiers', () => {
      const tiers = service.listTierConfigs();
      expect(tiers).toHaveLength(4);
      expect(tiers.map((t) => t.tier)).toEqual(
        expect.arrayContaining(['OBSERVATION_ONLY', 'HUMAN_APPROVED', 'SEMI_AUTONOMOUS', 'FULLY_AUTONOMOUS']),
      );
    });

    it('should get a specific tier config', () => {
      const config = service.getTierConfig('SEMI_AUTONOMOUS');
      expect(config).toBeDefined();
      expect(config!.name).toBe('Semi-Autonomous');
      expect(config!.cibaRequiredActions).toContain('delete');
    });
  });
});
