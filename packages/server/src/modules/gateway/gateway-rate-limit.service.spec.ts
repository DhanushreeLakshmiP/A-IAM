/**
 * Gateway Rate Limit Service Tests — Sprint 11, Task 11.5
 *
 * Tests covering:
 * - Per-agent rate limiting based on risk tier
 * - Custom rate limit overrides
 * - Sliding window counter behavior
 * - Rate limit header values
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { GatewayRateLimitService } from './gateway-rate-limit.service';
import { PrismaService } from '../../prisma/prisma.service';
import { RATE_LIMITS_BY_RISK_TIER } from '@agentiam/shared';

describe('GatewayRateLimitService', () => {
  let service: GatewayRateLimitService;

  const spiffeId = 'spiffe://agentiam.local/acme/eng/autonomous/rl-test';

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
    },
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => defaultValue),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        GatewayRateLimitService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get(GatewayRateLimitService);
    jest.clearAllMocks();
  });

  afterEach(() => {
    // Reset counter between tests
    service.resetCounter(spiffeId);
  });

  describe('checkRateLimit', () => {
    it('should allow requests within the limit', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      const result = await service.checkRateLimit(spiffeId);

      expect(result.allowed).toBe(true);
      expect(result.currentCount).toBe(1);
      expect(result.remaining).toBeGreaterThan(0);
      expect(result.throttled).toBe(false);
    });

    it('should track request count across calls', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await service.checkRateLimit(spiffeId);
      await service.checkRateLimit(spiffeId);
      const result = await service.checkRateLimit(spiffeId);

      expect(result.currentCount).toBe(3);
      expect(result.remaining).toBe(result.limit - 3);
    });

    it('should deny requests exceeding the limit', async () => {
      service.setCustomLimit({
        agentSpiffeId: spiffeId,
        requestsPerMinute: 3,
        burstCapacity: 3,
        enabled: true,
      });

      await service.checkRateLimit(spiffeId);
      await service.checkRateLimit(spiffeId);
      await service.checkRateLimit(spiffeId);
      const result = await service.checkRateLimit(spiffeId);

      expect(result.allowed).toBe(false);
      expect(result.throttled).toBe(true);
      expect(result.remaining).toBe(0);
    });

    it('should use risk-tier-based limits from agent registry', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        capabilityManifest: { riskTier: 'CRITICAL' },
      });

      const limit = await service.getEffectiveLimit(spiffeId);
      expect(limit).toBe(RATE_LIMITS_BY_RISK_TIER['CRITICAL']);
    });

    it('should use custom limit when set', async () => {
      service.setCustomLimit({
        agentSpiffeId: spiffeId,
        requestsPerMinute: 42,
        burstCapacity: 42,
        enabled: true,
      });

      const limit = await service.getEffectiveLimit(spiffeId);
      expect(limit).toBe(42);
    });

    it('should fall back to default when no custom limit and agent not found', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      const limit = await service.getEffectiveLimit(spiffeId);
      expect(limit).toBe(60); // DEFAULT_RATE_LIMIT_RPM
    });
  });

  describe('custom rate limits', () => {
    it('should list custom limits', () => {
      service.setCustomLimit({
        agentSpiffeId: spiffeId,
        requestsPerMinute: 10,
        burstCapacity: 10,
        enabled: true,
      });

      const limits = service.listCustomLimits();
      expect(limits.length).toBeGreaterThanOrEqual(1);
      expect(limits.find((l) => l.agentSpiffeId === spiffeId)).toBeDefined();
    });

    it('should remove custom limits', () => {
      service.setCustomLimit({
        agentSpiffeId: spiffeId,
        requestsPerMinute: 10,
        burstCapacity: 10,
        enabled: true,
      });

      expect(service.removeCustomLimit(spiffeId)).toBe(true);
      expect(service.removeCustomLimit(spiffeId)).toBe(false);
    });

    it('should reset counter', () => {
      service.resetCounter(spiffeId);
      const status = service.getRateLimitStatus(spiffeId);
      expect(status.currentCount).toBe(0);
    });
  });
});
