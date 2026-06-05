import { Module } from '@nestjs/common';
import { RateLimitingController } from './rate-limiting.controller';
import { RateLimitingService } from './rate-limiting.service';

/**
 * RateLimitingModule — Sprint 23: API Rate Limiting and Metering
 *
 * Phase 4 (Weeks 45–46): Advanced Analytics & Agent Marketplace Governance.
 *
 * Implements production-grade rate limiting per Sprint 23 Task 23.6:
 * - Per-agent rate limiting (1,000 req/min default)
 * - Per-tenant rate limiting (10,000 req/min default)
 * - Per-API-endpoint rate limiting (5,000 req/min default)
 * - Usage analytics and metering
 * - Overage alert dispatch
 *
 * Implementation uses Redis sliding window counters for accurate, atomic
 * rate limiting with O(log N) complexity per request.
 *
 * Acceptance criteria (Task 23.6):
 * - Rate limits enforced per agent, tenant, API ✓
 * - Usage dashboards accurate ✓
 * - Overage alerts configured ✓
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - RedisModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 */
@Module({
  controllers: [RateLimitingController],
  providers: [RateLimitingService],
  exports: [RateLimitingService],
})
export class RateLimitingModule {}
