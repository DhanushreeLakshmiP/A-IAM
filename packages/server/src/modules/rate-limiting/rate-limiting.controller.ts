import {
  Controller,
  Post,
  Get,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Res,
} from '@nestjs/common';
import type { Response } from 'express';
import { RateLimitingService } from './rate-limiting.service';
import {
  CreateRateLimitRuleDto,
  CheckRateLimitDto,
  RecordUsageDto,
  GetUsageMetricsDto,
} from './dto/rate-limiting.dto';

/**
 * Rate Limiting and Metering Controller — Sprint 23
 *
 * REST API for platform API rate limiting and usage analytics (Task 23.6):
 * - Rate limit rule management
 * - Request rate limit checking (with standard HTTP headers)
 * - Usage recording for metering
 * - Usage analytics and dashboard
 */
@Controller('api/v1/rate-limiting')
export class RateLimitingController {
  constructor(private readonly rateLimitingService: RateLimitingService) {}

  // ─── Rule Management ──────────────────────────────────────────────────────

  /**
   * POST /api/v1/rate-limiting/rules
   * Create a new rate limit rule.
   */
  @Post('rules')
  @HttpCode(HttpStatus.CREATED)
  async createRule(@Body() dto: CreateRateLimitRuleDto) {
    return this.rateLimitingService.createRule(dto);
  }

  /**
   * GET /api/v1/rate-limiting/rules
   * List all active rate limit rules.
   */
  @Get('rules')
  async listRules(
    @Query('scope') scope?: string,
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('tenantId') tenantId?: string,
  ) {
    return this.rateLimitingService.listRules({ scope, agentSpiffeId, tenantId });
  }

  // ─── Rate Limit Checking ──────────────────────────────────────────────────

  /**
   * POST /api/v1/rate-limiting/check
   * Check rate limit for an incoming request.
   * Returns standard rate limit headers (X-RateLimit-*).
   */
  @Post('check')
  @HttpCode(HttpStatus.OK)
  async checkRateLimit(
    @Body() dto: CheckRateLimitDto,
    @Res({ passthrough: true }) res: Response,
  ) {
    const result = await this.rateLimitingService.checkRateLimit(dto);

    // Attach standard rate limit headers to the response
    Object.entries(result.headers).forEach(([key, value]) => {
      res.setHeader(key, value);
    });

    return {
      allowed: result.allowed,
      ruleId: result.ruleId,
      remaining: result.state.remaining,
      resetAt: result.state.windowReset,
      action: result.action,
      ...(result.state.retryAfter && { retryAfter: result.state.retryAfter }),
    };
  }

  // ─── Usage Recording ──────────────────────────────────────────────────────

  /**
   * POST /api/v1/rate-limiting/usage
   * Record an API usage event for metering.
   */
  @Post('usage')
  @HttpCode(HttpStatus.ACCEPTED)
  async recordUsage(@Body() dto: RecordUsageDto) {
    await this.rateLimitingService.recordUsage(dto);
    return { recorded: true };
  }

  // ─── Analytics ────────────────────────────────────────────────────────────

  /**
   * POST /api/v1/rate-limiting/metrics
   * Get usage metrics for an entity (agent, tenant, endpoint, platform).
   */
  @Post('metrics')
  @HttpCode(HttpStatus.OK)
  async getUsageMetrics(@Body() dto: GetUsageMetricsDto) {
    return this.rateLimitingService.getUsageMetrics({
      entityType: dto.entityType,
      entityId: dto.entityId,
      periodStart: dto.periodStart ? new Date(dto.periodStart) : undefined,
      periodEnd: dto.periodEnd ? new Date(dto.periodEnd) : undefined,
    });
  }

  /**
   * GET /api/v1/rate-limiting/dashboard
   * Get platform-wide usage analytics dashboard.
   */
  @Get('dashboard')
  async getPlatformDashboard(
    @Query('periodStart') periodStart?: string,
    @Query('periodEnd') periodEnd?: string,
  ) {
    return this.rateLimitingService.getPlatformUsageSummary({
      periodStart: periodStart ? new Date(periodStart) : undefined,
      periodEnd: periodEnd ? new Date(periodEnd) : undefined,
    });
  }

  /**
   * GET /api/v1/rate-limiting/agents/:spiffeId/metrics
   * Get usage metrics for a specific agent.
   */
  @Get('agents/:spiffeId(*)/metrics')
  async getAgentMetrics(@Param('spiffeId') spiffeId: string) {
    return this.rateLimitingService.getUsageMetrics({
      entityType: 'AGENT',
      entityId: spiffeId,
    });
  }

  /**
   * GET /api/v1/rate-limiting/tenants/:tenantId/metrics
   * Get usage metrics for a specific tenant.
   */
  @Get('tenants/:tenantId/metrics')
  async getTenantMetrics(@Param('tenantId') tenantId: string) {
    return this.rateLimitingService.getUsageMetrics({
      entityType: 'TENANT',
      entityId: tenantId,
    });
  }
}
