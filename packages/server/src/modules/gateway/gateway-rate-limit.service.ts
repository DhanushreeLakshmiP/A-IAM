import {
  Injectable,
  Logger,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../prisma/prisma.service';
import type {
  RateLimitResult,
  AgentRateLimitConfig,
} from '@agentiam/shared';
import {
  DEFAULT_RATE_LIMIT_RPM,
  RATE_LIMITS_BY_RISK_TIER,
} from '@agentiam/shared';

/**
 * Gateway Rate Limiting Service — Sprint 11, Task 11.5
 *
 * Implements per-agent rate limiting based on identity and risk tier:
 * - Each agent has a rate limit based on their risk tier
 * - High-risk agents are throttled more aggressively
 * - Rate limit headers returned in responses
 * - Uses sliding window counter pattern
 *
 * Acceptance Criteria:
 * "Rate limits enforced; high-risk agents throttled more aggressively;
 *  rate limit headers returned"
 */
@Injectable()
export class GatewayRateLimitService {
  private readonly logger = new Logger(GatewayRateLimitService.name);

  // Sliding window counters: agent SPIFFE ID → { count, windowStart }
  private readonly windows: Map<string, SlidingWindow> = new Map();
  // Custom rate limit overrides per agent
  private readonly customLimits: Map<string, AgentRateLimitConfig> = new Map();

  private readonly windowDurationMs = 60_000; // 1-minute window

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
  ) {
    // Periodically clean up expired windows
    setInterval(() => this.cleanupExpiredWindows(), 60_000);
    this.logger.log('Gateway Rate Limit Service initialized');
  }

  /**
   * Check if a request from an agent is within rate limits.
   *
   * Uses a sliding window counter pattern:
   * - Each agent gets a counter per 1-minute window
   * - Limit is based on risk tier or custom override
   * - Returns remaining capacity and reset time
   */
  async checkRateLimit(agentSpiffeId: string): Promise<RateLimitResult> {
    const limit = await this.getEffectiveLimit(agentSpiffeId);
    const now = Date.now();

    // Get or create window
    let window = this.windows.get(agentSpiffeId);
    if (!window || now - window.windowStart >= this.windowDurationMs) {
      window = { count: 0, windowStart: now };
      this.windows.set(agentSpiffeId, window);
    }

    window.count++;
    const remaining = Math.max(0, limit - window.count);
    const resetAt = Math.ceil((window.windowStart + this.windowDurationMs) / 1000);
    const allowed = window.count <= limit;

    if (!allowed) {
      this.logger.warn(
        `Rate limit exceeded: agent=${agentSpiffeId}, count=${window.count}/${limit}`,
      );
    }

    return {
      allowed,
      currentCount: window.count,
      limit,
      remaining,
      resetAt,
      throttled: !allowed,
    };
  }

  /**
   * Get the effective rate limit for an agent.
   *
   * Priority:
   * 1. Custom override for this specific agent
   * 2. Risk-tier-based limit from the agent registry
   * 3. Default limit
   */
  async getEffectiveLimit(agentSpiffeId: string): Promise<number> {
    // Check custom override
    const custom = this.customLimits.get(agentSpiffeId);
    if (custom?.enabled) {
      return custom.requestsPerMinute;
    }

    // Look up agent risk tier
    try {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: agentSpiffeId, deletedAt: null },
        include: { capabilityManifest: true },
      });

      if (agent?.capabilityManifest?.riskTier) {
        const tierLimit = RATE_LIMITS_BY_RISK_TIER[agent.capabilityManifest.riskTier];
        if (tierLimit !== undefined) {
          return tierLimit;
        }
      }
    } catch {
      // Fall through to default
    }

    return DEFAULT_RATE_LIMIT_RPM;
  }

  /**
   * Set a custom rate limit for a specific agent.
   */
  setCustomLimit(config: AgentRateLimitConfig): void {
    this.customLimits.set(config.agentSpiffeId, config);
    this.logger.log(
      `Custom rate limit set: agent=${config.agentSpiffeId}, ` +
      `rpm=${config.requestsPerMinute}, enabled=${config.enabled}`,
    );
  }

  /**
   * Remove a custom rate limit for an agent (reverts to tier-based).
   */
  removeCustomLimit(agentSpiffeId: string): boolean {
    const deleted = this.customLimits.delete(agentSpiffeId);
    if (deleted) {
      this.logger.log(`Custom rate limit removed: agent=${agentSpiffeId}`);
    }
    return deleted;
  }

  /**
   * Get rate limit status for an agent (without incrementing counter).
   */
  getRateLimitStatus(agentSpiffeId: string): {
    currentCount: number;
    windowStart: number;
    hasCustomLimit: boolean;
  } {
    const window = this.windows.get(agentSpiffeId);
    return {
      currentCount: window?.count || 0,
      windowStart: window?.windowStart || 0,
      hasCustomLimit: this.customLimits.has(agentSpiffeId),
    };
  }

  /**
   * List all custom rate limits.
   */
  listCustomLimits(): AgentRateLimitConfig[] {
    return Array.from(this.customLimits.values());
  }

  /**
   * Reset rate limit counter for an agent.
   */
  resetCounter(agentSpiffeId: string): void {
    this.windows.delete(agentSpiffeId);
    this.logger.log(`Rate limit counter reset: agent=${agentSpiffeId}`);
  }

  /**
   * Clean up expired sliding windows.
   */
  private cleanupExpiredWindows(): void {
    const now = Date.now();
    let cleaned = 0;
    for (const [agentId, window] of this.windows) {
      if (now - window.windowStart >= this.windowDurationMs * 2) {
        this.windows.delete(agentId);
        cleaned++;
      }
    }
    if (cleaned > 0) {
      this.logger.debug(`Cleaned up ${cleaned} expired rate limit windows`);
    }
  }
}

interface SlidingWindow {
  count: number;
  windowStart: number;
}
