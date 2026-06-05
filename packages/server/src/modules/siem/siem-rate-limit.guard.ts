/**
 * SiemRateLimitGuard — per-IP sliding-window rate limiter for SIEM endpoints.
 *
 * OWASP A04 (Insecure Design) / A05 (Security Misconfiguration):
 * The SIEM /forward endpoint accepts arbitrary event payloads and fans them out
 * to external SIEM platforms. Without rate limiting a malicious or misconfigured
 * caller can cause:
 *   - Excessive SIEM API quota consumption (Splunk HEC credits, Sentinel ingestion cost)
 *   - Memory pressure from large in-flight batches
 *   - Intentional denial-of-service against the forwarding pipeline
 *
 * Limit: MAX_REQUESTS requests per IP per WINDOW_SECONDS (sliding window via Redis INCR+EXPIRE).
 * Exceeding the limit returns HTTP 429 Too Many Requests.
 *
 * The guard is applied at the controller level via @UseGuards(SiemRateLimitGuard).
 */
import {
  CanActivate,
  ExecutionContext,
  Injectable,
  Inject,
  Logger,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import type Redis from 'ioredis';
import { Request } from 'express';
import { REDIS_CLIENT } from '../../config/redis.module';

@Injectable()
export class SiemRateLimitGuard implements CanActivate {
  private readonly logger = new Logger(SiemRateLimitGuard.name);

  /** Requests allowed per IP within the window */
  private static readonly MAX_REQUESTS = 60;
  /** Sliding window length in seconds */
  private static readonly WINDOW_SECONDS = 60;
  /** Redis key prefix */
  private static readonly KEY_PREFIX = 'rl:siem:ip:';

  constructor(@Inject(REDIS_CLIENT) private readonly redis: Redis) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const req = context.switchToHttp().getRequest<Request>();

    // Prefer X-Forwarded-For (set by a trusted reverse proxy) over socket IP.
    // In production place this behind a proxy you control so this header cannot
    // be spoofed by end-clients.
    const forwardedFor = req.headers['x-forwarded-for'] as string | undefined;
    const ip = (forwardedFor ? forwardedFor.split(',')[0].trim() : req.ip) || 'unknown';

    const key = `${SiemRateLimitGuard.KEY_PREFIX}${ip}`;

    // Atomic increment then set TTL on first increment (INCR is O(1) in Redis).
    const count = await this.redis.incr(key);
    if (count === 1) {
      // Set expiry only on the first request in the window to avoid resetting it.
      await this.redis.expire(key, SiemRateLimitGuard.WINDOW_SECONDS);
    }

    if (count > SiemRateLimitGuard.MAX_REQUESTS) {
      this.logger.warn(
        `SIEM rate limit exceeded: ip=${ip} count=${count} window=${SiemRateLimitGuard.WINDOW_SECONDS}s`,
      );
      throw new HttpException(
        `SIEM rate limit exceeded: maximum ${SiemRateLimitGuard.MAX_REQUESTS} requests per ` +
          `${SiemRateLimitGuard.WINDOW_SECONDS} seconds per IP. Retry after the window resets.`,
        HttpStatus.TOO_MANY_REQUESTS,
      );
    }

    return true;
  }
}
