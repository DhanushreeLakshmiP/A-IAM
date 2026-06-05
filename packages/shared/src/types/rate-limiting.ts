/**
 * API Rate Limiting and Metering Types — Sprint 23
 *
 * Task 23.6: Production-grade rate limiting per agent, per tenant, per API;
 * usage analytics.
 *
 * Acceptance criteria: Rate limits enforced; usage dashboards accurate;
 * overage alerts configured.
 */

// ─── Rate Limit Configuration ─────────────────────────────────────────────────

/** Granularity of the rate limit window */
export type RateLimitWindow = 'SECOND' | 'MINUTE' | 'HOUR' | 'DAY';

/** Scope of the rate limit rule */
export type RateLimitScope = 'AGENT' | 'TENANT' | 'API_ENDPOINT' | 'AGENT_ENDPOINT' | 'TENANT_ENDPOINT';

/** Action to take when rate limit is exceeded */
export type RateLimitAction = 'REJECT' | 'THROTTLE' | 'QUEUE' | 'LOG_ONLY';

/** A single rate limit rule */
export interface RateLimitRule {
  id: string;
  /** Human-readable rule name */
  name: string;
  /** Rule scope */
  scope: RateLimitScope;
  /** If AGENT scope: specific agent SPIFFE ID (null = applies to all agents) */
  agentSpiffeId?: string;
  /** If TENANT scope: specific tenant ID (null = applies to all tenants) */
  tenantId?: string;
  /** If *_ENDPOINT scope: API endpoint pattern (e.g., '/api/v1/agents/*') */
  endpointPattern?: string;
  /** Maximum requests allowed in the window */
  maxRequests: number;
  /** Time window */
  window: RateLimitWindow;
  /** Burst allowance (additional requests allowed briefly above maxRequests) */
  burstAllowance?: number;
  /** Action when limit is exceeded */
  action: RateLimitAction;
  /** Whether this rule is currently active */
  enabled: boolean;
  /** Priority (lower = higher priority; first matching rule wins) */
  priority: number;
  createdAt: Date;
  updatedAt: Date;
}

// ─── Rate Limit State ─────────────────────────────────────────────────────────

/** Current rate limit state for an entity */
export interface RateLimitState {
  /** Rule that governs this state */
  ruleId: string;
  /** Entity key (agent SPIFFE ID, tenant ID, or endpoint) */
  entityKey: string;
  /** Current request count in the window */
  currentCount: number;
  /** Maximum allowed in the window */
  maxRequests: number;
  /** Window start time */
  windowStart: Date;
  /** Window reset time */
  windowReset: Date;
  /** Whether currently limited */
  isLimited: boolean;
  /** Remaining requests before limit */
  remaining: number;
  /** Retry-After (seconds) if limited */
  retryAfter?: number;
}

/** Result of a rate limit check */
export interface RateLimitCheckResult {
  /** Whether the request is allowed */
  allowed: boolean;
  /** Applicable rule ID */
  ruleId: string;
  /** Current state */
  state: RateLimitState;
  /** HTTP headers to attach to the response */
  headers: {
    'X-RateLimit-Limit': string;
    'X-RateLimit-Remaining': string;
    'X-RateLimit-Reset': string;
    'X-RateLimit-Window': string;
    'Retry-After'?: string;
  };
  /** Action taken */
  action: RateLimitAction;
}

// ─── Metering and Usage Analytics ────────────────────────────────────────────

/** Metered API usage record */
export interface ApiUsageRecord {
  id: string;
  /** Agent SPIFFE ID making the request */
  agentSpiffeId?: string;
  /** Tenant ID */
  tenantId?: string;
  /** API endpoint called */
  endpoint: string;
  /** HTTP method */
  method: string;
  /** HTTP status code */
  statusCode: number;
  /** Whether the request was rate-limited */
  wasLimited: boolean;
  /** Rate limit rule that applied */
  appliedRuleId?: string;
  /** Request latency (ms) */
  latencyMs: number;
  /** Request size (bytes) */
  requestBytes?: number;
  /** Response size (bytes) */
  responseBytes?: number;
  /** Correlation ID for audit trail */
  correlationId: string;
  /** Timestamp */
  timestamp: Date;
}

/** Aggregated usage metrics for a time period */
export interface UsageMetrics {
  /** Entity type */
  entityType: 'AGENT' | 'TENANT' | 'ENDPOINT' | 'PLATFORM';
  /** Entity identifier (SPIFFE ID, tenant ID, endpoint, or 'all') */
  entityId: string;
  /** Period start */
  periodStart: Date;
  /** Period end */
  periodEnd: Date;
  /** Total requests */
  totalRequests: number;
  /** Successful requests (2xx) */
  successfulRequests: number;
  /** Failed requests (4xx, 5xx) */
  failedRequests: number;
  /** Rate-limited requests */
  limitedRequests: number;
  /** Average latency (ms) */
  avgLatencyMs: number;
  /** P50 latency (ms) */
  p50LatencyMs: number;
  /** P95 latency (ms) */
  p95LatencyMs: number;
  /** P99 latency (ms) */
  p99LatencyMs: number;
  /** Total data transferred (bytes) */
  totalBytes: number;
  /** Peak requests per minute */
  peakRpm: number;
  /** Requests per endpoint */
  endpointBreakdown: Array<{
    endpoint: string;
    requests: number;
    limitedRequests: number;
    avgLatencyMs: number;
  }>;
}

// ─── Overage Alerts ───────────────────────────────────────────────────────────

/** Alert threshold configuration */
export interface OverageAlertConfig {
  id: string;
  /** Rule ID this alert monitors */
  ruleId: string;
  /** Threshold as percentage of rate limit (0–100) */
  thresholdPercentage: number;
  /** Alert channel */
  alertChannel: 'EMAIL' | 'WEBHOOK' | 'SLACK' | 'SSF_SIGNAL';
  /** Alert destination (email address, webhook URL, etc.) */
  alertDestination: string;
  /** Minimum time between repeated alerts (seconds) */
  cooldownSeconds: number;
  enabled: boolean;
  createdAt: Date;
}

/** A triggered overage alert */
export interface OverageAlert {
  id: string;
  configId: string;
  ruleId: string;
  entityKey: string;
  currentUsagePercentage: number;
  currentCount: number;
  maxRequests: number;
  alertChannel: 'EMAIL' | 'WEBHOOK' | 'SLACK' | 'SSF_SIGNAL';
  alertSentAt: Date;
  acknowledged: boolean;
  acknowledgedAt?: Date;
}

// ─── Request/Response DTOs ────────────────────────────────────────────────────

/** Request to create a rate limit rule */
export interface CreateRateLimitRuleDto {
  name: string;
  scope: RateLimitScope;
  agentSpiffeId?: string;
  tenantId?: string;
  endpointPattern?: string;
  maxRequests: number;
  window: RateLimitWindow;
  burstAllowance?: number;
  action?: RateLimitAction;
  priority?: number;
}

/** Request to check rate limit for an incoming request */
export interface CheckRateLimitDto {
  agentSpiffeId?: string;
  tenantId?: string;
  endpoint: string;
  method: string;
  correlationId?: string;
}

/** Request to get usage metrics */
export interface GetUsageMetricsDto {
  entityType: 'AGENT' | 'TENANT' | 'ENDPOINT' | 'PLATFORM';
  entityId: string;
  periodStart?: Date;
  periodEnd?: Date;
  /** Granularity: HOURLY, DAILY, WEEKLY (default: DAILY) */
  granularity?: 'HOURLY' | 'DAILY' | 'WEEKLY';
}

/** Platform-wide usage summary for the analytics dashboard */
export interface PlatformUsageSummary {
  periodStart: Date;
  periodEnd: Date;
  totalRequests: number;
  totalLimitedRequests: number;
  limitRate: number; // percentage
  totalAgentsActive: number;
  totalTenantsActive: number;
  topAgentsByUsage: Array<{
    agentSpiffeId: string;
    agentName: string;
    requests: number;
    limitedRequests: number;
  }>;
  topEndpointsByUsage: Array<{
    endpoint: string;
    requests: number;
    avgLatencyMs: number;
  }>;
  overageAlerts: number;
  generatedAt: Date;
}
