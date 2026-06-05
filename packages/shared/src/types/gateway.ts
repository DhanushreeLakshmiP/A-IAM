/**
 * Gateway types for Sprint 11 — Agent Identity Gateway & MCP Integration.
 *
 * Covers:
 * - Task 11.1: Full gateway pipeline (Transaction Tokens, CIBA, OBO, cross-domain)
 * - Task 11.2: MCP Server security (Protected Resource Metadata)
 * - Task 11.3: OAuth 2.0 Discovery (RFC 8414, RFC 9728)
 * - Task 11.4: Dynamic Client Registration (RFC 7591)
 * - Task 11.5: Rate limiting per agent identity/risk tier
 * - Task 11.6: Gateway observability (Prometheus metrics)
 */

// ─── Task 11.1: Gateway Pipeline ──────────────────────────────────────────

/**
 * Full gateway request processing result including token exchange.
 */
export interface GatewayPipelineResult {
  /** Whether authentication succeeded */
  authenticated: boolean;
  /** Whether authorization (policy) succeeded */
  authorized: boolean;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Correlation ID for audit trail */
  correlationId: string;
  /** Enriched headers for downstream service */
  enrichedHeaders: Record<string, string>;
  /** Transaction token issued for downstream (if applicable) */
  transactionToken?: string;
  /** Transaction ID for the issued token */
  transactionId?: string;
  /** Whether CIBA escalation was triggered */
  cibaEscalated: boolean;
  /** CIBA auth request ID if escalated */
  cibaAuthReqId?: string;
  /** Policy evaluation result */
  policyDecision: string;
  /** Processing latency in ms */
  latencyMs: number;
}

/**
 * Gateway pipeline options for configuring request processing behavior.
 */
export interface GatewayPipelineOptions {
  /** Whether to issue Transaction Tokens for downstream calls */
  issueTransactionToken?: boolean;
  /** Target audience for the Transaction Token */
  transactionTokenAudience?: string;
  /** Whether to evaluate CIBA escalation */
  evaluateCibaEscalation?: boolean;
  /** CIBA escalation context overrides */
  cibaContext?: Record<string, unknown>;
  /** Whether to evaluate policy engine */
  evaluatePolicy?: boolean;
  /** Requested scopes for the operation */
  requestedScopes?: string[];
  /** Skip rate limiting */
  skipRateLimit?: boolean;

  // ── Sprint 25: STS per-hop JWT options ──────────────────────────────────

  /**
   * SPIRE-issued JWT-SVID to present to the STS for per-hop JWT minting.
   * If absent, the STS step is skipped (pipeline remains backward-compatible).
   */
  svid?: string;

  /**
   * Destination SPIFFE ID for the STS per-hop JWT (aud claim).
   * Required when `svid` is set.
   */
  stsDestination?: string;

  /**
   * Human initiator identity (Keycloak sub) for first-hop requests.
   * Seeds the actor chain with the human actor.
   */
  humanInitiator?: string;
}

// ─── Task 11.2: MCP Server Security ───────────────────────────────────────

/**
 * MCP Server registration in the gateway.
 */
export interface McpServerRegistration {
  /** Unique MCP server identifier */
  id: string;
  /** Human-readable name */
  name: string;
  /** Server endpoint URL */
  endpoint: string;
  /** List of tools this server provides */
  tools: McpToolDefinition[];
  /** Protected Resource Metadata (RFC 9728) */
  resourceMetadata: ProtectedResourceMetadata;
  /** Whether the server is active */
  active: boolean;
  /** Required authentication methods */
  requiredAuth: string[];
}

/**
 * MCP tool definition with authorization scope.
 */
export interface McpToolDefinition {
  /** Tool name */
  name: string;
  /** Tool description */
  description: string;
  /** Required OAuth scope to invoke this tool */
  requiredScope: string;
  /** Risk classification of this tool */
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  /** Whether this tool requires CIBA human approval */
  requiresCiba: boolean;
}

/**
 * Protected Resource Metadata per RFC 9728.
 *
 * Published by MCP servers / protected resources to advertise their
 * protection requirements.
 */
export interface ProtectedResourceMetadata {
  /** Resource identifier */
  resource: string;
  /** Authorization servers that can issue tokens for this resource */
  authorization_servers: string[];
  /** Token formats supported */
  bearer_methods_supported?: string[];
  /** Scopes available at this resource */
  scopes_supported?: string[];
  /** Token introspection endpoint */
  introspection_endpoint?: string;
  /** Resource documentation URL */
  resource_documentation?: string;
}

// ─── Task 11.3: OAuth 2.0 Discovery ──────────────────────────────────────

/**
 * Authorization Server Metadata per RFC 8414.
 */
export interface AuthorizationServerMetadata {
  /** Authorization server issuer identifier */
  issuer: string;
  /** Authorization endpoint URL */
  authorization_endpoint: string;
  /** Token endpoint URL */
  token_endpoint: string;
  /** Token introspection endpoint */
  introspection_endpoint?: string;
  /** Token revocation endpoint */
  revocation_endpoint?: string;
  /** JWKS URI for token verification */
  jwks_uri: string;
  /** Dynamic Client Registration endpoint */
  registration_endpoint?: string;
  /** Supported scopes */
  scopes_supported: string[];
  /** Supported response types */
  response_types_supported: string[];
  /** Supported grant types */
  grant_types_supported: string[];
  /** Supported token endpoint auth methods */
  token_endpoint_auth_methods_supported: string[];
  /** Supported signing algorithms */
  id_token_signing_alg_values_supported?: string[];
  /** CIBA backchannel authentication endpoint */
  backchannel_authentication_endpoint?: string;
  /** Code challenge methods supported (PKCE) */
  code_challenge_methods_supported?: string[];
  /** Service documentation URL */
  service_documentation?: string;
}

/**
 * Client ID Metadata Document for agent capability advertisement.
 */
export interface ClientIdMetadata {
  /** Client (agent) identifier — SPIFFE ID */
  client_id: string;
  /** Client name */
  client_name: string;
  /** Client type */
  client_type: string;
  /** Redirect URIs */
  redirect_uris?: string[];
  /** Supported grant types */
  grant_types: string[];
  /** Supported response types */
  response_types?: string[];
  /** Token endpoint auth method */
  token_endpoint_auth_method: string;
  /** Scopes the client can request */
  scope: string;
  /** Agent capabilities (custom extension) */
  agent_capabilities?: string[];
  /** Agent risk tier (custom extension) */
  agent_risk_tier?: string;
  /** Human sponsor (custom extension) */
  agent_human_sponsor?: string;
  /** Agent attestation level (custom extension) */
  agent_attestation_level?: string;
}

// ─── Task 11.4: Dynamic Client Registration ──────────────────────────────

/**
 * Dynamic Client Registration request per RFC 7591.
 */
export interface DynamicClientRegistrationRequest {
  /** SPIFFE SVID for attestation-based registration */
  spiffeSvid: string;
  /** Requested client name */
  clientName: string;
  /** Redirect URIs (for authorization code flow) */
  redirectUris?: string[];
  /** Requested grant types */
  grantTypes: string[];
  /** Requested scopes */
  scope?: string;
  /** Token endpoint auth method */
  tokenEndpointAuthMethod?: string;
  /** Agent capabilities */
  agentCapabilities?: string[];
  /** Software statement (signed JWT with client metadata) */
  softwareStatement?: string;
}

/**
 * Dynamic Client Registration response per RFC 7591.
 */
export interface DynamicClientRegistrationResponse {
  /** Assigned client ID (SPIFFE ID) */
  clientId: string;
  /** Client secret (if applicable — should be avoided per IETF) */
  clientSecret?: string;
  /** Client secret expiration */
  clientSecretExpiresAt?: number;
  /** Registration access token for client management */
  registrationAccessToken: string;
  /** Client configuration endpoint */
  registrationClientUri: string;
  /** Granted grant types */
  grantTypes: string[];
  /** Token endpoint auth method */
  tokenEndpointAuthMethod: string;
  /** Granted scope */
  scope: string;
  /** Client name */
  clientName: string;
  /** Registration timestamp */
  clientIdIssuedAt: number;
}

// ─── Task 11.5: Rate Limiting ────────────────────────────────────────────

/**
 * Rate limit configuration for an agent.
 */
export interface AgentRateLimitConfig {
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Requests per minute */
  requestsPerMinute: number;
  /** Burst capacity (max requests in a short window) */
  burstCapacity: number;
  /** Whether rate limiting is enabled for this agent */
  enabled: boolean;
}

/**
 * Rate limit check result.
 */
export interface RateLimitResult {
  /** Whether the request is allowed */
  allowed: boolean;
  /** Current request count in the window */
  currentCount: number;
  /** Maximum allowed in the window */
  limit: number;
  /** Remaining requests in the window */
  remaining: number;
  /** Time when the limit resets (Unix timestamp) */
  resetAt: number;
  /** Whether the agent was throttled */
  throttled: boolean;
}

// ─── Task 11.6: Gateway Observability ────────────────────────────────────

/**
 * Gateway metrics snapshot.
 */
export interface GatewayMetrics {
  /** Total requests processed */
  totalRequests: number;
  /** Requests by status code */
  requestsByStatus: Record<number, number>;
  /** Requests by agent */
  requestsByAgent: Record<string, number>;
  /** Requests by route */
  requestsByRoute: Record<string, number>;
  /** Authentication failures */
  authFailures: number;
  /** Authorization failures */
  authzFailures: number;
  /** Rate limit rejections */
  rateLimitRejections: number;
  /** CIBA escalations triggered */
  cibaEscalations: number;
  /** Transaction tokens issued */
  transactionTokensIssued: number;
  /** Latency percentiles (ms) */
  latency: {
    p50: number;
    p95: number;
    p99: number;
    avg: number;
  };
  /** Error rate (percentage) */
  errorRate: number;
  /** Uptime in seconds */
  uptimeSeconds: number;
  /** Collected at timestamp */
  collectedAt: Date;
}

/**
 * Prometheus-compatible metric entry.
 */
export interface PrometheusMetric {
  name: string;
  help: string;
  type: 'counter' | 'gauge' | 'histogram' | 'summary';
  value: number;
  labels?: Record<string, string>;
}
