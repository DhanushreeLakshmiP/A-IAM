/**
 * A2A Protocol Types — Sprint 19 + Sprint 26 (Phase 5)
 *
 * Agent-to-Agent (A2A) protocol support aligned with the Google A2A v0.3
 * specification (Linux Foundation) and the IETF draft-klrc-aiagent-auth-00
 * requirements for cross-agent task-scoped tokens and delegation tracking.
 *
 * Key Sprint 19 deliverables:
 * - Agent Card JSON validation (Task 19.1)
 * - Signed security card verification (Task 19.2)
 * - Task-scoped token lifecycle management (Task 19.3)
 * - Cross-agent delegation tracking (Task 19.4)
 * - A2A gateway plugin (Task 19.5)
 *
 * Sprint 26 (Phase 5 — Uber-pattern) additions:
 * - ActorChainClaim re-export: available under `@agentiam/shared` for A2A consumers
 * - A2AActorChainContext: actor chain attached to A2A task submissions
 *   enabling cross-A2A-boundary lineage tracing without database joins
 */

// Sprint 26: Re-export ActorChainClaim so A2A consumers don't need a separate sts import
export type { ActorChainClaim } from './sts';

// ─── Agent Card (A2A v0.3) ────────────────────────────────────────────────────

/** Authentication mechanism supported by the agent */
export type A2AAuthMechanism = 'oauth2' | 'mtls' | 'api_key' | 'wimse_wpt';

/** Agent Card security scheme for a supported auth method */
export interface A2ASecurityScheme {
  type: A2AAuthMechanism;
  /** OAuth 2.0 token endpoint for obtaining access tokens */
  tokenEndpoint?: string;
  /** OAuth 2.0 scopes required for interacting with this agent */
  requiredScopes?: string[];
  /** mTLS: expected SPIFFE ID of the agent (for identity verification) */
  spiffeId?: string;
}

/**
 * A2A Agent Card — JSON document advertised at /.well-known/agent.json
 * per A2A protocol v0.3 specification.
 *
 * Contains agent identity, capabilities, security requirements,
 * and endpoint information for discovery and interaction.
 */
export interface A2AAgentCard {
  /** Agent identifier — MUST be a WIMSE identifier (SPIFFE URI preferred) */
  agentId: string;
  /** Human-readable agent name */
  name: string;
  /** Human-readable description of the agent's purpose */
  description: string;
  /** Agent Card schema version (e.g., "0.3") */
  version: string;
  /** A2A protocol version supported */
  protocolVersion: string;
  /** List of capability URIs the agent supports */
  capabilities: string[];
  /** Endpoint for A2A task submission (JSON-RPC 2.0 over HTTP) */
  taskEndpoint: string;
  /** Authentication methods this agent accepts */
  security: A2ASecurityScheme[];
  /** SPIFFE trust domain for identity verification */
  trustDomain?: string;
  /** Human sponsor email for accountability */
  humanSponsor?: string;
  /** ISO 8601 timestamp of card issuance */
  issuedAt: string;
  /** ISO 8601 timestamp of card expiration */
  expiresAt?: string;
  /**
   * Cryptographic signature over the card (A2A v0.3 signed security cards).
   * Base64url-encoded signature using the agent's SPIFFE-issued key.
   */
  signature?: string;
  /** Public key fingerprint (SHA-256) used to sign this card */
  signingKeyFingerprint?: string;
  /** Metadata for additional deployment-specific info */
  metadata?: Record<string, unknown>;
}

/** Result of A2A Agent Card validation (Task 19.1) */
export interface A2AAgentCardValidationResult {
  valid: boolean;
  agentId?: string;
  agentName?: string;
  /** Validated capabilities from the card */
  capabilities?: string[];
  /** Whether identity claim was verified against SPIFFE trust bundle */
  identityVerified?: boolean;
  /** Whether signature was verified (Task 19.2) */
  signatureVerified?: boolean;
  /** Reason for validation failure */
  error?: string;
  failureReason?: A2AAgentCardFailureReason;
}

export type A2AAgentCardFailureReason =
  | 'EXPIRED_CARD'
  | 'INVALID_SPIFFE_ID'
  | 'UNTRUSTED_DOMAIN'
  | 'CAPABILITY_MISMATCH'
  | 'INVALID_SIGNATURE'
  | 'MISSING_SIGNATURE'
  | 'SIGNING_KEY_NOT_FOUND'
  | 'MALFORMED_CARD'
  | 'MISSING_REQUIRED_FIELDS';

// ─── A2A Tasks ────────────────────────────────────────────────────────────────

/**
 * A2A Task lifecycle states per A2A protocol v0.3:
 * pending → in-progress → completed | failed | cancelled
 */
export type A2ATaskStatus =
  | 'pending'
  | 'in-progress'
  | 'completed'
  | 'failed'
  | 'cancelled';

/**
 * Sprint 26 (Phase 5): Actor chain context for A2A task submissions.
 *
 * When the client agent submits a task via A2A, it passes the actor chain
 * from its inbound STS JWT so the delegation tracker can record the full
 * lineage and the A2A service can pass it through the STS exchange for the
 * next hop.
 */
export interface A2AActorChainContext {
  /**
   * Actor chain from the client agent's inbound STS per-hop JWT.
   * STS will extend this chain with the delegatee (server) agent.
   */
  inboundActorChain?: import('./sts').ActorChainClaim[];

  /**
   * Extended actor chain returned by STS after the A2A task exchange.
   * Contains `inboundActorChain` + the server agent as the new terminal hop.
   * Recorded by the delegation tracker for cross-boundary forensic tracing.
   */
  returnedActorChain?: import('./sts').ActorChainClaim[];
}

/** A2A JSON-RPC 2.0 Task submission request */
export interface A2ATaskSubmitRequest {
  /** Client agent's SPIFFE ID */
  clientAgentSpiffeId: string;
  /** Target (server) agent's SPIFFE ID */
  serverAgentSpiffeId: string;
  /** Human-readable task description */
  taskDescription: string;
  /** Task input payload */
  input: Record<string, unknown>;
  /** Declared task intent (for purpose-bound authorization) */
  taskIntent: string;
  /** Requested scopes for task execution (will be used to scope the task token) */
  requestedScopes: string[];
  /** Access token from the client agent (to be exchanged for task-scoped token) */
  accessToken: string;
  /** Correlation ID for end-to-end audit trail */
  correlationId?: string;
  /** Parent delegation chain ID (if this task is part of a larger delegation) */
  parentChainId?: string;
  /**
   * Sprint 26 (Phase 5): Actor chain context for cross-boundary lineage tracing.
   * Pass the actor chain from the client's inbound STS JWT so it propagates
   * through the delegation tracker and STS exchange for the next hop.
   */
  actorChainContext?: A2AActorChainContext;
}

/** Submitted A2A task with task-scoped token */
export interface A2ATaskResponse {
  taskId: string;
  status: A2ATaskStatus;
  /** Task-scoped access token for the server agent to use during this task */
  taskToken: string;
  /** When the task-scoped token expires */
  tokenExpiresAt: Date;
  /** Correlation ID linking all events in this task */
  correlationId: string;
  /** Delegation chain ID (for forensic tracking across A2A boundary) */
  chainId: string;
  createdAt: Date;
}

/** A2A Task status update */
export interface A2ATaskStatusUpdate {
  taskId: string;
  status: A2ATaskStatus;
  /** Progress message */
  message?: string;
  /** Task output (for completed tasks) */
  output?: Record<string, unknown>;
  /** Error details (for failed tasks) */
  error?: string;
  updatedAt: Date;
}

/** Full A2A Task record */
export interface A2ATask {
  id: string;
  clientAgentSpiffeId: string;
  serverAgentSpiffeId: string;
  status: A2ATaskStatus;
  taskDescription: string;
  taskIntent: string;
  input: Record<string, unknown>;
  output?: Record<string, unknown>;
  errorMessage?: string;
  correlationId: string;
  chainId: string;
  requestedScopes: string[];
  /** Task token fingerprint (SHA-256, never the token itself) */
  tokenFingerprint?: string;
  tokenExpiresAt?: Date;
  createdAt: Date;
  updatedAt: Date;
  completedAt?: Date;
}

// ─── A2A Task-Scoped Tokens (Task 19.3) ──────────────────────────────────────

/**
 * Claims for an A2A task-scoped token.
 * Extends Transaction Token semantics but bound to a specific A2A task lifecycle.
 */
export interface A2ATaskTokenClaims {
  /** Issuer (AgentIAM platform) */
  iss: string;
  /** Subject: client agent SPIFFE ID */
  sub: string;
  /** Audience: server agent SPIFFE ID */
  aud: string;
  /** Expiration (short-lived, auto-expires with task) */
  exp: number;
  /** Issued at */
  iat: number;
  /** JWT ID for replay prevention */
  jti: string;
  /** A2A task ID — token is bound to this task */
  task_id: string;
  /** Task status at time of issuance */
  task_status: A2ATaskStatus;
  /** Delegation chain ID */
  chain_id: string;
  /** Correlation ID for audit trail */
  correlation_id: string;
  /** Task intent (purpose-bound authorization) */
  task_intent: string;
  /** Granted scopes (subset of requested, limited to task scope) */
  scope: string;
  /** Token type — task-scoped token */
  token_type: 'a2a-task-token';
}

/** Result of A2A task token validation */
export interface A2ATaskTokenValidationResult {
  valid: boolean;
  claims?: A2ATaskTokenClaims;
  taskId?: string;
  clientAgentSpiffeId?: string;
  error?: string;
  failureReason?: A2ATaskTokenFailureReason;
}

export type A2ATaskTokenFailureReason =
  | 'INVALID_SIGNATURE'
  | 'EXPIRED'
  | 'AUDIENCE_MISMATCH'
  | 'TASK_COMPLETED'
  | 'TASK_FAILED'
  | 'TASK_CANCELLED'
  | 'TASK_NOT_FOUND'
  | 'REPLAY_DETECTED'
  | 'MALFORMED'
  | 'MISSING_CLAIMS'
  | 'WRONG_TOKEN_TYPE';

// ─── A2A Delegation Tracking (Task 19.4) ─────────────────────────────────────

/** A2A delegation hop representing a cross-agent delegation event */
export interface A2ADelegationHop {
  /** Unique ID of this delegation hop record */
  id: string;
  /** Delegation chain ID shared across all hops in this chain */
  chainId: string;
  /** Hop index within the chain (0 = root client agent) */
  depth: number;
  /** SPIFFE ID of the delegating agent */
  delegatorSpiffeId: string;
  /** SPIFFE ID of the agent receiving the delegation */
  delegateeSpiffeId: string;
  /** Scopes granted at this hop */
  scopes: string[];
  /** Parent scopes available at the previous hop */
  parentScopes: string[];
  /** A2A task ID associated with this delegation */
  taskId: string;
  /** Correlation ID for audit trail linkage */
  correlationId: string;
  /** Whether this delegation hop is still active */
  isActive: boolean;
  /** Timestamp of delegation */
  createdAt: Date;
  /** Expiry of the delegation (matches task token expiry) */
  expiresAt: Date;
}

/** Cross-A2A delegation chain summary */
export interface A2ADelegationChainSummary {
  chainId: string;
  totalHops: number;
  rootClientSpiffeId: string;
  terminalServerSpiffeId: string;
  hops: A2ADelegationHop[];
  taskId: string;
  correlationId: string;
  isActive: boolean;
  createdAt: Date;
}

// ─── A2A Gateway Plugin (Task 19.5) ──────────────────────────────────────────

/** A2A JSON-RPC 2.0 request structure */
export interface A2AJsonRpcRequest {
  jsonrpc: '2.0';
  method: string;
  params: Record<string, unknown>;
  id: string | number;
}

/** A2A JSON-RPC 2.0 response structure */
export interface A2AJsonRpcResponse {
  jsonrpc: '2.0';
  result?: Record<string, unknown>;
  error?: {
    code: number;
    message: string;
    data?: unknown;
  };
  id: string | number | null;
}

/** Result of routing an A2A request through the gateway pipeline */
export interface A2AGatewayRoutingResult {
  allowed: boolean;
  taskId?: string;
  taskToken?: string;
  correlationId: string;
  chainId?: string;
  /** Authentication method used */
  authMethod?: string;
  /** Authorization decision */
  authorizationDecision: 'ALLOW' | 'DENY';
  /** Reason for denial (if denied) */
  denyReason?: string;
  /** Policy decisions applied */
  appliedPolicies?: string[];
}

/** A2A gateway request context (for auth/authz/audit pipeline) */
export interface A2AGatewayRequestContext {
  clientAgentSpiffeId: string;
  serverAgentSpiffeId: string;
  method: string;
  taskId?: string;
  correlationId: string;
  authHeader?: string;
  wptHeader?: string;
  sourceIp?: string;
}

// ─── Discovery ────────────────────────────────────────────────────────────────

/** Result of A2A agent discovery (fetching Agent Card from well-known endpoint) */
export interface A2ADiscoveryResult {
  agentSpiffeId: string;
  agentCard: A2AAgentCard;
  validationResult: A2AAgentCardValidationResult;
  discoveredAt: Date;
  endpointUrl: string;
}

// ─── Integration Test (Task 19.6) ────────────────────────────────────────────

/** Summary of A2A integration test execution */
export interface A2AIntegrationTestResult {
  success: boolean;
  clientAgentSpiffeId: string;
  serverAgentSpiffeId: string;
  steps: A2AIntegrationTestStep[];
  taskId?: string;
  correlationId?: string;
  chainId?: string;
  totalDurationMs: number;
  error?: string;
}

export interface A2AIntegrationTestStep {
  step: string;
  success: boolean;
  durationMs: number;
  details?: Record<string, unknown>;
  error?: string;
}
