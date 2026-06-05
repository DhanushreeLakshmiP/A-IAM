/**
 * Transaction Token types aligned with IETF draft-ietf-oauth-transaction-tokens-07
 * extended by draft-oauth-transaction-tokens-for-agents-06.
 *
 * Sprint 8: Transaction Tokens for multi-hop risk reduction within tool chains.
 * Sprint 28 (OAuth TxnTokens for Agents): Adds agentic_ctx, act claim, req_wl,
 *   token replacement flow, and egress data-leakage prevention per the IETF draft.
 *
 * Per FR-7 and IETF draft-klrc-aiagent-auth-00:
 * - Access tokens MUST NOT be forwarded between microservices (anti-pattern)
 * - Transaction Tokens replace forwarded access tokens within trust domains
 * - Transaction Tokens are downscoped, bound to specific transactions, non-reusable
 */

// ─── Agent Assurance Level ────────────────────────────────────────────────────

/**
 * Standardized agent assurance level vocabulary per draft-oauth-transaction-tokens-for-agents.
 *
 * Maps to AgentIAM's internal attestation levels:
 *   BASIC     → 'low'
 *   STANDARD  → 'medium'
 *   HIGH      → 'high'
 *
 * Used for monotonic min_assurance_level attenuation across agent hops.
 */
export type AgentAssuranceLevel = 'low' | 'medium' | 'high';

/** Ordered list for monotonic attenuation (index 0 = lowest). */
export const ASSURANCE_LEVEL_ORDER: AgentAssuranceLevel[] = ['low', 'medium', 'high'];

/**
 * Map internal attestation level strings to the standardized AgentAssuranceLevel vocabulary.
 * Unknown or missing values default to 'low' (conservative).
 */
export function mapAttestationToAssuranceLevel(attestationLevel?: string | null): AgentAssuranceLevel {
  switch ((attestationLevel || '').toUpperCase()) {
    case 'HIGH':     return 'high';
    case 'STANDARD': return 'medium';
    default:         return 'low';
  }
}

/**
 * Return the minimum of two AgentAssuranceLevels (monotonic attenuation).
 * Per draft section 3.5: "TTS MUST NOT allow replacement token to have higher
 * min_assurance_level than incoming subject token."
 */
export function minAssuranceLevel(a: AgentAssuranceLevel, b: AgentAssuranceLevel): AgentAssuranceLevel {
  const idxA = ASSURANCE_LEVEL_ORDER.indexOf(a);
  const idxB = ASSURANCE_LEVEL_ORDER.indexOf(b);
  return ASSURANCE_LEVEL_ORDER[Math.min(idxA, idxB)];
}

// ─── Agentic Context ──────────────────────────────────────────────────────────

/**
 * The `agentic_ctx` claim added to Txn-Tokens per draft-oauth-transaction-tokens-for-agents.
 *
 * Provides compact, standardized agent identity context that downstream resource
 * servers can consume without parsing the full STS actor_chain.
 *
 * Key invariants enforced by the TTS:
 * - `originator`  — immutable after initial issuance
 * - `hop_count`   — starts at 1; incremented on every replacement
 * - `min_assurance_level` — can only decrease across the chain (monotonic attenuation)
 *
 * TTS MUST NOT populate any field using self-reported data from the agent itself;
 * all values MUST come from the Agent Registry or cryptographic attestation evidence.
 */
export interface AgenticContext {
  /**
   * Identifier of the agent *currently executing* this request hop.
   * Updated by the TTS on every token replacement to reflect the new acting agent.
   * Typically the agent's SPIFFE ID.
   */
  current_actor: string;

  /**
   * Identifier of the agent that *initiated* this transaction chain.
   * Set at initial token issuance and MUST NOT be modified during replacements.
   * Enables downstream services to trace back to the originating agent even after
   * multiple replacement hops.
   */
  originator: string;

  /** Chain-level metadata for loop detection and assurance attenuation. */
  chain_metadata: {
    /**
     * Number of agent transitions in the chain.
     * Set to 1 at issuance; incremented by 1 on each replacement.
     * TTS MUST reject replacement if hop_count would exceed the configured maximum.
     */
    hop_count: number;

    /**
     * The minimum assurance level seen across all agents in the chain so far.
     * Monotonically attenuates to the minimum: 'high' → 'medium' → 'low'.
     * TTS selects min(existing, new_actor_assurance_level) on each replacement.
     */
    min_assurance_level?: AgentAssuranceLevel;
  };

  /**
   * Optional deployment-specific posture fields (TEE measurements, boot verification).
   * MUST be stripped before the token egresses the trust domain (see prepareEgressToken).
   */
  posture?: Record<string, unknown>;

  /**
   * Optional provenance fields (model manifest hash, version ID, system prompt hash).
   * MUST be stripped before the token egresses the trust domain.
   */
  provenance?: Record<string, unknown>;
}

// ─── Token Replacement ────────────────────────────────────────────────────────

/**
 * Request to replace an existing Txn-Token with an updated one reflecting a new
 * acting agent in the chain.
 *
 * Per draft section 3.4 (Token Replacement Flow):
 * - `sub`, `txn_id`, `aud`, `act` are immutable and MUST NOT change
 * - `current_actor` is updated to the new agent
 * - `hop_count` is incremented
 * - `min_assurance_level` is attenuated to the minimum
 * - `req_wl` has the new workload appended
 * - `scope` can only be attenuated (never expanded)
 */
export interface TransactionTokenReplacementRequest {
  /** The existing Txn-Token being handed off to the next agent. */
  inboundToken: string;
  /** SPIFFE ID of the agent now taking over execution. */
  newActorSpiffeId: string;
  /** OAuth client_id of the new actor (used for Agent Registry lookup). */
  newActorClientId?: string;
  /** Optional scope attenuation — must be a subset of the inbound token's scopes. */
  requestedScopes?: string[];
}

/**
 * Request to issue a Transaction Token by exchanging an access token.
 *
 * Per draft-ietf-oauth-transaction-tokens-07, the token exchange request
 * uses the OAuth 2.0 Token Exchange framework (RFC 8693) with a specific
 * requested_token_type for transaction tokens.
 */
export interface TransactionTokenRequest {
  /** The access token to exchange for a transaction token */
  accessToken: string;
  /** Target audience (the downstream service or tool) */
  audience: string;
  /** Requested scopes (must be subset of access token scopes — downscoping) */
  requestedScopes?: string[];

  /** Caller context — enrichment fields per IETF draft */
  callerContext: TransactionTokenCallerContext;

  /** Transaction context — describes the specific operation */
  transactionContext: TransactionTokenTransactionContext;
}

/**
 * Caller context enrichment for the Transaction Token.
 *
 * Per IETF draft Section 7: Transaction Tokens SHALL be enriched with
 * caller context including IP address, agent identity, etc.
 */
export interface TransactionTokenCallerContext {
  /** Caller IP address */
  ipAddress?: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Human sponsor email */
  humanSponsor?: string;
  /** Attestation level of the calling agent */
  attestationLevel?: string;
  /** Authentication method used by the caller */
  authMethod?: string;
}

/**
 * Transaction context describing the specific operation.
 *
 * Per IETF draft: Transaction Tokens carry transaction context
 * (amounts, parameters) binding authorization to a specific operation.
 */
export interface TransactionTokenTransactionContext {
  /** Type of operation (e.g., 'tool_invocation', 'service_call', 'data_access') */
  operationType: string;
  /** Target resource path or identifier */
  resourcePath?: string;
  /** HTTP method for the downstream call */
  httpMethod?: string;
  /** Transaction parameters (e.g., amount, data classification) */
  parameters?: Record<string, unknown>;
}

/**
 * Claims embedded in a Transaction Token (JWT).
 *
 * Per draft-ietf-oauth-transaction-tokens-07 Section 4, extended by
 * draft-oauth-transaction-tokens-for-agents-06 Section 3.
 *
 * Transaction Tokens are JWTs with specific required claims plus new
 * agent-specific context fields (`act`, `agentic_ctx`, `req_wl`).
 */
export interface TransactionTokenClaims {
  /** Issuer — the Transaction Token Service */
  iss: string;
  /** Subject — the original authenticated principal (user or autonomous agent) */
  sub: string;
  /** Audience — the trust domain or target downstream service */
  aud: string;
  /** Expiration time (Unix timestamp) — MUST be short-lived */
  exp: number;
  /** Issued-at time (Unix timestamp) */
  iat: number;
  /** Unique transaction token identifier (for replay prevention) */
  jti: string;

  /**
   * Unique transaction identifier — binds authorization to this specific transaction.
   * All Transaction Tokens within the same multi-hop chain share the same txn_id.
   * MUST NOT be modified during token replacement.
   */
  txn_id: string;

  /**
   * Actor claim per RFC 7519 / draft-oauth-transaction-tokens-for-agents Section 3.2.
   *
   * Identifies the *delegating* agent when a human has delegated to an agent
   * (user-delegated flow). Copied verbatim from the inbound access token's `act` claim
   * if present, and MUST NOT be modified during subsequent token replacements.
   *
   * Absent in autonomous-agent flows where no human delegated the action.
   */
  act?: { sub: string };

  /**
   * Requesting workload chain per draft-ietf-oauth-transaction-tokens Section 2.
   *
   * Comma-separated list of workload identifiers that have requested (or replaced)
   * this token. The TTS appends the current workload's identifier on each replacement.
   * Example: "apigateway.trust-domain.example,billing-svc.trust-domain.example"
   */
  req_wl?: string;

  /**
   * Agentic context per draft-oauth-transaction-tokens-for-agents-06 Section 3.3.
   *
   * Provides compact, standardized agent identity context consumable by any
   * OAuth-aware downstream service without parsing the full STS actor_chain.
   * Populated by the TTS via Agent Registry lookup — NOT self-reported by the agent.
   *
   * Absent on tokens issued by earlier (pre-Sprint 28) implementations (backward-compatible).
   */
  agentic_ctx?: AgenticContext;

  /** Original access token subject (delegated user when present) */
  delegated_subject?: string;

  /** Caller context claim */
  caller_context: {
    ip_address?: string;
    agent_spiffe_id: string;
    agent_id: string;
    human_sponsor?: string;
    attestation_level?: string;
    auth_method?: string;
  };

  /** Transaction context claim */
  txn_context: {
    operation_type: string;
    resource_path?: string;
    http_method?: string;
    parameters?: Record<string, unknown>;
  };

  /** Scopes — downscoped from the original access token */
  scope: string;

  /** Token type identifier per draft-ietf-oauth-transaction-tokens-07 */
  token_type: 'urn:ietf:params:oauth:token-type:txn-token';

  /**
   * Actor chain — full lineage of agents and human initiators embedded in the token.
   *
   * Sprint 25/26 (Phase 5 Uber-pattern): The STS embeds the full actor chain in
   * every issued token so downstream services can perform authorization decisions
   * based on the complete request lineage — without additional database joins.
   *
   * Complementary to `agentic_ctx`:
   * - `actor_chain` — complete hop-by-hop audit trail (proprietary, offline policy)
   * - `agentic_ctx` — compact standard context (interoperable, real-time policy)
   *
   * Absent on tokens issued before Sprint 25 (backward-compatible).
   */
  actor_chain?: import('./sts').ActorChainClaim[];
}

/**
 * Response from the Transaction Token Issuer.
 */
export interface TransactionTokenResponse {
  /** The issued Transaction Token (signed JWT) */
  transactionToken: string;
  /** Token type (always 'txn-token') */
  tokenType: 'txn-token';
  /** Seconds until expiration */
  expiresIn: number;
  /** Unique transaction identifier */
  transactionId: string;
  /** Scopes granted in the transaction token */
  scope: string;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
  /**
   * Current hop count after issuance or replacement.
   * Enables callers to track chain depth without decoding the token.
   */
  hopCount?: number;
}

/**
 * Response from token replacement operation.
 * Extends TransactionTokenResponse with replacement-specific metadata.
 */
export interface TransactionTokenReplacementResponse extends TransactionTokenResponse {
  /** The originator agent that started this chain (immutable) */
  originator: string;
  /** The agent now executing as current_actor */
  currentActor: string;
  /** Minimum assurance level across all hops in the chain */
  minAssuranceLevel?: AgentAssuranceLevel;
}

/**
 * Request to prepare a Txn-Token for egress across a trust domain boundary.
 * The TTS strips internal deployment-specific fields from agentic_ctx to prevent
 * infrastructure leakage per draft Section 5.8.
 */
export interface TransactionTokenEgressRequest {
  /** The Txn-Token to strip internal fields from */
  token: string;
  /** The target external domain (logged for audit) */
  targetDomain: string;
}

/**
 * Response from egress preparation.
 */
export interface TransactionTokenEgressResponse {
  /** Stripped token safe for cross-domain transmission */
  egressToken: string;
  /** Fields that were removed from agentic_ctx */
  strippedFields: string[];
  /** Target domain this token was prepared for */
  targetDomain: string;
}

/**
 * Transaction Token validation result.
 */
export interface TransactionTokenValidationResult {
  /** Whether the transaction token is valid */
  valid: boolean;
  /** Decoded claims (if valid) */
  claims?: TransactionTokenClaims;
  /** Agent SPIFFE ID extracted from the token */
  agentSpiffeId?: string;
  /** Transaction ID */
  transactionId?: string;
  /** Error message (if invalid) */
  error?: string;
  /** Specific validation failure reason */
  failureReason?: TransactionTokenFailureReason;
}

/**
 * Reasons a Transaction Token validation can fail.
 */
export enum TransactionTokenFailureReason {
  /** Token has expired */
  EXPIRED = 'EXPIRED',
  /** Token signature is invalid */
  INVALID_SIGNATURE = 'INVALID_SIGNATURE',
  /** Token audience does not match */
  AUDIENCE_MISMATCH = 'AUDIENCE_MISMATCH',
  /** Transaction ID has been seen before (replay) */
  REPLAY_DETECTED = 'REPLAY_DETECTED',
  /** Token structure is malformed */
  MALFORMED = 'MALFORMED',
  /** Token is missing required claims */
  MISSING_CLAIMS = 'MISSING_CLAIMS',
  /** Token type is not a transaction token */
  WRONG_TOKEN_TYPE = 'WRONG_TOKEN_TYPE',
}

/**
 * Anti-pattern detection result (Task 8.4).
 *
 * Per IETF draft-klrc-aiagent-auth-00:
 * "Tools SHALL NOT forward access tokens to downstream services."
 */
export interface AntiPatternViolation {
  /** Type of anti-pattern detected */
  type: AntiPatternType;
  /** The service/path where the violation was detected */
  detectedAt: string;
  /** The offending token type that was forwarded */
  tokenType: string;
  /** Whether the violation was blocked or just warned */
  action: 'BLOCK' | 'WARN';
  /** Timestamp */
  timestamp: Date;
  /** Correlation ID for audit trail */
  correlationId: string;
  /** Agent identity if available */
  agentSpiffeId?: string;
}

/**
 * Types of anti-patterns the gateway detects and enforces.
 */
export enum AntiPatternType {
  /** Access token forwarded between microservices instead of using Transaction Token */
  ACCESS_TOKEN_FORWARDING = 'ACCESS_TOKEN_FORWARDING',
  /** Static API key used for agent authentication */
  STATIC_API_KEY = 'STATIC_API_KEY',
  /** Local UI confirmation used as sole authorization (no CIBA binding) */
  LOCAL_UI_CONFIRMATION_ONLY = 'LOCAL_UI_CONFIRMATION_ONLY',
}

/**
 * Anti-pattern enforcement mode for gateway configuration.
 */
export enum AntiPatternEnforcementMode {
  /** Block requests that violate anti-patterns */
  BLOCK = 'BLOCK',
  /** Warn (log + audit) but allow the request */
  WARN = 'WARN',
  /** Disabled — no enforcement */
  DISABLED = 'DISABLED',
}
