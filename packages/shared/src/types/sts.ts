/**
 * Security Token Service (STS) types — Sprint 25 (Phase 5)
 *
 * Implements the Uber-pattern centralized STS:
 * - SVID-validated, per-hop JWT minting
 * - Actor chain embedded in every issued JWT
 * - Sole mint authority for all agent-to-agent tokens
 *
 * Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.2
 * AIMS Layers: L2 (Credentials), L5 (Authentication)
 */

// ─── Actor Chain ────────────────────────────────────────────────────────────

/**
 * A single hop in the actor chain embedded in every STS-issued JWT.
 *
 * Per the Uber pattern (§2.3), every downstream service receives full visibility
 * into who initiated the request chain — not just the immediate caller.
 *
 * Sprint 25: Structural definition; full chain propagation added in Sprint 26.
 */
export interface ActorChainClaim {
  /** SPIFFE ID of the actor, or human email for human-initiated requests */
  sub: string;
  /** SPIFFE ID (agents only; absent for human actors) */
  spiffe_id?: string;
  /** Role of this actor at this hop in the chain */
  role: 'human' | 'orchestrator' | 'agent' | 'tool';
  /** Unix timestamp (seconds) when this hop was appended */
  timestamp: number;
  /** Attestation level of the actor at time of token exchange */
  attestation_level?: string;
}

/** Maximum depth of an actor chain (Sprint 26: enforced by ActorChainService) */
export const ACTOR_CHAIN_MAX_DEPTH = 10;

// ─── STS Token Request ──────────────────────────────────────────────────────

/**
 * Request to the STS to mint a per-hop JWT.
 *
 * The requesting agent presents:
 * 1. Its SPIRE-issued JWT-SVID (proves workload identity)
 * 2. Its Agent Registry ID (cross-checked against the SVID)
 * 3. The destination SPIFFE ID (scopes the issued token to one hop)
 * 4. The inbound actor chain from the previous JWT (extended by STS)
 *
 * POST /v1/sts/token
 */
export interface StsTokenRequest {
  /**
   * JWT-SVID issued by the SPIRE Agent Workload API for the requesting workload.
   * The STS verifies the signature against the SPIRE trust bundle.
   */
  svid: string;

  /**
   * Agent UUID from the AgentIAM registry.
   * The STS cross-checks that this agent_id is authorized on the
   * workload identified by the SVID, preventing workload impersonation.
   */
  agent_id: string;

  /**
   * SPIFFE ID of the destination agent or service.
   * Becomes the `aud` claim in the issued per-hop JWT.
   */
  destination: string;

  /**
   * Actor chain from the inbound JWT (previous hop).
   * STS appends the current agent and embeds the full chain in the new token.
   * Absent on the first hop (human-initiated) — STS treats this as chain start.
   */
  actor_chain?: ActorChainClaim[];

  /**
   * Human identity (Keycloak sub claim) when this is a human-initiated first hop.
   * Used to seed the actor chain with the human actor.
   */
  human_initiator?: string;
}

// ─── STS Token Response ──────────────────────────────────────────────────────

/**
 * Response from the STS containing the minted per-hop JWT.
 */
export interface StsTokenResponse {
  /** The signed per-hop JWT (RS256, TTL = 300s) */
  access_token: string;
  /** Always 'Bearer' */
  token_type: 'Bearer';
  /** Seconds until the token expires (300) */
  expires_in: number;
  /** The full actor chain embedded in this token (previous chain + this agent) */
  actor_chain: ActorChainClaim[];
  /** Unique token ID (jti) for replay tracking */
  jti: string;
  /** Issued-at timestamp (Unix seconds) */
  issued_at: number;
}

// ─── STS Per-Hop JWT Claims ──────────────────────────────────────────────────

/**
 * JWT claims for an STS-issued per-hop token.
 *
 * Per the Uber pattern (§2.2):
 * - `aud` is scoped to exactly ONE destination (per-hop)
 * - `exp` is 300 seconds (5 minutes)
 * - `actor_chain` carries full lineage for offline authorization decisions
 */
export interface StsTokenClaims {
  /** Issuer — the STS service (`https://<trust-domain>/sts`) */
  iss: string;
  /** Subject — the requesting agent's SPIFFE ID */
  sub: string;
  /** Audience — the destination SPIFFE ID (single hop) */
  aud: string;
  /** Expiration (Unix timestamp) — exactly 300s after issuance */
  exp: number;
  /** Issued-at (Unix timestamp) */
  iat: number;
  /** Unique token identifier (replay prevention) */
  jti: string;
  /**
   * Full actor chain at the time of issuance.
   * Contains all actors from the human initiator to the current agent.
   */
  actor_chain: ActorChainClaim[];
  /** Token type identifier */
  token_type: 'sts-per-hop-jwt';
  /**
   * Agent UUID from the registry — cross-checked during issuance.
   * Consumers can use this to look up agent metadata without a DB query.
   */
  agent_id: string;
}

// ─── STS Validation ─────────────────────────────────────────────────────────

/** Result of validating an STS-issued per-hop JWT */
export interface StsTokenValidationResult {
  valid: boolean;
  claims?: StsTokenClaims;
  agentSpiffeId?: string;
  agentId?: string;
  /** Hop count in the actor chain at time of validation */
  chainDepth?: number;
  error?: string;
  failureReason?: StsTokenFailureReason;
}

/** Reasons an STS token validation can fail */
export enum StsTokenFailureReason {
  EXPIRED = 'EXPIRED',
  INVALID_SIGNATURE = 'INVALID_SIGNATURE',
  AUDIENCE_MISMATCH = 'AUDIENCE_MISMATCH',
  REPLAY_DETECTED = 'REPLAY_DETECTED',
  MALFORMED = 'MALFORMED',
  MISSING_CLAIMS = 'MISSING_CLAIMS',
  WRONG_TOKEN_TYPE = 'WRONG_TOKEN_TYPE',
  SVID_INVALID = 'SVID_INVALID',
  AGENT_NOT_AUTHORIZED = 'AGENT_NOT_AUTHORIZED',
}

// ─── SVID Validation ─────────────────────────────────────────────────────────

/** Result of validating a SPIRE-issued JWT-SVID */
export interface SvidValidationResult {
  valid: boolean;
  /** SPIFFE ID extracted from the SVID (sub claim) */
  spiffeId?: string;
  /** Expiry of the SVID */
  expiresAt?: Date;
  error?: string;
}

// ─── Agent Registry Cross-Check ─────────────────────────────────────────────

/** Result of cross-checking agent_id against the Agent Registry */
export interface AgentRegistryCrossCheckResult {
  authorized: boolean;
  /** Agent UUID */
  agentId?: string;
  /** Agent SPIFFE ID from the registry */
  agentSpiffeId?: string;
  /** Agent status */
  agentStatus?: string;
  /** Attestation level of the agent */
  attestationLevel?: string;
  error?: string;
}

// ─── STS Audit ───────────────────────────────────────────────────────────────

/** Metadata logged to the audit trail on every STS token mint */
export interface StsMintAuditRecord {
  /** SPIFFE ID of the requesting workload (from SVID) */
  workload: string;
  /** Agent UUID cross-checked against the registry */
  agent_id: string;
  /** Destination SPIFFE ID (aud claim) */
  destination: string;
  /** Depth of the actor chain in the issued token */
  chain_depth: number;
  /** Unique token ID (jti) of the issued token */
  jti: string;
  /** Whether this was a first-hop (human-initiated) token */
  first_hop: boolean;
}

// ─── JWKS ────────────────────────────────────────────────────────────────────

/** A JSON Web Key (JWK) for the STS signing key */
export interface StsJwk {
  kty: 'RSA';
  use: 'sig';
  alg: 'RS256';
  kid: string;
  n: string;
  e: string;
}

/** JWKS response from GET /v1/sts/.well-known/jwks.json */
export interface StsJwksResponse {
  keys: StsJwk[];
}
