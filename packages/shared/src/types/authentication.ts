/**
 * Authentication types aligned with IETF AIMS Layer 5 (Authentication).
 *
 * Per IETF draft-klrc-aiagent-auth-00:
 * - Transport Layer: mTLS with X.509-SVID credentials
 * - Application Layer: WIMSE Proof Tokens (WPTs) — signed JWTs binding
 *   agent authentication to specific HTTP request contexts
 *
 * Sprint 5 Tasks 5.1–5.7
 */

/**
 * WIMSE Proof Token (WPT) claims per draft-ietf-wimse-wpt-00.
 *
 * A WPT is a signed JWT providing proof-of-possession rather than
 * bearer semantics. It binds agent identity to a specific HTTP request.
 */
export interface WptClaims {
  /** Issuer — the agent's SPIFFE ID */
  iss: string;
  /** Subject — the agent's SPIFFE ID (same as iss for self-issued) */
  sub: string;
  /** Audience — the target service's identifier (URI) */
  aud: string;
  /** Expiration time (Unix timestamp in seconds) */
  exp: number;
  /** Issued-at time (Unix timestamp in seconds) */
  iat: number;
  /** Unique token identifier for replay detection */
  jti: string;
  /** WIT hash — SHA-256 hash of the Workload Identity Token binding */
  wth: string;
  /** HTTP method of the bound request (e.g., GET, POST) */
  htm: string;
  /** HTTP target URI of the bound request */
  htu: string;
}

/**
 * Options for generating a WIMSE Proof Token.
 */
export interface WptGenerationOptions {
  /** Agent's SPIFFE ID (becomes iss and sub) */
  spiffeId: string;
  /** Target audience URI */
  audience: string;
  /** HTTP method being authenticated */
  httpMethod: string;
  /** HTTP target URI being authenticated */
  httpUri: string;
  /** Workload Identity Token to hash-bind (optional — uses SPIFFE ID hash if not provided) */
  wit?: string;
  /** TTL in seconds (default: 60, max: 300) */
  ttlSeconds?: number;
}

/**
 * Result of WPT validation.
 */
export interface WptValidationResult {
  valid: boolean;
  /** Extracted claims if validation succeeds */
  claims?: WptClaims;
  /** Error reason if validation fails */
  error?: string;
  /** Agent's SPIFFE ID extracted from the WPT */
  spiffeId?: string;
}

/**
 * mTLS peer identity extracted from X.509-SVID during TLS handshake.
 */
export interface MtlsPeerIdentity {
  /** SPIFFE ID extracted from the SAN URI of the client certificate */
  spiffeId: string;
  /** Certificate serial number */
  serialNumber: string;
  /** Certificate fingerprint (SHA-256) */
  fingerprint: string;
  /** Certificate not-before timestamp */
  validFrom: Date;
  /** Certificate not-after timestamp */
  validUntil: Date;
  /** Trust domain extracted from the SPIFFE ID */
  trustDomain: string;
}

/**
 * Authenticated agent identity context passed to downstream services.
 * Populated by the Agent Identity Gateway auth plugin (Task 5.6).
 */
export interface AuthenticatedAgentContext {
  /** Agent's SPIFFE ID */
  spiffeId: string;
  /** Authentication method used */
  authMethod: AuthMethod;
  /** Attestation level from the agent registry */
  attestationLevel: string;
  /** Human sponsor identifier */
  humanSponsor: string;
  /** Timestamp of authentication */
  authenticatedAt: Date;
  /** Correlation ID for audit trail */
  correlationId: string;
}

/**
 * Supported authentication methods per AIMS Layer 5.
 */
export enum AuthMethod {
  /** Transport-layer mutual TLS with X.509-SVID */
  MTLS = 'MTLS',
  /** Application-layer WIMSE Proof Token */
  WPT = 'WPT',
  /** Both mTLS and WPT (defense in depth) */
  MTLS_AND_WPT = 'MTLS_AND_WPT',
}

/**
 * Gateway route configuration for the Agent Identity Gateway (Task 5.5).
 */
export interface GatewayRoute {
  /** Route identifier */
  id: string;
  /** Path pattern (supports wildcards) */
  pathPattern: string;
  /** Upstream target URL */
  upstream: string;
  /** Required authentication methods for this route */
  requiredAuth: AuthMethod[];
  /** Whether to enrich request with agent identity headers */
  enrichHeaders: boolean;
  /** Minimum attestation level required */
  minAttestationLevel?: string;
}
