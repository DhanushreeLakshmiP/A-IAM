/**
 * Cross-Organizational Federation types — Sprint 20
 *
 * Aligned with IETF draft-klrc-aiagent-auth-00 AIMS Layers 3, 5, 6, 7, 8:
 * - SPIFFE federation (Task 20.1): Multi-SPIRE trust domain establishment
 * - OAuth Identity Chaining (Task 20.2): Cross-domain token exchange (draft-ietf-oauth-identity-chaining-08)
 * - Federated policy evaluation (Task 20.3): Cross-domain trust-level-aware authorization
 * - Cross-domain audit correlation (Task 20.4): Tamper-evident distributed tracing
 * - HTTP Message Signatures (Task 20.5): WIMSE end-to-end auth through intermediaries
 * - Federation admin console (Task 20.6): Trust relationship management UI
 */

// ─── Task 20.1: SPIRE Federation / Trust Bundle Management ────────────────────

/**
 * Represents a configured SPIFFE federation trust domain.
 *
 * Each trust domain corresponds to a separate SPIRE server deployment
 * (an organization or business unit). Trust is established by exchanging
 * trust bundles via the SPIFFE Federation API.
 *
 * Per SPIFFE Federation spec: trust bundles contain the root CA certificates
 * that allow agents in one domain to authenticate SVIDs from another domain.
 */
export interface FederationTrustDomain {
  /** Unique identifier */
  id: string;
  /** SPIFFE trust domain name (e.g., "org-b.example.com") */
  trustDomain: string;
  /** Human-readable organization name */
  organizationName: string;
  /** SPIFFE Federation API endpoint for bundle refresh */
  bundleEndpointUrl: string;
  /** Trust bundle profile (https_web or https_spiffe) */
  bundleEndpointProfile: 'https_web' | 'https_spiffe';
  /** Current trust level assigned to this federation */
  trustLevel: FederationTrustLevel;
  /** Current federation status */
  status: FederationStatus;
  /** Inter-organization agreement reference */
  interOrgAgreementRef?: string;
  /** Allowed namespaces/paths within the federated domain (empty = all) */
  allowedPaths: string[];
  /** Maximum delegation depth for cross-domain tokens */
  maxCrossDomainDelegationDepth: number;
  /** SHA-256 fingerprint of the current trust bundle */
  bundleFingerprint?: string;
  /** When the trust bundle was last refreshed */
  bundleLastRefreshedAt?: Date;
  /** When the trust bundle expires */
  bundleExpiresAt?: Date;
  /** Created timestamp */
  createdAt: Date;
  /** Updated timestamp */
  updatedAt: Date;
}

/** Trust level assigned to a federated domain — affects authorization scope */
export type FederationTrustLevel = 'FULL' | 'PARTIAL' | 'RESTRICTED' | 'UNTRUSTED';

/** Operational status of a federation relationship */
export type FederationStatus = 'ACTIVE' | 'PENDING' | 'SUSPENDED' | 'REVOKED' | 'ERROR';

/**
 * SPIFFE trust bundle exchanged between SPIRE servers (Task 20.1).
 *
 * The bundle contains X.509 root CA certificates that allow SVIDs
 * from the foreign trust domain to be verified locally.
 */
export interface SpireTrustBundle {
  /** SPIFFE trust domain this bundle belongs to */
  trustDomain: string;
  /** X.509 root CA certificates in PEM format */
  x509Authorities: string[];
  /** JWT signing keys (JWKS format) */
  jwtAuthorities?: Array<{ keyId: string; publicKey: string; algorithm: string }>;
  /** Sequence number for bundle versioning (monotonically increasing) */
  sequenceNumber: number;
  /** When this bundle was issued */
  refreshHint: number;
  /** SHA-256 fingerprint of the bundle content */
  fingerprint: string;
}

/**
 * Request to establish a new federation with a remote trust domain.
 */
export interface EstablishFederationRequest {
  /** Remote SPIFFE trust domain */
  trustDomain: string;
  /** Organization name */
  organizationName: string;
  /** SPIFFE Federation API endpoint */
  bundleEndpointUrl: string;
  /** Bundle endpoint profile */
  bundleEndpointProfile?: 'https_web' | 'https_spiffe';
  /** Trust level to assign */
  trustLevel: FederationTrustLevel;
  /** Inter-org agreement reference */
  interOrgAgreementRef?: string;
  /** Allowed SPIFFE paths (empty = all) */
  allowedPaths?: string[];
  /** Max cross-domain delegation depth */
  maxCrossDomainDelegationDepth?: number;
}

/**
 * Result of establishing a SPIRE federation.
 */
export interface EstablishFederationResult {
  /** The created federation trust domain */
  federation: FederationTrustDomain;
  /** Trust bundle fetched from the remote domain */
  remoteBundle: SpireTrustBundle;
  /** Our local trust bundle sent to the remote domain */
  localBundle: SpireTrustBundle;
  /** Whether SPIRE federation was configured successfully */
  spireConfigured: boolean;
  /** Correlation ID for audit */
  correlationId: string;
}

/**
 * Result of verifying a cross-domain SPIFFE identity (Task 20.1 AC).
 *
 * Checks that an agent from org-A can be authenticated by org-B services.
 */
export interface CrossDomainSpiffeVerification {
  /** The SPIFFE ID being verified */
  spiffeId: string;
  /** The trust domain of the verifying party */
  verifyingDomain: string;
  /** Whether verification succeeded */
  verified: boolean;
  /** The federation relationship used for verification */
  federationId?: string;
  /** Trust level of the federation */
  trustLevel?: FederationTrustLevel;
  /** Certificate chain fingerprints */
  certificateFingerprints?: string[];
  /** Failure reason if verification failed */
  failureReason?: string;
}

// ─── Task 20.2: Cross-Domain OAuth Identity Chaining ─────────────────────────

/**
 * Production-ready cross-domain OAuth Identity Chaining request.
 *
 * Per draft-ietf-oauth-identity-chaining-08:
 * The agent from org-A exchanges its access token for a JWT authorization grant,
 * which is presented to org-B's AS to obtain an access token in the foreign domain.
 *
 * This extends the Sprint 10 implementation with production hardening:
 * - Federation trust level enforcement
 * - Multi-hop chain tracking across domain boundaries
 * - SPIFFE-based client authentication at foreign AS
 */
export interface FederatedTokenExchangeRequest {
  /** Agent's current access token (from source domain AS-A) */
  sourceAccessToken: string;
  /** Agent's SPIFFE ID (cross-domain identity anchor) */
  agentSpiffeId: string;
  /** Source trust domain */
  sourceDomain: string;
  /** Target trust domain */
  targetDomain: string;
  /** Requested scopes in the target domain */
  requestedScopes: string[];
  /** Target audience (resource server in the target domain) */
  audience: string;
  /** Correlation ID shared across domains */
  correlationId: string;
  /** Exchange type per RFC 8693 */
  exchangeType?: 'cross_domain' | 'identity_assertion';
  /** OIDC ID token for identity assertion grant */
  idToken?: string;
  /** IdP issuer for identity assertion */
  idpIssuer?: string;
  /** Parent delegation chain ID */
  parentChainId?: string;
}

/**
 * Result of a federated token exchange.
 */
export interface FederatedTokenExchangeResult {
  /** Access token valid in the target domain */
  accessToken: string;
  /** Token type (always "Bearer") */
  tokenType: string;
  /** Seconds until expiration */
  expiresIn: number;
  /** Granted scopes in the target domain */
  scope: string;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
  /** Source domain */
  sourceDomain: string;
  /** Target domain */
  targetDomain: string;
  /** Agent SPIFFE ID preserved across domains */
  agentSpiffeId: string;
  /** Cross-domain correlation ID */
  correlationId: string;
  /** Cross-domain chain ID for audit linkage */
  crossDomainChainId: string;
  /** JWT authorization grant used (for audit) */
  jwtAuthorizationGrant?: string;
  /** Trust level of the federation relationship used */
  federationTrustLevel: FederationTrustLevel;
}

// ─── Task 20.3: Federated Policy Engine ──────────────────────────────────────

/**
 * Policy evaluation context for cross-domain requests.
 *
 * Extends standard policy context with federation-specific attributes:
 * - Cross-domain trust level
 * - Federated agent attestation level
 * - Inter-org agreement constraints
 */
export interface FederatedPolicyContext {
  /** Agent SPIFFE ID (may be from a foreign trust domain) */
  agentSpiffeId: string;
  /** Source trust domain */
  sourceDomain: string;
  /** Resource being accessed */
  resource: string;
  /** Action being performed */
  action: string;
  /** Requested scopes */
  requestedScopes: string[];
  /** Federation trust level */
  federationTrustLevel: FederationTrustLevel;
  /** Whether agent is from the local domain (same-domain) or federated (cross-domain) */
  isCrossDomain: boolean;
  /** Attestation level of the federated agent */
  attestationLevel?: 'BASIC' | 'STANDARD' | 'HIGH';
  /** Inter-org agreement reference */
  interOrgAgreementRef?: string;
  /** Correlation ID for audit */
  correlationId: string;
  /** Additional attributes for policy evaluation */
  attributes?: Record<string, unknown>;
}

/**
 * Policy decision for a cross-domain request.
 */
export interface FederatedPolicyDecision {
  /** Whether access is allowed */
  allowed: boolean;
  /** Authorization decision */
  decision: 'ALLOW' | 'DENY' | 'ESCALATE';
  /** Applied policies (by name/ID) */
  appliedPolicies: string[];
  /** Reason for the decision */
  reason: string;
  /** Conditions applied to the granted access */
  conditions?: string[];
  /** Granted scopes (may be subset of requested) */
  grantedScopes?: string[];
  /** Recommended action if ESCALATE */
  escalationAction?: 'CIBA' | 'MANUAL_REVIEW';
  /** Trust level that influenced the decision */
  effectiveTrustLevel: FederationTrustLevel;
  /** Whether same-domain or cross-domain policy was applied */
  policyScope: 'SAME_DOMAIN' | 'CROSS_DOMAIN';
  /** Evaluation duration in milliseconds */
  evaluationDurationMs: number;
}

// ─── Task 20.4: Cross-Domain Audit Correlation ───────────────────────────────

/**
 * Cross-domain audit entry for distributed tracing across org boundaries.
 *
 * Per Task 20.4 acceptance criteria:
 * - "Audit entries from both domains linkable"
 * - "Log chain integrity verified across boundary"
 *
 * Uses shared correlation IDs and tamper-evident hash chaining.
 */
export interface CrossDomainAuditEntry {
  /** Unique entry ID */
  id: string;
  /** Correlation ID shared across both domains (primary link) */
  correlationId: string;
  /** Cross-domain chain ID (secondary link spanning domain boundaries) */
  crossDomainChainId: string;
  /** Source organization trust domain */
  sourceDomain: string;
  /** Target organization trust domain */
  targetDomain: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Delegated user subject if applicable */
  delegatedSubject?: string;
  /** Action performed */
  action: string;
  /** Resource accessed */
  resource: string;
  /** Authorization decision */
  decision: 'ALLOW' | 'DENY' | 'ESCALATE';
  /** Federation trust level at time of action */
  federationTrustLevel: FederationTrustLevel;
  /** Source domain token fingerprint (SHA-256) */
  sourceTokenFingerprint?: string;
  /** Target domain token fingerprint (SHA-256) */
  targetTokenFingerprint?: string;
  /** Hash of this entry for tamper detection */
  entryHash: string;
  /** Hash of previous entry in the chain (GENESIS for first) */
  previousHash: string;
  /** Timestamp */
  timestamp: Date;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
}

/**
 * Cross-domain audit chain — links audit entries across domain boundaries.
 */
export interface CrossDomainAuditChain {
  /** Correlation ID (same across domains) */
  correlationId: string;
  /** Cross-domain chain ID */
  crossDomainChainId: string;
  /** Domains involved in this chain */
  domains: string[];
  /** All entries in the chain (ordered by timestamp) */
  entries: CrossDomainAuditEntry[];
  /** Whether the chain is intact (hashes verify) */
  chainIntact: boolean;
  /** Chain start time */
  startedAt: Date;
  /** Chain end time (null if still active) */
  completedAt?: Date;
  /** Total entry count */
  totalEntries: number;
}

// ─── Task 20.5: HTTP Message Signatures (WIMSE) ───────────────────────────────

/**
 * HTTP Message Signature parameters per WIMSE specification.
 *
 * Per Task 20.5: HTTP Message Signatures verified end-to-end despite TLS
 * termination at domain boundary; identity preserved.
 *
 * Based on IETF RFC 9421 (HTTP Message Signatures) as referenced in WIMSE spec
 * draft-ietf-wimse-arch-07.
 */
export interface HttpMessageSignatureRequest {
  /** The HTTP method (GET, POST, etc.) */
  method: string;
  /** The target URL */
  url: string;
  /** Request headers to sign */
  headers: Record<string, string>;
  /** Agent SPIFFE ID signing the request */
  agentSpiffeId: string;
  /** JWT-SVID or WIT credential for signing */
  signingCredential: string;
  /** Components to include in the signature (default: method, path, authority, content-type) */
  signatureComponents?: HttpSignatureComponent[];
  /** Signature parameters (nonce, created, expires, etc.) */
  signatureParams?: HttpSignatureParams;
}

/** Components that can be included in an HTTP message signature */
export type HttpSignatureComponent =
  | '@method'
  | '@path'
  | '@query'
  | '@authority'
  | '@scheme'
  | '@target-uri'
  | '@request-target'
  | 'content-type'
  | 'content-length'
  | 'content-digest'
  | 'authorization'
  | 'x-correlation-id'
  | 'x-agent-spiffe-id';

/** Signature parameters for HTTP Message Signatures */
export interface HttpSignatureParams {
  /** Key ID used for signing */
  keyId: string;
  /** Algorithm (e.g., "rsa-v1_5-sha256", "ecdsa-p256-sha256") */
  alg: string;
  /** Unix timestamp when signature was created */
  created?: number;
  /** Unix timestamp when signature expires */
  expires?: number;
  /** Random nonce to prevent replay */
  nonce?: string;
  /** Signature label */
  label?: string;
}

/**
 * Result of signing an HTTP message.
 */
export interface HttpMessageSignatureResult {
  /** The Signature-Input header value */
  signatureInput: string;
  /** The Signature header value (base64-encoded signature) */
  signature: string;
  /** Agent SPIFFE ID (for verification) */
  agentSpiffeId: string;
  /** Signing timestamp */
  createdAt: number;
  /** Expiry timestamp */
  expiresAt: number;
  /** Fingerprint of the signing credential */
  credentialFingerprint: string;
  /** Full signed headers (includes Signature and Signature-Input) */
  signedHeaders: Record<string, string>;
}

/**
 * HTTP message signature verification request.
 */
export interface HttpMessageSignatureVerificationRequest {
  /** Request method */
  method: string;
  /** Request URL */
  url: string;
  /** Request headers (must include Signature and Signature-Input) */
  headers: Record<string, string>;
  /** Verification domain (used to fetch JWKS/trust bundle) */
  verifyingDomain: string;
  /** Maximum age in seconds (default: 300) */
  maxAgeSeconds?: number;
}

/**
 * Result of HTTP message signature verification.
 */
export interface HttpMessageSignatureVerificationResult {
  /** Whether verification succeeded */
  verified: boolean;
  /** Agent SPIFFE ID from the signature */
  agentSpiffeId?: string;
  /** Trust domain of the signing agent */
  agentTrustDomain?: string;
  /** Federation trust level if cross-domain */
  federationTrustLevel?: FederationTrustLevel;
  /** Failure reason if verification failed */
  failureReason?: string;
  /** Signed components that were verified */
  verifiedComponents?: HttpSignatureComponent[];
}

// ─── Task 20.6: Federation Admin Console types ───────────────────────────────

/**
 * Overview statistics for the federation admin console.
 */
export interface FederationAdminStats {
  /** Total configured federation trust domains */
  totalFederations: number;
  /** Active federations */
  activeFederations: number;
  /** Federations pending establishment */
  pendingFederations: number;
  /** Cross-domain token exchanges in last 24h */
  crossDomainExchangesLast24h: number;
  /** Unique federated agents seen in last 24h */
  uniqueFederatedAgentsLast24h: number;
  /** Policy decisions for cross-domain requests in last 24h */
  crossDomainPolicyDecisionsLast24h: number;
  /** Cross-domain DENY decisions in last 24h */
  crossDomainDenialsLast24h: number;
  /** HTTP Message Signature verifications in last 24h */
  httpSigVerificationsLast24h: number;
  /** Failed signature verifications in last 24h */
  httpSigVerificationFailuresLast24h: number;
  /** Trust bundles refreshed in last 24h */
  trustBundleRefreshesLast24h: number;
}

/**
 * Federated agent summary — cross-domain agent visible in admin console.
 */
export interface FederatedAgentSummary {
  /** Agent SPIFFE ID */
  spiffeId: string;
  /** Trust domain this agent belongs to */
  trustDomain: string;
  /** Organization name */
  organizationName: string;
  /** Federation trust level */
  trustLevel: FederationTrustLevel;
  /** Last seen timestamp */
  lastSeenAt: Date;
  /** Number of cross-domain token exchanges */
  crossDomainExchangeCount: number;
  /** Current access scopes (from most recent exchange) */
  currentScopes?: string[];
}
