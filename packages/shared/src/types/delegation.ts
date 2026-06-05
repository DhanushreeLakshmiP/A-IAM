/**
 * Delegation and On-Behalf-Of types aligned with IETF AIMS Layer 6.
 *
 * Sprint 9: OBO token exchange (RFC 8693), delegation chain governance,
 * scope attenuation, and JIT (Just-in-Time) access.
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-8:
 * - OAuth Identity and Authorization Chaining Across Domains
 * - Delegation depth limits (configurable, max 5 hops)
 * - Scope attenuation at each hop (permissions can only narrow)
 */

/**
 * A single hop in a delegation chain.
 */
export interface DelegationHop {
  /** Actor SPIFFE ID at this hop */
  actor: string;
  /** Delegator SPIFFE ID (who delegated to the actor) */
  delegator: string;
  /** Scopes granted at this hop */
  scope: string[];
  /** Timestamp of delegation */
  timestamp: Date;
  /** Depth in the chain (0 = root) */
  depth: number;
}

/**
 * Full serialized delegation chain embedded in token claims.
 * Per Task 9.3: complete chain of {actor, delegator, scope, timestamp} tuples.
 */
export interface DelegationChainClaims {
  /** Unique chain identifier */
  chain_id: string;
  /** Ordered list of delegation hops from root to current */
  hops: DelegationHop[];
  /** Maximum allowed depth for this chain */
  max_depth: number;
  /** Current depth */
  current_depth: number;
  /** Root delegator (original user or agent) */
  root_delegator: string;
  /** Leaf delegatee (current agent holding the token) */
  leaf_delegatee: string;
}

/**
 * Request for OBO (On-Behalf-Of) token exchange per RFC 8693.
 */
export interface OboTokenExchangeRequest {
  /** The subject token (user's or parent agent's access token) */
  subjectToken: string;
  /** Token type of the subject token */
  subjectTokenType: OboTokenType;
  /** The actor token (requesting agent's JWT-SVID or access token) */
  actorToken?: string;
  /** Token type of the actor token */
  actorTokenType?: OboTokenType;
  /** SPIFFE ID of the agent requesting the OBO exchange */
  agentSpiffeId: string;
  /** Requested scopes (must be subset of subject token scopes) */
  requestedScopes?: string[];
  /** Target audience for the OBO token */
  audience?: string;
  /** Justification for the delegation */
  justification?: string;
}

/**
 * Token types for RFC 8693 token exchange.
 */
export enum OboTokenType {
  ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token',
  REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token',
  ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token',
  JWT = 'urn:ietf:params:oauth:token-type:jwt',
  SAML2 = 'urn:ietf:params:oauth:token-type:saml2',
}

/**
 * Response from OBO token exchange.
 */
export interface OboTokenExchangeResponse {
  /** Issued OBO access token */
  accessToken: string;
  /** Token type (Bearer) */
  tokenType: string;
  /** Seconds until expiration */
  expiresIn: number;
  /** Granted scopes */
  scope: string;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
  /** The delegation chain embedded in the token */
  delegationChain: DelegationChainClaims;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Delegated subject (original user from root delegation) */
  delegatedSubject?: string;
  /** Human sponsor */
  humanSponsor: string;
}

/**
 * Delegation chain validation result.
 */
export interface DelegationValidationResult {
  /** Whether the delegation is valid */
  valid: boolean;
  /** Current chain depth */
  currentDepth: number;
  /** Maximum allowed depth */
  maxDepth: number;
  /** Effective scopes after attenuation */
  effectiveScopes: string[];
  /** Error message if invalid */
  error?: string;
  /** Specific failure reason */
  failureReason?: DelegationFailureReason;
}

/**
 * Reasons a delegation can fail.
 */
export enum DelegationFailureReason {
  /** Delegation chain has exceeded max depth */
  DEPTH_EXCEEDED = 'DEPTH_EXCEEDED',
  /** Requested scopes exceed parent scopes (scope widening) */
  SCOPE_WIDENING = 'SCOPE_WIDENING',
  /** Agent is not authorized to perform delegations */
  UNAUTHORIZED_DELEGATOR = 'UNAUTHORIZED_DELEGATOR',
  /** Subject token is invalid or expired */
  INVALID_SUBJECT_TOKEN = 'INVALID_SUBJECT_TOKEN',
  /** Actor token is invalid or expired */
  INVALID_ACTOR_TOKEN = 'INVALID_ACTOR_TOKEN',
  /** Agent is not active */
  AGENT_NOT_ACTIVE = 'AGENT_NOT_ACTIVE',
  /** Chain has been revoked */
  CHAIN_REVOKED = 'CHAIN_REVOKED',
}

/**
 * Delegation tree node for admin console visualization (Task 9.4).
 */
export interface DelegationTreeNode {
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent display name */
  agentName: string;
  /** Agent type */
  agentType: string;
  /** Scopes at this level */
  scopes: string[];
  /** Depth in the tree */
  depth: number;
  /** Whether this delegation is active */
  isActive: boolean;
  /** Timestamp of delegation */
  delegatedAt: Date;
  /** Expiry of delegation */
  expiresAt: Date;
  /** Child delegations */
  children: DelegationTreeNode[];
}

/**
 * JIT (Just-in-Time) credential request (Task 9.5).
 */
export interface JitAccessRequest {
  /** SPIFFE ID of the requesting agent */
  agentSpiffeId: string;
  /** Target resource path (e.g., database, API, cloud service) */
  resource: string;
  /** Vault secret engine path */
  vaultPath: string;
  /** Requested TTL in seconds */
  ttlSeconds: number;
  /** Business justification for the access */
  justification: string;
  /** Delegation chain ID authorizing this request */
  chainId?: string;
}

/**
 * JIT credential response.
 */
export interface JitAccessResponse {
  /** Credential ID */
  credentialId: string;
  /** Target resource */
  resource: string;
  /** Dynamic credentials (username/password, API key, etc.) */
  credentials: Record<string, string>;
  /** Vault lease ID for revocation */
  leaseId: string;
  /** TTL in seconds */
  ttlSeconds: number;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
}

/**
 * JIT credential status.
 */
export enum JitCredentialStatus {
  ACTIVE = 'ACTIVE',
  EXPIRED = 'EXPIRED',
  REVOKED = 'REVOKED',
}
