/**
 * Cross-Domain Authorization Chaining types aligned with IETF AIMS Layer 6.
 *
 * Per draft-ietf-oauth-identity-chaining-08:
 * - Agents exchange tokens for JWT authorization grants at foreign authorization servers
 * - Identity is preserved across domain boundaries
 *
 * Sprint 10 Tasks 10.4–10.6
 */

/**
 * Cross-domain token exchange request (Task 10.4).
 *
 * Agent exchanges its access token from AS-A for a JWT authorization grant,
 * then presents it to AS-B to obtain an access token in the foreign domain.
 */
export interface CrossDomainTokenExchangeRequest {
  /** Agent's current access token (from source domain AS-A) */
  sourceAccessToken: string;
  /** Agent's SPIFFE ID */
  agentSpiffeId: string;
  /** Source authorization server identifier (trust domain) */
  sourceDomain: string;
  /** Target authorization server identifier (trust domain) */
  targetDomain: string;
  /** Requested scopes in the target domain */
  requestedScopes: string[];
  /** Target audience (resource server in the target domain) */
  audience: string;
  /** Correlation ID spanning both domains */
  correlationId: string;
}

/**
 * Cross-domain token exchange response.
 */
export interface CrossDomainTokenExchangeResponse {
  /** Access token valid in the target domain */
  accessToken: string;
  /** Token type */
  tokenType: string;
  /** Seconds until expiration */
  expiresIn: number;
  /** Granted scopes in the target domain */
  scope: string;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
  /** Source domain where the agent originally authenticated */
  sourceDomain: string;
  /** Target domain where the access token is valid */
  targetDomain: string;
  /** Agent SPIFFE ID preserved across domains */
  agentSpiffeId: string;
  /** Cross-domain correlation ID */
  correlationId: string;
  /** The intermediate JWT authorization grant (for audit) */
  jwtAuthorizationGrant?: string;
}

/**
 * Identity Assertion JWT Authorization Grant request (Task 10.5).
 *
 * Optimized cross-domain flow using an OIDC ID Token to skip
 * re-authentication at the target authorization server.
 */
export interface IdentityAssertionGrantRequest {
  /** OIDC ID Token from the trusted IdP */
  idToken: string;
  /** Agent's SPIFFE ID */
  agentSpiffeId: string;
  /** Trusted IdP issuer URL */
  idpIssuer: string;
  /** Target authorization server domain */
  targetDomain: string;
  /** Requested scopes */
  requestedScopes: string[];
  /** Target audience */
  audience: string;
  /** Correlation ID */
  correlationId: string;
}

/**
 * Identity Assertion JWT Authorization Grant response.
 */
export interface IdentityAssertionGrantResponse {
  /** Access token in the target domain */
  accessToken: string;
  /** Token type */
  tokenType: string;
  /** Seconds until expiration */
  expiresIn: number;
  /** Granted scopes */
  scope: string;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
  /** IdP issuer used for assertion */
  idpIssuer: string;
  /** Target domain */
  targetDomain: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Correlation ID */
  correlationId: string;
}

/**
 * Foreign authorization server configuration.
 *
 * Represents a trusted authorization server in another domain
 * that this platform can exchange tokens with.
 */
export interface ForeignAuthorizationServer {
  /** Unique identifier */
  id: string;
  /** Trust domain name */
  domain: string;
  /** Display name */
  name: string;
  /** Token endpoint URL */
  tokenEndpoint: string;
  /** Authorization endpoint URL (for auth code flows) */
  authorizationEndpoint?: string;
  /** JWKS endpoint for token verification */
  jwksEndpoint: string;
  /** Issuer identifier */
  issuer: string;
  /** Whether this server is trusted for identity assertion grants */
  trustedForIdentityAssertion: boolean;
  /** Client ID registered at the foreign AS */
  clientId: string;
  /** Client secret (encrypted at rest) */
  clientSecret?: string;
  /** Supported grant types */
  supportedGrantTypes: string[];
  /** Whether this configuration is active */
  active: boolean;
}

// CrossDomainAuditEntry is defined in ./federation (Sprint 20 extended version)
