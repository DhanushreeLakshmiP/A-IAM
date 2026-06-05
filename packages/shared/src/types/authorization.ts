/**
 * Authorization types aligned with IETF AIMS Layer 6 (Authorization).
 *
 * Per IETF draft-klrc-aiagent-auth-00, the platform SHALL support three
 * authorization scenarios:
 * 1. User-Delegated: Authorization Code Grant where user delegates access
 * 2. Agent-Autonomous: Client Credentials / JWT Grant (no static secrets)
 * 3. Agent-as-Protected-Resource: Agent acts as OAuth resource server
 *
 * Sprint 7 Tasks 7.1–7.7
 */

/**
 * The three authorization scenarios defined in the IETF draft.
 */
export enum AuthorizationScenario {
  /** User authenticates and explicitly approves requested access; token reflects delegation to agent */
  USER_DELEGATED = 'USER_DELEGATED',
  /** Agent authenticates using WIMSE/SPIFFE credentials (MUST NOT use static client secrets) */
  AGENT_AUTONOMOUS = 'AGENT_AUTONOMOUS',
  /** Agent acts as an OAuth-protected resource invoked by systems or other agents */
  AGENT_AS_RESOURCE = 'AGENT_AS_RESOURCE',
}

/**
 * OAuth grant types used across the three scenarios.
 */
export enum OAuthGrantType {
  AUTHORIZATION_CODE = 'authorization_code',
  CLIENT_CREDENTIALS = 'client_credentials',
  JWT_BEARER = 'urn:ietf:params:oauth:grant-type:jwt-bearer',
  TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange',
}

/**
 * Request to initiate the User-Delegated Authorization flow (Task 7.1).
 *
 * Kicks off the OAuth Authorization Code Grant. The user authenticates
 * and consents via Keycloak, delegating access to the agent.
 */
export interface UserDelegatedAuthRequest {
  /** Agent's SPIFFE ID (becomes client_id in OAuth) */
  agentSpiffeId: string;
  /** Requested OAuth scopes */
  scopes: string[];
  /** Redirect URI for the authorization code callback */
  redirectUri: string;
  /** PKCE code challenge (S256) */
  codeChallenge?: string;
  /** State parameter for CSRF protection */
  state?: string;
}

/**
 * Authorization URL response for the user-delegated flow.
 */
export interface UserDelegatedAuthResponse {
  /** Full Keycloak authorization URL to redirect the user */
  authorizationUrl: string;
  /** State parameter for validation on callback */
  state: string;
  /** Scenario type */
  scenario: AuthorizationScenario.USER_DELEGATED;
}

/**
 * Callback request to exchange the authorization code for tokens (Task 7.1).
 */
export interface AuthorizationCodeExchangeRequest {
  /** Authorization code from Keycloak callback */
  code: string;
  /** Redirect URI (must match the one used in the auth request) */
  redirectUri: string;
  /** Agent's SPIFFE ID */
  agentSpiffeId: string;
  /** PKCE code verifier */
  codeVerifier?: string;
  /** State parameter for validation */
  state?: string;
}

/**
 * Request for the Agent-Autonomous Authorization flow (Task 7.2).
 *
 * Agent presents a signed JWT assertion (JWT-SVID from SPIRE) as
 * proof-of-possession. No static client_secret used.
 */
export interface AgentAutonomousAuthRequest {
  /** Signed JWT-SVID assertion from SPIRE */
  jwtAssertion: string;
  /** Requested OAuth scopes */
  scopes: string[];
  /** Target resource audience (RFC 8707) */
  audience?: string;
}

/**
 * Enriched OAuth access token with IETF-mandated agent identity claims (Task 7.5).
 */
export interface EnrichedAccessToken {
  /** Raw access token string */
  accessToken: string;
  /** Token type (always "Bearer") */
  tokenType: string;
  /** Seconds until expiration */
  expiresIn: number;
  /** Granted scopes */
  scope: string;
  /** Refresh token (only for user-delegated flow) */
  refreshToken?: string;
  /** ID token (only for user-delegated flow with openid scope) */
  idToken?: string;
  /** Issued-at timestamp */
  issuedAt: Date;
  /** Expires-at timestamp */
  expiresAt: Date;
  /** Authorization scenario used */
  scenario: AuthorizationScenario;
  /** Agent's SPIFFE ID (client_id claim) */
  agentSpiffeId: string;
  /** Agent's database UUID */
  agentId: string;
  /** Delegated user subject (only for user-delegated) */
  delegatedSubject?: string;
  /** Human sponsor email */
  humanSponsor: string;
  /** Attestation level of the agent */
  attestationLevel: string;
}

/**
 * Token Introspection request per RFC 7662 (Task 7.6).
 */
export interface TokenIntrospectionRequest {
  /** The token to introspect */
  token: string;
  /** Optional hint about the token type */
  tokenTypeHint?: 'access_token' | 'refresh_token';
}

/**
 * Token Introspection response per RFC 7662 (Task 7.6).
 *
 * Enriched with IETF-mandated agent identity fields.
 */
export interface TokenIntrospectionResponse {
  /** Whether the token is active */
  active: boolean;
  /** Token scopes */
  scope?: string;
  /** Client identifier (agent SPIFFE ID) */
  client_id?: string;
  /** Token type */
  token_type?: string;
  /** Expiration time (Unix timestamp) */
  exp?: number;
  /** Issued-at time (Unix timestamp) */
  iat?: number;
  /** Subject (delegated user for user-delegated, agent SPIFFE ID for autonomous) */
  sub?: string;
  /** Issuer (Keycloak realm URL) */
  iss?: string;
  /** Audience */
  aud?: string;
  // --- IETF-mandated agent identity claims ---
  /** Agent database UUID */
  agent_id?: string;
  /** Agent SPIFFE ID */
  agent_spiffe_id?: string;
  /** Authorization scenario */
  authorization_scenario?: AuthorizationScenario;
  /** Delegated subject (user) when present */
  delegated_subject?: string;
  /** Agent's attestation level */
  attestation_level?: string;
  /** Human sponsor identifier */
  human_sponsor?: string;
}

/**
 * Agent resource server validation request (Task 7.3).
 *
 * When an agent acts as a protected resource, incoming requests
 * must carry a valid access token.
 */
export interface AgentResourceValidationRequest {
  /** Bearer token from the Authorization header */
  accessToken: string;
  /** Required scopes for this resource endpoint */
  requiredScopes?: string[];
  /** Agent SPIFFE ID acting as resource server */
  resourceAgentSpiffeId: string;
}

/**
 * Agent resource server validation result (Task 7.3).
 */
export interface AgentResourceValidationResult {
  /** Whether the token is valid and authorized */
  authorized: boolean;
  /** Caller identity extracted from the token */
  callerIdentity?: {
    /** Caller's SPIFFE ID or client_id */
    spiffeId: string;
    /** Delegated user subject if present */
    delegatedSubject?: string;
    /** Granted scopes */
    scopes: string[];
  };
  /** Reason for denial if not authorized */
  reason?: string;
}
