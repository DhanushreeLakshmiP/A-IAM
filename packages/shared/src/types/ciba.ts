/**
 * CIBA (Client Initiated Backchannel Authentication) types
 * aligned with IETF AIMS Layer 6 (Authorization).
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-9:
 * - CIBA triggers out-of-band human approval for high-risk agent actions
 * - Local UI confirmation alone MUST NOT constitute sufficient authorization
 * - Risk-based policies determine when CIBA escalation is required
 *
 * Sprint 10 Tasks 10.1–10.3
 */

/**
 * CIBA authentication request sent to the authorization server.
 */
export interface CibaAuthRequest {
  /** Agent's SPIFFE ID (client_id) */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Human sponsor identifier (login_hint) for Keycloak push notification */
  loginHint: string;
  /** Human-readable description of the action requiring approval */
  bindingMessage: string;
  /** Requested OAuth scopes */
  requestedScopes: string[];
  /** Target resource the agent wants to access */
  resource: string;
  /** Action the agent wants to perform */
  action: string;
  /** Correlation ID for audit trail */
  correlationId: string;
  /** Requested token lifetime in seconds */
  requestedExpiry?: number;
}

/**
 * CIBA authentication response from the authorization server.
 */
export interface CibaAuthResponse {
  /** Unique identifier for this CIBA authentication request */
  authReqId: string;
  /** Seconds the client should wait before polling */
  interval: number;
  /** Seconds until the auth request expires */
  expiresIn: number;
  /** Timestamp when the request was created */
  issuedAt: Date;
  /** Timestamp when the request expires */
  expiresAt: Date;
}

/**
 * CIBA token polling result.
 */
export interface CibaTokenResult {
  /** Current status of the CIBA request */
  status: CibaRequestStatus;
  /** Access token (only present when APPROVED) */
  accessToken?: string;
  /** Token type */
  tokenType?: string;
  /** Token expiry in seconds */
  expiresIn?: number;
  /** Granted scopes */
  scope?: string;
  /** Refresh token (if applicable) */
  refreshToken?: string;
  /** Error description if denied or expired */
  error?: string;
}

/**
 * Status of a CIBA authentication request.
 */
export enum CibaRequestStatus {
  /** Waiting for human sponsor to respond */
  PENDING = 'PENDING',
  /** Human sponsor approved the action */
  APPROVED = 'APPROVED',
  /** Human sponsor denied the action */
  DENIED = 'DENIED',
  /** Request timed out without response */
  EXPIRED = 'EXPIRED',
  /** Request was cancelled */
  CANCELLED = 'CANCELLED',
}

/**
 * Risk-based CIBA escalation policy (Task 10.2).
 *
 * Configurable rules that determine when CIBA human approval is required
 * based on action sensitivity, data classification, transaction value,
 * and agent risk score.
 */
export interface CibaEscalationPolicy {
  /** Unique policy ID */
  id: string;
  /** Human-readable policy name */
  name: string;
  /** Policy description */
  description: string;
  /** Conditions under which CIBA is required */
  conditions: CibaEscalationCondition[];
  /** Whether this policy is active */
  enabled: boolean;
  /** Priority (lower = higher priority, evaluated first) */
  priority: number;
}

/**
 * Single condition in a CIBA escalation policy.
 */
export interface CibaEscalationCondition {
  /** Attribute to evaluate */
  attribute: CibaEscalationAttribute;
  /** Comparison operator */
  operator: 'equals' | 'not_equals' | 'in' | 'not_in' | 'gte' | 'lte' | 'contains' | 'matches';
  /** Value to compare against */
  value: unknown;
}

/**
 * Attributes available for CIBA escalation policy evaluation.
 */
export enum CibaEscalationAttribute {
  /** Action sensitivity level (LOW, MEDIUM, HIGH, CRITICAL) */
  ACTION_SENSITIVITY = 'action_sensitivity',
  /** Data classification (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED) */
  DATA_CLASSIFICATION = 'data_classification',
  /** Estimated transaction value in USD */
  TRANSACTION_VALUE = 'transaction_value',
  /** Agent risk score (0-100) */
  AGENT_RISK_SCORE = 'agent_risk_score',
  /** Agent risk tier (LOW, MEDIUM, HIGH, CRITICAL) */
  AGENT_RISK_TIER = 'agent_risk_tier',
  /** Agent autonomy level */
  AGENT_AUTONOMY_LEVEL = 'agent_autonomy_level',
  /** Agent attestation level */
  AGENT_ATTESTATION_LEVEL = 'agent_attestation_level',
  /** Target resource pattern */
  RESOURCE_PATTERN = 'resource_pattern',
  /** Action being performed */
  ACTION_TYPE = 'action_type',
  /** Deployment environment */
  DEPLOYMENT_ENVIRONMENT = 'deployment_environment',
}

/**
 * Context for CIBA escalation policy evaluation.
 */
export interface CibaEscalationContext {
  /** Action sensitivity level */
  actionSensitivity?: string;
  /** Data classification */
  dataClassification?: string;
  /** Transaction value in USD */
  transactionValue?: number;
  /** Agent risk score (0-100) */
  agentRiskScore?: number;
  /** Agent risk tier */
  agentRiskTier?: string;
  /** Agent autonomy level */
  agentAutonomyLevel?: string;
  /** Agent attestation level */
  agentAttestationLevel?: string;
  /** Target resource */
  resource?: string;
  /** Action type */
  actionType?: string;
  /** Deployment environment */
  deploymentEnvironment?: string;
}

/**
 * Result of CIBA escalation policy evaluation.
 */
export interface CibaEscalationResult {
  /** Whether CIBA escalation is required */
  escalationRequired: boolean;
  /** Policy that triggered escalation (if any) */
  triggeredPolicy?: CibaEscalationPolicy;
  /** Reason for the decision */
  reason: string;
  /** Evaluated at timestamp */
  evaluatedAt: Date;
}

/**
 * CIBA timeout configuration (Task 10.3).
 */
export interface CibaTimeoutConfig {
  /** Default approval timeout in seconds */
  defaultTimeoutSeconds: number;
  /** Maximum allowed timeout in seconds */
  maxTimeoutSeconds: number;
  /** Number of retry attempts allowed */
  maxRetries: number;
  /** Fallback behavior on timeout */
  timeoutFallback: CibaTimeoutFallback;
}

/**
 * Fallback behavior when CIBA request times out.
 */
export enum CibaTimeoutFallback {
  /** Deny access on timeout (default, most secure) */
  DENY = 'DENY',
  /** Allow access with reduced scope on timeout */
  ALLOW_REDUCED_SCOPE = 'ALLOW_REDUCED_SCOPE',
  /** Retry the CIBA request */
  RETRY = 'RETRY',
}
