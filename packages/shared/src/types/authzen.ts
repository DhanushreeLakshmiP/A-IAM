/**
 * AuthZEN types for Sprint 12 — Task 12.5
 *
 * Per FR-10: the policy engine SHALL integrate with the OpenID AuthZEN
 * interoperable authorization API for PDP/PEP communication.
 *
 * AuthZEN defines a standard API for authorization decisions, enabling
 * external PDP systems to evaluate authorization via a common interface.
 *
 * Spec: OpenID AuthZEN Authorization API 1.0
 */

/**
 * AuthZEN Access Evaluation request.
 * Per AuthZEN spec: POST /access/v1/evaluation
 */
export interface AuthZENEvaluationRequest {
  /** The subject requesting access */
  subject: AuthZENSubject;
  /** The resource being accessed */
  resource: AuthZENResource;
  /** The action being performed */
  action: AuthZENAction;
  /** Additional context for the evaluation */
  context?: Record<string, unknown>;
}

/**
 * AuthZEN subject (the entity requesting access).
 */
export interface AuthZENSubject {
  /** Subject type (e.g., "agent", "user", "service") */
  type: string;
  /** Subject identifier (e.g., SPIFFE ID) */
  id: string;
  /** Additional subject properties */
  properties?: Record<string, unknown>;
}

/**
 * AuthZEN resource (the entity being accessed).
 */
export interface AuthZENResource {
  /** Resource type (e.g., "document", "database", "tool") */
  type: string;
  /** Resource identifier */
  id: string;
  /** Additional resource properties */
  properties?: Record<string, unknown>;
}

/**
 * AuthZEN action (the operation being performed).
 */
export interface AuthZENAction {
  /** Action name (e.g., "read", "write", "execute") */
  name: string;
  /** Additional action properties */
  properties?: Record<string, unknown>;
}

/**
 * AuthZEN Access Evaluation response.
 */
export interface AuthZENEvaluationResponse {
  /** Whether access is allowed */
  decision: boolean;
  /** Additional context about the decision */
  context?: {
    /** Human-readable reason for the decision */
    reason_admin?: AuthZENReasonAdmin;
    /** Machine-readable reason for the decision */
    reason_user?: AuthZENReasonUser;
    /** Policy ID that produced this decision */
    id?: string;
  };
}

/**
 * Administrative reason for an authorization decision.
 */
export interface AuthZENReasonAdmin {
  /** Reason string */
  en: string;
}

/**
 * User-facing reason for an authorization decision.
 */
export interface AuthZENReasonUser {
  /** Reason string */
  en: string;
}

/**
 * AuthZEN Access Evaluations (batch) request.
 * Per AuthZEN spec: POST /access/v1/evaluations
 */
export interface AuthZENBatchEvaluationRequest {
  /** List of evaluation requests */
  evaluations: AuthZENEvaluationRequest[];
}

/**
 * AuthZEN Access Evaluations (batch) response.
 */
export interface AuthZENBatchEvaluationResponse {
  /** List of evaluation responses (same order as requests) */
  evaluations: AuthZENEvaluationResponse[];
}
