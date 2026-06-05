/**
 * ReBAC (Relationship-Based Access Control) types for Sprint 12 — Task 12.1
 *
 * Per FR-10: the platform SHALL enforce authorization using ReBAC for
 * data-classification-aware authorization. Agents access classified data
 * controlled by relationship rules (e.g., "agent X may read documents
 * tagged project=Phoenix, sensitivity=internal but not financial=true").
 *
 * Aligned with IETF AIMS Layer 6 (Authorization).
 */

/**
 * A relationship tuple representing a subject's relationship to an object.
 * Core building block of the ReBAC model (inspired by Google Zanzibar).
 */
export interface RelationshipTuple {
  /** Subject (e.g., agent SPIFFE ID or group) */
  subject: string;
  /** Subject type (agent, group, role) */
  subjectType: 'agent' | 'group' | 'role';
  /** Relationship type (e.g., reader, writer, owner, member) */
  relation: string;
  /** Object being accessed (e.g., resource URI) */
  object: string;
  /** Object type (e.g., document, database, tool, project) */
  objectType: string;
  /** Optional condition for conditional relationships */
  condition?: RelationshipCondition;
}

/**
 * Condition on a relationship tuple for attribute-based filtering.
 */
export interface RelationshipCondition {
  /** Attribute name on the object (e.g., "sensitivity", "project", "financial") */
  attribute: string;
  /** Comparison operator */
  operator: 'equals' | 'not_equals' | 'in' | 'not_in' | 'contains' | 'matches' | 'gte' | 'lte';
  /** Expected value */
  value: unknown;
}

/**
 * Data classification labels applied to resources.
 */
export interface DataClassification {
  /** Resource identifier */
  resourceId: string;
  /** Classification labels (key-value pairs) */
  labels: Record<string, string>;
  /** Sensitivity level */
  sensitivity: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';
  /** Data categories (e.g., "financial", "pii", "health") */
  categories: string[];
}

/**
 * ReBAC authorization check request.
 */
export interface ReBACCheckRequest {
  /** Agent SPIFFE ID (subject) */
  agentSpiffeId: string;
  /** Resource being accessed (object) */
  resource: string;
  /** Resource type */
  resourceType: string;
  /** Required relation (e.g., "reader", "writer") */
  relation: string;
  /** Additional context attributes for conditional evaluation */
  contextAttributes?: Record<string, unknown>;
}

/**
 * ReBAC authorization check result.
 */
export interface ReBACCheckResult {
  /** Whether access is allowed */
  allowed: boolean;
  /** Matching relationship tuples (empty if denied) */
  matchingTuples: RelationshipTuple[];
  /** Reason for the decision */
  reason: string;
  /** Data classification of the resource (if available) */
  resourceClassification?: DataClassification;
  /** Evaluated at timestamp */
  evaluatedAt: Date;
}

/**
 * ReBAC relationship query for listing relationships.
 */
export interface RelationshipQuery {
  /** Filter by subject */
  subject?: string;
  /** Filter by subject type */
  subjectType?: 'agent' | 'group' | 'role';
  /** Filter by relation */
  relation?: string;
  /** Filter by object */
  object?: string;
  /** Filter by object type */
  objectType?: string;
}
