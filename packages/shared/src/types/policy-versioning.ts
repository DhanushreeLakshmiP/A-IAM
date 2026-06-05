/**
 * Policy versioning and rollback types for Sprint 12 — Task 12.6
 *
 * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 8):
 * Policies SHALL be versioned, reviewable, and consistently evaluated.
 * All policies version-controlled; rollback to previous version via CLI/UI.
 */

/**
 * Supported policy languages.
 */
export type PolicyLanguage = 'ABAC' | 'OPA_REGO' | 'CEDAR';

/**
 * A versioned policy definition.
 */
export interface PolicyVersion {
  /** Policy ID */
  policyId: string;
  /** Version number (monotonically increasing) */
  version: number;
  /** Policy language */
  language: PolicyLanguage;
  /** Policy name */
  name: string;
  /** Policy description */
  description: string;
  /** Policy content (JSON for ABAC, Rego text, Cedar text) */
  content: string;
  /** SHA-256 hash of the policy content */
  contentHash: string;
  /** Who authored this version */
  author: string;
  /** Commit message describing the change */
  commitMessage: string;
  /** Whether this version is the active version */
  isActive: boolean;
  /** Created at timestamp */
  createdAt: Date;
}

/**
 * Policy change audit entry.
 */
export interface PolicyChangeRecord {
  /** Unique change ID */
  id: string;
  /** Policy ID */
  policyId: string;
  /** Previous version (null for initial creation) */
  previousVersion: number | null;
  /** New version */
  newVersion: number;
  /** Change type */
  changeType: 'CREATE' | 'UPDATE' | 'ROLLBACK' | 'DELETE';
  /** Who made the change */
  author: string;
  /** Reason for the change */
  reason: string;
  /** Timestamp */
  timestamp: Date;
}

/**
 * Request to create or update a policy.
 */
export interface PolicyUpsertRequest {
  /** Policy ID (auto-generated if not provided) */
  policyId?: string;
  /** Policy language */
  language: PolicyLanguage;
  /** Policy name */
  name: string;
  /** Policy description */
  description: string;
  /** Policy content */
  content: string;
  /** Author of the change */
  author: string;
  /** Commit message */
  commitMessage: string;
}

/**
 * Request to rollback a policy to a previous version.
 */
export interface PolicyRollbackRequest {
  /** Policy ID */
  policyId: string;
  /** Target version to rollback to */
  targetVersion: number;
  /** Who is performing the rollback */
  author: string;
  /** Reason for rollback */
  reason: string;
}
