/**
 * Policy Simulation & Policy-as-Code Git Integration Types — Sprint 18
 *
 * - Task 18.3: Policy simulation tool — test policy changes against historical data
 * - Task 18.4: Policy-as-Code Git integration — PR-based review and auto-deploy
 *
 * Per FR-10 (AIMS Layer 8): policy-as-code; versioned; PR-based review.
 */

// ─── Policy Simulation Types (Task 18.3) ──────────────────────────────────────

/** Status of a simulation run */
export type SimulationStatus = 'PENDING' | 'RUNNING' | 'COMPLETED' | 'FAILED';

/** A single decision that would change under the proposed policy */
export interface PolicyDecisionDiff {
  /** Audit event or request ID from the historical record */
  auditEventId: string;
  /** Timestamp of the original request */
  requestedAt: Date;
  /** Agent SPIFFE ID making the request */
  agentSpiffeId: string;
  /** Resource being accessed */
  resource: string;
  /** Action attempted */
  action: string;
  /** Decision under the CURRENT (active) policy */
  currentDecision: 'ALLOW' | 'DENY';
  /** Decision under the PROPOSED policy */
  proposedDecision: 'ALLOW' | 'DENY';
  /** Direction of change */
  changeType: 'ALLOW_TO_DENY' | 'DENY_TO_ALLOW';
  /** Policy rule that changed the decision */
  affectingRule?: string;
}

/** Summary statistics for a simulation diff */
export interface SimulationDiffSummary {
  totalDecisionsEvaluated: number;
  decisionsChangedCount: number;
  decisionsChangedPercent: number;
  allowToDenyCount: number;
  denyToAllowCount: number;
  /** Agents most affected by the change */
  topAffectedAgents: Array<{
    agentSpiffeId: string;
    changedDecisions: number;
  }>;
  /** Resources most affected by the change */
  topAffectedResources: Array<{
    resource: string;
    changedDecisions: number;
  }>;
}

/** A policy simulation run */
export interface PolicySimulationRun {
  id: string;
  policyId: string;
  policyName: string;
  /** The proposed policy content being tested */
  proposedContent: string;
  /** The active (baseline) policy content */
  baselineContent: string;
  /** Days of historical data evaluated */
  historyDays: number;
  status: SimulationStatus;
  /** Total decisions evaluated */
  totalDecisions?: number;
  /** Number of decisions that would change */
  changedDecisions?: number;
  /** Detailed diff report */
  diffReport?: SimulationDiffSummary;
  /** Sample of changed decisions (up to 100) */
  changedDecisionsSample?: PolicyDecisionDiff[];
  createdBy: string;
  startedAt?: Date;
  completedAt?: Date;
  errorMessage?: string;
  createdAt: Date;
}

/** Request to start a policy simulation */
export interface StartPolicySimulationDto {
  policyId: string;
  /** Proposed policy content to test */
  proposedContent: string;
  /** Days of history to evaluate (default: 30) */
  historyDays?: number;
  createdBy: string;
}

// ─── Policy-as-Code Git Integration Types (Task 18.4) ─────────────────────────

/** Status of a Git-triggered policy deployment */
export type GitDeploymentStatus = 'PENDING' | 'VALIDATING' | 'DEPLOYED' | 'ROLLED_BACK' | 'FAILED';

/** Status of a Git repository connection */
export type GitRepoSyncStatus = 'SYNCED' | 'PENDING' | 'ERROR' | 'NOT_CONFIGURED';

/** A connected Git repository for policy storage */
export interface PolicyGitRepository {
  id: string;
  name: string;
  /** HTTPS URL of the repository */
  repoUrl: string;
  /** Branch to watch for merges (default: main) */
  branch: string;
  /** Path within the repo containing policy files */
  policyPath: string;
  lastSyncedAt?: Date;
  lastSyncStatus: GitRepoSyncStatus;
  lastSyncError?: string;
  /** Whether webhook is configured for auto-deploy on merge */
  webhookConfigured: boolean;
  createdAt: Date;
}

/** A policy deployment triggered by a Git event */
export interface PolicyGitDeployment {
  id: string;
  policyId: string;
  policyName: string;
  repoId: string;
  repoName: string;
  repoUrl: string;
  /** Git commit SHA that triggered the deployment */
  commitSha: string;
  /** Short commit SHA (first 8 chars) for display */
  shortCommitSha: string;
  /** Git commit message */
  commitMessage: string;
  /** Branch the merge came from */
  sourceBranch: string;
  /** PR/MR number (if applicable) */
  pullRequestNumber?: number;
  /** Author of the commit */
  commitAuthor: string;
  /** New policy version number after deployment */
  deployedVersion?: number;
  /** Previous policy version before this deployment */
  previousVersion?: number;
  status: GitDeploymentStatus;
  /** Validation errors (if validation failed) */
  validationErrors?: string[];
  deployedAt: Date;
  deployedBy?: string;
  rollbackCommitSha?: string;
  rolledBackAt?: Date;
}

/** Request to connect a Git repository */
export interface ConnectGitRepoDto {
  name: string;
  repoUrl: string;
  branch?: string;
  policyPath?: string;
  /** Shared secret for webhook HMAC verification */
  webhookSecret?: string;
}

/** Incoming webhook payload from a Git provider (normalized) */
export interface GitWebhookPayload {
  /** Git provider (github, gitlab, bitbucket, etc.) */
  provider: string;
  /** Event type */
  eventType: 'push' | 'pull_request' | 'merge_request';
  /** Branch that was updated */
  branch: string;
  /** Commit SHA after the push */
  commitSha: string;
  /** Commit message */
  commitMessage: string;
  /** Author */
  commitAuthor: string;
  /** Modified files in this push */
  modifiedFiles: string[];
  /** PR/MR number (for pull_request events) */
  pullRequestNumber?: number;
  /** Source branch (for pull_request events) */
  sourceBranch?: string;
  /** Repository URL */
  repoUrl: string;
}

/** Result of a webhook-triggered policy deployment */
export interface WebhookDeploymentResult {
  triggered: boolean;
  deploymentId?: string;
  policyId?: string;
  policyName?: string;
  newVersion?: number;
  reason?: string;
}

/** Request to manually trigger a rollback to a previous Git deployment */
export interface RollbackGitDeploymentDto {
  deploymentId: string;
  reason: string;
  rolledBackBy: string;
}
