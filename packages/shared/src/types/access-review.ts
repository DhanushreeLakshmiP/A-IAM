/**
 * Agent Access Review & Orphan Detection Types — Sprint 18
 *
 * Types for AIMS Layer 9 access certification workflows:
 * - Task 18.1: Agent access review campaigns with usage analytics and risk scores
 * - Task 18.2: Orphan agent detection (inactive sponsors; no-activity threshold)
 *
 * Per FR-16 (AIMS Layer 9): Access review and recertification workflows.
 * Per FR-4 (AIMS Layer 4): Automated credential provisioning and lifecycle.
 */

// ─── Access Review Campaign Types (Task 18.1) ─────────────────────────────────

/** Review cycle frequency */
export type ReviewCycle = 'MONTHLY' | 'QUARTERLY';

/** Campaign status */
export type AccessReviewCampaignStatus =
  | 'DRAFT'
  | 'ACTIVE'
  | 'COMPLETED'
  | 'CANCELLED';

/** Individual review item status */
export type AccessReviewItemStatus =
  | 'PENDING'
  | 'IN_PROGRESS'
  | 'APPROVED'
  | 'REVOKED'
  | 'MODIFIED'
  | 'ESCALATED';

/** Reviewer decision on an agent's access */
export type ReviewDecision = 'APPROVE' | 'REVOKE' | 'MODIFY';

/** Snapshot of agent usage patterns for reviewer context */
export interface AgentUsageAnalytics {
  /** SPIFFE ID of the agent */
  agentSpiffeId: string;
  /** Display name */
  agentName: string;
  /** Observation window in days */
  observationDays: number;
  /** Total requests made */
  totalRequests: number;
  /** Unique resources accessed */
  uniqueResourcesAccessed: number;
  /** Unique actions performed */
  uniqueActionsPerformed: number;
  /** Last activity timestamp */
  lastActivityAt: Date | null;
  /** Days since last activity */
  daysSinceLastActivity: number | null;
  /** Permission utilization: percentage of granted scopes actually used */
  permissionUtilizationRate: number;
  /** Permissions granted but never used in observation window */
  unusedPermissions: string[];
  /** Permissions used in observation window */
  usedPermissions: string[];
  /** Anomaly events in observation window */
  anomalyEventCount: number;
  /** Risk score (0–100) derived from behavioral analytics */
  riskScore: number;
  /** CIBA escalations triggered */
  cibaEscalationsTriggered: number;
  /** Delegation depth high-water mark */
  maxDelegationDepth: number;
  /** Cross-domain calls made */
  crossDomainCallCount: number;
}

/** A single access review item (one agent within a campaign) */
export interface AccessReviewItem {
  id: string;
  campaignId: string;
  agentSpiffeId: string;
  agentId: string;
  agentName: string;
  agentPurpose: string;
  humanSponsorId: string;
  humanSponsorName: string;
  humanSponsorEmail: string;
  reviewerId: string;
  status: AccessReviewItemStatus;
  usageAnalytics: AgentUsageAnalytics;
  riskScore: number;
  decision?: ReviewDecision;
  decisionReason?: string;
  modificationNotes?: string;
  decidedAt?: Date;
  decidedBy?: string;
  createdAt: Date;
}

/** An access review campaign */
export interface AccessReviewCampaign {
  id: string;
  name: string;
  reviewCycle: ReviewCycle;
  status: AccessReviewCampaignStatus;
  createdBy: string;
  /** Optional filter: only review agents of this type */
  agentTypeFilter?: string;
  /** Optional filter: only review agents matching this SPIFFE path prefix */
  spiffePathFilter?: string;
  startedAt?: Date;
  dueAt: Date;
  completedAt?: Date;
  createdAt: Date;
  /** Statistics (populated when campaign is ACTIVE or COMPLETED) */
  stats?: {
    totalAgents: number;
    pendingReviews: number;
    approvedReviews: number;
    revokedReviews: number;
    modifiedReviews: number;
    escalatedReviews: number;
    completionRate: number;
  };
}

/** Request to create a new access review campaign */
export interface CreateAccessReviewCampaignDto {
  name: string;
  reviewCycle: ReviewCycle;
  /** Custom due date; if omitted, calculated from cycle */
  dueAt?: Date;
  /** Agent type filter (optional) */
  agentTypeFilter?: string;
  /** SPIFFE path prefix filter (optional) */
  spiffePathFilter?: string;
  /** Who is creating the campaign (security admin ID) */
  createdBy: string;
}

/** Request to submit a reviewer decision */
export interface SubmitReviewDecisionDto {
  reviewItemId: string;
  decision: ReviewDecision;
  reason: string;
  /** If MODIFY: free-text notes about what should change */
  modificationNotes?: string;
  decidedBy: string;
}

/** Access review campaign list filters */
export interface ListAccessReviewCampaignsDto {
  status?: AccessReviewCampaignStatus;
  reviewCycle?: ReviewCycle;
  page?: number;
  limit?: number;
}

// ─── Orphan Agent Detection Types (Task 18.2) ─────────────────────────────────

/** Reason an agent was classified as orphaned */
export type OrphanReason = 'SPONSOR_DEPARTED' | 'NO_ACTIVITY';

/** Status of an orphan detection event */
export type OrphanStatus =
  | 'DETECTED'
  | 'NOTIFIED'
  | 'GRACE_PERIOD'
  | 'SUSPENDED'
  | 'REINSTATED'
  | 'DECOMMISSIONED';

/** An orphan detection event for a specific agent */
export interface OrphanDetectionEvent {
  id: string;
  agentSpiffeId: string;
  agentId: string;
  agentName: string;
  reason: OrphanReason;
  /** For SPONSOR_DEPARTED: the sponsor who departed */
  departedSponsorId?: string;
  departedSponsorName?: string;
  /** For NO_ACTIVITY: days since last observed activity */
  inactiveDays?: number;
  /** Configured inactivity threshold (days) */
  inactivityThresholdDays?: number;
  detectedAt: Date;
  gracePeriodDays: number;
  gracePeriodEndsAt: Date;
  suspendedAt?: Date;
  reinstatedAt?: Date;
  status: OrphanStatus;
  notifiedSecurityTeam: boolean;
  notes?: string;
}

/** Summary of orphan detection scan results */
export interface OrphanScanResult {
  scanId: string;
  scannedAt: Date;
  totalAgentsScanned: number;
  orphansDetected: number;
  newOrphans: number;
  agentsSuspended: number;
  agentsReinstated: number;
  orphansByReason: {
    sponsorDeparted: number;
    noActivity: number;
  };
  events: OrphanDetectionEvent[];
}

/** Configuration for orphan detection thresholds */
export interface OrphanDetectionConfig {
  /** Days of inactivity before flagging as orphan */
  inactivityThresholdDays: number;
  /** Grace period (days) before auto-suspension */
  gracePeriodDays: number;
  /** Whether to auto-suspend after grace period expires */
  autoSuspendEnabled: boolean;
  /** Whether to notify security team on detection */
  notifySecurityTeam: boolean;
}

/** Request to reinstate a previously suspended orphaned agent */
export interface ReinstateOrphanDto {
  orphanEventId: string;
  newSponsorId: string;
  reason: string;
  reinstatedBy: string;
}
