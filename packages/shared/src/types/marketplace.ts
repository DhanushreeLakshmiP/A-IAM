/**
 * Agent Marketplace Governance Types — Sprint 23
 *
 * Tasks 23.3 & 23.4: Controls for registering, vetting, and monitoring
 * third-party agents accessing enterprise resources. Includes a catalog
 * UI for browsing approved agents with security ratings and attestation levels.
 *
 * Per AIMS Layer 8 (Policy): third-party agents require approval workflow,
 * sandbox testing before production access, and ongoing monitoring with
 * anomaly detection.
 */

// ─── Marketplace Agent Types ──────────────────────────────────────────────────

/** Marketplace agent status through the approval lifecycle */
export type MarketplaceAgentStatus =
  | 'SUBMITTED'       // Initial submission by publisher
  | 'UNDER_REVIEW'    // Security review in progress
  | 'SANDBOX_TESTING' // Running in isolated sandbox environment
  | 'APPROVED'        // Approved for production use
  | 'REJECTED'        // Rejected after review
  | 'SUSPENDED'       // Approved but suspended due to anomaly/incident
  | 'DEPRECATED';     // Superseded by newer version

/** Security rating categories */
export type SecurityRating = 'A' | 'B' | 'C' | 'D' | 'F' | 'PENDING';

/** Marketplace agent category */
export type MarketplaceCategory =
  | 'DATA_ANALYSIS'
  | 'WORKFLOW_AUTOMATION'
  | 'SECURITY_MONITORING'
  | 'CODE_GENERATION'
  | 'CUSTOMER_INTERACTION'
  | 'FINANCIAL_OPERATIONS'
  | 'COMPLIANCE_REPORTING'
  | 'INFRASTRUCTURE_MANAGEMENT'
  | 'RESEARCH_ASSISTANT'
  | 'OTHER';

/** Attestation level achieved by the marketplace agent */
export type MarketplaceAttestationLevel = 'NONE' | 'BASIC' | 'STANDARD' | 'HIGH' | 'HARDWARE_BACKED';

/** Publisher verification status */
export type PublisherVerificationStatus = 'UNVERIFIED' | 'EMAIL_VERIFIED' | 'ORGANIZATION_VERIFIED' | 'CERTIFIED_PARTNER';

// ─── Core Marketplace Entities ────────────────────────────────────────────────

/** Publisher/vendor information */
export interface MarketplacePublisher {
  id: string;
  name: string;
  email: string;
  organizationUrl?: string;
  verificationStatus: PublisherVerificationStatus;
  certifications: string[]; // e.g., ['SOC2', 'ISO27001']
  createdAt: Date;
}

/** Security assessment performed during the review process */
export interface SecurityAssessment {
  id: string;
  marketplaceAgentId: string;
  /** Assessor ID (reviewer or automated scanner) */
  assessorId: string;
  assessorName: string;
  /** Overall security rating */
  rating: SecurityRating;
  /** Security score 0–100 */
  score: number;
  /** Findings from the security review */
  findings: Array<{
    id: string;
    severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
    category: string;
    title: string;
    description: string;
    remediated: boolean;
    remediationNote?: string;
  }>;
  /** Scopes and permissions requested — must be justified */
  requestedPermissions: string[];
  /** Permissions approved after review */
  approvedPermissions: string[];
  /** Whether the agent passed minimum security bar */
  passed: boolean;
  assessedAt: Date;
  validUntil: Date;
}

/** Sandbox test result */
export interface SandboxTestResult {
  id: string;
  marketplaceAgentId: string;
  /** Test scenarios executed */
  scenariosRun: number;
  scenariosPassed: number;
  scenariosFailed: number;
  /** Whether sandbox behavior was anomalous */
  anomalousActivity: boolean;
  anomalyDetails?: string[];
  /** Data exfiltration attempts detected */
  exfiltrationAttempts: number;
  /** Privilege escalation attempts detected */
  escalationAttempts: number;
  /** Network calls made during sandbox */
  networkCallsTotal: number;
  /** Unauthorized network calls */
  unauthorizedNetworkCalls: number;
  /** Test duration */
  testDurationMs: number;
  testStartedAt: Date;
  testCompletedAt: Date;
  passed: boolean;
}

/** A listing in the marketplace agent catalog */
export interface MarketplaceAgent {
  id: string;
  /** SPIFFE ID assigned upon approval */
  spiffeId?: string;
  /** Display name */
  name: string;
  /** Short description */
  description: string;
  /** Detailed description */
  longDescription?: string;
  /** Agent version string */
  version: string;
  /** Semantic version for programmatic comparison */
  semver: string;
  /** Marketplace category */
  category: MarketplaceCategory;
  /** Publisher information */
  publisher: MarketplacePublisher;
  /** Current lifecycle status */
  status: MarketplaceAgentStatus;
  /** Security rating (set after assessment) */
  securityRating: SecurityRating;
  /** Security score 0–100 */
  securityScore: number;
  /** Attestation level achieved */
  attestationLevel: MarketplaceAttestationLevel;
  /** AIMS layers the agent participates in */
  aimsLayers: string[];
  /** Supported protocols */
  supportedProtocols: string[]; // e.g., ['MCP', 'A2A', 'OAuth2']
  /** Required access scopes */
  requiredScopes: string[];
  /** Optional scopes */
  optionalScopes: string[];
  /** Tags for search/filter */
  tags: string[];
  /** External documentation URL */
  documentationUrl?: string;
  /** Container image (for deployment) */
  containerImage?: string;
  /** SHA256 digest of the container image */
  imageDigest?: string;
  /** Security assessment summary */
  securityAssessment?: SecurityAssessment;
  /** Sandbox test results */
  sandboxTestResult?: SandboxTestResult;
  /** Number of enterprise installations */
  installationCount: number;
  /** Average rating from enterprises (0–5) */
  averageRating: number;
  /** Total reviews */
  reviewCount: number;
  /** Pre-configured policy template for quick provisioning */
  policyTemplate?: Record<string, unknown>;
  /** Submission timestamp */
  submittedAt: Date;
  /** Approval timestamp */
  approvedAt?: Date;
  /** Last updated timestamp */
  updatedAt: Date;
}

// ─── Approval Workflow (Task 23.3) ────────────────────────────────────────────

/** A single step in the approval workflow */
export interface ApprovalWorkflowStep {
  id: string;
  marketplaceAgentId: string;
  step: 'SUBMISSION_REVIEW' | 'SECURITY_ASSESSMENT' | 'SANDBOX_TESTING' | 'FINAL_APPROVAL' | 'REJECTION';
  status: 'PENDING' | 'IN_PROGRESS' | 'COMPLETED' | 'FAILED' | 'SKIPPED';
  assigneeId?: string;
  assigneeName?: string;
  notes?: string;
  completedAt?: Date;
  createdAt: Date;
}

/** Full approval workflow for a marketplace agent */
export interface ApprovalWorkflow {
  marketplaceAgentId: string;
  currentStep: ApprovalWorkflowStep['step'];
  overallStatus: MarketplaceAgentStatus;
  steps: ApprovalWorkflowStep[];
  estimatedCompletionDate?: Date;
  startedAt: Date;
  completedAt?: Date;
}

/** Enterprise installation record */
export interface MarketplaceInstallation {
  id: string;
  marketplaceAgentId: string;
  /** Tenant ID for the enterprise that installed the agent */
  tenantId: string;
  /** Deployed agent's SPIFFE ID in the tenant's trust domain */
  deployedSpiffeId: string;
  /** Policies applied at installation */
  appliedPolicies: Record<string, unknown>;
  /** Scopes granted at installation (must be subset of approvedPermissions) */
  grantedScopes: string[];
  /** Ongoing monitoring enabled */
  monitoringEnabled: boolean;
  installedAt: Date;
  lastActiveAt?: Date;
  status: 'ACTIVE' | 'SUSPENDED' | 'UNINSTALLED';
}

// ─── Catalog Request/Response DTOs ────────────────────────────────────────────

/** Request to submit a new agent to the marketplace */
export interface SubmitMarketplaceAgentDto {
  name: string;
  description: string;
  longDescription?: string;
  version: string;
  semver: string;
  category: MarketplaceCategory;
  publisherName: string;
  publisherEmail: string;
  organizationUrl?: string;
  requiredScopes: string[];
  optionalScopes?: string[];
  tags?: string[];
  documentationUrl?: string;
  containerImage?: string;
  imageDigest?: string;
}

/** Filters for browsing the marketplace catalog */
export interface MarketplaceCatalogFilter {
  category?: MarketplaceCategory;
  securityRating?: SecurityRating[];
  attestationLevel?: MarketplaceAttestationLevel[];
  searchQuery?: string;
  tags?: string[];
  status?: MarketplaceAgentStatus[];
  sortBy?: 'SECURITY_SCORE' | 'INSTALLATION_COUNT' | 'RATING' | 'NAME' | 'UPDATED_AT';
  sortOrder?: 'ASC' | 'DESC';
  page?: number;
  limit?: number;
}

/** Marketplace catalog response */
export interface MarketplaceCatalogResponse {
  agents: MarketplaceAgent[];
  meta: {
    total: number;
    page: number;
    limit: number;
    totalPages: number;
  };
  facets: {
    categories: Array<{ category: MarketplaceCategory; count: number }>;
    ratings: Array<{ rating: SecurityRating; count: number }>;
    attestationLevels: Array<{ level: MarketplaceAttestationLevel; count: number }>;
  };
}

/** Request to install a marketplace agent in a tenant */
export interface InstallMarketplaceAgentDto {
  marketplaceAgentId: string;
  tenantId: string;
  /** Override default scopes (must be subset of approved scopes) */
  grantedScopes?: string[];
  /** Override default policy template */
  policyOverrides?: Record<string, unknown>;
  enableMonitoring?: boolean;
}

/** Result of a marketplace agent installation */
export interface MarketplaceInstallationResult {
  installationId: string;
  deployedSpiffeId: string;
  grantedScopes: string[];
  appliedPolicies: Record<string, unknown>;
  monitoringEnabled: boolean;
  provisioningStatus: 'SUCCESS' | 'PARTIAL' | 'FAILED';
  errors?: string[];
}

/** Request to update the approval status of a marketplace agent */
export interface UpdateApprovalStatusDto {
  marketplaceAgentId: string;
  newStatus: MarketplaceAgentStatus;
  notes?: string;
  reviewerId: string;
}

/** Marketplace agent monitoring summary */
export interface MarketplaceAgentMonitoring {
  marketplaceAgentId: string;
  agentName: string;
  totalInstallations: number;
  activeInstallations: number;
  anomalyEventsLast24h: number;
  anomalyEventsLast7d: number;
  suspendedInstallations: number;
  lastAnomalyAt?: Date;
  overallHealthStatus: 'HEALTHY' | 'WARNING' | 'CRITICAL';
  recentIncidents: Array<{
    tenantId: string;
    description: string;
    severity: string;
    detectedAt: Date;
  }>;
}
