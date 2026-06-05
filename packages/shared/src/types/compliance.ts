/**
 * Compliance Automation & Privacy Controls Types — Sprint 17
 *
 * Types for AIMS Layer 8–9 compliance automation:
 * - Task 17.1: SOX — Segregation of Duties enforcement and evidence packages
 * - Task 17.2: HIPAA — PHI disclosure tracking; minimum necessary enforcement
 * - Task 17.3: GDPR/DPDPA — Consent management; data residency; DSAR support
 * - Task 17.4: EU AI Act — High-risk AI classification and documentation
 * - Task 17.5: Privacy controls — Claim minimization; opaque token preference
 * - Task 17.6: Compliance dashboard — Real-time posture across all regulations
 *
 * Per FR-16 (AIMS Layer 9): "Pre-built compliance mapping for SOX, HIPAA,
 * GDPR/DPDPA, EU AI Act, and NIST AI RMF alignment."
 * Per FR-17 (AIMS Layer 8): "Privacy controls: claim minimization, opaque
 * token preference, PII disclosure limits per IETF draft Section 10.8."
 */

// ─── Shared Compliance Types ──────────────────────────────────────────────────

/** Supported regulatory frameworks */
export type ComplianceFramework = 'SOX' | 'HIPAA' | 'GDPR' | 'DPDPA' | 'EU_AI_ACT' | 'NIST_AI_RMF';

/** Overall compliance status for a framework or agent */
export type ComplianceStatus = 'COMPLIANT' | 'NON_COMPLIANT' | 'PARTIAL' | 'PENDING_REVIEW' | 'NOT_APPLICABLE';

/** Severity of a compliance finding */
export type ComplianceSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';

/** Evidence package status */
export type ComplianceEvidenceStatus = 'GENERATING' | 'READY' | 'EXPIRED' | 'ERROR';

/** A single compliance finding for an agent */
export interface ComplianceFinding {
  /** Finding ID */
  id: string;
  /** Framework this finding belongs to */
  framework: ComplianceFramework;
  /** Control or rule identifier */
  controlId: string;
  /** Human-readable control name */
  controlName: string;
  /** Finding severity */
  severity: ComplianceSeverity;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent display name */
  agentName: string;
  /** Description of the finding */
  description: string;
  /** Remediation guidance */
  remediation: string;
  /** Status of this finding */
  status: ComplianceStatus;
  /** When finding was detected */
  detectedAt: Date;
  /** Correlation ID for linking to audit events */
  correlationId?: string;
}

// ─── SOX Compliance Types (Task 17.1) ────────────────────────────────────────

/** Segregation of Duties rule definition */
export interface SodRule {
  /** Rule ID */
  ruleId: string;
  /** Rule name */
  ruleName: string;
  /** Resources this rule applies to */
  resources: string[];
  /** Actions that are conflicting (if agent has any two, it's a violation) */
  conflictingActions: string[];
  /** Description */
  description: string;
  /** Whether violations are blocked (enforcement) or only logged (audit) */
  enforcement: 'BLOCK' | 'AUDIT';
}

/** A detected SoD violation */
export interface SodViolation {
  id: string;
  agentSpiffeId: string;
  agentId: string;
  resource: string;
  action: string;
  ruleId: string;
  ruleName: string;
  blocked: boolean;
  correlationId: string;
  quarter: string;
  detectedAt: Date;
  metadata?: Record<string, unknown>;
}

/** Request to check SoD for a proposed agent action */
export interface SodCheckRequest {
  agentSpiffeId: string;
  resource: string;
  action: string;
  correlationId?: string;
}

/** Result of an SoD check */
export interface SodCheckResult {
  allowed: boolean;
  violation?: {
    ruleId: string;
    ruleName: string;
    description: string;
  };
  correlationId: string;
}

/** SOX quarterly evidence package */
export interface SoxEvidencePackage {
  id: string;
  quarter: string;
  violationCount: number;
  transactionCount: number;
  status: ComplianceEvidenceStatus;
  packageUrl?: string;
  evidenceSummary?: {
    topViolatedRules: Array<{ ruleId: string; ruleName: string; count: number }>;
    agentsWithViolations: Array<{ agentSpiffeId: string; agentName: string; count: number }>;
    delegationChainSummary: string;
  };
  generatedAt: Date;
  expiresAt?: Date;
}

/** Request to generate an SOX evidence package */
export interface GenerateSoxEvidenceDto {
  /** Quarter to generate for (e.g. "2026-Q1") */
  quarter: string;
  /** Whether to include full delegation chains in the package */
  includeDelegationChains?: boolean;
}

// ─── HIPAA Compliance Types (Task 17.2) ──────────────────────────────────────

/** PHI categories per HIPAA Safe Harbor method */
export type PhiCategory =
  | 'PATIENT_RECORD'
  | 'PRESCRIPTION'
  | 'LAB_RESULT'
  | 'DIAGNOSIS'
  | 'TREATMENT_PLAN'
  | 'INSURANCE_CLAIM'
  | 'BILLING_RECORD'
  | 'DEMOGRAPHIC';

/** A PHI access record */
export interface PhiAccessRecord {
  id: string;
  agentSpiffeId: string;
  agentId: string;
  humanSponsor?: string;
  phiCategory: string;
  resourceId: string;
  requestedScopes: string[];
  grantedScopes: string[];
  minimumNecessaryApplied: boolean;
  delegationChain?: Record<string, unknown>;
  correlationId: string;
  accessedAt: Date;
}

/** Request to log a PHI access event */
export interface LogPhiAccessDto {
  agentSpiffeId: string;
  phiCategory: PhiCategory;
  /** Hashed or pseudonymized resource identifier */
  resourceId: string;
  requestedScopes: string[];
  correlationId: string;
}

/** Result of minimum-necessary scope enforcement */
export interface MinimumNecessaryResult {
  grantedScopes: string[];
  minimumNecessaryApplied: boolean;
  /** Alias for minimumNecessaryApplied */
  minimizationApplied: boolean;
  removedScopes: string[];
  /** Whether PII fields were stripped */
  piiStripped: boolean;
  /** List of stripped claim names */
  strippedClaims: string[];
  /** Whether an opaque token is recommended */
  opaqueTokenRecommended: boolean;
  reason: string;
}

/** HIPAA breach status */
export type HipaaBreachStatus =
  | 'PENDING_REVIEW'
  | 'UNDER_INVESTIGATION'
  | 'CONFIRMED_BREACH'
  | 'NOT_A_BREACH'
  | 'NOTIFIED'
  | 'CLOSED';

/** HIPAA breach notification package */
export interface HipaaBreachNotification {
  id: string;
  agentSpiffeId: string;
  agentId: string;
  trigger: string;
  phiAccessIds: string[];
  severity: string;
  status: HipaaBreachStatus;
  notificationPackage?: {
    affectedRecordCount: number;
    phiCategories: string[];
    timeRange: { start: Date; end: Date };
    humanSponsor: string;
    delegationChain: unknown[];
    recommendedActions: string[];
  };
  detectedAt: Date;
  resolvedAt?: Date;
  notes?: string;
}

// ─── GDPR/DPDPA Compliance Types (Task 17.3) ─────────────────────────────────

/** Legal bases for processing personal data (GDPR Article 6) */
export type GdprLegalBasis =
  | 'CONSENT'
  | 'CONTRACT'
  | 'LEGAL_OBLIGATION'
  | 'VITAL_INTEREST'
  | 'PUBLIC_TASK'
  | 'LEGITIMATE_INTEREST';

/** Data categories under GDPR Article 9 (special categories) */
export type DataCategory =
  | 'CONTACT_DATA'
  | 'HEALTH_DATA'
  | 'FINANCIAL_DATA'
  | 'BIOMETRIC_DATA'
  | 'GENETIC_DATA'
  | 'POLITICAL_OPINION'
  | 'RELIGIOUS_BELIEF'
  | 'RACIAL_ETHNIC_ORIGIN'
  | 'BEHAVIORAL_DATA'
  | 'LOCATION_DATA';

/** Data residency regions */
export type DataResidencyRegion = 'EU' | 'US' | 'UK' | 'IN' | 'CA' | 'AU' | 'SG' | 'JP';

/** A data subject consent record */
export interface DataSubjectConsent {
  id: string;
  subjectId: string;
  agentSpiffeId: string;
  agentId: string;
  legalBasis: GdprLegalBasis;
  purposes: string[];
  dataCategories: string[];
  active: boolean;
  consentVersion: string;
  dataResidency?: DataResidencyRegion;
  expiresAt?: Date;
  grantedAt: Date;
  revokedAt?: Date;
  correlationId: string;
}

/** Request to record consent */
export interface RecordConsentDto {
  subjectId: string;
  agentSpiffeId: string;
  legalBasis: GdprLegalBasis;
  purposes: string[];
  dataCategories: string[];
  consentVersion: string;
  dataResidency?: DataResidencyRegion;
  expiresAt?: Date;
  correlationId?: string;
}

/** Request to revoke consent */
export interface RevokeConsentDto {
  consentId: string;
  subjectId: string;
  reason?: string;
  correlationId?: string;
}

/** Data residency enforcement result */
export interface DataResidencyCheckResult {
  allowed: boolean;
  requiredResidency: DataResidencyRegion;
  currentResidency?: DataResidencyRegion;
  reason: string;
}

/** DSAR (Data Subject Access Request) status */
export type DsarStatus = 'RECEIVED' | 'IN_PROGRESS' | 'COMPLETED' | 'REJECTED' | 'OVERDUE';

/** DSAR request types */
export type DsarType = 'ACCESS' | 'ERASURE' | 'PORTABILITY' | 'RECTIFICATION' | 'OBJECTION';

/** Data Subject Access Request */
export interface DataSubjectAccessRequest {
  id: string;
  subjectId: string;
  requestType: DsarType;
  status: DsarStatus;
  agentAccessIds: string[];
  responsePackage?: {
    accessRecords: PhiAccessRecord[];
    consents: DataSubjectConsent[];
    processingActivities: Array<{ agentSpiffeId: string; purpose: string; timestamp: Date }>;
  };
  receivedAt: Date;
  dueAt: Date;
  completedAt?: Date;
  notes?: string;
}

/** Request to submit a DSAR */
export interface SubmitDsarDto {
  subjectId: string;
  requestType: DsarType;
  notes?: string;
}

// ─── EU AI Act Compliance Types (Task 17.4) ───────────────────────────────────

/** EU AI Act risk tiers */
export type EuAiActRiskTier = 'UNACCEPTABLE' | 'HIGH' | 'LIMITED' | 'MINIMAL';

/** EU AI Act Annex III use case categories for high-risk AI */
export type EuAiActUseCase =
  | 'BIOMETRIC_IDENTIFICATION'
  | 'CRITICAL_INFRASTRUCTURE'
  | 'EDUCATION'
  | 'EMPLOYMENT'
  | 'ESSENTIAL_SERVICES'
  | 'LAW_ENFORCEMENT'
  | 'MIGRATION_ASYLUM'
  | 'JUSTICE_DEMOCRATIC';

/** EU AI Act risk classification */
export interface EuAiActClassification {
  id: string;
  agentSpiffeId: string;
  agentId: string;
  riskTier: EuAiActRiskTier;
  rationale: string;
  useCaseCategory?: EuAiActUseCase;
  requiresCibaEscalation: boolean;
  documentationPackage?: {
    technicalDocumentation: string;
    riskAssessment: string;
    humanOversightDescription: string;
    testingResults: string;
    conformityDeclaration: string;
    generatedAt: Date;
  };
  humanOversightMechanisms: string[];
  conformityStatus?: string;
  classifiedAt: Date;
  lastReviewedAt?: Date;
  classifiedBy?: string;
  active: boolean;
}

/** Request to classify an agent under EU AI Act */
export interface ClassifyAgentDto {
  agentSpiffeId: string;
  riskTier: EuAiActRiskTier;
  rationale: string;
  useCaseCategory?: EuAiActUseCase;
  humanOversightMechanisms?: string[];
  classifiedBy?: string;
}

/** EU AI Act documentation package */
export interface EuAiActDocumentation {
  agentSpiffeId: string;
  agentName: string;
  riskTier: EuAiActRiskTier;
  technicalDocumentation: string;
  riskAssessment: string;
  humanOversightDescription: string;
  cibaEscalationVerified: boolean;
  conformityStatus: string;
  generatedAt: Date;
}

// ─── Privacy Controls Types (Task 17.5) ──────────────────────────────────────

/** Token claim minimization request */
export interface ClaimMinimizationRequest {
  agentSpiffeId: string;
  targetAudience: string;
  requestedClaims: Record<string, unknown>;
  isCrossDomain: boolean;
  correlationId?: string;
}

/** Token claim minimization result */
export interface ClaimMinimizationResult {
  minimizedClaims: Record<string, unknown>;
  removedClaims: string[];
  piiStripped: boolean;
  strippedClaims: string[];
  opaqueTokenRecommended: boolean;
  minimizationApplied: boolean;
  correlationId: string;
}

/** Opaque token issuance request */
export interface OpaqueTokenRequest {
  agentSpiffeId: string;
  scopes: string[];
  audience: string;
  ttlSeconds?: number;
  correlationId?: string;
}

/** Opaque token response — no intrinsic claims; use introspection */
export interface OpaqueTokenResponse {
  token: string;
  tokenId: string;
  expiresIn: number;
  tokenType: 'opaque';
  introspectionEndpoint: string;
  correlationId: string;
}

/** Privacy audit summary for an agent */
export interface PrivacyAuditSummary {
  agentSpiffeId: string;
  periodStart: Date;
  periodEnd: Date;
  totalTokensIssued: number;
  opaqueTokensIssued: number;
  jwtTokensIssued: number;
  opaqueTokenRate: number;
  totalClaimsBeforeMinimization: number;
  totalClaimsAfterMinimization: number;
  claimReductionRate: number;
  piiStrippingEvents: number;
  crossDomainExchanges: number;
  piiStrippedInCrossDomain: number;
  complianceScore: number;
}

// ─── Compliance Dashboard Types (Task 17.6) ───────────────────────────────────

/** Per-framework compliance summary */
export interface FrameworkComplianceSummary {
  framework: ComplianceFramework;
  status: ComplianceStatus;
  /** 0–100 compliance score */
  score: number;
  compliantAgents: number;
  nonCompliantAgents: number;
  totalAgents: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  lastAssessedAt: Date;
  trend: 'IMPROVING' | 'STABLE' | 'DEGRADING';
}

/** Non-compliant agent summary for drill-down */
export interface NonCompliantAgentSummary {
  agentSpiffeId: string;
  agentName: string;
  frameworks: ComplianceFramework[];
  findingCount: number;
  criticalFindings: number;
  riskScore: number;
  lastViolationAt: Date;
}

/** Overall compliance dashboard data */
export interface ComplianceDashboard {
  /** Overall platform compliance score (0–100) */
  overallScore: number;
  /** Overall status */
  overallStatus: ComplianceStatus;
  /** Per-framework summaries */
  frameworks: FrameworkComplianceSummary[];
  /** Top non-compliant agents */
  nonCompliantAgents: NonCompliantAgentSummary[];
  /** Recent compliance findings */
  recentFindings: ComplianceFinding[];
  /** Platform-wide stats */
  stats: {
    totalAgents: number;
    compliantAgents: number;
    agentsWithFindings: number;
    openFindings: number;
    resolvedFindingsLast30Days: number;
    sodViolationsThisQuarter: number;
    hipaaBreachesOpen: number;
    dsarsPending: number;
    highRiskAiAgents: number;
  };
  /** Dashboard generation timestamp */
  generatedAt: Date;
}

/** Compliance evidence export format */
export type ComplianceExportFormat = 'PDF' | 'CSV' | 'JSON';

/** Request to export compliance data */
export interface ExportComplianceDto {
  framework: ComplianceFramework;
  format: ComplianceExportFormat;
  startDate?: Date;
  endDate?: Date;
  agentSpiffeId?: string;
  includeEvidence?: boolean;
}

/** NIST AI RMF control mapping entry */
export interface NistAiRmfMapping {
  nistCategory: string;
  nistSubCategory: string;
  platformControl: string;
  coverageStatus: 'FULL' | 'PARTIAL' | 'GAP';
  implementedBy: string[];
  notes?: string;
}
