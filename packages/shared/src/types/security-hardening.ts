/**
 * Security Hardening Types — Sprint 22
 *
 * Types for AIMS Layer 9 security hardening and certification preparation:
 * - Task 22.1: SOC 2 Type II evidence automation
 * - Task 22.2: ISO 27001 Annex A control mapping
 * - Task 22.3: Penetration testing scope & findings tracker
 * - Task 22.4: Vulnerability management (Snyk/Trivy, SAST/DAST)
 * - Task 22.5: Encryption audit
 * - Task 22.6: Chaos engineering resilience testing
 * - Task 22.7: Post-quantum cryptography assessment
 */

// ─── SOC 2 Type II Evidence Automation (Task 22.1) ────────────────────────────

/** SOC 2 Trust Service Criteria */
export type Soc2TrustCriteria =
  | 'SECURITY'
  | 'AVAILABILITY'
  | 'CONFIDENTIALITY'
  | 'PROCESSING_INTEGRITY'
  | 'PRIVACY';

/** SOC 2 control effectiveness status */
export type Soc2ControlStatus = 'EFFECTIVE' | 'PARTIALLY_EFFECTIVE' | 'INEFFECTIVE' | 'NOT_TESTED';

/** A SOC 2 control with evidence */
export interface Soc2Control {
  /** Control identifier (e.g. "CC6.1") */
  controlId: string;
  /** Trust service criteria */
  criteria: Soc2TrustCriteria;
  /** Control name */
  controlName: string;
  /** Control description */
  description: string;
  /** Platform components that implement this control */
  implementedBy: string[];
  /** Current effectiveness status */
  status: Soc2ControlStatus;
  /** Evidence items supporting this control */
  evidence: Soc2EvidenceItem[];
  /** Last tested date */
  lastTestedAt?: Date;
  /** Testing frequency */
  testingFrequency: 'CONTINUOUS' | 'MONTHLY' | 'QUARTERLY' | 'ANNUALLY';
}

/** Evidence item for a SOC 2 control */
export interface Soc2EvidenceItem {
  id: string;
  controlId: string;
  evidenceType: 'LOG' | 'SCREENSHOT' | 'CONFIG' | 'REPORT' | 'ATTESTATION' | 'METRIC';
  title: string;
  description: string;
  collectedAt: Date;
  /** Hash of the evidence content for tamper-evidence */
  contentHash: string;
  /** URL or path to evidence artifact */
  artifactRef?: string;
  metadata?: Record<string, unknown>;
}

/** SOC 2 evidence package for a period */
export interface Soc2EvidencePackage {
  id: string;
  /** ISO 8601 period (e.g. "2026-Q1" or "2025-2026") */
  period: string;
  generatedAt: Date;
  /** Trust criteria included */
  criteriaIncluded: Soc2TrustCriteria[];
  controls: Soc2Control[];
  /** Summary metrics */
  summary: {
    totalControls: number;
    effectiveControls: number;
    partialControls: number;
    ineffectiveControls: number;
    untestedControls: number;
    overallEffectivenessRate: number;
    evidenceItemCount: number;
  };
  auditorReadyFormat: boolean;
  packageHash: string;
}

/** Request to generate SOC 2 evidence package */
export interface GenerateSoc2EvidenceDto {
  period: string;
  criteria?: Soc2TrustCriteria[];
  includeEvidenceArtifacts?: boolean;
}

/** Continuous control monitor result */
export interface Soc2ControlMonitorResult {
  controlId: string;
  criteria: Soc2TrustCriteria;
  status: Soc2ControlStatus;
  monitoredAt: Date;
  metrics: Record<string, number | string | boolean>;
  anomalies: string[];
}

// ─── ISO 27001 Control Mapping (Task 22.2) ────────────────────────────────────

/** ISO 27001:2022 Annex A control domain */
export type Iso27001Domain =
  | 'ORGANIZATIONAL_CONTROLS'      // A.5
  | 'PEOPLE_CONTROLS'              // A.6
  | 'PHYSICAL_CONTROLS'            // A.7
  | 'TECHNOLOGICAL_CONTROLS';      // A.8

/** ISO 27001 control implementation status */
export type Iso27001ImplementationStatus =
  | 'IMPLEMENTED'
  | 'PARTIALLY_IMPLEMENTED'
  | 'NOT_IMPLEMENTED'
  | 'NOT_APPLICABLE';

/** ISO 27001:2022 Annex A control mapping */
export interface Iso27001ControlMapping {
  /** Control identifier (e.g. "A.5.1") */
  controlId: string;
  /** Control title */
  controlTitle: string;
  /** Control domain */
  domain: Iso27001Domain;
  /** Implementation status */
  status: Iso27001ImplementationStatus;
  /** Platform components implementing this control */
  implementedBy: string[];
  /** Gap description if not fully implemented */
  gapDescription?: string;
  /** Remediation action if gap exists */
  remediationAction?: string;
  /** Target remediation date */
  remediationTargetDate?: Date;
  /** Whether included in Statement of Applicability */
  includedInSoa: boolean;
  /** Justification for exclusion if not applicable */
  exclusionJustification?: string;
  /** AIMS layer(s) this control maps to */
  aimsLayers: number[];
}

/** ISO 27001 gap analysis result */
export interface Iso27001GapAnalysis {
  totalControls: number;
  implemented: number;
  partiallyImplemented: number;
  notImplemented: number;
  notApplicable: number;
  implementationRate: number;
  gaps: Array<{
    controlId: string;
    controlTitle: string;
    domain: Iso27001Domain;
    status: Iso27001ImplementationStatus;
    gapDescription: string;
    remediationAction: string;
    remediationTargetDate?: Date;
  }>;
  generatedAt: Date;
}

/** Statement of Applicability (SoA) */
export interface StatementOfApplicability {
  id: string;
  version: string;
  generatedAt: Date;
  organization: string;
  scope: string;
  controls: Array<{
    controlId: string;
    controlTitle: string;
    included: boolean;
    implementationStatus: Iso27001ImplementationStatus;
    justification: string;
  }>;
  totalApplicable: number;
  totalExcluded: number;
  implementationCompleteness: number;
}

// ─── Penetration Testing (Task 22.3) ─────────────────────────────────────────

/** Penetration test scope */
export type PenTestScope =
  | 'AGENT_GATEWAY'
  | 'AUTH_FLOWS'
  | 'MULTI_TENANT_ISOLATION'
  | 'AIMS_LAYERS'
  | 'API_ENDPOINTS'
  | 'CREDENTIAL_MANAGEMENT'
  | 'SPIRE_INTEGRATION'
  | 'SSF_SIGNALS';

/** Penetration test finding severity */
export type PenTestSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';

/** Penetration test finding status */
export type PenTestFindingStatus =
  | 'OPEN'
  | 'IN_REMEDIATION'
  | 'REMEDIATED'
  | 'ACCEPTED_RISK'
  | 'FALSE_POSITIVE';

/** A penetration test finding */
export interface PenTestFinding {
  id: string;
  engagementId: string;
  title: string;
  description: string;
  severity: PenTestSeverity;
  status: PenTestFindingStatus;
  scope: PenTestScope;
  affectedComponent: string;
  cvssScore?: number;
  cweId?: string;
  /** Steps to reproduce */
  reproductionSteps: string[];
  /** Evidence description */
  evidence: string;
  /** Recommended remediation */
  remediation: string;
  discoveredAt: Date;
  remediatedAt?: Date;
  remediationNotes?: string;
  retestRequired: boolean;
  retestCompletedAt?: Date;
}

/** Penetration test engagement */
export interface PenTestEngagement {
  id: string;
  engagementName: string;
  vendor: string;
  scope: PenTestScope[];
  status: 'PLANNED' | 'IN_PROGRESS' | 'COMPLETED' | 'ARCHIVED';
  startDate: Date;
  endDate?: Date;
  findings: PenTestFinding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    informational: number;
    total: number;
    remediatedCount: number;
    openCount: number;
  };
  reportArchivedAt?: Date;
  /** Hash of archived report for tamper-evidence */
  reportHash?: string;
}

/** Request to create a pen test finding */
export interface CreatePenTestFindingDto {
  engagementId: string;
  title: string;
  description: string;
  severity: PenTestSeverity;
  scope: PenTestScope;
  affectedComponent: string;
  cvssScore?: number;
  cweId?: string;
  reproductionSteps: string[];
  evidence: string;
  remediation: string;
}

/** Request to update a finding status */
export interface UpdatePenTestFindingDto {
  status: PenTestFindingStatus;
  remediationNotes?: string;
  retestRequired?: boolean;
}

// ─── Vulnerability Management (Task 22.4) ────────────────────────────────────

/** Vulnerability scan tool */
export type VulnScanTool = 'SNYK' | 'TRIVY' | 'SAST' | 'DAST' | 'CONTAINER_SCAN';

/** Vulnerability severity */
export type VulnSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'NEGLIGIBLE';

/** Vulnerability status */
export type VulnStatus = 'OPEN' | 'IN_REMEDIATION' | 'FIXED' | 'ACCEPTED' | 'FALSE_POSITIVE';

/** A vulnerability finding from a scan */
export interface VulnerabilityFinding {
  id: string;
  scanId: string;
  tool: VulnScanTool;
  severity: VulnSeverity;
  status: VulnStatus;
  /** CVE identifier if applicable */
  cveId?: string;
  /** Package or component affected */
  affectedPackage: string;
  affectedVersion?: string;
  fixedVersion?: string;
  title: string;
  description: string;
  /** SLA deadline based on severity */
  slaDeadline: Date;
  discoveredAt: Date;
  fixedAt?: Date;
  /** Pull request or commit that fixed this */
  fixRef?: string;
}

/** Vulnerability scan result */
export interface VulnerabilityScan {
  id: string;
  tool: VulnScanTool;
  target: string;
  triggeredBy: 'PR' | 'SCHEDULED' | 'MANUAL';
  status: 'RUNNING' | 'COMPLETED' | 'FAILED';
  startedAt: Date;
  completedAt?: Date;
  findings: VulnerabilityFinding[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    negligible: number;
    total: number;
  };
  /** Whether gate criteria passed (zero critical in production) */
  gatePassed: boolean;
}

/** Vulnerability SLA policy */
export interface VulnSlaPolicies {
  critical: number; // hours
  high: number;     // hours
  medium: number;   // hours
  low: number;      // hours
}

/** Request to trigger a vulnerability scan */
export interface TriggerVulnScanDto {
  tool: VulnScanTool;
  target: string;
  triggeredBy?: 'PR' | 'SCHEDULED' | 'MANUAL';
}

// ─── Encryption Audit (Task 22.5) ─────────────────────────────────────────────

/** Encryption protocol version */
export type TlsVersion = 'TLS_1_0' | 'TLS_1_1' | 'TLS_1_2' | 'TLS_1_3';

/** Encryption at-rest algorithm */
export type EncryptionAlgorithm = 'AES_256_GCM' | 'AES_256_CBC' | 'AES_128' | 'PLAINTEXT' | 'UNKNOWN';

/** Encryption audit finding severity */
export type EncryptionFindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

/** A data path or component in the encryption audit */
export interface EncryptionAuditEntry {
  id: string;
  component: string;
  dataPath: string;
  /** In-transit: TLS version in use */
  tlsVersion?: TlsVersion;
  /** At-rest: encryption algorithm */
  atRestAlgorithm?: EncryptionAlgorithm;
  /** Key management method */
  keyManagement: 'KMS' | 'VAULT' | 'LOCAL' | 'NONE' | 'UNKNOWN';
  /** Key rotation schedule in days */
  keyRotationDays?: number;
  /** Whether this path is compliant */
  compliant: boolean;
  /** Findings for this path */
  findings: string[];
  auditedAt: Date;
}

/** Full encryption audit report */
export interface EncryptionAuditReport {
  id: string;
  generatedAt: Date;
  entries: EncryptionAuditEntry[];
  summary: {
    totalComponents: number;
    compliantComponents: number;
    nonCompliantComponents: number;
    complianceRate: number;
    tls13Coverage: number;
    aes256Coverage: number;
    kmsManagedKeys: number;
    unencryptedDataPaths: number;
  };
  keyRotationSchedule: Array<{
    component: string;
    keyType: string;
    rotationIntervalDays: number;
    lastRotatedAt: Date;
    nextRotationAt: Date;
  }>;
  /** Whether report is clean (no violations) */
  clean: boolean;
  criticalFindings: string[];
}

// ─── Chaos Engineering (Task 22.6) ────────────────────────────────────────────

/** Chaos scenario type */
export type ChaosScenario =
  | 'CREDENTIAL_ROTATION_FAILURE'
  | 'SPIRE_SERVER_FAILOVER'
  | 'SSF_SIGNAL_LOSS'
  | 'GATEWAY_OVERLOAD'
  | 'DATABASE_PARTITION'
  | 'REDIS_FAILURE'
  | 'NETWORK_PARTITION'
  | 'TENANT_ISOLATION_BREACH';

/** Chaos test execution result */
export type ChaosTestResult = 'PASS' | 'FAIL' | 'DEGRADED';

/** A chaos engineering scenario run */
export interface ChaosTestRun {
  id: string;
  scenario: ChaosScenario;
  description: string;
  status: 'SCHEDULED' | 'RUNNING' | 'COMPLETED' | 'ABORTED';
  result?: ChaosTestResult;
  startedAt: Date;
  completedAt?: Date;
  /** Time to recover in seconds */
  recoveryTimeSeconds?: number;
  /** Steady-state hypothesis verification */
  steadyStateVerified: boolean;
  observations: string[];
  failovers: Array<{
    component: string;
    failoverTimeSeconds: number;
    successful: boolean;
  }>;
  runbookCreated: boolean;
  runbookRef?: string;
}

/** Chaos engineering test suite summary */
export interface ChaosSuiteSummary {
  totalScenarios: number;
  passed: number;
  failed: number;
  degraded: number;
  averageRecoverySeconds: number;
  maxRecoverySeconds: number;
  scenariosWithRunbooks: number;
  lastRunAt?: Date;
  suitePassed: boolean;
}

/** Request to run a chaos scenario */
export interface RunChaosScenarioDto {
  scenario: ChaosScenario;
  dryRun?: boolean;
}

// ─── Post-Quantum Cryptography Assessment (Task 22.7) ─────────────────────────

/** PQC readiness level */
export type PqcReadinessLevel = 'READY' | 'PARTIALLY_READY' | 'NOT_READY' | 'ASSESSED';

/** NIST PQC algorithm */
export type PqcAlgorithm =
  | 'ML_KEM_768'      // CRYSTALS-Kyber (Key Encapsulation)
  | 'ML_DSA_65'       // CRYSTALS-Dilithium (Digital Signature)
  | 'SLH_DSA_128S'    // SPHINCS+ (Signature)
  | 'FALCON_512'      // Falcon (Signature)
  | 'HYBRID_X25519_ML_KEM'; // Hybrid classical + PQC

/** A cryptographic operation in the platform */
export interface CryptoOperation {
  component: string;
  operationType: 'KEY_EXCHANGE' | 'DIGITAL_SIGNATURE' | 'ENCRYPTION' | 'MAC';
  currentAlgorithm: string;
  /** Whether current algorithm is quantum-vulnerable */
  quantumVulnerable: boolean;
  /** Recommended PQC replacement */
  pqcReplacement?: PqcAlgorithm;
  /** Hybrid transition candidate (classical + PQC) */
  hybridCandidate?: PqcAlgorithm;
  /** Migration complexity */
  migrationComplexity: 'LOW' | 'MEDIUM' | 'HIGH';
  migrationNotes: string;
}

/** PQC readiness assessment */
export interface PqcAssessment {
  id: string;
  generatedAt: Date;
  overallReadiness: PqcReadinessLevel;
  operations: CryptoOperation[];
  summary: {
    totalOperations: number;
    quantumVulnerable: number;
    quantumResistant: number;
    hybridReady: number;
    vulnerabilityRate: number;
  };
  migrationRoadmap: Array<{
    phase: string;
    targetYear: number;
    algorithm: PqcAlgorithm;
    affectedComponents: string[];
    estimatedEffortWeeks: number;
    priority: 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
  /** NIST FIPS 203/204/205 alignment notes */
  nistAlignment: string;
  hybridKeyCandidates: PqcAlgorithm[];
  assessmentNotes: string;
}
