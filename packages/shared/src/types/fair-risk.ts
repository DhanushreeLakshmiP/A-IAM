/**
 * FAIR Risk Quantification Types — Sprint 23
 *
 * FAIR (Factor Analysis of Information Risk) model for per-agent risk quantification.
 * Tasks 23.1 & 23.2: Compute Loss Event Frequency (LEF) and Loss Magnitude (LM)
 * using agent behavioral data, attestation level, delegation depth, and access scope.
 *
 * Per AIMS Layer 9 (Compliance): risk-based agent prioritization with dollar-value
 * risk estimates and Monte Carlo confidence intervals.
 */

// ─── FAIR Model Components ────────────────────────────────────────────────────

/** Threat Event Frequency input factors */
export interface ThreatEventFrequencyFactors {
  /** Contact frequency — how often threat agents interact with the asset (per year) */
  contactFrequency: number;
  /** Probability of action given contact (0.0–1.0) */
  probabilityOfAction: number;
}

/** Vulnerability factors — probability threat succeeds given action */
export interface VulnerabilityFactors {
  /** Control strength (0.0–1.0; higher = stronger controls) */
  controlStrength: number;
  /** Threat capability (0.0–1.0; higher = more capable threat) */
  threatCapability: number;
}

/** Loss Event Frequency (LEF) — expected number of loss events per year */
export interface LossEventFrequency {
  /** Minimum expected LEF */
  min: number;
  /** Most likely LEF */
  mostLikely: number;
  /** Maximum expected LEF */
  max: number;
  /** Mean LEF across simulations */
  mean: number;
  /** Threat Event Frequency (TEF = contact × probability of action) */
  tef: number;
  /** Vulnerability (probability of successful threat event) */
  vulnerability: number;
}

/** Primary Loss factors (direct financial impact) */
export interface PrimaryLossMagnitudeFactors {
  /** Productivity loss (USD) — agent downtime or unavailability */
  productivityLoss: number;
  /** Response cost (USD) — incident investigation and remediation */
  responseCost: number;
  /** Replacement cost (USD) — re-deploying or rebuilding the agent */
  replacementCost: number;
}

/** Secondary Loss factors (regulatory, reputational, competitive) */
export interface SecondaryLossMagnitudeFactors {
  /** Regulatory fines (USD) */
  regulatoryFines: number;
  /** Reputational damage — estimated revenue impact (USD) */
  reputationalDamage: number;
  /** Competitive advantage loss (USD) */
  competitiveLoss: number;
}

/** Loss Magnitude (LM) — estimated financial impact per loss event */
export interface LossMagnitude {
  /** Minimum loss magnitude (USD) */
  min: number;
  /** Most likely loss magnitude (USD) */
  mostLikely: number;
  /** Maximum loss magnitude (USD) */
  max: number;
  /** Mean loss magnitude across simulations (USD) */
  mean: number;
  /** Primary loss component (USD) */
  primaryLoss: number;
  /** Secondary loss component (USD) */
  secondaryLoss: number;
}

/** Monte Carlo simulation configuration */
export interface MonteCarloConfig {
  /** Number of simulation iterations (default: 10,000) */
  iterations: number;
  /** Confidence interval level (e.g., 0.90 = 90%) */
  confidenceLevel: number;
}

/** Monte Carlo simulation results */
export interface MonteCarloResult {
  /** Number of iterations run */
  iterations: number;
  /** Confidence level */
  confidenceLevel: number;
  /** Annual Loss Expectancy (ALE) — mean(LEF) × mean(LM) */
  annualLossExpectancy: number;
  /** Value at Risk at specified confidence level (USD) */
  valueAtRisk: number;
  /** 10th percentile ALE (USD) */
  percentile10: number;
  /** 50th percentile ALE / median (USD) */
  percentile50: number;
  /** 90th percentile ALE (USD) */
  percentile90: number;
  /** 95th percentile ALE (USD) */
  percentile95: number;
  /** 99th percentile ALE (USD) */
  percentile99: number;
  /** Standard deviation of simulated ALE values */
  standardDeviation: number;
}

// ─── Agent Risk Profile ───────────────────────────────────────────────────────

/** Attestation level contribution to risk */
export type AttestationRiskLevel = 'NONE' | 'BASIC' | 'STANDARD' | 'HIGH' | 'HARDWARE';

/** Factors derived from agent metadata for FAIR computation */
export interface AgentRiskFactors {
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent display name */
  agentName: string;
  /** Attestation level — stronger attestation reduces vulnerability */
  attestationLevel: AttestationRiskLevel;
  /** Current delegation chain depth (deeper = higher risk) */
  delegationDepth: number;
  /** Maximum allowed delegation depth */
  maxDelegationDepth: number;
  /** Number of distinct access scopes granted */
  scopeCount: number;
  /** Number of high-privilege scopes (admin, write, delete, etc.) */
  highPrivilegeScopeCount: number;
  /** Anomaly events in the last 30 days */
  recentAnomalyCount: number;
  /** Days since last credential rotation */
  credentialAgeDays: number;
  /** Number of compliance findings (open) */
  openComplianceFindings: number;
  /** Whether agent has active CIBA escalations */
  hasCibaEscalations: boolean;
  /** Deployment environment risk multiplier */
  deploymentEnvironment: 'DEVELOPMENT' | 'STAGING' | 'PRODUCTION';
  /** Agent autonomy level */
  autonomyLevel: 'HUMAN_APPROVED' | 'SEMI_AUTONOMOUS' | 'FULLY_AUTONOMOUS';
}

/** Full FAIR risk quantification result for a single agent */
export interface AgentFairRisk {
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent display name */
  agentName: string;
  /** Agent database ID */
  agentId: string;
  /** Risk factors used for computation */
  riskFactors: AgentRiskFactors;
  /** Loss Event Frequency */
  lef: LossEventFrequency;
  /** Loss Magnitude */
  lm: LossMagnitude;
  /** Monte Carlo simulation results */
  monteCarlo: MonteCarloResult;
  /** Composite risk score (0–100, higher = riskier) */
  riskScore: number;
  /** Risk tier based on ALE */
  riskTier: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL';
  /** Annual Loss Expectancy (USD) */
  annualLossExpectancy: number;
  /** Top contributing risk factors (for UI display) */
  topRiskDrivers: Array<{
    factor: string;
    description: string;
    contribution: number; // percentage contribution to risk score
  }>;
  /** Recommended remediation actions (ordered by impact) */
  remediationRecommendations: Array<{
    action: string;
    description: string;
    estimatedRiskReduction: number; // percentage
    priority: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  }>;
  /** Timestamp of computation */
  computedAt: Date;
}

// ─── Dashboard Types (Task 23.2) ──────────────────────────────────────────────

/** Single agent entry in the risk ranking */
export interface RankedAgentRisk {
  /** Rank position (1 = highest risk) */
  rank: number;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent display name */
  agentName: string;
  /** Agent database ID */
  agentId: string;
  /** Composite risk score (0–100) */
  riskScore: number;
  /** Risk tier */
  riskTier: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL';
  /** Annual Loss Expectancy (USD) */
  annualLossExpectancy: number;
  /** Top 3 risk drivers */
  topRiskDrivers: Array<{ factor: string; contribution: number }>;
  /** Highest-priority remediation action */
  primaryRemediation: string;
  /** Last computed timestamp */
  computedAt: Date;
}

/** Platform-wide risk summary for the dashboard */
export interface RiskDashboard {
  /** Top-10 riskiest agents */
  topRiskyAgents: RankedAgentRisk[];
  /** All ranked agents (full list) */
  allRankedAgents: RankedAgentRisk[];
  /** Platform-wide statistics */
  platformStats: {
    totalAgents: number;
    criticalRiskAgents: number;
    highRiskAgents: number;
    mediumRiskAgents: number;
    lowRiskAgents: number;
    minimalRiskAgents: number;
    totalAnnualLossExpectancy: number;
    averageRiskScore: number;
    topThreat: string;
  };
  /** Dashboard generation timestamp */
  generatedAt: Date;
}

// ─── Request/Response DTOs ────────────────────────────────────────────────────

/** Request to compute FAIR risk for a specific agent */
export interface ComputeAgentRiskDto {
  agentSpiffeId: string;
  /** Override Monte Carlo iterations (default: 10,000) */
  monteCarloIterations?: number;
  /** Override confidence level (default: 0.90) */
  confidenceLevel?: number;
}

/** Request to refresh risk scores for all agents */
export interface RefreshAllRisksDto {
  /** If true, only recompute agents with stale scores (> refreshThresholdHours old) */
  incrementalOnly?: boolean;
  /** Hours before a risk score is considered stale (default: 24) */
  refreshThresholdHours?: number;
}

/** Risk refresh result */
export interface RiskRefreshResult {
  totalAgents: number;
  refreshed: number;
  skipped: number;
  failed: number;
  durationMs: number;
  errors: Array<{ agentSpiffeId: string; error: string }>;
}
