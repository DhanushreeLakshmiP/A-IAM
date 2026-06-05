import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  AgentFairRisk,
  AgentRiskFactors,
  AttestationRiskLevel,
  LossEventFrequency,
  LossMagnitude,
  MonteCarloResult,
  RankedAgentRisk,
  RiskDashboard,
  RiskRefreshResult,
} from '@agentiam/shared';

/**
 * FAIR Risk Quantification Service — Sprint 23
 *
 * Task 23.1: Compute Loss Event Frequency (LEF) and Loss Magnitude (LM)
 * using agent behavioral data, attestation level, delegation depth, and
 * access scope. Monte Carlo simulation for confidence intervals.
 *
 * Task 23.2: Risk-based agent prioritization dashboard with top-10 riskiest
 * agents and actionable remediation recommendations.
 *
 * Per AIMS Layer 9 (Compliance): risk quantification model produces dollar-value
 * risk estimates per agent with Monte Carlo confidence intervals.
 *
 * FAIR Model mapping:
 * - Threat Event Frequency (TEF) = contact × probability of action
 *   - contact derived from: delegation depth, scope count, anomaly events
 *   - probability of action from: autonomy level, deployment environment
 * - Vulnerability = 1 - control_strength; control_strength from attestation level
 * - Loss Event Frequency (LEF) = TEF × vulnerability
 * - Primary Loss = productivity + response + replacement costs
 * - Secondary Loss = regulatory fines + reputational damage + competitive loss
 * - Loss Magnitude (LM) = primary + secondary
 * - Annual Loss Expectancy (ALE) = LEF × LM
 */
@Injectable()
export class FairRiskService {
  private readonly logger = new Logger(FairRiskService.name);

  // Base loss magnitude constants (USD) — calibrated for enterprise environments
  private static readonly BASE_PRODUCTIVITY_LOSS = 50_000;
  private static readonly BASE_RESPONSE_COST = 25_000;
  private static readonly BASE_REPLACEMENT_COST = 10_000;
  private static readonly BASE_REGULATORY_FINES = 100_000;
  private static readonly BASE_REPUTATIONAL_DAMAGE = 200_000;
  private static readonly BASE_COMPETITIVE_LOSS = 75_000;

  // Risk tier ALE thresholds (USD per year)
  private static readonly RISK_TIER_THRESHOLDS = {
    CRITICAL: 500_000,
    HIGH: 100_000,
    MEDIUM: 20_000,
    LOW: 5_000,
  };

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Task 23.1: Compute Agent Risk ────────────────────────────────────────

  /**
   * Compute FAIR risk quantification for a single agent.
   * Returns LEF, LM, Monte Carlo results, composite risk score, and remediation.
   */
  async computeAgentRisk(
    agentSpiffeId: string,
    options: { monteCarloIterations?: number; confidenceLevel?: number } = {},
  ): Promise<AgentFairRisk> {
    const iterations = options.monteCarloIterations ?? 10_000;
    const confidenceLevel = options.confidenceLevel ?? 0.90;

    // Fetch agent with all relevant data
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: {
        capabilityManifest: true,
        credentials: { where: { status: 'ACTIVE' } },
        attestations: { orderBy: { createdAt: 'desc' }, take: 1 },
      },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${agentSpiffeId}`);
    }

    // Gather behavioral data
    const [anomalyCount, delegationDepth, complianceFindingsCount] = await Promise.all([
      this.getRecentAnomalyCount(agent.id),
      this.getCurrentDelegationDepth(agentSpiffeId),
      this.getOpenComplianceFindingsCount(agent.id),
    ]);

    const latestAttestation = agent.attestations[0];
    const attestationLevel = this.mapAttestationLevel(
      latestAttestation?.attestationType?.toString(),
      latestAttestation?.status?.toString(),
    );

    // Compute credential age
    const oldestActiveCredential = agent.credentials.sort(
      (a: any, b: any) => a.issuedAt.getTime() - b.issuedAt.getTime(),
    )[0];
    const credentialAgeDays = oldestActiveCredential
      ? Math.floor((Date.now() - oldestActiveCredential.issuedAt.getTime()) / 86_400_000)
      : 999;

    // Compute scope counts from capability manifest
    const allAllowedScopes = agent.capabilityManifest?.allowedTools?.length ?? 0;
    const allAllowedResources = agent.capabilityManifest?.allowedResources?.length ?? 0;
    const scopeCount = allAllowedScopes + allAllowedResources;
    const highPrivilegeScopeCount = this.estimateHighPrivilegeScopes(
      agent.capabilityManifest?.capabilities ?? [],
    );

    const riskFactors: AgentRiskFactors = {
      agentSpiffeId,
      agentName: agent.name,
      attestationLevel,
      delegationDepth,
      maxDelegationDepth: agent.capabilityManifest?.maxDelegationDepth ?? 3,
      scopeCount,
      highPrivilegeScopeCount,
      recentAnomalyCount: anomalyCount,
      credentialAgeDays,
      openComplianceFindings: complianceFindingsCount,
      hasCibaEscalations: false,
      deploymentEnvironment: agent.deploymentEnvironment as AgentRiskFactors['deploymentEnvironment'],
      autonomyLevel: agent.autonomyLevel as AgentRiskFactors['autonomyLevel'],
    };

    // Compute FAIR model components
    const lef = this.computeLEF(riskFactors);
    const lm = this.computeLM(riskFactors);

    // Monte Carlo simulation
    const monteCarlo = this.runMonteCarloSimulation(lef, lm, iterations, confidenceLevel);

    // Compute composite risk score (0–100)
    const riskScore = this.computeRiskScore(riskFactors, monteCarlo.annualLossExpectancy);

    // Determine risk tier
    const riskTier = this.classifyRiskTier(monteCarlo.annualLossExpectancy);

    // Identify top risk drivers
    const topRiskDrivers = this.identifyTopRiskDrivers(riskFactors, riskScore);

    // Generate remediation recommendations
    const remediationRecommendations = this.generateRemediations(riskFactors);

    const result: AgentFairRisk = {
      agentSpiffeId,
      agentName: agent.name,
      agentId: agent.id,
      riskFactors,
      lef,
      lm,
      monteCarlo,
      riskScore,
      riskTier,
      annualLossExpectancy: monteCarlo.annualLossExpectancy,
      topRiskDrivers,
      remediationRecommendations,
      computedAt: new Date(),
    };

    // Persist the risk score for dashboard queries
    await this.persistRiskScore(agent.id, agentSpiffeId, result);

    // Audit
    await this.auditService.emit({
      agentId: agent.id,
      resource: `fair-risk:agent:${agent.id}`,
      action: 'FAIR_RISK_COMPUTED',
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        riskScore,
        riskTier,
        annualLossExpectancy: monteCarlo.annualLossExpectancy,
        monteCarloIterations: iterations,
      },
    });

    return result;
  }

  // ─── Task 23.2: Risk Dashboard ───────────────────────────────────────────

  /**
   * Get the risk dashboard with ranked agents and platform-wide statistics.
   * Returns top-10 riskiest agents and full ranked list.
   */
  async getRiskDashboard(): Promise<RiskDashboard> {
    const scores = await this.prisma.agentRiskScore.findMany({
      orderBy: { riskScore: 'desc' },
      include: { agent: { select: { name: true, spiffeId: true } } },
    });

    const allRanked: RankedAgentRisk[] = scores.map((s: any, index: any) => ({
      rank: index + 1,
      agentSpiffeId: s.agentSpiffeId,
      agentName: s.agent.name,
      agentId: s.agentId,
      riskScore: s.riskScore,
      riskTier: s.riskTier as RankedAgentRisk['riskTier'],
      annualLossExpectancy: s.annualLossExpectancy,
      topRiskDrivers: (s.topRiskDrivers as any[]) || [],
      primaryRemediation: (s.primaryRemediation as string) || 'Review agent configuration',
      computedAt: s.computedAt,
    }));

    const topRiskyAgents = allRanked.slice(0, 10);

    const totalAle = scores.reduce((sum: any, s: any) => sum + s.annualLossExpectancy, 0);
    const avgRisk = scores.length > 0
      ? scores.reduce((sum: any, s: any) => sum + s.riskScore, 0) / scores.length
      : 0;

    const tierCounts = this.countRiskTiers(scores as any[]);

    return {
      topRiskyAgents,
      allRankedAgents: allRanked,
      platformStats: {
        totalAgents: scores.length,
        criticalRiskAgents: tierCounts.CRITICAL,
        highRiskAgents: tierCounts.HIGH,
        mediumRiskAgents: tierCounts.MEDIUM,
        lowRiskAgents: tierCounts.LOW,
        minimalRiskAgents: tierCounts.MINIMAL,
        totalAnnualLossExpectancy: totalAle,
        averageRiskScore: Math.round(avgRisk * 100) / 100,
        topThreat: this.identifyTopPlatformThreat(scores as any[]),
      },
      generatedAt: new Date(),
    };
  }

  /**
   * Refresh risk scores for all agents.
   */
  async refreshAllRisks(options: {
    incrementalOnly?: boolean;
    refreshThresholdHours?: number;
  } = {}): Promise<RiskRefreshResult> {
    const { incrementalOnly = false, refreshThresholdHours = 24 } = options;
    const startTime = Date.now();

    const thresholdDate = new Date(Date.now() - refreshThresholdHours * 3_600_000);

    const agents = await this.prisma.agent.findMany({
      where: {
        deletedAt: null,
        status: 'ACTIVE',
        ...(incrementalOnly && {
          OR: [
            { agentRiskScore: null },
            { agentRiskScore: { computedAt: { lt: thresholdDate } } },
          ],
        }),
      },
      select: { id: true, spiffeId: true, name: true },
    });

    let refreshed = 0;
    let skipped = 0;
    let failed = 0;
    const errors: Array<{ agentSpiffeId: string; error: string }> = [];

    for (const agent of agents) {
      try {
        await this.computeAgentRisk(agent.spiffeId, { monteCarloIterations: 5_000 });
        refreshed++;
      } catch (err: any) {
        failed++;
        errors.push({ agentSpiffeId: agent.spiffeId, error: err.message });
        this.logger.warn(`Failed to compute risk for ${agent.spiffeId}: ${err.message}`);
      }
    }

    this.logger.log(
      `Risk refresh complete: ${refreshed} refreshed, ${skipped} skipped, ${failed} failed`,
    );

    return {
      totalAgents: agents.length,
      refreshed,
      skipped,
      failed,
      durationMs: Date.now() - startTime,
      errors,
    };
  }

  // ─── FAIR Model Computation ───────────────────────────────────────────────

  private computeLEF(factors: AgentRiskFactors): LossEventFrequency {
    // Threat Event Frequency (TEF): expected threat events per year
    // Contact frequency driven by deployment exposure
    const envMultiplier = factors.deploymentEnvironment === 'PRODUCTION' ? 52 :
                         factors.deploymentEnvironment === 'STAGING' ? 12 : 4;

    const contact = (1 + factors.delegationDepth * 0.5) *
                    (1 + factors.scopeCount * 0.1) *
                    envMultiplier;

    // Probability of action given contact
    const autonomyMultiplier = factors.autonomyLevel === 'FULLY_AUTONOMOUS' ? 0.8 :
                               factors.autonomyLevel === 'SEMI_AUTONOMOUS' ? 0.5 : 0.2;
    const probabilityOfAction = Math.min(
      autonomyMultiplier + factors.recentAnomalyCount * 0.05,
      0.95,
    );

    const tef = contact * probabilityOfAction;

    // Vulnerability: probability threat succeeds given action
    // Control strength inversely proportional to attestation level
    const controlStrengthMap: Record<AttestationRiskLevel, number> = {
      NONE: 0.1,
      BASIC: 0.35,
      STANDARD: 0.60,
      HIGH: 0.80,
      HARDWARE: 0.92,
    };
    const baseControlStrength = controlStrengthMap[factors.attestationLevel];

    // Degrade control strength based on credential age, open findings, high-priv scopes
    const credentialPenalty = Math.min(factors.credentialAgeDays / 365, 0.30);
    const findingsPenalty = Math.min(factors.openComplianceFindings * 0.05, 0.20);
    const scopePenalty = Math.min(factors.highPrivilegeScopeCount * 0.03, 0.15);

    const controlStrength = Math.max(
      baseControlStrength - credentialPenalty - findingsPenalty - scopePenalty,
      0.05,
    );
    const vulnerability = 1 - controlStrength;

    const lef = tef * vulnerability;

    return {
      min: lef * 0.3,
      mostLikely: lef,
      max: lef * 3.0,
      mean: lef * 1.2, // Slight positive skew (fat-tail distribution)
      tef,
      vulnerability,
    };
  }

  private computeLM(factors: AgentRiskFactors): LossMagnitude {
    const envMultiplier = factors.deploymentEnvironment === 'PRODUCTION' ? 3.0 :
                         factors.deploymentEnvironment === 'STAGING' ? 1.5 : 0.5;

    // Primary loss
    const productivityLoss = FairRiskService.BASE_PRODUCTIVITY_LOSS * envMultiplier *
      (1 + factors.delegationDepth * 0.2);
    const responseCost = FairRiskService.BASE_RESPONSE_COST * envMultiplier *
      (1 + factors.openComplianceFindings * 0.1);
    const replacementCost = FairRiskService.BASE_REPLACEMENT_COST *
      (factors.attestationLevel === 'HARDWARE' ? 2.0 : 1.0);
    const primaryLoss = productivityLoss + responseCost + replacementCost;

    // Secondary loss — amplified by high-privilege access and compliance findings
    const regulatoryFines = FairRiskService.BASE_REGULATORY_FINES *
      (1 + factors.openComplianceFindings * 0.5) * envMultiplier;
    const reputationalDamage = FairRiskService.BASE_REPUTATIONAL_DAMAGE *
      (factors.deploymentEnvironment === 'PRODUCTION' ? 2.0 : 0.5);
    const competitiveLoss = FairRiskService.BASE_COMPETITIVE_LOSS *
      (1 + factors.highPrivilegeScopeCount * 0.1);
    const secondaryLoss = regulatoryFines + reputationalDamage + competitiveLoss;

    const mostLikely = primaryLoss + secondaryLoss;

    return {
      min: mostLikely * 0.2,
      mostLikely,
      max: mostLikely * 5.0,
      mean: mostLikely * 1.5,
      primaryLoss,
      secondaryLoss,
    };
  }

  private runMonteCarloSimulation(
    lef: LossEventFrequency,
    lm: LossMagnitude,
    iterations: number,
    confidenceLevel: number,
  ): MonteCarloResult {
    const aleValues: number[] = [];

    for (let i = 0; i < iterations; i++) {
      // Sample LEF from log-normal distribution
      const sampledLef = this.sampleLogNormal(lef.min, lef.mostLikely, lef.max);
      // Sample LM from log-normal distribution
      const sampledLm = this.sampleLogNormal(lm.min, lm.mostLikely, lm.max);
      aleValues.push(sampledLef * sampledLm);
    }

    aleValues.sort((a, b) => a - b);

    const mean = aleValues.reduce((s, v) => s + v, 0) / iterations;
    const variance = aleValues.reduce((s, v) => s + (v - mean) ** 2, 0) / iterations;
    const stdDev = Math.sqrt(variance);

    const var95Index = Math.floor(iterations * confidenceLevel);

    return {
      iterations,
      confidenceLevel,
      annualLossExpectancy: mean,
      valueAtRisk: aleValues[var95Index] ?? 0,
      percentile10: aleValues[Math.floor(iterations * 0.10)] ?? 0,
      percentile50: aleValues[Math.floor(iterations * 0.50)] ?? 0,
      percentile90: aleValues[Math.floor(iterations * 0.90)] ?? 0,
      percentile95: aleValues[Math.floor(iterations * 0.95)] ?? 0,
      percentile99: aleValues[Math.floor(iterations * 0.99)] ?? 0,
      standardDeviation: stdDev,
    };
  }

  /**
   * Sample a value from an approximated log-normal distribution using min/mode/max.
   * Uses PERT-inspired parameterization.
   */
  private sampleLogNormal(min: number, mode: number, max: number): number {
    // PERT mean
    const pertMean = (min + 4 * mode + max) / 6;
    const pertStdDev = (max - min) / 6;

    if (pertStdDev === 0) return pertMean;

    // Box-Muller transform for normal samples
    const u1 = Math.random();
    const u2 = Math.random();
    const normal = Math.sqrt(-2 * Math.log(u1 + 1e-10)) * Math.cos(2 * Math.PI * u2);

    // Convert to log-normal
    const logMean = Math.log(pertMean ** 2 / Math.sqrt(pertMean ** 2 + pertStdDev ** 2));
    const logStd = Math.sqrt(Math.log(1 + (pertStdDev / pertMean) ** 2));

    const sample = Math.exp(logMean + logStd * normal);
    return Math.max(sample, min);
  }

  private computeRiskScore(factors: AgentRiskFactors, ale: number): number {
    // Normalize ALE to 0–100 scale using log10 (min $1K = score 20, max $10M = score 100)
    const logAle = Math.log10(Math.max(ale, 1));
    const aleScore = Math.min(Math.max((logAle - 3) / (7 - 3) * 80 + 20, 0), 100);

    // Modifier factors (±20 total)
    let modifiers = 0;
    if (factors.attestationLevel === 'NONE') modifiers += 10;
    if (factors.recentAnomalyCount > 5) modifiers += 5;
    if (factors.openComplianceFindings > 3) modifiers += 5;
    if (factors.autonomyLevel === 'FULLY_AUTONOMOUS') modifiers += 5;
    if (factors.credentialAgeDays > 90) modifiers += 5;
    if (factors.attestationLevel === 'HARDWARE') modifiers -= 5;
    if (factors.hasCibaEscalations) modifiers -= 5;

    return Math.min(Math.max(Math.round(aleScore + modifiers), 0), 100);
  }

  private classifyRiskTier(ale: number): AgentFairRisk['riskTier'] {
    const t = FairRiskService.RISK_TIER_THRESHOLDS;
    if (ale >= t.CRITICAL) return 'CRITICAL';
    if (ale >= t.HIGH) return 'HIGH';
    if (ale >= t.MEDIUM) return 'MEDIUM';
    if (ale >= t.LOW) return 'LOW';
    return 'MINIMAL';
  }

  private identifyTopRiskDrivers(
    factors: AgentRiskFactors,
    riskScore: number,
  ): AgentFairRisk['topRiskDrivers'] {
    const drivers: Array<{ factor: string; description: string; contribution: number }> = [];

    if (factors.attestationLevel === 'NONE' || factors.attestationLevel === 'BASIC') {
      drivers.push({
        factor: 'Weak Attestation',
        description: `Attestation level ${factors.attestationLevel} — poor credential binding`,
        contribution: 25,
      });
    }
    if (factors.recentAnomalyCount > 0) {
      drivers.push({
        factor: 'Behavioral Anomalies',
        description: `${factors.recentAnomalyCount} anomaly events detected in last 30 days`,
        contribution: Math.min(factors.recentAnomalyCount * 5, 20),
      });
    }
    if (factors.delegationDepth > 2) {
      drivers.push({
        factor: 'Deep Delegation Chain',
        description: `Delegation depth ${factors.delegationDepth} increases lateral movement risk`,
        contribution: Math.min(factors.delegationDepth * 8, 20),
      });
    }
    if (factors.highPrivilegeScopeCount > 3) {
      drivers.push({
        factor: 'High-Privilege Scopes',
        description: `${factors.highPrivilegeScopeCount} high-privilege scopes granted`,
        contribution: Math.min(factors.highPrivilegeScopeCount * 4, 20),
      });
    }
    if (factors.credentialAgeDays > 90) {
      drivers.push({
        factor: 'Stale Credentials',
        description: `Credentials ${factors.credentialAgeDays} days old — rotation overdue`,
        contribution: Math.min(factors.credentialAgeDays / 10, 15),
      });
    }
    if (factors.openComplianceFindings > 0) {
      drivers.push({
        factor: 'Open Compliance Findings',
        description: `${factors.openComplianceFindings} unresolved compliance findings`,
        contribution: Math.min(factors.openComplianceFindings * 5, 15),
      });
    }

    // Normalize contributions to sum to 100
    const total = drivers.reduce((s, d) => s + d.contribution, 0);
    if (total > 0) {
      drivers.forEach(d => { d.contribution = Math.round(d.contribution / total * 100); });
    }

    return drivers.sort((a, b) => b.contribution - a.contribution).slice(0, 5);
  }

  private generateRemediations(factors: AgentRiskFactors): AgentFairRisk['remediationRecommendations'] {
    const recs: AgentFairRisk['remediationRecommendations'] = [];

    if (factors.attestationLevel === 'NONE' || factors.attestationLevel === 'BASIC') {
      recs.push({
        action: 'Upgrade Attestation Level',
        description: 'Enroll agent in SPIRE workload attestation to achieve STANDARD or HIGH level',
        estimatedRiskReduction: 35,
        priority: 'CRITICAL',
      });
    }
    if (factors.credentialAgeDays > 30) {
      recs.push({
        action: 'Rotate Credentials',
        description: `Rotate agent credentials (${factors.credentialAgeDays} days since last rotation)`,
        estimatedRiskReduction: 20,
        priority: factors.credentialAgeDays > 90 ? 'HIGH' : 'MEDIUM',
      });
    }
    if (factors.recentAnomalyCount > 3) {
      recs.push({
        action: 'Investigate Behavioral Anomalies',
        description: `${factors.recentAnomalyCount} recent anomalies — review behavioral baseline and audit trail`,
        estimatedRiskReduction: 25,
        priority: 'HIGH',
      });
    }
    if (factors.delegationDepth > factors.maxDelegationDepth) {
      recs.push({
        action: 'Reduce Delegation Depth',
        description: `Current depth ${factors.delegationDepth} exceeds max ${factors.maxDelegationDepth} — review delegation policy`,
        estimatedRiskReduction: 15,
        priority: 'HIGH',
      });
    }
    if (factors.highPrivilegeScopeCount > 5) {
      recs.push({
        action: 'Apply Least-Privilege Scoping',
        description: `Reduce high-privilege scopes from ${factors.highPrivilegeScopeCount} using JIT access patterns`,
        estimatedRiskReduction: 20,
        priority: 'MEDIUM',
      });
    }
    if (factors.openComplianceFindings > 0) {
      recs.push({
        action: 'Resolve Compliance Findings',
        description: `Address ${factors.openComplianceFindings} open compliance findings`,
        estimatedRiskReduction: 10,
        priority: 'MEDIUM',
      });
    }
    if (factors.autonomyLevel === 'FULLY_AUTONOMOUS' && factors.deploymentEnvironment === 'PRODUCTION') {
      recs.push({
        action: 'Enable CIBA Escalation',
        description: 'Require human-in-the-loop approval for high-risk operations',
        estimatedRiskReduction: 30,
        priority: 'HIGH',
      });
    }

    return recs.sort((a, b) => b.estimatedRiskReduction - a.estimatedRiskReduction).slice(0, 5);
  }

  // ─── Helpers ─────────────────────────────────────────────────────────────

  private async getRecentAnomalyCount(agentId: string): Promise<number> {
    const thirtyDaysAgo = new Date(Date.now() - 30 * 86_400_000);
    return this.prisma.anomalyScoreRecord.count({
      where: {
        agentId,
        scoredAt: { gte: thirtyDaysAgo },
        overallScore: { gte: 0.7 }, // High-confidence anomalies only
      },
    });
  }

  private async getCurrentDelegationDepth(agentSpiffeId: string): Promise<number> {
    const maxDepthRecord = await this.prisma.delegationChain.findFirst({
      where: { delegateeId: agentSpiffeId, isActive: true },
      orderBy: { depth: 'desc' },
      select: { depth: true },
    });
    return maxDepthRecord?.depth ?? 0;
  }

  private async getOpenComplianceFindingsCount(agentId: string): Promise<number> {
    // Count open SoD violations as a proxy for compliance findings
    return this.prisma.sodViolation.count({
      where: { agentId, blocked: true },
    });
  }

  private mapAttestationLevel(
    attestationType?: string,
    status?: string,
  ): AttestationRiskLevel {
    if (status !== 'COMPLETED') return 'NONE';
    const t = attestationType?.toUpperCase();
    if (t?.includes('TPM') || t?.includes('TEE') || t?.includes('HARDWARE')) return 'HARDWARE';
    if (t?.includes('MULTI') || t?.includes('HIGH')) return 'HIGH';
    if (t?.includes('K8S') || t?.includes('PLATFORM') || t?.includes('SOFTWARE')) return 'STANDARD';
    if (t?.includes('SPIFFE') || t?.includes('BASIC')) return 'BASIC';
    return 'NONE';
  }

  private estimateHighPrivilegeScopes(capabilities: string[]): number {
    const highPrivilegeKeywords = ['admin', 'write', 'delete', 'execute', 'manage', 'provision', 'revoke'];
    return capabilities.filter(c =>
      highPrivilegeKeywords.some(kw => c.toLowerCase().includes(kw)),
    ).length;
  }

  private async persistRiskScore(
    agentId: string,
    agentSpiffeId: string,
    risk: AgentFairRisk,
  ): Promise<void> {
    const topDriversSerialized = risk.topRiskDrivers.map(d => ({
      factor: d.factor,
      contribution: d.contribution,
    }));
    const primaryRemediation = risk.remediationRecommendations[0]?.action ?? 'Review agent configuration';

    await this.prisma.agentRiskScore.upsert({
      where: { agentId },
      create: {
        agentId,
        agentSpiffeId,
        riskScore: risk.riskScore,
        riskTier: risk.riskTier,
        annualLossExpectancy: risk.annualLossExpectancy,
        lefMean: risk.lef.mean,
        lmMean: risk.lm.mean,
        valueAtRisk: risk.monteCarlo.valueAtRisk,
        topRiskDrivers: topDriversSerialized as any,
        primaryRemediation,
        computedAt: risk.computedAt,
      },
      update: {
        riskScore: risk.riskScore,
        riskTier: risk.riskTier,
        annualLossExpectancy: risk.annualLossExpectancy,
        lefMean: risk.lef.mean,
        lmMean: risk.lm.mean,
        valueAtRisk: risk.monteCarlo.valueAtRisk,
        topRiskDrivers: topDriversSerialized as any,
        primaryRemediation,
        computedAt: risk.computedAt,
      },
    });
  }

  private countRiskTiers(scores: Array<{ riskTier: string }>) {
    return {
      CRITICAL: scores.filter(s => s.riskTier === 'CRITICAL').length,
      HIGH: scores.filter(s => s.riskTier === 'HIGH').length,
      MEDIUM: scores.filter(s => s.riskTier === 'MEDIUM').length,
      LOW: scores.filter(s => s.riskTier === 'LOW').length,
      MINIMAL: scores.filter(s => s.riskTier === 'MINIMAL').length,
    };
  }

  private identifyTopPlatformThreat(scores: Array<{ topRiskDrivers: any }>): string {
    const driverCounts = new Map<string, number>();
    for (const score of scores) {
      const drivers: Array<{ factor: string }> = score.topRiskDrivers ?? [];
      for (const d of drivers) {
        driverCounts.set(d.factor, (driverCounts.get(d.factor) ?? 0) + 1);
      }
    }
    let topThreat = 'Credential Misconfiguration';
    let maxCount = 0;
    for (const [factor, count] of driverCounts) {
      if (count > maxCount) { maxCount = count; topThreat = factor; }
    }
    return topThreat;
  }
}
