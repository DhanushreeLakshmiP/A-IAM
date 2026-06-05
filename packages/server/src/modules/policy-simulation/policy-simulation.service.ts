import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { PolicyVersioningService } from '../policy-versioning/policy-versioning.service';
import type {
  PolicySimulationRun,
  PolicyDecisionDiff,
  SimulationDiffSummary,
} from '@agentiam/shared';
import {
  StartPolicySimulationDto,
  ListSimulationRunsDto,
} from './dto/policy-simulation.dto';

/**
 * Policy Simulation Service — Sprint 18 Task 18.3
 *
 * Provides "what-if" analysis for policy changes BEFORE they are deployed.
 * A proposed policy is evaluated against the last N days of historical audit data,
 * showing exactly which decisions would change and in which direction (allow→deny
 * or deny→allow).
 *
 * Workflow:
 *  1. Caller submits the proposed policy content and a policy ID (must have active version).
 *  2. Service asynchronously replays historical audit decisions against both the
 *     current (baseline) policy and the proposed policy using a simplified OPA/Rego
 *     evaluation model.
 *  3. Results include a diff report (summary statistics) and a sample of changed decisions.
 *
 * Per FR-10 (AIMS Layer 8): "Policy simulation tool: test policy changes against
 * historical data before deployment ('what-if' analysis)."
 * Per sprint task 18.3 acceptance criteria:
 *  - Simulation runs against 30-day history
 *  - Shows which decisions would change
 *  - Diff report generated
 */
@Injectable()
export class PolicySimulationService {
  private readonly logger = new Logger(PolicySimulationService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly policyVersioning: PolicyVersioningService,
  ) {
    this.logger.log('Policy simulation service initialized');
  }

  /**
   * Start a policy simulation run.
   *
   * Creates the run record, then immediately executes the simulation
   * (synchronously in this implementation; a background worker would be
   * used in production for large history windows).
   */
  async startSimulation(dto: StartPolicySimulationDto): Promise<PolicySimulationRun> {
    // Resolve the active policy version
    const activeVersion = await this.policyVersioning.getActiveVersion(dto.policyId);
    if (!activeVersion) {
      throw new NotFoundException(
        `No active version found for policy ${dto.policyId}`,
      );
    }

    const historyDays = dto.historyDays ?? 30;

    // Create the simulation run record
    const record = await this.prisma.policySimulationRun.create({
      data: {
        policyId: dto.policyId,
        policyName: activeVersion.name,
        proposedContent: dto.proposedContent,
        baselineContent: activeVersion.content,
        historyDays,
        status: 'RUNNING' as any,
        createdBy: dto.createdBy,
        startedAt: new Date(),
      },
    });

    this.logger.log(
      `Policy simulation started: ${record.id} for policy ${dto.policyId} (${historyDays}d history)`,
    );

    // Execute simulation (async-safe, awaited)
    const result = await this.executeSimulation(
      record.id,
      dto.policyId,
      activeVersion.content,
      dto.proposedContent,
      historyDays,
    );

    await this.auditService.emit({
      agentId: dto.createdBy,
      resource: `policy:${dto.policyId}`,
      action: 'POLICY_SIMULATION_COMPLETED',
      metadata: {
        simulationId: record.id,
        policyId: dto.policyId,
        historyDays,
        totalDecisions: result.totalDecisions ?? 0,
        changedDecisions: result.changedDecisions ?? 0,
        changedPercent:
          (result.totalDecisions ?? 0) > 0
            ? (((result.changedDecisions ?? 0) / (result.totalDecisions ?? 1)) * 100).toFixed(2)
            : '0.00',
      },
    });

    return result;
  }

  /**
   * Get a specific simulation run by ID.
   */
  async getSimulation(simulationId: string): Promise<PolicySimulationRun> {
    const record = await this.prisma.policySimulationRun.findUnique({
      where: { id: simulationId },
    });

    if (!record) {
      throw new NotFoundException(`Simulation run ${simulationId} not found`);
    }

    return this.toSimulationType(record);
  }

  /**
   * List simulation runs with optional policy ID and status filters.
   */
  async listSimulations(dto: ListSimulationRunsDto): Promise<{
    runs: PolicySimulationRun[];
    total: number;
  }> {
    const page = dto.page ?? 1;
    const limit = dto.limit ?? 20;
    const skip = (page - 1) * limit;

    const where: Record<string, unknown> = {};
    if (dto.policyId) where['policyId'] = dto.policyId;
    if (dto.status) where['status'] = dto.status;

    const [records, total] = await Promise.all([
      this.prisma.policySimulationRun.findMany({
        where: where as any,
        orderBy: { createdAt: 'desc' },
        skip,
        take: limit,
      }),
      this.prisma.policySimulationRun.count({ where: where as any }),
    ]);

    return {
      runs: records.map((r: any) => this.toSimulationType(r)),
      total,
    };
  }

  // ─── Private: Simulation Engine ───────────────────────────────────────────

  /**
   * Execute the simulation by replaying historical audit decisions against
   * both the baseline and proposed policies.
   *
   * This implementation uses a pattern-matching approach on OPA/Rego policy
   * text to classify allow/deny changes. In production this would invoke the
   * OPA REST API with each historical request context.
   */
  private async executeSimulation(
    simulationId: string,
    policyId: string,
    baselineContent: string,
    proposedContent: string,
    historyDays: number,
  ): Promise<PolicySimulationRun> {
    try {
      const sinceDate = new Date();
      sinceDate.setDate(sinceDate.getDate() - historyDays);

      // Fetch historical audit decisions
      const auditEvents = await this.prisma.auditEvent.findMany({
        where: {
          timestamp: { gte: sinceDate },
          action: { not: undefined },
        },
        select: {
          id: true,
          agentId: true,
          resource: true,
          action: true,
          authorized: true,
          timestamp: true,
          metadata: true,
        },
        orderBy: { timestamp: 'desc' },
        take: 10000, // Cap at 10k events for performance
      });

      const totalDecisions = auditEvents.length;
      const diffs: PolicyDecisionDiff[] = [];

      // Parse policy rules for comparison
      const baselineRules = this.extractPolicyRules(baselineContent);
      const proposedRules = this.extractPolicyRules(proposedContent);

      for (const event of auditEvents) {
        const currentDecision = (event as any).authorized ? 'ALLOW' : 'DENY';
        const proposedDecision = this.evaluateProposedDecision(
          {
            agentSpiffeId: (event as any).agentId,
            resource: (event as any).resource ?? '',
            action: (event as any).action ?? '',
          },
          proposedRules,
          baselineRules,
          currentDecision,
        );

        if (proposedDecision !== currentDecision) {
          diffs.push({
            auditEventId: event.id,
            requestedAt: (event as any).timestamp,
            agentSpiffeId: (event as any).agentId,
            resource: (event as any).resource ?? '',
            action: (event as any).action ?? '',
            currentDecision,
            proposedDecision,
            changeType:
              currentDecision === 'ALLOW' ? 'ALLOW_TO_DENY' : 'DENY_TO_ALLOW',
          });
        }
      }

      const diffReport = this.buildDiffSummary(diffs, totalDecisions);
      const changedDecisionsSample = diffs.slice(0, 100);

      // Update the simulation record with results
      const updated = await this.prisma.policySimulationRun.update({
        where: { id: simulationId },
        data: {
          status: 'COMPLETED' as any,
          totalDecisions,
          changedDecisions: diffs.length,
          diffReport: diffReport as any,
          changedDecisionsSample: changedDecisionsSample as any,
          completedAt: new Date(),
        },
      });

      this.logger.log(
        `Simulation complete: ${simulationId} — ${diffs.length}/${totalDecisions} decisions would change`,
      );

      return this.toSimulationType(updated);
    } catch (error) {
      const errorMessage = error instanceof Error ? error.message : String(error);

      await this.prisma.policySimulationRun.update({
        where: { id: simulationId },
        data: {
          status: 'FAILED' as any,
          errorMessage,
          completedAt: new Date(),
        },
      });

      this.logger.error(`Simulation failed: ${simulationId} — ${errorMessage}`);
      throw error;
    }
  }

  /**
   * Extract normalized allow/deny rules from OPA/Rego or JSON policy content.
   *
   * This is a simplified parser. The production version would use the OPA
   * Wasm engine or REST API for accurate evaluation.
   */
  private extractPolicyRules(content: string): {
    allowPatterns: string[];
    denyPatterns: string[];
    deniedResources: string[];
    deniedActions: string[];
    allowedAgentPrefixes: string[];
    denyConditions: Array<{ resource: string; action: string }>;
  } {
    const lower = content.toLowerCase();

    // Extract deny patterns (OPA Rego: `deny if { ... }` or JSON deny lists)
    const deniedResources: string[] = [];
    const deniedActions: string[] = [];
    const denyConditions: Array<{ resource: string; action: string }> = [];
    const allowedAgentPrefixes: string[] = [];

    // Match resource deny patterns: resource == "foo" inside deny blocks
    const resourceMatches = lower.matchAll(/resource\s*==\s*["']([^"']+)["']/g);
    for (const match of resourceMatches) {
      if (lower.slice(Math.max(0, lower.indexOf(match[0]) - 200), lower.indexOf(match[0])).includes('deny')) {
        deniedResources.push(match[1]);
      }
    }

    // Match action deny patterns
    const actionMatches = lower.matchAll(/action\s*==\s*["']([^"']+)["']/g);
    for (const match of actionMatches) {
      if (lower.slice(Math.max(0, lower.indexOf(match[0]) - 200), lower.indexOf(match[0])).includes('deny')) {
        deniedActions.push(match[1]);
      }
    }

    // Match allowed agent SPIFFE ID prefixes
    const agentPrefixMatches = lower.matchAll(/spiffe:\/\/([^"'\s]+)/g);
    for (const match of agentPrefixMatches) {
      if (lower.slice(Math.max(0, lower.indexOf(match[0]) - 200), lower.indexOf(match[0])).includes('allow')) {
        allowedAgentPrefixes.push(`spiffe://${match[1]}`);
      }
    }

    return {
      allowPatterns: [], // simplified
      denyPatterns: [],
      deniedResources,
      deniedActions,
      allowedAgentPrefixes,
      denyConditions,
    };
  }

  /**
   * Evaluate what the proposed policy would decide for a given request.
   *
   * This simplified evaluation compares the structural differences between
   * the baseline and proposed policy rule sets to predict decision changes.
   * The production implementation invokes the OPA REST API.
   */
  private evaluateProposedDecision(
    request: { agentSpiffeId: string; resource: string; action: string },
    proposedRules: ReturnType<typeof this.extractPolicyRules>,
    baselineRules: ReturnType<typeof this.extractPolicyRules>,
    currentDecision: 'ALLOW' | 'DENY',
  ): 'ALLOW' | 'DENY' {
    // Check if proposed policy adds a new deny for this request
    const proposedDeniesResource = proposedRules.deniedResources.includes(
      request.resource.toLowerCase(),
    );
    const baselineDeniesResource = baselineRules.deniedResources.includes(
      request.resource.toLowerCase(),
    );

    const proposedDeniesAction = proposedRules.deniedActions.includes(
      request.action.toLowerCase(),
    );
    const baselineDeniesAction = baselineRules.deniedActions.includes(
      request.action.toLowerCase(),
    );

    // New deny introduced
    if (
      (proposedDeniesResource && !baselineDeniesResource) ||
      (proposedDeniesAction && !baselineDeniesAction)
    ) {
      return 'DENY';
    }

    // Deny removed
    if (
      (baselineDeniesResource && !proposedDeniesResource) ||
      (baselineDeniesAction && !proposedDeniesAction)
    ) {
      return 'ALLOW';
    }

    // No structural change detected for this request
    return currentDecision;
  }

  /**
   * Build aggregated diff summary statistics from the list of changed decisions.
   */
  private buildDiffSummary(
    diffs: PolicyDecisionDiff[],
    totalDecisions: number,
  ): SimulationDiffSummary {
    const agentCounts: Record<string, number> = {};
    const resourceCounts: Record<string, number> = {};

    for (const diff of diffs) {
      agentCounts[diff.agentSpiffeId] = (agentCounts[diff.agentSpiffeId] ?? 0) + 1;
      resourceCounts[diff.resource] = (resourceCounts[diff.resource] ?? 0) + 1;
    }

    const topAffectedAgents = Object.entries(agentCounts)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 10)
      .map(([agentSpiffeId, changedDecisions]) => ({ agentSpiffeId, changedDecisions }));

    const topAffectedResources = Object.entries(resourceCounts)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 10)
      .map(([resource, changedDecisions]) => ({ resource, changedDecisions }));

    return {
      totalDecisionsEvaluated: totalDecisions,
      decisionsChangedCount: diffs.length,
      decisionsChangedPercent:
        totalDecisions > 0
          ? Math.round((diffs.length / totalDecisions) * 10000) / 100
          : 0,
      allowToDenyCount: diffs.filter((d) => d.changeType === 'ALLOW_TO_DENY').length,
      denyToAllowCount: diffs.filter((d) => d.changeType === 'DENY_TO_ALLOW').length,
      topAffectedAgents,
      topAffectedResources,
    };
  }

  private toSimulationType(record: any): PolicySimulationRun {
    return {
      id: record.id,
      policyId: record.policyId,
      policyName: record.policyName,
      proposedContent: record.proposedContent,
      baselineContent: record.baselineContent,
      historyDays: record.historyDays,
      status: record.status,
      totalDecisions: record.totalDecisions ?? undefined,
      changedDecisions: record.changedDecisions ?? undefined,
      diffReport: record.diffReport as any,
      changedDecisionsSample: record.changedDecisionsSample as any,
      createdBy: record.createdBy,
      startedAt: record.startedAt ?? undefined,
      completedAt: record.completedAt ?? undefined,
      errorMessage: record.errorMessage ?? undefined,
      createdAt: record.createdAt,
    };
  }
}
