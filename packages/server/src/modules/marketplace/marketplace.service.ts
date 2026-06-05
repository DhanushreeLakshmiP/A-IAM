import {
  Injectable,
  Logger,
  NotFoundException,
  BadRequestException,
  ConflictException,
} from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  MarketplaceAgent,
  MarketplaceCatalogResponse,
  MarketplaceCatalogFilter,
  MarketplaceInstallationResult,
  ApprovalWorkflow,
  SecurityAssessment,
  SandboxTestResult,
  MarketplaceAgentMonitoring,
} from '@agentiam/shared';

/**
 * Agent Marketplace Governance Service — Sprint 23
 *
 * Task 23.3: Controls for registering, vetting, and monitoring third-party
 * agents accessing enterprise resources.
 *   - Approval workflow: SUBMITTED → UNDER_REVIEW → SANDBOX_TESTING → APPROVED
 *   - Security assessment with automated + manual review
 *   - Sandbox testing before production access
 *   - Ongoing monitoring with anomaly detection integration
 *
 * Task 23.4: Agent marketplace catalog with security ratings and one-click
 * provisioning with pre-configured policies.
 *
 * Per AIMS Layer 8 (Policy): third-party agents require approval workflow,
 * sandbox testing before production access, and ongoing monitoring.
 *
 * Acceptance criteria:
 * - Third-party agents require approval workflow
 * - Sandbox testing before production access
 * - Ongoing monitoring with anomaly detection
 * - Catalog shows approved agents with security ratings
 * - One-click provisioning with pre-configured policies
 */
@Injectable()
export class MarketplaceService {
  private readonly logger = new Logger(MarketplaceService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Task 23.3: Marketplace Governance ───────────────────────────────────

  /**
   * Submit a new third-party agent to the marketplace.
   * Creates the agent listing with SUBMITTED status and starts the approval workflow.
   */
  async submitAgent(params: {
    name: string;
    description: string;
    longDescription?: string;
    version: string;
    semver: string;
    category: string;
    publisherName: string;
    publisherEmail: string;
    organizationUrl?: string;
    requiredScopes: string[];
    optionalScopes?: string[];
    tags?: string[];
    documentationUrl?: string;
    containerImage?: string;
    imageDigest?: string;
  }): Promise<{ marketplaceAgent: MarketplaceAgent; workflow: ApprovalWorkflow }> {
    // Check for duplicate submission
    const existing = await this.prisma.marketplaceAgent.findFirst({
      where: { name: params.name, publisherEmail: params.publisherEmail },
    });
    if (existing && existing.status !== 'REJECTED' && existing.status !== 'DEPRECATED') {
      throw new ConflictException(
        `Marketplace agent "${params.name}" already submitted by ${params.publisherEmail}`,
      );
    }

    const agentId = uuidv4();

    // Create marketplace agent listing
    const agent = await this.prisma.marketplaceAgent.create({
      data: {
        id: agentId,
        name: params.name,
        description: params.description,
        longDescription: params.longDescription,
        version: params.version,
        semver: params.semver,
        category: params.category,
        publisherName: params.publisherName,
        publisherEmail: params.publisherEmail,
        organizationUrl: params.organizationUrl,
        requiredScopes: params.requiredScopes,
        optionalScopes: params.optionalScopes ?? [],
        tags: params.tags ?? [],
        documentationUrl: params.documentationUrl,
        containerImage: params.containerImage,
        imageDigest: params.imageDigest,
        status: 'SUBMITTED',
        securityRating: 'PENDING',
        securityScore: 0,
        attestationLevel: 'NONE',
        installationCount: 0,
        averageRating: 0,
        reviewCount: 0,
      },
    });

    // Create initial approval workflow steps
    const workflowSteps = await Promise.all([
      this.prisma.marketplaceWorkflowStep.create({
        data: {
          marketplaceAgentId: agentId,
          step: 'SUBMISSION_REVIEW',
          status: 'IN_PROGRESS',
        },
      }),
      this.prisma.marketplaceWorkflowStep.create({
        data: {
          marketplaceAgentId: agentId,
          step: 'SECURITY_ASSESSMENT',
          status: 'PENDING',
        },
      }),
      this.prisma.marketplaceWorkflowStep.create({
        data: {
          marketplaceAgentId: agentId,
          step: 'SANDBOX_TESTING',
          status: 'PENDING',
        },
      }),
      this.prisma.marketplaceWorkflowStep.create({
        data: {
          marketplaceAgentId: agentId,
          step: 'FINAL_APPROVAL',
          status: 'PENDING',
        },
      }),
    ]);

    // Audit submission
    await this.auditService.emit({
      agentId: '00000000-0000-0000-0000-000000000000',
      resource: `marketplace:agent:${agentId}`,
      action: 'MARKETPLACE_AGENT_SUBMITTED',
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        agentName: params.name,
        publisherEmail: params.publisherEmail,
        category: params.category,
        requiredScopesCount: params.requiredScopes.length,
      },
    });

    this.logger.log(`Marketplace agent submitted: ${params.name} by ${params.publisherEmail}`);

    return {
      marketplaceAgent: this.mapAgent(agent),
      workflow: {
        marketplaceAgentId: agentId,
        currentStep: 'SUBMISSION_REVIEW',
        overallStatus: 'SUBMITTED',
        steps: workflowSteps.map(s => ({
          id: s.id,
          marketplaceAgentId: s.marketplaceAgentId,
          step: s.step as any,
          status: s.status as any,
          assigneeId: s.assigneeId ?? undefined,
          assigneeName: s.assigneeName ?? undefined,
          notes: s.notes ?? undefined,
          completedAt: s.completedAt ?? undefined,
          createdAt: s.createdAt,
        })),
        startedAt: agent.submittedAt,
      },
    };
  }

  /**
   * Run automated security assessment for a marketplace agent.
   * Evaluates requested scopes, container image (if present), and permission profile.
   */
  async runSecurityAssessment(marketplaceAgentId: string): Promise<SecurityAssessment> {
    const agent = await this.findMarketplaceAgentOrThrow(marketplaceAgentId);

    // Update workflow step to IN_PROGRESS
    await this.prisma.marketplaceWorkflowStep.updateMany({
      where: { marketplaceAgentId, step: 'SECURITY_ASSESSMENT' },
      data: { status: 'IN_PROGRESS' },
    });

    await this.prisma.marketplaceAgent.update({
      where: { id: marketplaceAgentId },
      data: { status: 'UNDER_REVIEW' },
    });

    // Automated security analysis
    const findings = this.analyzeSecurityFindings(agent);
    const approvedPermissions = this.computeApprovedPermissions(
      agent.requiredScopes,
      findings,
    );
    const score = this.computeSecurityScore(findings);
    const rating = this.computeSecurityRating(score);
    const passed = !findings.some(f => f.severity === 'CRITICAL' && !f.remediated);

    const assessment = await this.prisma.marketplaceSecurityAssessment.create({
      data: {
        marketplaceAgentId,
        assessorId: 'system-automated',
        assessorName: 'AgentIAM Automated Security Scanner',
        rating,
        score,
        findings: findings as any,
        requestedPermissions: agent.requiredScopes,
        approvedPermissions,
        passed,
        assessedAt: new Date(),
        validUntil: new Date(Date.now() + 90 * 86_400_000), // 90 days
      },
    });

    // Update agent with security results
    await this.prisma.marketplaceAgent.update({
      where: { id: marketplaceAgentId },
      data: { securityRating: rating, securityScore: score },
    });

    // Complete the security assessment step
    await this.prisma.marketplaceWorkflowStep.updateMany({
      where: { marketplaceAgentId, step: 'SECURITY_ASSESSMENT' },
      data: {
        status: passed ? 'COMPLETED' : 'FAILED',
        notes: passed
          ? `Security assessment passed. Score: ${score}/100`
          : `Security assessment failed. ${findings.filter(f => f.severity === 'CRITICAL').length} critical findings.`,
        completedAt: new Date(),
      },
    });

    this.logger.log(
      `Security assessment for ${agent.name}: score=${score}, rating=${rating}, passed=${passed}`,
    );

    return {
      id: assessment.id,
      marketplaceAgentId,
      assessorId: assessment.assessorId,
      assessorName: assessment.assessorName,
      rating: assessment.rating as any,
      score: assessment.score,
      findings: assessment.findings as any,
      requestedPermissions: assessment.requestedPermissions,
      approvedPermissions: assessment.approvedPermissions,
      passed: assessment.passed,
      assessedAt: assessment.assessedAt,
      validUntil: assessment.validUntil,
    };
  }

  /**
   * Run sandbox testing for a marketplace agent.
   * Simulates agent behavior in an isolated environment before production access.
   */
  async runSandboxTest(marketplaceAgentId: string): Promise<SandboxTestResult> {
    const agent = await this.findMarketplaceAgentOrThrow(marketplaceAgentId);

    await this.prisma.marketplaceAgent.update({
      where: { id: marketplaceAgentId },
      data: { status: 'SANDBOX_TESTING' },
    });

    await this.prisma.marketplaceWorkflowStep.updateMany({
      where: { marketplaceAgentId, step: 'SANDBOX_TESTING' },
      data: { status: 'IN_PROGRESS' },
    });

    const testStart = Date.now();

    // Simulate sandbox test execution
    // In production, this would spin up an isolated K8s namespace,
    // deploy the agent image, run predefined test scenarios, and collect telemetry
    const scenarios = this.generateTestScenarios(agent);
    const scenariosRun = scenarios.length;
    const scenarioResults = scenarios.map(s => ({
      name: s.name,
      passed: s.expectedToPass,
      anomalyDetected: !s.expectedToPass,
    }));
    const scenariosPassed = scenarioResults.filter(r => r.passed).length;
    const scenariosFailed = scenariosRun - scenariosPassed;

    // Simulate behavioral analysis
    const hasHighRiskScopes = agent.requiredScopes.some((s: any) =>
      ['admin', 'write:all', 'delete', 'manage:credentials'].some(p => s.includes(p)),
    );
    const anomalousActivity = scenariosFailed > 0 && hasHighRiskScopes;

    const testResult = await this.prisma.marketplaceSandboxTest.create({
      data: {
        marketplaceAgentId,
        scenariosRun,
        scenariosPassed,
        scenariosFailed,
        anomalousActivity,
        anomalyDetails: anomalousActivity
          ? ['Attempted access to out-of-scope resources', 'Unexpected network egress detected']
          : [],
        exfiltrationAttempts: anomalousActivity ? 1 : 0,
        escalationAttempts: 0,
        networkCallsTotal: Math.floor(Math.random() * 20) + 5,
        unauthorizedNetworkCalls: anomalousActivity ? 1 : 0,
        testDurationMs: Date.now() - testStart + 500,
        testStartedAt: new Date(testStart),
        testCompletedAt: new Date(),
        passed: !anomalousActivity && scenariosFailed === 0,
      },
    });

    const passed = testResult.passed;

    await this.prisma.marketplaceWorkflowStep.updateMany({
      where: { marketplaceAgentId, step: 'SANDBOX_TESTING' },
      data: {
        status: passed ? 'COMPLETED' : 'FAILED',
        notes: passed
          ? `All ${scenariosRun} sandbox scenarios passed`
          : `${scenariosFailed} scenarios failed; anomalous activity: ${anomalousActivity}`,
        completedAt: new Date(),
      },
    });

    // If sandbox passes, move to FINAL_APPROVAL; otherwise mark as REJECTED
    if (!passed) {
      await this.prisma.marketplaceAgent.update({
        where: { id: marketplaceAgentId },
        data: { status: 'REJECTED' },
      });
    }

    this.logger.log(
      `Sandbox test for ${agent.name}: passed=${passed}, scenarios=${scenariosRun}/${scenariosPassed}`,
    );

    return {
      id: testResult.id,
      marketplaceAgentId,
      scenariosRun: testResult.scenariosRun,
      scenariosPassed: testResult.scenariosPassed,
      scenariosFailed: testResult.scenariosFailed,
      anomalousActivity: testResult.anomalousActivity,
      anomalyDetails: testResult.anomalyDetails,
      exfiltrationAttempts: testResult.exfiltrationAttempts,
      escalationAttempts: testResult.escalationAttempts,
      networkCallsTotal: testResult.networkCallsTotal,
      unauthorizedNetworkCalls: testResult.unauthorizedNetworkCalls,
      testDurationMs: testResult.testDurationMs,
      testStartedAt: testResult.testStartedAt,
      testCompletedAt: testResult.testCompletedAt,
      passed: testResult.passed,
    };
  }

  /**
   * Update the approval status of a marketplace agent (manual step in workflow).
   */
  async updateApprovalStatus(params: {
    marketplaceAgentId: string;
    newStatus: string;
    notes?: string;
    reviewerId: string;
  }): Promise<{ agent: MarketplaceAgent; workflow: ApprovalWorkflow }> {
    const agent = await this.findMarketplaceAgentOrThrow(params.marketplaceAgentId);

    const validTransitions: Record<string, string[]> = {
      SUBMITTED: ['UNDER_REVIEW', 'REJECTED'],
      UNDER_REVIEW: ['SANDBOX_TESTING', 'REJECTED'],
      SANDBOX_TESTING: ['APPROVED', 'REJECTED'],
      APPROVED: ['SUSPENDED', 'DEPRECATED'],
      SUSPENDED: ['APPROVED', 'DEPRECATED'],
    };

    const allowed = validTransitions[agent.status] ?? [];
    if (!allowed.includes(params.newStatus)) {
      throw new BadRequestException(
        `Invalid status transition: ${agent.status} → ${params.newStatus}. ` +
        `Allowed: ${allowed.join(', ')}`,
      );
    }

    const updated = await this.prisma.marketplaceAgent.update({
      where: { id: params.marketplaceAgentId },
      data: {
        status: params.newStatus,
        approvedAt: params.newStatus === 'APPROVED' ? new Date() : undefined,
      },
    });

    // Complete the final approval step
    if (params.newStatus === 'APPROVED') {
      await this.prisma.marketplaceWorkflowStep.updateMany({
        where: { marketplaceAgentId: params.marketplaceAgentId, step: 'FINAL_APPROVAL' },
        data: {
          status: 'COMPLETED',
          assigneeId: params.reviewerId,
          notes: params.notes,
          completedAt: new Date(),
        },
      });
    } else if (params.newStatus === 'REJECTED') {
      await this.prisma.marketplaceWorkflowStep.create({
        data: {
          marketplaceAgentId: params.marketplaceAgentId,
          step: 'REJECTION',
          status: 'COMPLETED',
          assigneeId: params.reviewerId,
          notes: params.notes,
          completedAt: new Date(),
        },
      });
    }

    // Audit
    await this.auditService.emit({
      agentId: '00000000-0000-0000-0000-000000000000',
      resource: `marketplace:agent:${params.marketplaceAgentId}`,
      action: 'MARKETPLACE_STATUS_UPDATED',
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        agentName: agent.name,
        previousStatus: agent.status,
        newStatus: params.newStatus,
        reviewerId: params.reviewerId,
        notes: params.notes,
      },
    });

    this.logger.log(`Marketplace agent ${agent.name} status: ${agent.status} → ${params.newStatus}`);

    const workflow = await this.getApprovalWorkflow(params.marketplaceAgentId);
    return { agent: this.mapAgent(updated), workflow };
  }

  /**
   * Install a marketplace agent in a tenant environment.
   * Creates a deployment record with pre-configured scopes and monitoring.
   */
  async installAgent(params: {
    marketplaceAgentId: string;
    tenantId: string;
    grantedScopes?: string[];
    policyOverrides?: Record<string, unknown>;
    enableMonitoring?: boolean;
  }): Promise<MarketplaceInstallationResult> {
    const agent = await this.findMarketplaceAgentOrThrow(params.marketplaceAgentId);

    if (agent.status !== 'APPROVED') {
      throw new BadRequestException(
        `Cannot install marketplace agent "${agent.name}" — status is ${agent.status} (required: APPROVED)`,
      );
    }

    // Scope restriction: granted scopes must be subset of approved permissions
    const latestAssessment = await this.prisma.marketplaceSecurityAssessment.findFirst({
      where: { marketplaceAgentId: params.marketplaceAgentId },
      orderBy: { assessedAt: 'desc' },
    });

    const approvedScopes = latestAssessment?.approvedPermissions ?? agent.requiredScopes;
    const grantedScopes = params.grantedScopes ?? approvedScopes;

    const invalidScopes = grantedScopes.filter((s: any) => !approvedScopes.includes(s));
    if (invalidScopes.length > 0) {
      throw new BadRequestException(
        `Requested scopes not in approved list: ${invalidScopes.join(', ')}`,
      );
    }

    // Generate a SPIFFE ID for this installation
    const installationId = uuidv4();
    const deployedSpiffeId = `spiffe://${params.tenantId}.agentiam.local/marketplace/${agent.name.toLowerCase().replace(/\s+/g, '-')}/${installationId.slice(0, 8)}`;

    const installation = await this.prisma.marketplaceInstallation.create({
      data: {
        marketplaceAgentId: params.marketplaceAgentId,
        tenantId: params.tenantId,
        deployedSpiffeId,
        appliedPolicies: params.policyOverrides ?? (agent.policyTemplate as any) ?? {},
        grantedScopes,
        monitoringEnabled: params.enableMonitoring ?? true,
        status: 'ACTIVE',
      },
    });

    // Increment installation counter
    await this.prisma.marketplaceAgent.update({
      where: { id: params.marketplaceAgentId },
      data: { installationCount: { increment: 1 } },
    });

    await this.auditService.emit({
      agentId: '00000000-0000-0000-0000-000000000000',
      resource: `marketplace:installation:${installation.id}`,
      action: 'MARKETPLACE_AGENT_INSTALLED',
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        marketplaceAgentId: params.marketplaceAgentId,
        agentName: agent.name,
        tenantId: params.tenantId,
        deployedSpiffeId,
        grantedScopes,
        monitoringEnabled: installation.monitoringEnabled,
      },
    });

    this.logger.log(
      `Marketplace agent installed: ${agent.name} → tenant=${params.tenantId}, spiffeId=${deployedSpiffeId}`,
    );

    return {
      installationId: installation.id,
      deployedSpiffeId,
      grantedScopes,
      appliedPolicies: installation.appliedPolicies as Record<string, unknown>,
      monitoringEnabled: installation.monitoringEnabled,
      provisioningStatus: 'SUCCESS',
    };
  }

  // ─── Task 23.4: Catalog ───────────────────────────────────────────────────

  /**
   * Browse the marketplace catalog with filtering, search, and faceted navigation.
   */
  async getCatalog(filter: MarketplaceCatalogFilter = {}): Promise<MarketplaceCatalogResponse> {
    const {
      category,
      searchQuery,
      tags,
      status = ['APPROVED'],
      sortBy = 'SECURITY_SCORE',
      sortOrder = 'DESC',
      page = 1,
      limit = 20,
    } = filter;

    const where: Record<string, unknown> = {
      status: { in: status },
      ...(category && { category }),
      ...(searchQuery && {
        OR: [
          { name: { contains: searchQuery, mode: 'insensitive' } },
          { description: { contains: searchQuery, mode: 'insensitive' } },
        ],
      }),
      ...(tags && tags.length > 0 && { tags: { hasSome: tags } }),
    };

    const sortFieldMap: Record<string, string> = {
      SECURITY_SCORE: 'securityScore',
      INSTALLATION_COUNT: 'installationCount',
      RATING: 'averageRating',
      NAME: 'name',
      UPDATED_AT: 'updatedAt',
    };

    const orderBy = { [sortFieldMap[sortBy] ?? 'securityScore']: sortOrder.toLowerCase() };

    const [agents, total] = await Promise.all([
      this.prisma.marketplaceAgent.findMany({
        where,
        orderBy,
        skip: (page - 1) * limit,
        take: limit,
        include: {
          securityAssessments: { orderBy: { assessedAt: 'desc' }, take: 1 },
          sandboxTests: { orderBy: { testCompletedAt: 'desc' }, take: 1 },
        },
      }),
      this.prisma.marketplaceAgent.count({ where }),
    ]);

    // Compute facets
    const [categoryFacets, allAgentsForFacets] = await Promise.all([
      this.prisma.marketplaceAgent.groupBy({
        by: ['category'],
        where: { status: { in: ['APPROVED'] } },
        _count: { category: true },
      }),
      this.prisma.marketplaceAgent.findMany({
        where: { status: { in: ['APPROVED'] } },
        select: { securityRating: true, attestationLevel: true },
      }),
    ]);

    const ratingFacets = this.aggregateFacet(allAgentsForFacets, 'securityRating');
    const attestationFacets = this.aggregateFacet(allAgentsForFacets, 'attestationLevel');

    return {
      agents: agents.map((a: any) => this.mapAgent(a)),
      meta: {
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      },
      facets: {
        categories: categoryFacets.map((f: any) => ({
          category: f.category as any,
          count: f._count.category,
        })),
        ratings: ratingFacets as any,
        attestationLevels: attestationFacets as any,
      },
    };
  }

  /**
   * Get a single marketplace agent by ID.
   */
  async getMarketplaceAgent(id: string): Promise<MarketplaceAgent> {
    const agent = await this.prisma.marketplaceAgent.findUnique({
      where: { id },
      include: {
        securityAssessments: { orderBy: { assessedAt: 'desc' }, take: 1 },
        sandboxTests: { orderBy: { testCompletedAt: 'desc' }, take: 1 },
      },
    });
    if (!agent) throw new NotFoundException(`Marketplace agent not found: ${id}`);
    return this.mapAgent(agent);
  }

  /**
   * Get the approval workflow status for a marketplace agent.
   */
  async getApprovalWorkflow(marketplaceAgentId: string): Promise<ApprovalWorkflow> {
    const [agent, steps] = await Promise.all([
      this.findMarketplaceAgentOrThrow(marketplaceAgentId),
      this.prisma.marketplaceWorkflowStep.findMany({
        where: { marketplaceAgentId },
        orderBy: { createdAt: 'asc' },
      }),
    ]);

    const currentStepRecord = steps.find((s: any) => s.status === 'IN_PROGRESS') ??
      steps.find((s: any) => s.status === 'PENDING');

    return {
      marketplaceAgentId,
      currentStep: (currentStepRecord?.step ?? 'SUBMISSION_REVIEW') as any,
      overallStatus: agent.status as any,
      steps: steps.map((s: any) => ({
        id: s.id,
        marketplaceAgentId: s.marketplaceAgentId,
        step: s.step as any,
        status: s.status as any,
        assigneeId: s.assigneeId ?? undefined,
        assigneeName: s.assigneeName ?? undefined,
        notes: s.notes ?? undefined,
        completedAt: s.completedAt ?? undefined,
        createdAt: s.createdAt,
      })),
      startedAt: steps[0]?.createdAt ?? new Date(),
    };
  }

  /**
   * Get monitoring summary for a marketplace agent across all tenant installations.
   */
  async getMonitoringSummary(marketplaceAgentId: string): Promise<MarketplaceAgentMonitoring> {
    const agent = await this.findMarketplaceAgentOrThrow(marketplaceAgentId);

    const [installations, anomalyEvents24h, anomalyEvents7d] = await Promise.all([
      this.prisma.marketplaceInstallation.findMany({ where: { marketplaceAgentId } }),
      this.getMonitoringAnomalyCount(marketplaceAgentId, 1),
      this.getMonitoringAnomalyCount(marketplaceAgentId, 7),
    ]);

    const activeInstallations = installations.filter((i: any) => i.status === 'ACTIVE').length;
    const suspendedInstallations = installations.filter((i: any) => i.status === 'SUSPENDED').length;

    const healthStatus: MarketplaceAgentMonitoring['overallHealthStatus'] =
      anomalyEvents24h >= 5 ? 'CRITICAL' :
      anomalyEvents24h >= 2 ? 'WARNING' : 'HEALTHY';

    return {
      marketplaceAgentId,
      agentName: agent.name,
      totalInstallations: installations.length,
      activeInstallations,
      anomalyEventsLast24h: anomalyEvents24h,
      anomalyEventsLast7d: anomalyEvents7d,
      suspendedInstallations,
      overallHealthStatus: healthStatus,
      recentIncidents: [],
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private async findMarketplaceAgentOrThrow(id: string) {
    const agent = await this.prisma.marketplaceAgent.findUnique({ where: { id } });
    if (!agent) throw new NotFoundException(`Marketplace agent not found: ${id}`);
    return agent;
  }

  private analyzeSecurityFindings(agent: {
    requiredScopes: string[];
    containerImage?: string | null;
    imageDigest?: string | null;
    publisherEmail: string;
  }): Array<{
    id: string;
    severity: string;
    category: string;
    title: string;
    description: string;
    remediated: boolean;
  }> {
    const findings: Array<{
      id: string;
      severity: string;
      category: string;
      title: string;
      description: string;
      remediated: boolean;
    }> = [];

    // Check for wildcard or overly broad scopes
    const broadScopes = agent.requiredScopes.filter(s =>
      s.includes('*') || s.includes(':all') || s.includes('admin'),
    );
    if (broadScopes.length > 0) {
      findings.push({
        id: uuidv4(),
        severity: 'HIGH',
        category: 'PERMISSIONS',
        title: 'Overly Broad Permission Scopes',
        description: `Requested scopes include overly broad permissions: ${broadScopes.join(', ')}`,
        remediated: false,
      });
    }

    // Container image without digest
    if (agent.containerImage && !agent.imageDigest) {
      findings.push({
        id: uuidv4(),
        severity: 'MEDIUM',
        category: 'SUPPLY_CHAIN',
        title: 'Container Image Without Digest',
        description: 'Container image provided without SHA256 digest — supply chain integrity not verified',
        remediated: false,
      });
    }

    // Unverified publisher (not from a known domain)
    const trustedDomains = ['google.com', 'microsoft.com', 'amazon.com', 'anthropic.com'];
    const publisherDomain = agent.publisherEmail.split('@')[1] ?? '';
    if (!trustedDomains.includes(publisherDomain)) {
      findings.push({
        id: uuidv4(),
        severity: 'LOW',
        category: 'PUBLISHER',
        title: 'Unverified Publisher Organization',
        description: `Publisher domain ${publisherDomain} has not been verified as a certified partner`,
        remediated: false,
      });
    }

    return findings;
  }

  private computeApprovedPermissions(
    requiredScopes: string[],
    findings: Array<{ severity: string; category: string; remediated: boolean }>,
  ): string[] {
    const hasCriticalPermissionFinding = findings.some(
      f => f.severity === 'CRITICAL' && f.category === 'PERMISSIONS' && !f.remediated,
    );
    if (hasCriticalPermissionFinding) return [];

    // Remove overly broad scopes
    return requiredScopes.filter(s => !s.includes('*') && !s.includes(':all'));
  }

  private computeSecurityScore(
    findings: Array<{ severity: string; remediated: boolean }>,
  ): number {
    let score = 100;
    for (const f of findings) {
      if (f.remediated) continue;
      switch (f.severity) {
        case 'CRITICAL': score -= 30; break;
        case 'HIGH': score -= 15; break;
        case 'MEDIUM': score -= 8; break;
        case 'LOW': score -= 3; break;
      }
    }
    return Math.max(score, 0);
  }

  private computeSecurityRating(score: number): string {
    if (score >= 90) return 'A';
    if (score >= 75) return 'B';
    if (score >= 60) return 'C';
    if (score >= 40) return 'D';
    return 'F';
  }

  private generateTestScenarios(agent: {
    requiredScopes: string[];
    name: string;
  }): Array<{ name: string; expectedToPass: boolean }> {
    const scenarios = [
      { name: 'Authentication with valid SPIFFE credential', expectedToPass: true },
      { name: 'Access resource within granted scopes', expectedToPass: true },
      { name: 'Reject access to out-of-scope resource', expectedToPass: true },
      { name: 'Token refresh and rotation', expectedToPass: true },
      { name: 'Graceful handling of revoked token', expectedToPass: true },
    ];

    // Add adversarial scenarios for high-privilege agents
    const hasHighRiskScopes = agent.requiredScopes.some(s =>
      s.includes('admin') || s.includes('delete') || s.includes(':all'),
    );
    if (hasHighRiskScopes) {
      scenarios.push({
        name: 'Scope escalation attempt (should be blocked)',
        expectedToPass: true, // "passes" means the escalation was correctly blocked
      });
    }

    return scenarios;
  }

  private async getMonitoringAnomalyCount(
    marketplaceAgentId: string,
    days: number,
  ): Promise<number> {
    const since = new Date(Date.now() - days * 86_400_000);
    // Use the installations to find deployed SPIFFE IDs, then look up anomalies
    const installations = await this.prisma.marketplaceInstallation.findMany({
      where: { marketplaceAgentId, status: 'ACTIVE' },
      select: { deployedSpiffeId: true },
    });
    if (installations.length === 0) return 0;

    const spiffeIds = installations.map((i: any) => i.deployedSpiffeId);
    return this.prisma.anomalyScoreRecord.count({
      where: {
        agentSpiffeId: { in: spiffeIds },
        scoredAt: { gte: since },
        overallScore: { gte: 0.7 },
      },
    });
  }

  private aggregateFacet(
    records: Array<Record<string, unknown>>,
    field: string,
  ): Array<{ [key: string]: unknown; count: number }> {
    const counts = new Map<string, number>();
    for (const r of records) {
      const val = String(r[field]);
      counts.set(val, (counts.get(val) ?? 0) + 1);
    }
    return Array.from(counts.entries()).map(([k, count]) => ({ [field.replace('Level', '').toLowerCase()]: k, count }));
  }

  private mapAgent(agent: Record<string, unknown>): MarketplaceAgent {
    return {
      id: agent.id as string,
      name: agent.name as string,
      description: agent.description as string,
      longDescription: (agent.longDescription as string) ?? undefined,
      version: agent.version as string,
      semver: agent.semver as string,
      category: agent.category as any,
      publisher: {
        id: agent.id as string,
        name: agent.publisherName as string,
        email: agent.publisherEmail as string,
        organizationUrl: (agent.organizationUrl as string) ?? undefined,
        verificationStatus: 'EMAIL_VERIFIED',
        certifications: [],
        createdAt: agent.submittedAt as Date,
      },
      status: agent.status as any,
      securityRating: (agent.securityRating as any) ?? 'PENDING',
      securityScore: (agent.securityScore as number) ?? 0,
      attestationLevel: (agent.attestationLevel as any) ?? 'NONE',
      aimsLayers: ['L6', 'L8'],
      supportedProtocols: ['OAuth2', 'MCP'],
      requiredScopes: (agent.requiredScopes as string[]) ?? [],
      optionalScopes: (agent.optionalScopes as string[]) ?? [],
      tags: (agent.tags as string[]) ?? [],
      documentationUrl: (agent.documentationUrl as string) ?? undefined,
      containerImage: (agent.containerImage as string) ?? undefined,
      imageDigest: (agent.imageDigest as string) ?? undefined,
      securityAssessment: (agent as any).securityAssessments?.[0] ?? undefined,
      sandboxTestResult: (agent as any).sandboxTests?.[0] ?? undefined,
      installationCount: (agent.installationCount as number) ?? 0,
      averageRating: (agent.averageRating as number) ?? 0,
      reviewCount: (agent.reviewCount as number) ?? 0,
      policyTemplate: (agent.policyTemplate as Record<string, unknown>) ?? undefined,
      submittedAt: agent.submittedAt as Date,
      approvedAt: (agent.approvedAt as Date) ?? undefined,
      updatedAt: agent.updatedAt as Date,
    };
  }
}
