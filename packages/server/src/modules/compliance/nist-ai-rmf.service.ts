import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import type { NistAiRmfMapping } from '@agentiam/shared';

/**
 * NIST AI RMF Alignment Service — Sprint 18 Task 18.5
 *
 * Provides comprehensive mapping of AgentIAM platform controls to the
 * NIST AI Risk Management Framework (AI RMF 1.0) categories and sub-categories.
 *
 * The NIST AI RMF is organized into four core functions:
 *  - GOVERN: Organizational practices and culture for responsible AI
 *  - MAP:    Identify AI risks and categorize context
 *  - MEASURE: Analyze and assess AI risks with metrics
 *  - MANAGE: Prioritize and address AI risks
 *
 * This service:
 *  1. Returns the complete control-to-RMF mapping with coverage status
 *  2. Identifies coverage gaps and partial implementations
 *  3. Generates a roadmap for filling identified gaps
 *  4. Provides an overall NIST AI RMF compliance score
 *
 * Per FR-16 (AIMS Layer 9): "NIST AI RMF alignment mapping."
 * Per sprint task 18.5 acceptance criteria:
 *  - Mapping document generated
 *  - Coverage gaps identified
 *  - Roadmap items created for gaps
 */
@Injectable()
export class NistAiRmfService {
  private readonly logger = new Logger(NistAiRmfService.name);

  /**
   * Complete NIST AI RMF 1.0 control mapping for AgentIAM platform.
   *
   * Coverage status:
   *  FULL    — Platform fully implements this control
   *  PARTIAL — Platform partially implements; gaps noted
   *  GAP     — Not yet implemented; included in roadmap
   */
  private readonly controlMappings: NistAiRmfMapping[] = [
    // ─── GOVERN Function ───────────────────────────────────────────────────

    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 1.1 — Policies, processes, procedures, and practices across the organization',
      platformControl: 'Policy-as-Code (OPA/Rego, Cedar, AuthZEN); policy versioning with Git integration and PR-based review',
      coverageStatus: 'FULL',
      implementedBy: ['PolicyEngineModule', 'CedarPolicyModule', 'PolicyVersioningModule', 'PolicyGitModule'],
      notes: 'Sprint 12 + Sprint 18 Task 18.4',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 1.2 — Accountability for AI risk management',
      platformControl: 'Human sponsor linkage for every agent; accountability chain in audit trail; agent registry with sponsor field',
      coverageStatus: 'FULL',
      implementedBy: ['AgentRegistryModule', 'AuditModule'],
      notes: 'Sprint 1-2: every agent linked to human sponsor per IETF draft',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 1.3 — AI risk and impact assessment is integrated into broader organizational risk governance',
      platformControl: 'FAIR risk quantification per agent; EU AI Act risk classification; risk score dashboard integration',
      coverageStatus: 'PARTIAL',
      implementedBy: ['ComplianceModule (EU AI Act)', 'BehavioralAnomalyModule'],
      notes: 'FAIR quantification planned for Sprint 23 (Phase 4); EU AI Act classification available',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 2.1 — Roles and responsibilities for AI risk management',
      platformControl: 'Tiered autonomy levels (OBSERVATION_ONLY to FULLY_AUTONOMOUS); CIBA human-in-the-loop escalation; Guardian Agent supervisory role',
      coverageStatus: 'FULL',
      implementedBy: ['TieredAutonomyModule', 'CibaModule', 'GuardianModule'],
      notes: 'Sprint 12 (tiered autonomy), Sprint 10 (CIBA), Sprint 16 (Guardian API)',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 3.1 — AI risk management is prioritized based on impact',
      platformControl: 'Risk-based escalation policies; behavioral anomaly risk scoring; EU AI Act risk tier classification',
      coverageStatus: 'FULL',
      implementedBy: ['CibaModule', 'BehavioralAnomalyModule', 'ComplianceModule'],
      notes: 'Risk-based CIBA escalation triggers; anomaly scoring 0-100',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 4.1 — Organizational teams are committed to AI transparency',
      platformControl: 'Tamper-evident audit logs with IETF-mandated fields; forensic chain reconstruction; SIEM integration',
      coverageStatus: 'FULL',
      implementedBy: ['AuditModule', 'ForensicModule', 'SiemModule'],
      notes: 'Sprint 2 (audit), Sprint 17 (forensic chain), Sprint 16 (SIEM)',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 5.1 — Organizational policies on privacy are in place',
      platformControl: 'Claim minimization (FR-17); opaque token preference; PII stripping in cross-domain exchanges',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule (Privacy Controls)'],
      notes: 'Sprint 17 Task 17.5: IETF draft Section 10.8 privacy controls',
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 6.1 — Policies and procedures for third-party entities',
      platformControl: 'Shadow agent discovery; quarantine-before-register enforcement; Dynamic Client Registration controls',
      coverageStatus: 'PARTIAL',
      implementedBy: ['ShadowAgentDiscoveryModule', 'GatewayModule'],
      notes: 'Third-party agent marketplace governance planned for Sprint 23',
    },

    // ─── MAP Function ───────────────────────────────────────────────────────

    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 1.1 — Context is established for the AI risk assessment',
      platformControl: 'WIMSE/SPIFFE identity; capability manifest; deployment environment; trust domain classification',
      coverageStatus: 'FULL',
      implementedBy: ['AgentRegistryModule', 'SpireModule', 'AttestationModule'],
      notes: 'Sprint 1-4: AIMS Layers 1-4',
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 1.5 — Organizational risk tolerances are established',
      platformControl: 'Configurable anomaly thresholds; CIBA escalation policies; tiered autonomy level assignment',
      coverageStatus: 'FULL',
      implementedBy: ['BehavioralAnomalyModule', 'CibaModule', 'TieredAutonomyModule'],
      notes: 'Configurable thresholds per agent and global policy',
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 2.1 — Scientific findings are used to inform AI risk',
      platformControl: 'IETF draft-klrc-aiagent-auth-00 alignment; WIMSE/SPIFFE standards; OpenID SSF',
      coverageStatus: 'FULL',
      implementedBy: ['ALL_MODULES'],
      notes: 'Platform is normatively aligned with IETF agent auth draft (March 2026)',
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 2.3 — AI risk categories are mapped to organizational context',
      platformControl: 'EU AI Act risk tier classification (UNACCEPTABLE/HIGH/LIMITED/MINIMAL); behavioral anomaly risk scoring',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule (EU AI Act)', 'BehavioralAnomalyModule'],
      notes: 'Sprint 17 Task 17.4: EU AI Act Annex III classification',
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 3.5 — Practices and personnel are in place to identify risks in AI systems',
      platformControl: 'Guardian Agent API; behavioral anomaly detection; SSF/CAEP continuous access evaluation',
      coverageStatus: 'FULL',
      implementedBy: ['GuardianModule', 'BehavioralAnomalyModule', 'SsfModule'],
      notes: 'Sprint 14 (anomaly), Sprint 16 (Guardian), Sprint 13 (SSF)',
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 5.1 — AI risk and benefits are continuously monitored',
      platformControl: 'OpenID SSF continuous monitoring; shadow agent discovery; access review campaigns',
      coverageStatus: 'FULL',
      implementedBy: ['SsfModule', 'ShadowAgentDiscoveryModule', 'AccessReviewModule'],
      notes: 'Sprint 13 (SSF), Sprint 15 (shadow), Sprint 18 Task 18.1 (access review)',
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 5.2 — AI risk and benefits are communicated',
      platformControl: 'Compliance dashboard; SIEM integration; forensic reports',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule', 'SiemModule', 'ForensicModule'],
      notes: 'Dashboard + SIEM + forensic chain reconstruction',
    },

    // ─── MEASURE Function ───────────────────────────────────────────────────

    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 1.1 — Methods to map AI risks are in place',
      platformControl: 'AIMS 9-layer framework implementation; per-layer control tracing; compliance mapping',
      coverageStatus: 'FULL',
      implementedBy: ['ALL_MODULES'],
      notes: 'Full AIMS Layer 1-9 implementation across Sprints 1-18',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 2.1 — Evaluations involve domain experts',
      platformControl: 'Human sponsor accountability; CIBA human-in-the-loop; Guardian Agent supervisory system',
      coverageStatus: 'FULL',
      implementedBy: ['CibaModule', 'GuardianModule'],
      notes: 'CIBA brings human experts into authorization decisions for high-risk actions',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 2.5 — Privacy risks are assessed',
      platformControl: 'Claim minimization; opaque token preference; PII stripping in cross-domain; GDPR/DPDPA consent tracking',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule (Privacy Controls)', 'ComplianceModule (GDPR)'],
      notes: 'Sprint 17 Tasks 17.3, 17.5: IETF §10.8 privacy requirements',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 2.6 — AI systems are tested',
      platformControl: 'Policy simulation tool (what-if analysis against 30d history); attestation verification',
      coverageStatus: 'FULL',
      implementedBy: ['PolicySimulationModule', 'AttestationModule'],
      notes: 'Sprint 18 Task 18.3: policy simulation before deployment',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 2.8 — Risks are continuously monitored',
      platformControl: 'Behavioral anomaly baseline learning; drift detection; threat pattern detection',
      coverageStatus: 'FULL',
      implementedBy: ['BehavioralAnomalyModule'],
      notes: 'Sprint 14: ML baseline, drift detection, threat patterns, CIBA escalation',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 2.9 — Risk assessment findings are documented',
      platformControl: 'Tamper-evident audit trail with all IETF-mandated fields; compliance evidence packages',
      coverageStatus: 'FULL',
      implementedBy: ['AuditModule', 'ForensicModule', 'ComplianceModule'],
      notes: 'FR-12: IETF-mandated audit fields; SOX evidence packages',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 3.3 — AI system performance is monitored',
      platformControl: 'Behavioral anomaly scoring; gateway metrics; SSF remediation latency tracking',
      coverageStatus: 'FULL',
      implementedBy: ['BehavioralAnomalyModule', 'GatewayModule', 'SsfModule'],
      notes: 'P99 latency targets per NFRs: < 50ms auth, < 15ms token issuance',
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 4.1 — Deployment decisions include evaluation of risks',
      platformControl: 'Workload attestation before credential issuance; tiered autonomy review; policy simulation pre-deployment',
      coverageStatus: 'FULL',
      implementedBy: ['AttestationModule', 'TieredAutonomyModule', 'PolicySimulationModule'],
      notes: 'Multi-attestation for high-risk; simulation validates policies before deploy',
    },

    // ─── MANAGE Function ───────────────────────────────────────────────────

    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 1.1 — AI risk management is integrated into processes',
      platformControl: 'AIMS Layer 8-9 policy and compliance enforcement; SOX SoD integration; HIPAA minimum-necessary',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule', 'PolicyEngineModule'],
      notes: 'Sprint 17: full regulatory compliance automation',
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 1.3 — Responses to AI risks are prioritized',
      platformControl: 'Guardian Agent emergency revocation; SSF/CAEP auto-remediation; anomaly-triggered CIBA escalation',
      coverageStatus: 'FULL',
      implementedBy: ['GuardianModule', 'SsfModule', 'BehavioralAnomalyModule'],
      notes: 'Emergency revocation < 30s per FR-11; auto-remediation on CAEP signals',
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 2.2 — Contingency responses are developed',
      platformControl: 'Access revocation via SSF; credential rotation on compromise; orphan agent auto-suspension',
      coverageStatus: 'FULL',
      implementedBy: ['GuardianModule', 'CredentialManagerModule', 'AccessReviewModule'],
      notes: 'Sprint 18 Task 18.2: orphan detection + auto-suspension; Sprint 16: emergency revocation',
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 2.4 — AI risk management actions are monitored and tracked',
      platformControl: 'Access review campaigns with decision audit trail; orphan detection event tracking; compliance dashboard',
      coverageStatus: 'FULL',
      implementedBy: ['AccessReviewModule', 'ComplianceModule'],
      notes: 'Sprint 18 Tasks 18.1, 18.2: access review + orphan detection',
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 3.1 — AI risks are prioritized based on impact',
      platformControl: 'Risk-based access review ordering (high-risk agents reviewed first); EU AI Act tier-based controls',
      coverageStatus: 'FULL',
      implementedBy: ['AccessReviewModule', 'ComplianceModule (EU AI Act)'],
      notes: 'Access review items sorted by risk score descending; UNACCEPTABLE tier blocked',
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 4.1 — Risk treatment approaches are monitored',
      platformControl: 'Policy simulation before deployment; Git-integrated policy review workflow; rollback capability',
      coverageStatus: 'FULL',
      implementedBy: ['PolicySimulationModule', 'PolicyGitModule', 'PolicyVersioningModule'],
      notes: 'Sprint 18 Tasks 18.3, 18.4: full policy governance lifecycle',
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 4.2 — Processes for AI incident response are in place',
      platformControl: 'HIPAA breach notification automation; SOX evidence packages; forensic chain reconstruction; SIEM integration',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule', 'ForensicModule', 'SiemModule'],
      notes: 'Sprint 16-17: SIEM + forensic + compliance automation',
    },
  ];

  constructor(private readonly prisma: PrismaService) {
    this.logger.log(
      `NIST AI RMF service initialized (${this.controlMappings.length} control mappings)`,
    );
  }

  /**
   * Get all NIST AI RMF control mappings, optionally filtered by category.
   */
  getMappings(category?: string): NistAiRmfMapping[] {
    if (category) {
      return this.controlMappings.filter(
        (m) => m.nistCategory.toUpperCase() === category.toUpperCase(),
      );
    }
    return this.controlMappings;
  }

  /**
   * Get coverage statistics per NIST AI RMF function.
   */
  getCoverageStats(): {
    overall: { total: number; full: number; partial: number; gap: number; coverageScore: number };
    byCategory: Array<{
      category: string;
      total: number;
      full: number;
      partial: number;
      gap: number;
      coverageScore: number;
    }>;
  } {
    const categories = ['GOVERN', 'MAP', 'MEASURE', 'MANAGE'];

    const byCategory = categories.map((category) => {
      const controls = this.controlMappings.filter((m) => m.nistCategory === category);
      const full = controls.filter((c) => c.coverageStatus === 'FULL').length;
      const partial = controls.filter((c) => c.coverageStatus === 'PARTIAL').length;
      const gap = controls.filter((c) => c.coverageStatus === 'GAP').length;
      const total = controls.length;
      const coverageScore = total > 0
        ? Math.round(((full + partial * 0.5) / total) * 100)
        : 100;

      return { category, total, full, partial, gap, coverageScore };
    });

    const totalControls = this.controlMappings.length;
    const totalFull = this.controlMappings.filter((c) => c.coverageStatus === 'FULL').length;
    const totalPartial = this.controlMappings.filter((c) => c.coverageStatus === 'PARTIAL').length;
    const totalGap = this.controlMappings.filter((c) => c.coverageStatus === 'GAP').length;
    const overallScore = totalControls > 0
      ? Math.round(((totalFull + totalPartial * 0.5) / totalControls) * 100)
      : 100;

    return {
      overall: {
        total: totalControls,
        full: totalFull,
        partial: totalPartial,
        gap: totalGap,
        coverageScore: overallScore,
      },
      byCategory,
    };
  }

  /**
   * Get identified coverage gaps with roadmap items.
   *
   * Returns all PARTIAL and GAP controls with suggested remediation.
   */
  getGapAnalysis(): {
    gaps: Array<{
      category: string;
      subCategory: string;
      platformControl: string;
      coverageStatus: 'PARTIAL' | 'GAP';
      notes?: string;
      roadmapItem: string;
      estimatedSprint: number;
    }>;
    totalGaps: number;
    totalPartial: number;
    priorityRecommendations: string[];
  } {
    const gaps = this.controlMappings
      .filter((m) => m.coverageStatus === 'PARTIAL' || m.coverageStatus === 'GAP')
      .map((m) => ({
        category: m.nistCategory,
        subCategory: m.nistSubCategory,
        platformControl: m.platformControl,
        coverageStatus: m.coverageStatus as 'PARTIAL' | 'GAP',
        notes: m.notes,
        roadmapItem: this.generateRoadmapItem(m),
        estimatedSprint: this.estimateRoadmapSprint(m),
      }));

    return {
      gaps,
      totalGaps: gaps.filter((g) => g.coverageStatus === 'GAP').length,
      totalPartial: gaps.filter((g) => g.coverageStatus === 'PARTIAL').length,
      priorityRecommendations: [
        'Implement FAIR risk quantification per agent (Sprint 23) to close GOVERN 1.3',
        'Build third-party agent marketplace governance (Sprint 23) to close GOVERN 6.1',
        'Ensure full NIST AI RMF attestation report generation is automated post-Sprint 18',
      ],
    };
  }

  /**
   * Generate the full alignment report document.
   *
   * Produces a structured mapping document linking every AgentIAM platform
   * control to its NIST AI RMF sub-category with coverage evidence.
   */
  generateAlignmentReport(): {
    reportTitle: string;
    generatedAt: Date;
    platformVersion: string;
    frameworkVersion: string;
    coverageSummary: ReturnType<NistAiRmfService['getCoverageStats']>;
    gapAnalysis: ReturnType<NistAiRmfService['getGapAnalysis']>;
    controlMappings: NistAiRmfMapping[];
    complianceStatement: string;
  } {
    const coverage = this.getCoverageStats();
    const gaps = this.getGapAnalysis();

    const complianceStatement =
      coverage.overall.coverageScore >= 90
        ? `AgentIAM achieves ${coverage.overall.coverageScore}% NIST AI RMF alignment with ${coverage.overall.full} controls fully implemented. The platform demonstrates strong alignment with the NIST AI RMF through its AIMS-aligned architecture implementing all four core functions (GOVERN, MAP, MEASURE, MANAGE).`
        : `AgentIAM achieves ${coverage.overall.coverageScore}% NIST AI RMF alignment. ${gaps.totalGaps} gap(s) and ${gaps.totalPartial} partial implementation(s) identified with remediation roadmap items created.`;

    this.logger.log(
      `NIST AI RMF alignment report generated: ${coverage.overall.coverageScore}% coverage (${coverage.overall.full}/${coverage.overall.total} full, ${coverage.overall.partial} partial, ${coverage.overall.gap} gaps)`,
    );

    return {
      reportTitle: 'AgentIAM Platform — NIST AI Risk Management Framework Alignment Report',
      generatedAt: new Date(),
      platformVersion: 'Sprint 18 (Phase 3 Complete)',
      frameworkVersion: 'NIST AI RMF 1.0 (January 2023)',
      coverageSummary: coverage,
      gapAnalysis: gaps,
      controlMappings: this.controlMappings,
      complianceStatement,
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private generateRoadmapItem(mapping: NistAiRmfMapping): string {
    if (mapping.nistSubCategory.includes('GOVERN 1.3')) {
      return 'Implement FAIR risk quantification per agent (Monte Carlo simulation; LEF + LM calculation)';
    }
    if (mapping.nistSubCategory.includes('GOVERN 6.1')) {
      return 'Build third-party agent marketplace governance with sandbox testing and approval workflows';
    }
    return `Expand implementation to achieve full coverage for: ${mapping.nistSubCategory}`;
  }

  private estimateRoadmapSprint(mapping: NistAiRmfMapping): number {
    // Map gaps to Phase 4 sprints
    if (mapping.nistSubCategory.includes('GOVERN 1.3')) return 23;
    if (mapping.nistSubCategory.includes('GOVERN 6.1')) return 23;
    return 24; // Default: Sprint 24 for any unspecified gaps
  }
}
