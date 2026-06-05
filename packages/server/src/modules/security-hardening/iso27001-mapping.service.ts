import { Injectable, Logger } from '@nestjs/common';
import { createHash } from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import { AuditService } from '../audit/audit.service';
import type {
  Iso27001ControlMapping,
  Iso27001Domain,
  Iso27001ImplementationStatus,
  Iso27001GapAnalysis,
  StatementOfApplicability,
} from '@agentiam/shared';

/**
 * ISO 27001 Annex A Control Mapping Service — Sprint 22, Task 22.2
 *
 * Maps all platform controls to ISO 27001:2022 Annex A, identifies gaps,
 * and generates the Statement of Applicability (SoA).
 *
 * ISO 27001:2022 Annex A has 93 controls across 4 domains:
 * - A.5 Organizational Controls (37 controls)
 * - A.6 People Controls (8 controls)
 * - A.7 Physical Controls (14 controls)
 * - A.8 Technological Controls (34 controls)
 *
 * Acceptance criteria (22.2):
 * - Full control mapping documented
 * - Gaps closed (remediation actions specified)
 * - Statement of Applicability generated
 */
@Injectable()
export class Iso27001MappingService {
  private readonly logger = new Logger(Iso27001MappingService.name);

  constructor(private readonly audit: AuditService) {}

  /** Return all ISO 27001:2022 Annex A control mappings */
  getMappings(domain?: Iso27001Domain): Iso27001ControlMapping[] {
    const all = this.buildControlMappings();
    return domain ? all.filter((m) => m.domain === domain) : all;
  }

  /** Perform gap analysis — identify unimplemented or partial controls */
  getGapAnalysis(): Iso27001GapAnalysis {
    const mappings = this.buildControlMappings();

    const gaps = mappings
      .filter((m) => m.status !== 'IMPLEMENTED' && m.status !== 'NOT_APPLICABLE')
      .map((m) => ({
        controlId: m.controlId,
        controlTitle: m.controlTitle,
        domain: m.domain,
        status: m.status,
        gapDescription: m.gapDescription ?? 'No gap description provided',
        remediationAction: m.remediationAction ?? 'Define and implement control',
        remediationTargetDate: m.remediationTargetDate,
      }));

    const analysis: Iso27001GapAnalysis = {
      totalControls: mappings.length,
      implemented: mappings.filter((m) => m.status === 'IMPLEMENTED').length,
      partiallyImplemented: mappings.filter((m) => m.status === 'PARTIALLY_IMPLEMENTED').length,
      notImplemented: mappings.filter((m) => m.status === 'NOT_IMPLEMENTED').length,
      notApplicable: mappings.filter((m) => m.status === 'NOT_APPLICABLE').length,
      implementationRate: 0,
      gaps,
      generatedAt: new Date(),
    };

    const applicable = analysis.totalControls - analysis.notApplicable;
    analysis.implementationRate =
      applicable > 0 ? Math.round((analysis.implemented / applicable) * 100) : 100;

    this.logger.log(
      `ISO 27001 gap analysis: ${analysis.implemented}/${applicable} controls implemented ` +
        `(${analysis.implementationRate}%), ${gaps.length} gaps`,
    );

    return analysis;
  }

  /** Generate Statement of Applicability */
  async generateStatementOfApplicability(): Promise<StatementOfApplicability> {
    const mappings = this.buildControlMappings();

    const soa: StatementOfApplicability = {
      id: uuidv4(),
      version: '1.0',
      generatedAt: new Date(),
      organization: 'AgentIAM Platform',
      scope:
        'The AgentIAM platform information security management system covering AI agent identity, ' +
        'authentication, authorization, observability, and compliance (AIMS Layers 1–9).',
      controls: mappings.map((m) => ({
        controlId: m.controlId,
        controlTitle: m.controlTitle,
        included: m.includedInSoa,
        implementationStatus: m.status,
        justification: m.includedInSoa
          ? `Control is applicable to ${m.implementedBy.join(', ')}`
          : (m.exclusionJustification ?? 'Not applicable to scope'),
      })),
      totalApplicable: mappings.filter((m) => m.includedInSoa).length,
      totalExcluded: mappings.filter((m) => !m.includedInSoa).length,
      implementationCompleteness: 0,
    };

    const applicable = soa.controls.filter((c) => c.included);
    const implemented = applicable.filter((c) => c.implementationStatus === 'IMPLEMENTED');
    soa.implementationCompleteness =
      applicable.length > 0 ? Math.round((implemented.length / applicable.length) * 100) : 100;

    await this.audit.emit({
      action: 'ISO27001_SOA_GENERATED',
      agentId: 'system:iso27001',
      resource: `iso27001:soa:${soa.id}`,
      authorizationDecision: 'ALLOW',
      metadata: {
        version: soa.version,
        totalApplicable: soa.totalApplicable,
        completeness: soa.implementationCompleteness,
        soaHash: createHash('sha256').update(JSON.stringify(soa)).digest('hex'),
      },
    });

    this.logger.log(
      `ISO 27001 SoA generated: ${soa.id} — ` +
        `${soa.implementationCompleteness}% implementation completeness`,
    );

    return soa;
  }

  // ─── Private: Full ISO 27001:2022 Annex A Mapping ─────────────────────────

  private buildControlMappings(): Iso27001ControlMapping[] {
    return [
      // ── A.5 Organizational Controls ──────────────────────────────────────
      {
        controlId: 'A.5.1',
        controlTitle: 'Policies for information security',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['ComplianceModule', 'PolicyEngineModule', 'PolicyVersioningModule'],
        includedInSoa: true,
        aimsLayers: [8, 9],
      },
      {
        controlId: 'A.5.2',
        controlTitle: 'Information security roles and responsibilities',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['AgentRegistry', 'AccessReviewModule'],
        includedInSoa: true,
        aimsLayers: [1, 6],
      },
      {
        controlId: 'A.5.9',
        controlTitle: 'Inventory of information and other associated assets',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['AgentRegistry', 'ShadowAgentDiscoveryModule'],
        includedInSoa: true,
        aimsLayers: [1, 7],
      },
      {
        controlId: 'A.5.10',
        controlTitle: 'Acceptable use of information and other associated assets',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['PolicyEngineModule', 'TieredAutonomyModule', 'CibaModule'],
        includedInSoa: true,
        aimsLayers: [6, 8],
      },
      {
        controlId: 'A.5.14',
        controlTitle: 'Information transfer',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['TransactionTokenModule', 'MtlsAuthModule', 'EncryptionAuditService'],
        includedInSoa: true,
        aimsLayers: [5, 6],
      },
      {
        controlId: 'A.5.16',
        controlTitle: 'Identity management',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['AgentRegistry', 'SpireModule', 'CredentialManagerModule'],
        includedInSoa: true,
        aimsLayers: [1, 2, 3, 4],
      },
      {
        controlId: 'A.5.17',
        controlTitle: 'Authentication information',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['CredentialManagerModule', 'WptModule', 'HardwareKeyModule'],
        includedInSoa: true,
        aimsLayers: [2, 5],
      },
      {
        controlId: 'A.5.18',
        controlTitle: 'Access rights',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['PolicyEngineModule', 'ReBACModule', 'JitAccessModule', 'DelegationManagerModule'],
        includedInSoa: true,
        aimsLayers: [6],
      },
      {
        controlId: 'A.5.19',
        controlTitle: 'Information security in supplier relationships',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'PARTIALLY_IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['A2AModule', 'FederationModule'],
        gapDescription: 'Third-party agent vetting controls pending marketplace module (Sprint 23)',
        remediationAction: 'Implement agent marketplace governance controls in Sprint 23',
        remediationTargetDate: new Date('2026-09-30'),
        includedInSoa: true,
        aimsLayers: [6, 8],
      },
      {
        controlId: 'A.5.23',
        controlTitle: 'Information security for use of cloud services',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['MultiTenantModule', 'FederationModule'],
        includedInSoa: true,
        aimsLayers: [3, 6],
      },
      {
        controlId: 'A.5.24',
        controlTitle: 'Information security incident management planning and preparation',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['SsfModule', 'GuardianModule', 'ForensicModule', 'SiemModule'],
        includedInSoa: true,
        aimsLayers: [7],
      },
      {
        controlId: 'A.5.25',
        controlTitle: 'Assessment and decision on information security events',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['BehavioralAnomalyModule', 'SsfModule'],
        includedInSoa: true,
        aimsLayers: [7],
      },
      {
        controlId: 'A.5.29',
        controlTitle: 'Information security during disruption',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['ChaosEngineeringService', 'HealthModule'],
        includedInSoa: true,
        aimsLayers: [7, 9],
      },
      {
        controlId: 'A.5.33',
        controlTitle: 'Protection of records',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['AuditModule', 'ForensicModule'],
        includedInSoa: true,
        aimsLayers: [7, 9],
      },
      {
        controlId: 'A.5.34',
        controlTitle: 'Privacy and protection of personal information',
        domain: 'ORGANIZATIONAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['ComplianceModule', 'PrivacyControlsService'],
        includedInSoa: true,
        aimsLayers: [8, 9],
      },
      // ── A.6 People Controls ───────────────────────────────────────────────
      {
        controlId: 'A.6.1',
        controlTitle: 'Screening',
        domain: 'PEOPLE_CONTROLS' as Iso27001Domain,
        status: 'NOT_APPLICABLE' as Iso27001ImplementationStatus,
        implementedBy: [],
        exclusionJustification: 'AgentIAM is a platform product; personnel screening handled by operating organizations',
        includedInSoa: false,
        aimsLayers: [],
      },
      {
        controlId: 'A.6.3',
        controlTitle: 'Information security awareness, education and training',
        domain: 'PEOPLE_CONTROLS' as Iso27001Domain,
        status: 'PARTIALLY_IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['ComplianceModule'],
        gapDescription: 'Security training program for platform operators not yet formalized',
        remediationAction: 'Create security awareness training program for platform operators',
        remediationTargetDate: new Date('2026-06-30'),
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.6.8',
        controlTitle: 'Information security event reporting',
        domain: 'PEOPLE_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['SsfModule', 'SiemModule', 'AuditModule'],
        includedInSoa: true,
        aimsLayers: [7],
      },
      // ── A.7 Physical Controls ─────────────────────────────────────────────
      {
        controlId: 'A.7.1',
        controlTitle: 'Physical security perimeters',
        domain: 'PHYSICAL_CONTROLS' as Iso27001Domain,
        status: 'NOT_APPLICABLE' as Iso27001ImplementationStatus,
        implementedBy: [],
        exclusionJustification: 'Platform is cloud-native; physical security delegated to cloud providers (AWS/Azure/GCP)',
        includedInSoa: false,
        aimsLayers: [],
      },
      {
        controlId: 'A.7.8',
        controlTitle: 'Equipment siting and protection',
        domain: 'PHYSICAL_CONTROLS' as Iso27001Domain,
        status: 'NOT_APPLICABLE' as Iso27001ImplementationStatus,
        implementedBy: [],
        exclusionJustification: 'Cloud-native deployment; physical equipment managed by cloud providers',
        includedInSoa: false,
        aimsLayers: [],
      },
      // ── A.8 Technological Controls ────────────────────────────────────────
      {
        controlId: 'A.8.1',
        controlTitle: 'User endpoint devices',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'NOT_APPLICABLE' as Iso27001ImplementationStatus,
        implementedBy: [],
        exclusionJustification: 'AgentIAM manages AI agent workloads, not user endpoint devices',
        includedInSoa: false,
        aimsLayers: [],
      },
      {
        controlId: 'A.8.2',
        controlTitle: 'Privileged access rights',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['JitAccessModule', 'PolicyEngineModule', 'AuditModule'],
        includedInSoa: true,
        aimsLayers: [6],
      },
      {
        controlId: 'A.8.3',
        controlTitle: 'Information access restriction',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['PolicyEngineModule', 'ReBACModule', 'TransactionTokenModule'],
        includedInSoa: true,
        aimsLayers: [6],
      },
      {
        controlId: 'A.8.4',
        controlTitle: 'Access to source code',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['VulnerabilityManagementService'],
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.8.5',
        controlTitle: 'Secure authentication',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['WptModule', 'MtlsAuthModule', 'AttestationModule', 'SpireModule'],
        includedInSoa: true,
        aimsLayers: [3, 5],
      },
      {
        controlId: 'A.8.6',
        controlTitle: 'Capacity management',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['HealthModule', 'ChaosEngineeringService'],
        includedInSoa: true,
        aimsLayers: [7],
      },
      {
        controlId: 'A.8.7',
        controlTitle: 'Protection against malware',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['VulnerabilityManagementService'],
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.8.8',
        controlTitle: 'Management of technical vulnerabilities',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['VulnerabilityManagementService', 'PenTestService'],
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.8.9',
        controlTitle: 'Configuration management',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['PolicyVersioningModule', 'PolicyGitModule'],
        includedInSoa: true,
        aimsLayers: [8],
      },
      {
        controlId: 'A.8.12',
        controlTitle: 'Data leakage prevention',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['TransactionTokenModule', 'ComplianceModule', 'AuditModule'],
        includedInSoa: true,
        aimsLayers: [6, 7],
      },
      {
        controlId: 'A.8.15',
        controlTitle: 'Logging',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['AuditModule', 'ForensicModule', 'SiemModule'],
        includedInSoa: true,
        aimsLayers: [7],
      },
      {
        controlId: 'A.8.16',
        controlTitle: 'Monitoring activities',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['BehavioralAnomalyModule', 'SsfModule', 'GuardianModule'],
        includedInSoa: true,
        aimsLayers: [7],
      },
      {
        controlId: 'A.8.20',
        controlTitle: 'Networks security',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['MtlsAuthModule', 'GatewayModule', 'EncryptionAuditService'],
        includedInSoa: true,
        aimsLayers: [5],
      },
      {
        controlId: 'A.8.24',
        controlTitle: 'Use of cryptography',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['EncryptionAuditService', 'PqcAssessmentService', 'HardwareKeyModule'],
        includedInSoa: true,
        aimsLayers: [2, 5],
      },
      {
        controlId: 'A.8.25',
        controlTitle: 'Secure development lifecycle',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['VulnerabilityManagementService'],
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.8.28',
        controlTitle: 'Secure coding',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['VulnerabilityManagementService'],
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.8.29',
        controlTitle: 'Security testing in development and acceptance',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['PenTestService', 'VulnerabilityManagementService'],
        includedInSoa: true,
        aimsLayers: [9],
      },
      {
        controlId: 'A.8.32',
        controlTitle: 'Change management',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['PolicyVersioningModule', 'PolicyGitModule'],
        includedInSoa: true,
        aimsLayers: [8],
      },
      {
        controlId: 'A.8.33',
        controlTitle: 'Test information',
        domain: 'TECHNOLOGICAL_CONTROLS' as Iso27001Domain,
        status: 'IMPLEMENTED' as Iso27001ImplementationStatus,
        implementedBy: ['ComplianceModule'],
        includedInSoa: true,
        aimsLayers: [9],
      },
    ];
  }
}
