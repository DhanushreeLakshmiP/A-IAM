import {
  Controller,
  Get,
  Post,
  Body,
  Param,
  Query,
  Patch,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { Soc2EvidenceService } from './soc2-evidence.service';
import { Iso27001MappingService } from './iso27001-mapping.service';
import { PenTestService } from './pen-test.service';
import { VulnerabilityManagementService } from './vulnerability-management.service';
import { EncryptionAuditService } from './encryption-audit.service';
import { ChaosEngineeringService } from './chaos-engineering.service';
import { PqcAssessmentService } from './pqc-assessment.service';
import {
  GenerateSoc2EvidenceDto,
  CreateEngagementDto,
  CreatePenTestFindingDto,
  UpdatePenTestFindingDto,
  TriggerVulnScanDto,
  RunChaosScenarioDto,
} from './dto/security-hardening.dto';
import type { Soc2TrustCriteria, Iso27001Domain, VulnScanTool, ChaosScenario } from '@agentiam/shared';

/**
 * Security Hardening Controller — Sprint 22
 *
 * REST API for all security hardening and certification prep tasks:
 * - Task 22.1: SOC 2 Type II evidence automation
 * - Task 22.2: ISO 27001 Annex A control mapping and SoA generation
 * - Task 22.3: Penetration testing scope & findings tracking
 * - Task 22.4: Vulnerability management (Snyk/Trivy, SAST/DAST)
 * - Task 22.5: Encryption audit (TLS 1.3, AES-256, KMS)
 * - Task 22.6: Chaos engineering resilience testing
 * - Task 22.7: Post-quantum cryptography assessment
 */
@Controller('security-hardening')
export class SecurityHardeningController {
  private readonly logger = new Logger(SecurityHardeningController.name);

  constructor(
    private readonly soc2: Soc2EvidenceService,
    private readonly iso27001: Iso27001MappingService,
    private readonly penTest: PenTestService,
    private readonly vulnMgmt: VulnerabilityManagementService,
    private readonly encryptionAudit: EncryptionAuditService,
    private readonly chaos: ChaosEngineeringService,
    private readonly pqc: PqcAssessmentService,
  ) {}

  // ─── Task 22.1: SOC 2 Type II Evidence Automation ─────────────────────────

  /**
   * GET /v1/security-hardening/soc2/controls
   * Return SOC 2 control catalogue with optional criteria filter.
   */
  @Get('soc2/controls')
  getSoc2Controls(@Query('criteria') criteria?: string) {
    return { controls: this.soc2.getControlCatalogue(criteria as Soc2TrustCriteria | undefined) };
  }

  /**
   * GET /v1/security-hardening/soc2/monitor
   * Run continuous control monitoring snapshot.
   */
  @Get('soc2/monitor')
  monitorSoc2Controls() {
    return this.soc2.monitorControls();
  }

  /**
   * POST /v1/security-hardening/soc2/evidence
   * Generate a SOC 2 Type II evidence package for the given period.
   */
  @Post('soc2/evidence')
  @HttpCode(HttpStatus.CREATED)
  generateSoc2Evidence(@Body() dto: GenerateSoc2EvidenceDto) {
    return this.soc2.generateEvidencePackage(dto);
  }

  /**
   * GET /v1/security-hardening/soc2/evidence
   * List previously generated evidence packages.
   */
  @Get('soc2/evidence')
  listSoc2Packages() {
    return { packages: this.soc2.listPackages() };
  }

  // ─── Task 22.2: ISO 27001 Annex A Control Mapping ─────────────────────────

  /**
   * GET /v1/security-hardening/iso27001/controls
   * Return all ISO 27001:2022 Annex A control mappings.
   */
  @Get('iso27001/controls')
  getIso27001Controls(@Query('domain') domain?: string) {
    return { controls: this.iso27001.getMappings(domain as Iso27001Domain | undefined) };
  }

  /**
   * GET /v1/security-hardening/iso27001/gaps
   * Return gap analysis with remediation actions.
   */
  @Get('iso27001/gaps')
  getIso27001Gaps() {
    return this.iso27001.getGapAnalysis();
  }

  /**
   * POST /v1/security-hardening/iso27001/soa
   * Generate Statement of Applicability (SoA).
   */
  @Post('iso27001/soa')
  @HttpCode(HttpStatus.CREATED)
  generateSoa() {
    return this.iso27001.generateStatementOfApplicability();
  }

  // ─── Task 22.3: Penetration Testing ───────────────────────────────────────

  /**
   * GET /v1/security-hardening/pen-test/scope
   * Return the recommended pen test scope definition.
   */
  @Get('pen-test/scope')
  getPenTestScope() {
    return { scope: this.penTest.getDefaultScope() };
  }

  /**
   * GET /v1/security-hardening/pen-test/engagements
   * List all pen test engagements.
   */
  @Get('pen-test/engagements')
  listEngagements() {
    return { engagements: this.penTest.listEngagements() };
  }

  /**
   * POST /v1/security-hardening/pen-test/engagements
   * Create a new pen test engagement.
   */
  @Post('pen-test/engagements')
  @HttpCode(HttpStatus.CREATED)
  createEngagement(@Body() dto: CreateEngagementDto) {
    return this.penTest.createEngagement(
      dto.engagementName,
      dto.vendor,
      dto.scope,
      new Date(dto.startDate),
    );
  }

  /**
   * GET /v1/security-hardening/pen-test/engagements/:id
   * Get a specific engagement.
   */
  @Get('pen-test/engagements/:id')
  getEngagement(@Param('id') id: string) {
    return this.penTest.getEngagement(id);
  }

  /**
   * POST /v1/security-hardening/pen-test/findings
   * Add a finding to an engagement.
   */
  @Post('pen-test/findings')
  @HttpCode(HttpStatus.CREATED)
  addFinding(@Body() dto: CreatePenTestFindingDto) {
    return this.penTest.addFinding(dto);
  }

  /**
   * PATCH /v1/security-hardening/pen-test/engagements/:engagementId/findings/:findingId
   * Update a finding's remediation status.
   */
  @Patch('pen-test/engagements/:engagementId/findings/:findingId')
  updateFinding(
    @Param('engagementId') engagementId: string,
    @Param('findingId') findingId: string,
    @Body() dto: UpdatePenTestFindingDto,
  ) {
    return this.penTest.updateFinding(engagementId, findingId, dto);
  }

  /**
   * POST /v1/security-hardening/pen-test/engagements/:id/archive
   * Archive the engagement report with tamper-evident hash.
   */
  @Post('pen-test/engagements/:id/archive')
  @HttpCode(HttpStatus.OK)
  archiveReport(@Param('id') id: string) {
    return this.penTest.archiveReport(id);
  }

  /**
   * GET /v1/security-hardening/pen-test/remediation-status
   * Get aggregated remediation status across all engagements.
   */
  @Get('pen-test/remediation-status')
  getRemediationStatus() {
    return this.penTest.getRemediationStatus();
  }

  // ─── Task 22.4: Vulnerability Management ──────────────────────────────────

  /**
   * POST /v1/security-hardening/vulns/scans
   * Trigger a vulnerability scan.
   */
  @Post('vulns/scans')
  @HttpCode(HttpStatus.CREATED)
  triggerScan(@Body() dto: TriggerVulnScanDto) {
    return this.vulnMgmt.triggerScan(dto);
  }

  /**
   * GET /v1/security-hardening/vulns/scans
   * List all scans with optional tool filter.
   */
  @Get('vulns/scans')
  listScans(@Query('tool') tool?: string) {
    return { scans: this.vulnMgmt.listScans(tool as VulnScanTool | undefined) };
  }

  /**
   * GET /v1/security-hardening/vulns/dashboard
   * Vulnerability dashboard with open findings, SLA breaches, gate status.
   */
  @Get('vulns/dashboard')
  getVulnDashboard() {
    return this.vulnMgmt.getDashboard();
  }

  /**
   * GET /v1/security-hardening/vulns/pipeline-spec
   * Return CI/CD integration specification for PR-gated scanning.
   */
  @Get('vulns/pipeline-spec')
  getPipelineSpec() {
    return this.vulnMgmt.getPipelineIntegrationSpec();
  }

  // ─── Task 22.5: Encryption Audit ──────────────────────────────────────────

  /**
   * POST /v1/security-hardening/encryption/audit
   * Run a full encryption audit across the platform.
   */
  @Post('encryption/audit')
  @HttpCode(HttpStatus.OK)
  runEncryptionAudit() {
    return this.encryptionAudit.runAudit();
  }

  /**
   * GET /v1/security-hardening/encryption/audit/latest
   * Return the most recent encryption audit report.
   */
  @Get('encryption/audit/latest')
  getLatestEncryptionAudit() {
    return this.encryptionAudit.getLastReport();
  }

  /**
   * GET /v1/security-hardening/encryption/key-rotation
   * Return the key rotation schedule.
   */
  @Get('encryption/key-rotation')
  getKeyRotationSchedule() {
    return { schedule: this.encryptionAudit.getKeyRotationSchedule() };
  }

  // ─── Task 22.6: Chaos Engineering ─────────────────────────────────────────

  /**
   * GET /v1/security-hardening/chaos/scenarios
   * Return the chaos scenario catalogue with runbook references.
   */
  @Get('chaos/scenarios')
  getChaosCatalogue() {
    return { scenarios: this.chaos.getScenarioCatalogue() };
  }

  /**
   * POST /v1/security-hardening/chaos/runs
   * Run a chaos scenario (pass dryRun=true to simulate without disruption).
   */
  @Post('chaos/runs')
  @HttpCode(HttpStatus.CREATED)
  runChaosScenario(@Body() dto: RunChaosScenarioDto) {
    return this.chaos.runScenario(dto);
  }

  /**
   * GET /v1/security-hardening/chaos/runs
   * List all chaos test runs.
   */
  @Get('chaos/runs')
  listChaosRuns(@Query('scenario') scenario?: string) {
    return { runs: this.chaos.listRuns(scenario as ChaosScenario | undefined) };
  }

  /**
   * GET /v1/security-hardening/chaos/summary
   * Get chaos test suite summary (pass/fail/degraded counts, recovery times).
   */
  @Get('chaos/summary')
  getChaosSummary() {
    return this.chaos.getSuiteSummary();
  }

  // ─── Task 22.7: Post-Quantum Cryptography Assessment ──────────────────────

  /**
   * POST /v1/security-hardening/pqc/assess
   * Generate a new PQC readiness assessment.
   */
  @Post('pqc/assess')
  @HttpCode(HttpStatus.CREATED)
  generatePqcAssessment() {
    return this.pqc.generateAssessment();
  }

  /**
   * GET /v1/security-hardening/pqc/latest
   * Return the most recent PQC assessment.
   */
  @Get('pqc/latest')
  getLatestPqcAssessment() {
    return this.pqc.getLastAssessment();
  }

  /**
   * GET /v1/security-hardening/pqc/roadmap
   * Return the PQC migration roadmap.
   */
  @Get('pqc/roadmap')
  getPqcRoadmap() {
    return { roadmap: this.pqc.getMigrationRoadmap() };
  }
}
