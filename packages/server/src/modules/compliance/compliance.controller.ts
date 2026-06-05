import {
  Controller,
  Get,
  Post,
  Body,
  Param,
  Query,
  Delete,
  HttpCode,
  HttpStatus,
  Res,
  Logger,
} from '@nestjs/common';
import type { Response } from 'express';
import { SoxComplianceService } from './sox-compliance.service';
import { HipaaComplianceService } from './hipaa-compliance.service';
import { GdprComplianceService } from './gdpr-compliance.service';
import { EuAiActService } from './eu-ai-act.service';
import { PrivacyControlsService } from './privacy-controls.service';
import { ComplianceDashboardService } from './compliance-dashboard.service';
import { NistAiRmfService } from './nist-ai-rmf.service';
import {
  SodCheckRequestDto,
  GenerateSoxEvidenceDto,
  ListSodViolationsDto,
  LogPhiAccessDto,
  ListPhiAccessDto,
  CreateBreachNotificationDto,
  RecordConsentDto,
  RevokeConsentDto,
  DataResidencyCheckDto,
  SubmitDsarDto,
  ListConsentsDto,
  ClassifyAgentDto,
  ListClassificationsDto,
  ClaimMinimizationRequestDto,
  OpaqueTokenRequestDto,
  PrivacyAuditQueryDto,
  ExportComplianceDto,
} from './dto/compliance.dto';
import type { ComplianceFramework } from '@agentiam/shared';

/**
 * Compliance Controller — Sprint 17 (Tasks 17.1–17.6)
 *
 * REST API for compliance automation across SOX, HIPAA, GDPR/DPDPA,
 * EU AI Act, and privacy controls. Provides the compliance dashboard
 * and evidence export endpoints.
 *
 * Per FR-16 (AIMS Layer 9): Regulatory compliance automation
 * Per FR-17 (AIMS Layer 8): Privacy controls
 */
@Controller('compliance')
export class ComplianceController {
  private readonly logger = new Logger(ComplianceController.name);

  constructor(
    private readonly sox: SoxComplianceService,
    private readonly hipaa: HipaaComplianceService,
    private readonly gdpr: GdprComplianceService,
    private readonly euAiAct: EuAiActService,
    private readonly privacy: PrivacyControlsService,
    private readonly dashboard: ComplianceDashboardService,
    private readonly nistAiRmf: NistAiRmfService,
  ) {}

  // ─── Dashboard (Task 17.6) ────────────────────────────────────────────────

  /**
   * GET /v1/compliance/dashboard
   * Real-time compliance posture across all regulations.
   */
  @Get('dashboard')
  getDashboard() {
    return this.dashboard.getDashboard();
  }

  /**
   * GET /v1/compliance/dashboard/frameworks/:framework/findings
   * Drill-down into findings for a specific framework.
   */
  @Get('dashboard/frameworks/:framework/findings')
  getFrameworkFindings(
    @Param('framework') framework: string,
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.dashboard.getFrameworkFindings(framework as ComplianceFramework, {
      agentSpiffeId,
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
    });
  }

  /**
   * POST /v1/compliance/export
   * Export compliance data in PDF, CSV, or JSON format.
   */
  @Post('export')
  @HttpCode(HttpStatus.OK)
  async exportCompliance(@Body() dto: ExportComplianceDto, @Res() res: Response) {
    const result = await this.dashboard.exportCompliance(dto as any);
    res.setHeader('Content-Type', result.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
    res.send(result.content);
  }

  // ─── NIST AI RMF Alignment (Task 18.5) ───────────────────────────────────

  /**
   * GET /v1/compliance/nist-ai-rmf/mappings
   * Full NIST AI RMF 1.0 control-to-platform mapping.
   * Optional ?category=GOVERN|MAP|MEASURE|MANAGE filter.
   */
  @Get('nist-ai-rmf/mappings')
  getNistAiRmfMappings(@Query('category') category?: string) {
    return { mappings: this.nistAiRmf.getMappings(category) };
  }

  /**
   * GET /v1/compliance/nist-ai-rmf/coverage
   * Coverage statistics per NIST AI RMF function.
   */
  @Get('nist-ai-rmf/coverage')
  getNistAiRmfCoverage() {
    return this.nistAiRmf.getCoverageStats();
  }

  /**
   * GET /v1/compliance/nist-ai-rmf/gaps
   * Identified coverage gaps with roadmap items and remediation guidance.
   */
  @Get('nist-ai-rmf/gaps')
  getNistAiRmfGaps() {
    return this.nistAiRmf.getGapAnalysis();
  }

  /**
   * GET /v1/compliance/nist-ai-rmf/report
   * Full NIST AI RMF alignment report document with all mappings, coverage
   * statistics, gap analysis, and compliance statement.
   */
  @Get('nist-ai-rmf/report')
  getNistAiRmfReport() {
    return this.nistAiRmf.generateAlignmentReport();
  }

  /**
   * GET /v1/compliance/nist-ai-rmf
   * NIST AI RMF control mappings and coverage statistics (legacy endpoint).
   * @deprecated Use /nist-ai-rmf/mappings and /nist-ai-rmf/coverage
   */
  @Get('nist-ai-rmf')
  getNistAiRmf(@Query('category') category?: string) {
    return {
      mappings: this.nistAiRmf.getMappings(category),
      coverage: this.nistAiRmf.getCoverageStats(),
    };
  }

  // ─── SOX SoD (Task 17.1) ─────────────────────────────────────────────────

  /**
   * GET /v1/compliance/sox/rules
   * Get all configured SoD rules.
   */
  @Get('sox/rules')
  getSodRules() {
    return { rules: this.sox.getSodRules() };
  }

  /**
   * POST /v1/compliance/sox/check
   * Check if a proposed agent action violates SoD rules.
   */
  @Post('sox/check')
  @HttpCode(HttpStatus.OK)
  checkSod(@Body() dto: SodCheckRequestDto) {
    return this.sox.checkSod(dto);
  }

  /**
   * GET /v1/compliance/sox/violations
   * List SoD violations with optional filters.
   */
  @Get('sox/violations')
  listViolations(@Query() query: ListSodViolationsDto) {
    return this.sox.listViolations(query);
  }

  /**
   * POST /v1/compliance/sox/evidence
   * Generate a quarterly SOX evidence package.
   */
  @Post('sox/evidence')
  @HttpCode(HttpStatus.OK)
  generateSoxEvidence(@Body() dto: GenerateSoxEvidenceDto) {
    return this.sox.generateEvidencePackage(dto);
  }

  /**
   * GET /v1/compliance/sox/agents/:spiffeId/status
   * SOX compliance status for a specific agent.
   */
  @Get('sox/agents/:spiffeId/status')
  getAgentSoxStatus(@Param('spiffeId') spiffeId: string) {
    return this.sox.getAgentSoxStatus(decodeURIComponent(spiffeId));
  }

  // ─── HIPAA (Task 17.2) ───────────────────────────────────────────────────

  /**
   * GET /v1/compliance/hipaa/phi-categories
   * Get PHI categories and their minimum-necessary scope rules.
   */
  @Get('hipaa/phi-categories')
  getPhiCategories() {
    return { categories: this.hipaa.getPhiCategories() };
  }

  /**
   * POST /v1/compliance/hipaa/phi-access
   * Log a PHI access event with minimum-necessary enforcement.
   */
  @Post('hipaa/phi-access')
  @HttpCode(HttpStatus.CREATED)
  logPhiAccess(@Body() dto: LogPhiAccessDto) {
    return this.hipaa.logPhiAccess(dto);
  }

  /**
   * GET /v1/compliance/hipaa/phi-access
   * Query PHI access records.
   */
  @Get('hipaa/phi-access')
  listPhiAccess(@Query() query: ListPhiAccessDto) {
    return this.hipaa.listPhiAccessRecords({
      ...query,
      startDate: query.startDate ? new Date(query.startDate) : undefined,
      endDate: query.endDate ? new Date(query.endDate) : undefined,
    });
  }

  /**
   * POST /v1/compliance/hipaa/breaches
   * Create a HIPAA breach notification package.
   */
  @Post('hipaa/breaches')
  @HttpCode(HttpStatus.CREATED)
  createBreachNotification(@Body() dto: CreateBreachNotificationDto) {
    return this.hipaa.createBreachNotification(dto);
  }

  /**
   * GET /v1/compliance/hipaa/agents/:spiffeId/status
   * HIPAA compliance status for a specific agent.
   */
  @Get('hipaa/agents/:spiffeId/status')
  getAgentHipaaStatus(@Param('spiffeId') spiffeId: string) {
    return this.hipaa.getAgentHipaaStatus(decodeURIComponent(spiffeId));
  }

  // ─── GDPR/DPDPA (Task 17.3) ──────────────────────────────────────────────

  /**
   * POST /v1/compliance/gdpr/consents
   * Record consent granted by a data subject.
   */
  @Post('gdpr/consents')
  @HttpCode(HttpStatus.CREATED)
  recordConsent(@Body() dto: RecordConsentDto) {
    return this.gdpr.recordConsent(dto as any);
  }

  /**
   * GET /v1/compliance/gdpr/consents
   * List consent records with optional filters.
   */
  @Get('gdpr/consents')
  listConsents(@Query() query: ListConsentsDto) {
    return this.gdpr.listConsents(query);
  }

  /**
   * DELETE /v1/compliance/gdpr/consents/:consentId
   * Revoke a previously granted consent.
   */
  @Delete('gdpr/consents/:consentId')
  @HttpCode(HttpStatus.OK)
  revokeConsent(@Param('consentId') consentId: string, @Body() dto: Partial<RevokeConsentDto>) {
    return this.gdpr.revokeConsent({ consentId, subjectId: dto.subjectId || '', ...dto });
  }

  /**
   * POST /v1/compliance/gdpr/data-residency/check
   * Check data residency compliance for a proposed operation.
   */
  @Post('gdpr/data-residency/check')
  @HttpCode(HttpStatus.OK)
  checkDataResidency(@Body() dto: DataResidencyCheckDto) {
    return this.gdpr.checkDataResidency(dto);
  }

  /**
   * POST /v1/compliance/gdpr/dsars
   * Submit a Data Subject Access Request (DSAR).
   */
  @Post('gdpr/dsars')
  @HttpCode(HttpStatus.CREATED)
  submitDsar(@Body() dto: SubmitDsarDto) {
    return this.gdpr.submitDsar(dto);
  }

  /**
   * GET /v1/compliance/gdpr/agents/:spiffeId/status
   * GDPR compliance status for a specific agent.
   */
  @Get('gdpr/agents/:spiffeId/status')
  getAgentGdprStatus(@Param('spiffeId') spiffeId: string) {
    return this.gdpr.getAgentGdprStatus(decodeURIComponent(spiffeId));
  }

  // ─── EU AI Act (Task 17.4) ───────────────────────────────────────────────

  /**
   * POST /v1/compliance/eu-ai-act/classify
   * Classify an agent under the EU AI Act risk tier framework.
   */
  @Post('eu-ai-act/classify')
  @HttpCode(HttpStatus.CREATED)
  classifyAgent(@Body() dto: ClassifyAgentDto) {
    return this.euAiAct.classifyAgent(dto);
  }

  /**
   * GET /v1/compliance/eu-ai-act/classifications
   * List all EU AI Act classifications.
   */
  @Get('eu-ai-act/classifications')
  listClassifications(@Query() query: ListClassificationsDto) {
    return this.euAiAct.listClassifications(query);
  }

  /**
   * GET /v1/compliance/eu-ai-act/classifications/:spiffeId
   * Get EU AI Act classification for a specific agent.
   */
  @Get('eu-ai-act/classifications/:spiffeId')
  getClassification(@Param('spiffeId') spiffeId: string) {
    return this.euAiAct.getClassification(decodeURIComponent(spiffeId));
  }

  /**
   * GET /v1/compliance/eu-ai-act/documentation/:spiffeId
   * Get the auto-generated EU AI Act documentation for an agent.
   */
  @Get('eu-ai-act/documentation/:spiffeId')
  getDocumentation(@Param('spiffeId') spiffeId: string) {
    return this.euAiAct.getDocumentation(decodeURIComponent(spiffeId));
  }

  /**
   * GET /v1/compliance/eu-ai-act/stats
   * EU AI Act classification statistics across the platform.
   */
  @Get('eu-ai-act/stats')
  getEuAiActStats() {
    return this.euAiAct.getClassificationStats();
  }

  // ─── Privacy Controls (Task 17.5) ────────────────────────────────────────

  /**
   * POST /v1/compliance/privacy/minimize-claims
   * Apply claim minimization to a proposed token payload.
   */
  @Post('privacy/minimize-claims')
  @HttpCode(HttpStatus.OK)
  minimizeClaims(@Body() dto: ClaimMinimizationRequestDto) {
    return this.privacy.minimizeClaims(dto);
  }

  /**
   * POST /v1/compliance/privacy/opaque-tokens
   * Issue an opaque (reference) token instead of a JWT.
   */
  @Post('privacy/opaque-tokens')
  @HttpCode(HttpStatus.CREATED)
  issueOpaqueToken(@Body() dto: OpaqueTokenRequestDto) {
    return this.privacy.issueOpaqueToken(dto);
  }

  /**
   * POST /v1/compliance/privacy/tokens/introspect
   * Introspect an opaque token (RFC 7662).
   */
  @Post('privacy/tokens/introspect')
  @HttpCode(HttpStatus.OK)
  introspectToken(@Body() body: { token: string }) {
    return this.privacy.introspectOpaqueToken(body.token);
  }

  /**
   * GET /v1/compliance/privacy/audit
   * Privacy audit summary per agent over a time period.
   */
  @Get('privacy/audit')
  getPrivacyAudit(@Query() query: PrivacyAuditQueryDto) {
    return this.privacy.getPrivacyAuditSummary({
      agentSpiffeId: query.agentSpiffeId,
      startDate: query.startDate ? new Date(query.startDate) : undefined,
      endDate: query.endDate ? new Date(query.endDate) : undefined,
    });
  }
}
