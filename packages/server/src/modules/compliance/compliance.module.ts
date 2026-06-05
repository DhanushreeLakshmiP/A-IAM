import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { SoxComplianceService } from './sox-compliance.service';
import { HipaaComplianceService } from './hipaa-compliance.service';
import { GdprComplianceService } from './gdpr-compliance.service';
import { EuAiActService } from './eu-ai-act.service';
import { PrivacyControlsService } from './privacy-controls.service';
import { ComplianceDashboardService } from './compliance-dashboard.service';
import { NistAiRmfService } from './nist-ai-rmf.service';
import { ComplianceController } from './compliance.controller';

/**
 * Compliance Module — Sprint 17 (Tasks 17.1–17.6) + Sprint 18 (Task 18.5)
 *
 * Regulatory compliance automation for AIMS Layer 8–9:
 * - Task 17.1: SOX — SoD enforcement and quarterly evidence packages (FR-16)
 * - Task 17.2: HIPAA — PHI disclosure tracking; minimum necessary enforcement (FR-16)
 * - Task 17.3: GDPR/DPDPA — Consent management; data residency; DSAR support (FR-16)
 * - Task 17.4: EU AI Act — High-risk AI classification and documentation (FR-16)
 * - Task 17.5: Privacy controls — Claim minimization; opaque token preference (FR-17)
 * - Task 17.6: Compliance dashboard — Real-time posture; evidence export (FR-16)
 * - Task 18.5: NIST AI RMF alignment — Full control-to-framework mapping with gap analysis (FR-16)
 *
 * Per FR-16 (AIMS Layer 9): "Compliance reports auto-generated with evidence chains linking
 * agent actions to AIMS policy controls."
 * Per FR-17 (AIMS Layer 8): Privacy controls per IETF draft Section 10.8.
 */
@Module({
  imports: [AuditModule],
  providers: [
    SoxComplianceService,
    HipaaComplianceService,
    GdprComplianceService,
    EuAiActService,
    PrivacyControlsService,
    ComplianceDashboardService,
    NistAiRmfService,
  ],
  controllers: [ComplianceController],
  exports: [
    SoxComplianceService,
    HipaaComplianceService,
    GdprComplianceService,
    EuAiActService,
    PrivacyControlsService,
    ComplianceDashboardService,
    NistAiRmfService,
  ],
})
export class ComplianceModule {}
