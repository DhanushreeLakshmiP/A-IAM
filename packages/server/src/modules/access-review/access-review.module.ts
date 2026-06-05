import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { AccessReviewService } from './access-review.service';
import { OrphanDetectionService } from './orphan-detection.service';
import { AccessReviewController } from './access-review.controller';

/**
 * Access Review Module — Sprint 18 (Tasks 18.1–18.2)
 *
 * Agent access certification and orphan detection for AIMS Layer 9:
 * - Task 18.1: Access review campaigns with usage analytics, risk scores,
 *              reviewer decisions (APPROVE / REVOKE / MODIFY)
 * - Task 18.2: Orphan agent detection (SPONSOR_DEPARTED + NO_ACTIVITY);
 *              grace period enforcement; auto-suspension; HR integration hook
 *
 * Acceptance criteria:
 * 18.1: Review campaigns auto-created (monthly/quarterly); reviewer sees usage
 *       analytics; approve/revoke/modify actions trigger downstream enforcement
 * 18.2: Orphaned agents flagged; auto-suspension after grace period; notification
 *       to security team; reinstatement flow with new sponsor assignment
 *
 * Per FR-16 (AIMS Layer 9): Access review and recertification workflows.
 * Per FR-4 (AIMS Layer 4): Automated lifecycle management; orphan detection.
 */
@Module({
  imports: [AuditModule],
  providers: [AccessReviewService, OrphanDetectionService],
  controllers: [AccessReviewController],
  exports: [AccessReviewService, OrphanDetectionService],
})
export class AccessReviewModule {}
