import { Module } from '@nestjs/common';
import { FedRampController } from './fedramp.controller';
import { FedRampService } from './fedramp.service';

/**
 * FedRAMP Module — Sprint 24 Task 24.2
 *
 * Manages FedRAMP Moderate authorization initiation per PRD Section 7
 * (Non-Functional Requirements — Certifications: FedRAMP Moderate Phase 4).
 *
 * Covers:
 *  - System Security Plan (SSP) draft and metadata
 *  - NIST SP 800-53 Rev 5 control family implementation tracking
 *  - FIPS 140-2 cryptographic module assessment
 *  - 3PAO (Third-Party Assessment Organization) engagement tracking
 *  - FedRAMP milestone timeline
 */
@Module({
  controllers: [FedRampController],
  providers: [FedRampService],
  exports: [FedRampService],
})
export class FedRampModule {}
