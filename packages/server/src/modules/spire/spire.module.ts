import { Module } from '@nestjs/common';
import { SpireService } from './spire.service';

/**
 * SpireModule — AIMS Layer 3–4 (Attestation + Provisioning).
 *
 * Provides the SpireService for:
 * - Creating/deleting SPIRE registration entries when agents are provisioned
 * - Recording X.509-SVID and JWT-SVID metadata for compliance tracking
 * - Building K8s workload attestation selectors
 *
 * Sprint 3, Task 3.1–3.3.
 */
@Module({
  providers: [SpireService],
  exports: [SpireService],
})
export class SpireModule {}
