import { Module } from '@nestjs/common';
import { AttestationController } from './attestation.controller';
import { AttestationService } from './attestation.service';
import { SpireModule } from '../spire/spire.module';

/**
 * AttestationModule — AIMS Layer 3 (Attestation).
 *
 * Sprint 4 Tasks:
 * - Task 4.1: K8s workload attestation with pod-level selectors
 * - Task 4.2: Binary hash attestation for container image digest verification
 * - Task 4.3: Multi-attestation engine (K8s + binary hash + TEE)
 *
 * AuditModule is @Global() and available without explicit import.
 */
@Module({
  imports: [SpireModule],
  controllers: [AttestationController],
  providers: [AttestationService],
  exports: [AttestationService],
})
export class AttestationModule {}
