import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { ForensicService } from './forensic.service';
import { ForensicController } from './forensic.controller';

/**
 * Forensic Investigation Module — Sprint 16, Task 16.7
 *
 * Provides execution chain reconstruction for forensic investigation:
 *
 * Task 16.7 — Forensic Investigation Tool:
 * - Reconstruct complete execution chains by correlation ID
 * - Merge data from audit events, delegation chains, SSF signals, CIBA requests,
 *   cross-domain exchanges, and revocation events
 * - Risk assessment and integrity verification
 * - Export as JSON or CSV
 *
 * Per FR-12 (AIMS Layer 7):
 * "The platform SHALL enable reconstruction of complete execution chains across
 * service boundaries, including delegated authority, intermediate calls, and
 * resulting actions."
 *
 * Acceptance criteria (Task 16.7):
 * - Given a correlation ID, tool returns full execution chain with timeline
 * - Exportable as JSON/CSV
 */
@Module({
  imports: [AuditModule],
  providers: [ForensicService],
  controllers: [ForensicController],
  exports: [ForensicService],
})
export class ForensicModule {}
