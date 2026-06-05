import { Module } from '@nestjs/common';
import { MissionService } from './mission.service';
import { MissionController } from './mission.controller';
import { AuditModule } from '../audit/audit.module';
import { PurposeBoundAuthModule } from '../purpose-bound-auth/purpose-bound-auth.module';

/**
 * AAuth Mission Contracts Module — Sprint 12.2 / draft-hardt-aauth-protocol-01
 *
 * Implements the Person Server (PS) role for AAuth mission lifecycle:
 * - Mission proposal, approval, and denial
 * - Per-action permission requests (FR-10 purpose-bound auth integration)
 * - Action audit logging within mission context
 * - Agent→user interaction routing
 * - Ordered mission log
 *
 * s256 = base64url(SHA-256(rawBlobBytes)) — per AAuth spec, immutable on approval.
 */
@Module({
  imports: [AuditModule, PurposeBoundAuthModule],
  controllers: [MissionController],
  providers: [MissionService],
  exports: [MissionService],
})
export class MissionModule {}
