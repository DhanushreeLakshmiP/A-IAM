import { Module } from '@nestjs/common';
import { CredentialManagerController } from './credential-manager.controller';
import { CredentialManagerService } from './credential-manager.service';
import { CredentialCleanupScheduler } from './credential-cleanup.scheduler';
import { CredentialRotationMonitor } from './credential-rotation.monitor';
import { CredentialRotationController } from './credential-rotation.controller';
import { SpireModule } from '../spire/spire.module';

/**
 * CredentialManagerModule — AIMS Layer 2 (Credentials).
 *
 * Provides:
 * - CredentialManagerService: X.509-SVID / JWT-SVID flows, credential tracking, exchange.
 * - CredentialManagerController: REST API for /v1/agents/:id/credentials.
 * - CredentialCleanupScheduler: background job auto-cleaning expired credentials.
 * - CredentialRotationMonitor: Sprint 4 Task 4.6 — auto-rotation with retry and dead-letter queue.
 *
 * AuditModule and KeycloakModule are @Global() and available without explicit import.
 *
 * Sprint 3 Tasks 3.2–3.6.
 * Sprint 4 Task 4.6.
 */
@Module({
  imports: [SpireModule],
  controllers: [CredentialManagerController, CredentialRotationController],
  providers: [CredentialManagerService, CredentialCleanupScheduler, CredentialRotationMonitor],
  exports: [CredentialManagerService, CredentialRotationMonitor],
})
export class CredentialManagerModule {}
