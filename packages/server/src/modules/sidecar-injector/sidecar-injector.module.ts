import { Module } from '@nestjs/common';
import { SidecarInjectorController } from './sidecar-injector.controller';
import { SidecarInjectorService } from './sidecar-injector.service';

/**
 * SidecarInjectorModule — Sprint 4 Task 4.5.
 *
 * Implements the MutatingAdmissionWebhook handler that auto-injects
 * SPIRE agent sidecars into annotated agent pods.
 */
@Module({
  controllers: [SidecarInjectorController],
  providers: [SidecarInjectorService],
  exports: [SidecarInjectorService],
})
export class SidecarInjectorModule {}
