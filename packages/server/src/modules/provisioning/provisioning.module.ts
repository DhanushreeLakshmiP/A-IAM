import { Module } from '@nestjs/common';
import { ProvisioningWebhookController } from './provisioning-webhook.controller';
import { ProvisioningWebhookService } from './provisioning-webhook.service';
import { SpireModule } from '../spire/spire.module';
import { AttestationModule } from '../attestation/attestation.module';

/**
 * ProvisioningModule — AIMS Layer 4 (Provisioning).
 *
 * Sprint 4 Task 4.4: CI/CD-driven agent provisioning via webhooks.
 *
 * Integrates with GitHub Actions and GitLab CI for automated
 * agent registration on deployment and deprovisioning on undeploy.
 */
@Module({
  imports: [SpireModule, AttestationModule],
  controllers: [ProvisioningWebhookController],
  providers: [ProvisioningWebhookService],
  exports: [ProvisioningWebhookService],
})
export class ProvisioningModule {}
