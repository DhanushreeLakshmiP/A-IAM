import { Module, OnModuleInit, Logger } from '@nestjs/common';
import { SsfHubService } from './ssf-hub.service';
import { CaepProcessorService } from './caep-processor.service';
import { RiscProcessorService } from './risc-processor.service';
import { RemediationEngineService } from './remediation-engine.service';
import { SsfSubscriberService } from './ssf-subscriber.service';
import { SsfController } from './ssf.controller';
// Sprint 29 (Task 29.4): Forward CAEP signals to DAC
import { DacModule } from '../dac/dac.module';

/**
 * SSF Module — Sprint 13 (AIMS Layer 7: Observability)
 *
 * OpenID Shared Signals Framework implementation with:
 * - CAEP (Continuous Access Evaluation Profile) signal processing
 * - RISC (Risk Incident Sharing and Coordination) signal processing
 * - Automatic remediation engine
 * - Subscriber management for platform components
 *
 * Sprint 29 (Task 29.4): CAEP events are now forwarded to DacSignalAggregatorService
 * after processing, enabling the DAC coordinator to update access decisions within 1s.
 *
 * Per FR-11: "The platform SHALL implement OpenID SSF with both CAEP and RISC."
 */
@Module({
  imports: [DacModule],
  providers: [
    CaepProcessorService,
    RiscProcessorService,
    RemediationEngineService,
    SsfSubscriberService,
    SsfHubService,
  ],
  controllers: [SsfController],
  exports: [SsfHubService, SsfSubscriberService, RemediationEngineService],
})
export class SsfModule implements OnModuleInit {
  private readonly logger = new Logger(SsfModule.name);

  constructor(private readonly subscriberService: SsfSubscriberService) {}

  /**
   * Register default platform component subscribers on startup.
   */
  async onModuleInit() {
    try {
      await this.subscriberService.registerPlatformSubscribers();
      this.logger.log('SSF module initialized — platform subscribers registered');
    } catch (error) {
      this.logger.warn(
        `SSF platform subscriber registration failed (non-fatal): ${error instanceof Error ? error.message : error}`,
      );
    }
  }
}
