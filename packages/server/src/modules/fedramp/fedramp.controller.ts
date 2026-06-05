import { Controller, Get, Logger } from '@nestjs/common';
import { FedRampService } from './fedramp.service';

/**
 * FedRAMP Controller — Sprint 24 Task 24.2
 *
 * Exposes FedRAMP Moderate authorization initiation status, FIPS 140-2
 * assessment tracking, and 3PAO engagement status.
 *
 * GET /v1/fedramp/ssp-status        — Full SSP and control implementation progress
 * GET /v1/fedramp/fips-modules       — FIPS 140-2 cryptographic module assessment
 * GET /v1/fedramp/control-families   — NIST SP 800-53 control family implementation status
 */
@Controller('fedramp')
export class FedRampController {
  private readonly logger = new Logger(FedRampController.name);

  constructor(private readonly service: FedRampService) {}

  /**
   * GET /v1/fedramp/ssp-status
   *
   * Returns the full System Security Plan (SSP) status including:
   *  - SSP metadata (system name, boundary, deployment model)
   *  - NIST SP 800-53 Rev 5 control implementation progress (all 20 families)
   *  - FIPS 140-2 module assessment summary
   *  - 3PAO engagement status and milestones
   *  - Authorization milestone timeline
   */
  @Get('ssp-status')
  getSspStatus() {
    this.logger.log('FedRAMP SSP status requested');
    return this.service.getSspStatus();
  }

  /**
   * GET /v1/fedramp/fips-modules
   *
   * Returns the FIPS 140-2 cryptographic module assessment status.
   * All cryptographic modules must achieve FIPS 140-2 Level 1 minimum
   * for FedRAMP Moderate compliance.
   */
  @Get('fips-modules')
  getFipsModules() {
    this.logger.log('FIPS 140-2 module assessment requested');
    return this.service.getFipsModules();
  }

  /**
   * GET /v1/fedramp/control-families
   *
   * Returns NIST SP 800-53 Rev 5 control family implementation status
   * against the FedRAMP Moderate baseline (~323 controls across 20 families).
   */
  @Get('control-families')
  getControlFamilies() {
    this.logger.log('FedRAMP control family status requested');
    return this.service.getControlFamilies();
  }
}
