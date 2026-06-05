import { Module } from '@nestjs/common';
import { CibaService } from './ciba.service';
import { CibaController } from './ciba.controller';

/**
 * CIBA (Client Initiated Backchannel Authentication) Module — Sprint 10
 *
 * Provides human-in-the-loop authorization via OpenID CIBA:
 * - Task 10.1: CIBA flow integration with Keycloak
 * - Task 10.2: Risk-based CIBA escalation policy engine
 * - Task 10.3: CIBA timeout and fallback handling
 *
 * AIMS Layer 6 (Authorization) — FR-9
 */
@Module({
  controllers: [CibaController],
  providers: [CibaService],
  exports: [CibaService],
})
export class CibaModule {}
