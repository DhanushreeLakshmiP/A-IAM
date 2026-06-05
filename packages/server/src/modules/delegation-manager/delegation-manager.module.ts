import { Module } from '@nestjs/common';
import { DelegationManagerService } from './delegation-manager.service';
import { DelegationManagerController } from './delegation-manager.controller';

/**
 * Delegation Manager Module — Sprint 9
 *
 * Provides OBO token exchange (RFC 8693), delegation chain governance,
 * scope attenuation enforcement, chain serialization, and tree visualization.
 *
 * AIMS Layer 6 (Authorization) — FR-8: Cross-Domain Authorization Chaining
 *
 * Tasks:
 * - 9.1: OAuth 2.0 Token Exchange for On-Behalf-Of delegation
 * - 9.2: Delegation depth limits and scope attenuation
 * - 9.3: Delegation chain serialization in access tokens
 * - 9.4: Delegation visualization in admin console
 */
@Module({
  controllers: [DelegationManagerController],
  providers: [DelegationManagerService],
  exports: [DelegationManagerService],
})
export class DelegationManagerModule {}
