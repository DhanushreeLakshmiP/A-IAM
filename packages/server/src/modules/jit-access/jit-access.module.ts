import { Module } from '@nestjs/common';
import { JitAccessService } from './jit-access.service';
import { JitAccessController } from './jit-access.controller';
// Sprint 29 (Task 29.5): Register/deregister JIT grants with DAC
import { DacModule } from '../dac/dac.module';

/**
 * JIT Access Module — Sprint 9
 *
 * Provides Just-in-Time credential management with HashiCorp Vault integration.
 * Dynamic secret issuance bounded to delegation scope and TTL.
 *
 * AIMS Layer 6 (Authorization) — FR-8: JIT Access Controls
 *
 * Tasks:
 * - 9.5: JIT access with Vault integration
 * - 9.6: JIT access audit logging
 *
 * Sprint 29 (Task 29.5): JIT grants are now registered with DacSignalAggregatorService
 * so the DAC coordinator can include active entitlements in ALLOW decisions.
 */
@Module({
  imports: [DacModule],
  controllers: [JitAccessController],
  providers: [JitAccessService],
  exports: [JitAccessService],
})
export class JitAccessModule {}
