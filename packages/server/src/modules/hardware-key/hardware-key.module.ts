import { Module } from '@nestjs/common';
import { HardwareKeyController } from './hardware-key.controller';
import { HardwareKeyService } from './hardware-key.service';

/**
 * HardwareKeyModule — AIMS Layer 2 (Credentials).
 *
 * Sprint 4 Task 4.7: Hardware-backed key storage integration.
 *
 * Detects TPM/secure enclave availability and provides key generation
 * and storage with hardware-backed protection when available.
 */
@Module({
  controllers: [HardwareKeyController],
  providers: [HardwareKeyService],
  exports: [HardwareKeyService],
})
export class HardwareKeyModule {}
