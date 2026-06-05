import { Module } from '@nestjs/common';
import { MtlsAuthController } from './mtls-auth.controller';
import { MtlsAuthService } from './mtls-auth.service';
import { SpireModule } from '../spire/spire.module';

/**
 * MtlsAuthModule — AIMS Layer 5 (Authentication), Transport Layer.
 *
 * Sprint 5 Task 5.1:
 * - mTLS authentication with X.509-SVID validation
 * - SPIRE trust bundle verification
 * - Peer identity extraction from SAN URI
 *
 * AuditModule and PrismaModule are @Global() and available without explicit import.
 */
@Module({
  imports: [SpireModule],
  controllers: [MtlsAuthController],
  providers: [MtlsAuthService],
  exports: [MtlsAuthService],
})
export class MtlsAuthModule {}
