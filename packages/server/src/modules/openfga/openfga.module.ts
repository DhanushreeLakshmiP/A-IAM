import { Global, Module } from '@nestjs/common';
import { OpenFgaService } from './openfga.service';
import { OpenFgaController } from './openfga.controller';

/**
 * OpenFGA Fine-Grained Authorization Module — Sprint 36 (Phase 6)
 *
 * Provides the OpenFgaService as a global singleton so that all other
 * feature modules (ReBAC, AuthZEN, PurposeBoundAuth, Guardian, etc.)
 * can inject it without re-importing this module.
 *
 * The module bootstraps the OpenFGA store and authorization model on
 * first startup via OnModuleInit in OpenFgaService. If OpenFGA is
 * unreachable, the service logs a warning and marks itself unavailable;
 * dependent modules fall back to their existing Prisma-based logic.
 */
@Global()
@Module({
  providers: [OpenFgaService],
  exports: [OpenFgaService],
  controllers: [OpenFgaController],
})
export class OpenFgaModule {}
