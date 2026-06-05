import { Module } from '@nestjs/common';
import { StsController } from './sts.controller';
import { StsService } from './sts.service';
import { StsHardeningService } from './sts-hardening.service';
import { SpireModule } from '../spire/spire.module';
import { ActorChainModule } from '../actor-chain/actor-chain.module';

/**
 * Security Token Service Module — Sprint 25 (Phase 5 — Uber-pattern Enhancement)
 * Updated: Sprint 34 — Performance Hardening (Task 34.2)
 *
 * Implements the centralized STS that is the SOLE mint authority for all
 * agent-to-agent per-hop JWTs in the AgentIAM platform.
 *
 * API surface:
 *   POST /v1/sts/token                 — Mint per-hop JWT (SVID → JWT exchange)
 *   GET  /v1/sts/.well-known/jwks.json — Public key distribution
 *   GET  /v1/sts/health                — Liveness/readiness probe
 *   GET  /v1/sts/metrics               — Sprint 34: hardening metrics (cache hit rate, pool util)
 *
 * Dependencies:
 *   - SpireModule: SVID verification against SPIRE trust bundle
 *   - AuditModule (global): audit logging for every mint event
 *   - PrismaModule (global): agent registry cross-check
 *   - RedisModule (global): registry cache + replay prevention + SVID cache (Sprint 34)
 *
 * Sprint 25 Tasks: 25.1 – 25.8
 * Sprint 26 (Actor Chain): StsService.buildActorChain extended with ActorChainService
 * Sprint 27 (A2A SDK): StsService exported and consumed by A2AClient
 * Sprint 34 (Hardening): StsHardeningService added for SVID cache + SPIRE connection pool
 *
 * AIMS Layers: L2 (Credentials), L5 (Authentication), L7 (Observability)
 */
@Module({
  imports: [
    SpireModule,
    ActorChainModule,
  ],
  controllers: [StsController],
  providers: [
    StsService,
    // Sprint 34 Task 34.2: Performance hardening — SVID validation cache,
    // SPIRE connection pooling, cross-replica metrics
    StsHardeningService,
  ],
  exports: [
    StsService,
    StsHardeningService,
  ],
})
export class StsModule {}
