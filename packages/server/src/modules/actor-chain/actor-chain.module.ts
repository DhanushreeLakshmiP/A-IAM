import { Module } from '@nestjs/common';
import { ActorChainService } from './actor-chain.service';
import { ActorChainAuditInterceptor } from './actor-chain-audit.interceptor';

/**
 * Actor Chain Module — Sprint 26 (Phase 5 — Uber-pattern Enhancement)
 *
 * Provides the `ActorChainService` for serialization, validation, and
 * manipulation of actor chains embedded in STS-issued per-hop JWTs.
 *
 * Per §2.3 of the AgentIAM-Uber-Pattern-Enhancement-Plan.md, every
 * JWT carries the full lineage of actors from the human initiator through
 * every agent-to-agent hop — enabling offline authorization decisions and
 * audit reconstruction without additional database joins.
 *
 * Sprint 26 Tasks:
 *   26.2 — ActorChainService: serialize/deserialize; depth enforcement; circular detection
 *   26.3 — STS integration: validate chains before embedding in tokens
 *   26.5 — AuditService integration: log actor chain with every event
 *   26.6 — A2ADelegationTrackerService integration: chain propagation at A2A boundaries
 *
 * Consumers:
 *   - StsModule: validates and extends chains during token minting
 *   - AuditModule: extracts chains from request JWTs for lineage logging
 *   - A2AModule: passes chains through A2A task delegation boundaries
 *
 * AIMS Layer: L6 (Authorization/Delegation)
 */
@Module({
  providers: [ActorChainService, ActorChainAuditInterceptor],
  exports: [ActorChainService, ActorChainAuditInterceptor],
})
export class ActorChainModule {}
