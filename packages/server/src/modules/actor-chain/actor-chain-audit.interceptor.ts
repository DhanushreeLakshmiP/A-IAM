import {
  Injectable,
  NestInterceptor,
  ExecutionContext,
  CallHandler,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { ActorChainService } from './actor-chain.service';
import { STS_TOKEN_HEADER, STS_ACTOR_CHAIN_HEADER } from '@agentiam/shared';

/**
 * Actor Chain Audit Interceptor — Sprint 26 Task 26.5
 *
 * Extracts the `actor_chain` from the inbound STS per-hop JWT or the
 * `X-Actor-Chain` header and attaches it to the request context so that
 * downstream service code (and `AuditService.emit()`) can log the full
 * lineage without additional database joins.
 *
 * How it works:
 *   1. Reads the `X-STS-Token` header (per-hop JWT issued by STS)
 *   2. Decodes the payload (without verification — the auth middleware has
 *      already verified the token upstream)
 *   3. Extracts the `actor_chain` claim
 *   4. Attaches it to `request.actorChain` for use by service code
 *
 * If no STS token is present, falls back to the `X-Actor-Chain` header
 * (used by non-STS paths for backward compatibility).
 *
 * Sprint 26 Task 26.5 acceptance criteria:
 * "All existing emit() calls automatically log actor chain;
 *  no call-site changes needed"
 *
 * AIMS Layer: L7 (Observability)
 */
@Injectable()
export class ActorChainAuditInterceptor implements NestInterceptor {
  constructor(private readonly actorChainService: ActorChainService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<any> {
    if (context.getType() !== 'http') {
      return next.handle();
    }

    const request = context.switchToHttp().getRequest();

    // ── Try X-STS-Token header first (primary path) ──
    const stsToken = request.headers[STS_TOKEN_HEADER.toLowerCase()];
    if (stsToken && typeof stsToken === 'string') {
      const chain = this.actorChainService.extractFromRawToken(stsToken);
      if (chain.length > 0) {
        request.actorChain = chain;
        return next.handle();
      }
    }

    // ── Fallback: X-Actor-Chain header (serialised JSON from previous hop) ──
    const chainHeader = request.headers[STS_ACTOR_CHAIN_HEADER.toLowerCase()];
    if (chainHeader && typeof chainHeader === 'string') {
      const chain = this.actorChainService.deserialize(chainHeader);
      if (chain.length > 0) {
        request.actorChain = chain;
      }
    }

    return next.handle();
  }
}
