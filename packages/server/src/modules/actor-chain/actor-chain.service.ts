import { Injectable, Logger } from '@nestjs/common';
import type { ActorChainClaim } from '@agentiam/shared';
import { ACTOR_CHAIN_MAX_DEPTH } from '@agentiam/shared';

/**
 * Error thrown when an actor chain exceeds the maximum allowed depth (10 hops).
 *
 * Sprint 26 Task 26.2 acceptance criteria:
 * "depth > 10 → `ChainDepthExceededError`"
 */
export class ChainDepthExceededError extends Error {
  constructor(depth: number, max: number) {
    super(
      `Actor chain depth ${depth} exceeds maximum allowed depth of ${max}. ` +
        'This request chain is too long and cannot be extended further.',
    );
    this.name = 'ChainDepthExceededError';
  }
}

/**
 * Error thrown when a circular actor chain is detected.
 *
 * A circular chain occurs when the same SPIFFE ID or subject appears more
 * than once in the chain, indicating a delegation cycle.
 */
export class CircularActorChainError extends Error {
  constructor(duplicateSub: string) {
    super(
      `Circular actor chain detected: "${duplicateSub}" appears more than once in the chain. ` +
        'Circular delegation chains are not permitted.',
    );
    this.name = 'CircularActorChainError';
  }
}

/**
 * Actor Chain Service — Sprint 26 (Phase 5, Uber-pattern Enhancement)
 *
 * Implements the actor chain logic described in §2.3 of the
 * AgentIAM-Uber-Pattern-Enhancement-Plan.md.
 *
 * Responsibilities:
 *   1. Serialize actor chains to/from JSON for embedding in JWTs and headers
 *   2. Validate chains: circular detection, depth enforcement (max 10 hops)
 *   3. Append new hops to an existing chain
 *   4. Extract actor chain from a decoded JWT payload
 *
 * Sprint 26 Tasks:
 *   26.2 — ActorChainService: serialize/deserialize; max depth; circular detection (✓ this file)
 *   26.3 — STS uses this service to validate before embedding (✓ StsService.buildActorChain)
 *
 * AIMS Layer: L6 (Authorization/Delegation)
 */
@Injectable()
export class ActorChainService {
  private readonly logger = new Logger(ActorChainService.name);

  // ─── Serialization ────────────────────────────────────────────────────────

  /**
   * Serialize an actor chain to a compact JSON string for embedding in
   * JWT claims (`actor_chain`) or HTTP headers (`X-Actor-Chain`).
   *
   * Sprint 26 Task 26.2: round-trip serialization correct.
   */
  serialize(chain: ActorChainClaim[]): string {
    return JSON.stringify(chain);
  }

  /**
   * Deserialize a JSON string back to an actor chain array.
   *
   * Returns an empty chain on parse failure (defensive — callers must
   * treat parse failures as chain-start, not errors).
   */
  deserialize(json: string): ActorChainClaim[] {
    try {
      const parsed = JSON.parse(json);
      if (!Array.isArray(parsed)) {
        this.logger.warn('ActorChain deserialize: parsed value is not an array — returning empty chain');
        return [];
      }
      return parsed as ActorChainClaim[];
    } catch (err: any) {
      this.logger.warn(`ActorChain deserialize failed: ${err.message} — returning empty chain`);
      return [];
    }
  }

  // ─── Validation ───────────────────────────────────────────────────────────

  /**
   * Validate an actor chain.
   *
   * Checks:
   * 1. Depth ≤ ACTOR_CHAIN_MAX_DEPTH (10)
   * 2. No duplicate `sub` values (circular delegation)
   *
   * Sprint 26 Task 26.2 acceptance criteria:
   * - "Circular chains rejected"
   * - "depth > 10 → ChainDepthExceededError"
   * - "round-trip serialization correct"
   *
   * @throws ChainDepthExceededError if chain.length > ACTOR_CHAIN_MAX_DEPTH
   * @throws CircularActorChainError if any sub appears more than once
   */
  validateChain(chain: ActorChainClaim[]): void {
    // Depth check
    if (chain.length > ACTOR_CHAIN_MAX_DEPTH) {
      throw new ChainDepthExceededError(chain.length, ACTOR_CHAIN_MAX_DEPTH);
    }

    // Circular detection: check for duplicate `sub` values
    const seen = new Set<string>();
    for (const hop of chain) {
      if (seen.has(hop.sub)) {
        throw new CircularActorChainError(hop.sub);
      }
      seen.add(hop.sub);

      // Also check spiffe_id if present (catches aliased duplicates)
      if (hop.spiffe_id && hop.spiffe_id !== hop.sub) {
        if (seen.has(hop.spiffe_id)) {
          throw new CircularActorChainError(hop.spiffe_id);
        }
        seen.add(hop.spiffe_id);
      }
    }
  }

  /**
   * Check whether adding a new hop (identified by `sub`) would create a
   * circular chain. Returns the duplicate subject if found, or null if clean.
   *
   * This is the lightweight pre-check used before building the new hop object.
   */
  detectCircular(chain: ActorChainClaim[], newSub: string): string | null {
    for (const hop of chain) {
      if (hop.sub === newSub || hop.spiffe_id === newSub) {
        return newSub;
      }
    }
    return null;
  }

  // ─── Chain Building ───────────────────────────────────────────────────────

  /**
   * Append a new hop to an existing actor chain, with full validation.
   *
   * This is the primary entry point used by StsService.buildActorChain()
   * and the A2A Delegation Tracker to extend chains safely.
   *
   * Validates the resulting chain (depth + circular) before returning.
   *
   * @throws ChainDepthExceededError if the new chain would exceed depth limit
   * @throws CircularActorChainError if the new hop creates a cycle
   */
  appendHop(
    chain: ActorChainClaim[],
    hop: ActorChainClaim,
  ): ActorChainClaim[] {
    // Pre-check: circular detection before building
    const circular = this.detectCircular(chain, hop.sub);
    if (circular) {
      throw new CircularActorChainError(circular);
    }

    // Build new chain
    const newChain = [...chain, hop];

    // Post-check: depth enforcement (validates the full chain)
    this.validateChain(newChain);

    return newChain;
  }

  /**
   * Build the initial (first-hop) actor chain for a human-initiated request.
   *
   * Sprint 26 Task 26.4: When no inbound token exists, start chain with the
   * human identity (Keycloak `sub` claim).
   */
  buildInitialChain(humanSub: string, agentSpiffeId: string, attestationLevel?: string): ActorChainClaim[] {
    const now = Math.floor(Date.now() / 1000);

    const humanHop: ActorChainClaim = {
      sub: humanSub,
      role: 'human',
      timestamp: now,
    };

    const agentHop: ActorChainClaim = {
      sub: agentSpiffeId,
      spiffe_id: agentSpiffeId,
      role: 'orchestrator',
      timestamp: now,
      attestation_level: attestationLevel,
    };

    return [humanHop, agentHop];
  }

  // ─── JWT Extraction ───────────────────────────────────────────────────────

  /**
   * Extract the actor chain from a decoded JWT payload object.
   *
   * Returns an empty array if the payload has no `actor_chain` claim or
   * if the claim is not a valid array (backward-compatible with pre-Sprint-25 tokens).
   */
  extractFromJwtPayload(payload: Record<string, unknown>): ActorChainClaim[] {
    const chain = payload['actor_chain'];
    if (!chain) return [];
    if (!Array.isArray(chain)) {
      this.logger.warn('JWT payload actor_chain is not an array — treating as empty chain');
      return [];
    }
    return chain as ActorChainClaim[];
  }

  /**
   * Extract the actor chain from a raw JWT token string (base64url-encoded).
   *
   * Decodes the payload segment without cryptographic verification.
   * For use in audit interceptors where the token has already been verified
   * by the auth middleware upstream.
   */
  extractFromRawToken(token: string): ActorChainClaim[] {
    try {
      const parts = token.split('.');
      if (parts.length < 2) return [];
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));
      return this.extractFromJwtPayload(payload);
    } catch {
      return [];
    }
  }

  // ─── Utilities ────────────────────────────────────────────────────────────

  /**
   * Return a human-readable summary of the actor chain for logging.
   *
   * Format: "human:alice@example.com → orchestrator:spiffe://... → agent:spiffe://..."
   */
  summarize(chain: ActorChainClaim[]): string {
    if (chain.length === 0) return '(empty chain)';
    return chain
      .map((hop) => `${hop.role}:${hop.sub}`)
      .join(' → ');
  }

  /**
   * Return the depth (number of hops) of a chain.
   */
  depth(chain: ActorChainClaim[]): number {
    return chain.length;
  }

  /**
   * Return the root initiator of the chain (first hop, typically human).
   */
  rootInitiator(chain: ActorChainClaim[]): ActorChainClaim | null {
    return chain.length > 0 ? chain[0] : null;
  }

  /**
   * Return whether this appears to be a human-initiated chain
   * (the first hop has role === 'human').
   */
  isHumanInitiated(chain: ActorChainClaim[]): boolean {
    return chain.length > 0 && chain[0].role === 'human';
  }
}
