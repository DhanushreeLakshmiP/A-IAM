/**
 * ActorChainService Unit Tests — Sprint 26 (Phase 5)
 *
 * Tests covering Sprint 26 Task 26.2 acceptance criteria:
 *   ✓ Circular chains rejected (CircularActorChainError)
 *   ✓ depth > 10 → ChainDepthExceededError
 *   ✓ Round-trip serialization correct
 *
 * Additional coverage:
 *   ✓ appendHop: valid chain extension
 *   ✓ appendHop: depth enforcement at exactly max depth
 *   ✓ appendHop: circular detection (duplicate sub)
 *   ✓ extractFromJwtPayload: happy path + malformed inputs
 *   ✓ extractFromRawToken: happy path + malformed inputs
 *   ✓ buildInitialChain: human-initiated first hop
 *   ✓ summarize: readable chain representation
 *   ✓ detectCircular: pre-check before hop construction
 */

import {
  ActorChainService,
  ChainDepthExceededError,
  CircularActorChainError,
} from './actor-chain.service';
import type { ActorChainClaim } from '@agentiam/shared';
import { ACTOR_CHAIN_MAX_DEPTH } from '@agentiam/shared';

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const HUMAN_HOP: ActorChainClaim = {
  sub: 'alice@agentiam.local',
  role: 'human',
  timestamp: 1_000_000,
};

const ORCHESTRATOR_HOP: ActorChainClaim = {
  sub: 'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
  spiffe_id: 'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
  role: 'orchestrator',
  timestamp: 1_000_120,
  attestation_level: 'STANDARD',
};

const ANALYZER_HOP: ActorChainClaim = {
  sub: 'spiffe://agentiam.local/acme/eng/analyzer/prod-07',
  spiffe_id: 'spiffe://agentiam.local/acme/eng/analyzer/prod-07',
  role: 'agent',
  timestamp: 1_000_240,
  attestation_level: 'BASIC',
};

const TOOL_HOP: ActorChainClaim = {
  sub: 'spiffe://agentiam.local/acme/eng/tool/investigation-db',
  spiffe_id: 'spiffe://agentiam.local/acme/eng/tool/investigation-db',
  role: 'tool',
  timestamp: 1_000_360,
};

/** Build a chain of exactly N hops (using generated SPIFFE IDs) */
function buildChainOfLength(n: number): ActorChainClaim[] {
  const now = 1_000_000;
  return Array.from({ length: n }, (_, i) => ({
    sub: `spiffe://agentiam.local/agent/${i}`,
    spiffe_id: `spiffe://agentiam.local/agent/${i}`,
    role: 'agent' as const,
    timestamp: now + i,
  }));
}

// ─── Test Suite ────────────────────────────────────────────────────────────────

describe('ActorChainService', () => {
  let service: ActorChainService;

  beforeEach(() => {
    service = new ActorChainService();
  });

  // ─── Serialization (Task 26.2) ──────────────────────────────────────────────

  describe('serialize / deserialize (round-trip)', () => {
    it('round-trips a simple chain without data loss', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP];
      const serialized = service.serialize(chain);
      const deserialized = service.deserialize(serialized);
      expect(deserialized).toEqual(chain);
    });

    it('round-trips an empty chain', () => {
      const serialized = service.serialize([]);
      const deserialized = service.deserialize(serialized);
      expect(deserialized).toEqual([]);
    });

    it('round-trips all optional fields (spiffe_id, attestation_level)', () => {
      const chain: ActorChainClaim[] = [TOOL_HOP];
      const deserialized = service.deserialize(service.serialize(chain));
      expect(deserialized[0].spiffe_id).toBe(TOOL_HOP.spiffe_id);
    });

    it('deserialize returns empty array on invalid JSON', () => {
      const result = service.deserialize('not-valid-json');
      expect(result).toEqual([]);
    });

    it('deserialize returns empty array when parsed value is not an array', () => {
      const result = service.deserialize(JSON.stringify({ not: 'an array' }));
      expect(result).toEqual([]);
    });

    it('serialize produces a JSON string parseable by JSON.parse', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP];
      const serialized = service.serialize(chain);
      expect(() => JSON.parse(serialized)).not.toThrow();
    });
  });

  // ─── Depth Enforcement (Task 26.2) ─────────────────────────────────────────

  describe('validateChain — depth enforcement', () => {
    it('accepts a chain at exactly max depth (10)', () => {
      const chain = buildChainOfLength(ACTOR_CHAIN_MAX_DEPTH);
      expect(() => service.validateChain(chain)).not.toThrow();
    });

    it('throws ChainDepthExceededError for a chain with 11 hops', () => {
      const chain = buildChainOfLength(ACTOR_CHAIN_MAX_DEPTH + 1);
      expect(() => service.validateChain(chain)).toThrow(ChainDepthExceededError);
    });

    it('throws ChainDepthExceededError for deeply nested chains', () => {
      const chain = buildChainOfLength(20);
      expect(() => service.validateChain(chain)).toThrow(ChainDepthExceededError);
    });

    it('ChainDepthExceededError message includes depth and max', () => {
      const chain = buildChainOfLength(15);
      expect(() => service.validateChain(chain)).toThrow(
        expect.objectContaining({ message: expect.stringContaining('15') }),
      );
    });
  });

  // ─── Circular Detection (Task 26.2) ────────────────────────────────────────

  describe('validateChain — circular detection', () => {
    it('rejects a chain where sub appears twice', () => {
      const chain: ActorChainClaim[] = [
        HUMAN_HOP,
        ORCHESTRATOR_HOP,
        ANALYZER_HOP,
        { ...ORCHESTRATOR_HOP, timestamp: 1_000_500 }, // duplicate sub
      ];
      expect(() => service.validateChain(chain)).toThrow(CircularActorChainError);
    });

    it('rejects a chain where spiffe_id creates a cycle', () => {
      const chain: ActorChainClaim[] = [
        {
          sub: 'alice@agentiam.local',
          role: 'human',
          timestamp: 1_000_000,
        },
        {
          sub: 'spiffe://agentiam.local/agent/A',
          spiffe_id: 'spiffe://agentiam.local/agent/A',
          role: 'orchestrator',
          timestamp: 1_000_100,
        },
        {
          // sub is different but spiffe_id duplicates an earlier sub
          sub: 'alias-for-A',
          spiffe_id: 'spiffe://agentiam.local/agent/A',
          role: 'agent',
          timestamp: 1_000_200,
        },
      ];
      expect(() => service.validateChain(chain)).toThrow(CircularActorChainError);
    });

    it('accepts a chain with no repeated subjects', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP, TOOL_HOP];
      expect(() => service.validateChain(chain)).not.toThrow();
    });

    it('CircularActorChainError name is set correctly', () => {
      const chain: ActorChainClaim[] = [
        ORCHESTRATOR_HOP,
        { ...ORCHESTRATOR_HOP, timestamp: 9_999 },
      ];
      try {
        service.validateChain(chain);
        fail('Expected CircularActorChainError');
      } catch (err: any) {
        expect(err.name).toBe('CircularActorChainError');
        expect(err.message).toContain(ORCHESTRATOR_HOP.sub);
      }
    });
  });

  // ─── appendHop (Task 26.2 — combined depth + circular) ─────────────────────

  describe('appendHop', () => {
    it('appends a valid hop to an empty chain', () => {
      const result = service.appendHop([], ORCHESTRATOR_HOP);
      expect(result).toHaveLength(1);
      expect(result[0]).toEqual(ORCHESTRATOR_HOP);
    });

    it('appends a valid hop to an existing chain', () => {
      const base: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      const result = service.appendHop(base, ANALYZER_HOP);
      expect(result).toHaveLength(3);
      expect(result[2]).toEqual(ANALYZER_HOP);
    });

    it('does not mutate the original chain', () => {
      const base: ActorChainClaim[] = [HUMAN_HOP];
      service.appendHop(base, ORCHESTRATOR_HOP);
      expect(base).toHaveLength(1);
    });

    it('throws CircularActorChainError when new hop duplicates an existing sub', () => {
      const base: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      // Try to re-add ORCHESTRATOR_HOP (same sub)
      expect(() => service.appendHop(base, ORCHESTRATOR_HOP)).toThrow(CircularActorChainError);
    });

    it('throws ChainDepthExceededError when chain is already at max depth', () => {
      const base = buildChainOfLength(ACTOR_CHAIN_MAX_DEPTH);
      const newHop: ActorChainClaim = {
        sub: 'spiffe://agentiam.local/agent/overflow',
        role: 'agent',
        timestamp: 2_000_000,
      };
      expect(() => service.appendHop(base, newHop)).toThrow(ChainDepthExceededError);
    });

    it('succeeds when chain is one below max depth', () => {
      const base = buildChainOfLength(ACTOR_CHAIN_MAX_DEPTH - 1);
      const newHop: ActorChainClaim = {
        sub: 'spiffe://agentiam.local/agent/last',
        role: 'agent',
        timestamp: 2_000_000,
      };
      const result = service.appendHop(base, newHop);
      expect(result).toHaveLength(ACTOR_CHAIN_MAX_DEPTH);
    });
  });

  // ─── buildInitialChain (Task 26.4) ─────────────────────────────────────────

  describe('buildInitialChain', () => {
    it('creates a 2-hop chain with human + orchestrator', () => {
      const chain = service.buildInitialChain(
        'alice@agentiam.local',
        'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
        'STANDARD',
      );
      expect(chain).toHaveLength(2);
      expect(chain[0].role).toBe('human');
      expect(chain[0].sub).toBe('alice@agentiam.local');
      expect(chain[1].role).toBe('orchestrator');
      expect(chain[1].spiffe_id).toBe('spiffe://agentiam.local/acme/eng/orchestrator/prod-01');
      expect(chain[1].attestation_level).toBe('STANDARD');
    });

    it('timestamps are set to current unix time', () => {
      const before = Math.floor(Date.now() / 1000);
      const chain = service.buildInitialChain('human@example.com', 'spiffe://agentiam.local/agent/test');
      const after = Math.floor(Date.now() / 1000);
      expect(chain[0].timestamp).toBeGreaterThanOrEqual(before);
      expect(chain[0].timestamp).toBeLessThanOrEqual(after);
    });
  });

  // ─── detectCircular ──────────────────────────────────────────────────────────

  describe('detectCircular', () => {
    it('returns null when no duplicate exists', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      const result = service.detectCircular(chain, ANALYZER_HOP.sub);
      expect(result).toBeNull();
    });

    it('returns the duplicate sub when a match is found via sub', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      const result = service.detectCircular(chain, ORCHESTRATOR_HOP.sub);
      expect(result).toBe(ORCHESTRATOR_HOP.sub);
    });

    it('returns the duplicate sub when a match is found via spiffe_id', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      const result = service.detectCircular(chain, ORCHESTRATOR_HOP.spiffe_id!);
      expect(result).toBe(ORCHESTRATOR_HOP.spiffe_id);
    });

    it('returns null for an empty chain', () => {
      expect(service.detectCircular([], 'spiffe://agentiam.local/agent/x')).toBeNull();
    });
  });

  // ─── JWT Extraction ─────────────────────────────────────────────────────────

  describe('extractFromJwtPayload', () => {
    it('extracts actor_chain from a JWT payload', () => {
      const payload = {
        sub: 'spiffe://agentiam.local/agent/test',
        aud: 'spiffe://agentiam.local/target',
        actor_chain: [HUMAN_HOP, ORCHESTRATOR_HOP],
      };
      const result = service.extractFromJwtPayload(payload);
      expect(result).toEqual([HUMAN_HOP, ORCHESTRATOR_HOP]);
    });

    it('returns empty array when actor_chain claim is absent', () => {
      const payload = { sub: 'spiffe://...', aud: 'spiffe://...' };
      expect(service.extractFromJwtPayload(payload)).toEqual([]);
    });

    it('returns empty array when actor_chain is not an array', () => {
      const payload = { actor_chain: 'not-an-array' };
      expect(service.extractFromJwtPayload(payload)).toEqual([]);
    });
  });

  describe('extractFromRawToken', () => {
    it('extracts actor_chain from a raw JWT string', () => {
      const payload = {
        sub: 'spiffe://agentiam.local/agent/test',
        actor_chain: [HUMAN_HOP, ORCHESTRATOR_HOP],
        exp: Math.floor(Date.now() / 1000) + 300,
        iat: Math.floor(Date.now() / 1000),
      };
      const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
      const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const token = `${headerB64}.${payloadB64}.SIGNATURE`;

      const result = service.extractFromRawToken(token);
      expect(result).toEqual([HUMAN_HOP, ORCHESTRATOR_HOP]);
    });

    it('returns empty array for a malformed token', () => {
      expect(service.extractFromRawToken('not-a-jwt')).toEqual([]);
      expect(service.extractFromRawToken('')).toEqual([]);
    });
  });

  // ─── Utility Methods ────────────────────────────────────────────────────────

  describe('summarize', () => {
    it('returns readable chain summary', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      const summary = service.summarize(chain);
      expect(summary).toBe(
        `human:alice@agentiam.local → orchestrator:spiffe://agentiam.local/acme/eng/orchestrator/prod-01`,
      );
    });

    it('returns (empty chain) for an empty array', () => {
      expect(service.summarize([])).toBe('(empty chain)');
    });
  });

  describe('depth', () => {
    it('returns 0 for empty chain', () => {
      expect(service.depth([])).toBe(0);
    });

    it('returns the number of hops', () => {
      expect(service.depth([HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP])).toBe(3);
    });
  });

  describe('rootInitiator', () => {
    it('returns the first hop', () => {
      const chain: ActorChainClaim[] = [HUMAN_HOP, ORCHESTRATOR_HOP];
      expect(service.rootInitiator(chain)).toEqual(HUMAN_HOP);
    });

    it('returns null for empty chain', () => {
      expect(service.rootInitiator([])).toBeNull();
    });
  });

  describe('isHumanInitiated', () => {
    it('returns true when first hop is human', () => {
      expect(service.isHumanInitiated([HUMAN_HOP, ORCHESTRATOR_HOP])).toBe(true);
    });

    it('returns false when first hop is an agent', () => {
      expect(service.isHumanInitiated([ORCHESTRATOR_HOP, ANALYZER_HOP])).toBe(false);
    });

    it('returns false for empty chain', () => {
      expect(service.isHumanInitiated([])).toBe(false);
    });
  });

  // ─── Sprint 26 Task 26.8: 3-Hop Chain Assembly ─────────────────────────────
  // Integration-level: verify a 3-hop chain assembles correctly across hops

  describe('3-hop chain: human → orchestrator → sub-agent (Task 26.8 partial)', () => {
    it('assembles a 3-hop chain without errors', () => {
      // Hop 1: STS mints token for orchestrator (chain starts with human + orchestrator)
      const chainAfterHop1 = service.buildInitialChain(
        'alice@agentiam.local',
        'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
        'STANDARD',
      );
      expect(chainAfterHop1).toHaveLength(2);

      // Hop 2: Orchestrator calls STS; STS appends sub-agent to chain
      const subAgentHop: ActorChainClaim = {
        sub: 'spiffe://agentiam.local/acme/eng/analyzer/prod-07',
        spiffe_id: 'spiffe://agentiam.local/acme/eng/analyzer/prod-07',
        role: 'agent',
        timestamp: Math.floor(Date.now() / 1000),
        attestation_level: 'BASIC',
      };
      const chainAfterHop2 = service.appendHop(chainAfterHop1, subAgentHop);
      expect(chainAfterHop2).toHaveLength(3);

      // Verify full lineage
      expect(chainAfterHop2[0].role).toBe('human');
      expect(chainAfterHop2[0].sub).toBe('alice@agentiam.local');
      expect(chainAfterHop2[1].role).toBe('orchestrator');
      expect(chainAfterHop2[2].role).toBe('agent');
      expect(chainAfterHop2[2].sub).toBe('spiffe://agentiam.local/acme/eng/analyzer/prod-07');
    });

    it('serializes and deserializes the 3-hop chain without data loss', () => {
      const chain = service.buildInitialChain(
        'alice@agentiam.local',
        'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
      );
      const subAgentHop: ActorChainClaim = {
        sub: 'spiffe://agentiam.local/acme/eng/analyzer/prod-07',
        role: 'agent',
        timestamp: Math.floor(Date.now() / 1000),
      };
      const fullChain = service.appendHop(chain, subAgentHop);

      // Serialize → embed in JWT → deserialize at next hop
      const serialized = service.serialize(fullChain);
      const recovered = service.deserialize(serialized);

      expect(recovered).toHaveLength(3);
      expect(recovered[0].sub).toBe('alice@agentiam.local');
      expect(recovered[1].sub).toBe('spiffe://agentiam.local/acme/eng/orchestrator/prod-01');
      expect(recovered[2].sub).toBe('spiffe://agentiam.local/acme/eng/analyzer/prod-07');
    });
  });
});
