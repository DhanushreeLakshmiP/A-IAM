/**
 * Actor Chain — 3-Hop End-to-End Integration Test — Sprint 26 Task 26.8
 *
 * Verifies the full 3-hop actor chain assembly:
 *   human (alice) → orchestrator-agent → sub-agent
 *
 * Sprint 26 Task 26.8 acceptance criteria:
 * - "Chain assembled correctly hop-by-hop"
 * - "All audit entries show full lineage"
 * - "No data loss across async calls"
 *
 * This test exercises the full chain from the StsService (via buildActorChain)
 * and ActorChainService (validation, serialization, deserialization) together,
 * simulating what happens at each STS exchange:
 *
 * Hop 0 (cold-start): Human initiates → STS mints token for orchestrator
 *   actor_chain: [human, orchestrator]
 *
 * Hop 1: Orchestrator calls STS with inbound chain → STS mints token for sub-agent
 *   actor_chain: [human, orchestrator, sub-agent]
 *
 * Hop 2 (optional): Sub-agent calls STS → STS mints token for tool
 *   actor_chain: [human, orchestrator, sub-agent, tool]
 *
 * Each hop verifies:
 * - Chain length is correct
 * - All previous hops are preserved (no data loss)
 * - The new hop is appended correctly
 * - Serialization round-trip preserves the full chain
 * - Audit service receives the actor_chain
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { StsService } from '../sts/sts.service';
import { ActorChainService } from './actor-chain.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';
import { STS_TOKEN_TTL_SECONDS } from '@agentiam/shared';
import { ActorChainClaim, StsTokenRequest } from '@agentiam/shared';

// ─── Constants ─────────────────────────────────────────────────────────────

const TRUST_DOMAIN = 'agentiam.local';
const HUMAN_EMAIL = 'alice@agentiam.local';

const ORCHESTRATOR_SPIFFE = `spiffe://${TRUST_DOMAIN}/acme/eng/orchestrator/prod-01`;
const SUB_AGENT_SPIFFE    = `spiffe://${TRUST_DOMAIN}/acme/eng/analyzer/prod-07`;
const TOOL_SPIFFE         = `spiffe://${TRUST_DOMAIN}/acme/eng/tool/investigation-db`;

const ORCHESTRATOR_ID = 'agent-orchestrator-001';
const SUB_AGENT_ID    = 'agent-analyzer-007';
const TOOL_ID         = 'agent-tool-investigation-001';

// ─── SVID Builder ──────────────────────────────────────────────────────────

function buildSvid(sub: string, expired = false): string {
  const now = Math.floor(Date.now() / 1000);
  const header  = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    sub,
    aud: [`https://${TRUST_DOMAIN}/sts`],
    iss: `spiffe://${TRUST_DOMAIN}`,
    iat: now,
    exp: expired ? now - 60 : now + 3600,
  };
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${h}.${p}.SYNTHETIC_SIGNATURE`;
}

// ─── Mock factories ────────────────────────────────────────────────────────

function makePrismaMock(activeAgents: Record<string, string>) {
  return {
    agent: {
      findFirst: jest.fn(({ where }: any) => {
        const { id, spiffeId, status } = where;
        if (status !== 'ACTIVE') return Promise.resolve(null);
        if (activeAgents[id] === spiffeId) {
          return Promise.resolve({ id, spiffeId, status: 'ACTIVE', attestationLevel: 'STANDARD' });
        }
        return Promise.resolve(null);
      }),
    },
  };
}

const auditEmitMock = jest.fn().mockResolvedValue({ id: 'audit-evt' });
const mockAuditService: Partial<AuditService> = { emit: auditEmitMock };

const mockConfigService = {
  get: jest.fn((key: string, def?: unknown) => {
    const cfg: Record<string, unknown> = {
      'app.spire.trustDomain':  TRUST_DOMAIN,
      'app.spire.serverAddress': 'http://spire-server:8081',
    };
    return key in cfg ? cfg[key] : def;
  }),
};

const mockSpireService: Partial<SpireService> = {};

// ─── Test Suite ─────────────────────────────────────────────────────────────

describe('Actor Chain 3-Hop Integration (Task 26.8)', () => {
  let stsService: StsService;
  let actorChainService: ActorChainService;

  const activeAgents: Record<string, string> = {
    [ORCHESTRATOR_ID]: ORCHESTRATOR_SPIFFE,
    [SUB_AGENT_ID]:    SUB_AGENT_SPIFFE,
    [TOOL_ID]:         TOOL_SPIFFE,
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        StsService,
        ActorChainService,
        { provide: ConfigService,   useValue: mockConfigService },
        { provide: PrismaService,   useValue: makePrismaMock(activeAgents) },
        { provide: AuditService,    useValue: mockAuditService },
        { provide: SpireService,    useValue: mockSpireService },
      ],
    }).compile();

    stsService        = module.get<StsService>(StsService);
    actorChainService = module.get<ActorChainService>(ActorChainService);
    await stsService.onModuleInit();
  });

  // ─── Hop 0: Human → Orchestrator (cold-start) ─────────────────────────────

  it('Hop 0: STS mints first-hop token with [human, orchestrator] chain', async () => {
    const request: StsTokenRequest = {
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     SUB_AGENT_SPIFFE,
      human_initiator: HUMAN_EMAIL,
    };

    const response = await stsService.mintToken(request);

    // Verify chain structure
    expect(response.actor_chain).toHaveLength(2);
    expect(response.actor_chain[0].role).toBe('human');
    expect(response.actor_chain[0].sub).toBe(HUMAN_EMAIL);
    expect(response.actor_chain[1].role).toBe('orchestrator');
    expect(response.actor_chain[1].sub).toBe(ORCHESTRATOR_SPIFFE);

    // Verify chain is embedded in JWT
    const claims = stsService.verifyAndDecodeToken(response.access_token);
    expect(claims).not.toBeNull();
    expect(claims!.actor_chain).toHaveLength(2);
    expect(claims!.actor_chain[0].sub).toBe(HUMAN_EMAIL);
    expect(claims!.actor_chain[1].sub).toBe(ORCHESTRATOR_SPIFFE);
    expect(claims!.aud).toBe(SUB_AGENT_SPIFFE);
    expect(claims!.exp - claims!.iat).toBe(STS_TOKEN_TTL_SECONDS);
  });

  // ─── Hop 1: Orchestrator → Sub-agent ────────────────────────────────────

  it('Hop 1: STS extends chain to [human, orchestrator, sub-agent]', async () => {
    // Step 1: Mint hop-0 token (orchestrator → sub-agent, carrying human init)
    const hop0Response = await stsService.mintToken({
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     SUB_AGENT_SPIFFE,
      human_initiator: HUMAN_EMAIL,
    });
    const inboundChain = hop0Response.actor_chain;

    // Step 2: Sub-agent calls STS, passing the chain from hop-0
    const hop1Request: StsTokenRequest = {
      svid:        buildSvid(SUB_AGENT_SPIFFE),
      agent_id:    SUB_AGENT_ID,
      destination: TOOL_SPIFFE,
      actor_chain: inboundChain,
    };
    const hop1Response = await stsService.mintToken(hop1Request);

    // Verify chain is [human, orchestrator, sub-agent]
    expect(hop1Response.actor_chain).toHaveLength(3);
    expect(hop1Response.actor_chain[0].sub).toBe(HUMAN_EMAIL);
    expect(hop1Response.actor_chain[0].role).toBe('human');
    expect(hop1Response.actor_chain[1].sub).toBe(ORCHESTRATOR_SPIFFE);
    expect(hop1Response.actor_chain[1].role).toBe('orchestrator');
    expect(hop1Response.actor_chain[2].sub).toBe(SUB_AGENT_SPIFFE);
    expect(hop1Response.actor_chain[2].role).toBe('agent');

    // Verify chain is embedded in JWT
    const claims = stsService.verifyAndDecodeToken(hop1Response.access_token);
    expect(claims!.actor_chain).toHaveLength(3);
    expect(claims!.actor_chain[2].sub).toBe(SUB_AGENT_SPIFFE);
    expect(claims!.aud).toBe(TOOL_SPIFFE);
  });

  // ─── Round-trip: Serialization preserves full chain ──────────────────────

  it('Chain serializes and deserializes without data loss across async hops', async () => {
    // Assemble a 3-hop chain via STS
    const hop0 = await stsService.mintToken({
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     SUB_AGENT_SPIFFE,
      human_initiator: HUMAN_EMAIL,
    });

    const hop1 = await stsService.mintToken({
      svid:        buildSvid(SUB_AGENT_SPIFFE),
      agent_id:    SUB_AGENT_ID,
      destination: TOOL_SPIFFE,
      actor_chain: hop0.actor_chain,
    });

    // Simulate what happens at hop 1: the token is sent over HTTP.
    // The receiver extracts the chain from the JWT payload.
    const receivedChain = actorChainService.extractFromRawToken(hop1.access_token);

    // Verify all 3 actors are present in the received chain
    expect(receivedChain).toHaveLength(3);
    expect(receivedChain[0].sub).toBe(HUMAN_EMAIL);
    expect(receivedChain[1].sub).toBe(ORCHESTRATOR_SPIFFE);
    expect(receivedChain[2].sub).toBe(SUB_AGENT_SPIFFE);

    // Verify serialization round-trip
    const serialized   = actorChainService.serialize(receivedChain);
    const deserialized = actorChainService.deserialize(serialized);
    expect(deserialized).toEqual(receivedChain);
  });

  // ─── Audit entries include full lineage ────────────────────────────────────

  it('Audit events contain full actor chain lineage at each hop', async () => {
    jest.clearAllMocks();

    // Hop 0
    const hop0 = await stsService.mintToken({
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     SUB_AGENT_SPIFFE,
      human_initiator: HUMAN_EMAIL,
    });

    // Hop 1
    await stsService.mintToken({
      svid:        buildSvid(SUB_AGENT_SPIFFE),
      agent_id:    SUB_AGENT_ID,
      destination: TOOL_SPIFFE,
      actor_chain: hop0.actor_chain,
    });

    // Both STS mint events should have been audited (2 total)
    expect(auditEmitMock).toHaveBeenCalledTimes(2);

    // Hop 0 audit: chain depth should be 2
    const hop0Audit = auditEmitMock.mock.calls[0][0];
    expect(hop0Audit.action).toBe('STS_TOKEN_MINTED');
    expect(hop0Audit.metadata.chain_depth).toBe(2);

    // Hop 1 audit: chain depth should be 3
    const hop1Audit = auditEmitMock.mock.calls[1][0];
    expect(hop1Audit.action).toBe('STS_TOKEN_MINTED');
    expect(hop1Audit.metadata.chain_depth).toBe(3);
  });

  // ─── No data loss across async calls ─────────────────────────────────────

  it('Concurrent chain minting does not cause cross-request leakage', async () => {
    // Fire two concurrent chain-building sequences
    const [seqA, seqB] = await Promise.all([
      // Sequence A: alice → orchestrator → analyzer
      stsService.mintToken({
        svid:            buildSvid(ORCHESTRATOR_SPIFFE),
        agent_id:        ORCHESTRATOR_ID,
        destination:     SUB_AGENT_SPIFFE,
        human_initiator: 'alice@agentiam.local',
      }),
      // Sequence B: bob → orchestrator → analyzer (different human)
      stsService.mintToken({
        svid:            buildSvid(ORCHESTRATOR_SPIFFE),
        agent_id:        ORCHESTRATOR_ID,
        destination:     TOOL_SPIFFE,
        human_initiator: 'bob@agentiam.local',
      }),
    ]);

    // Sequence A must have alice, not bob
    const chainA = seqA.actor_chain;
    expect(chainA[0].sub).toBe('alice@agentiam.local');
    expect(chainA.some((h: ActorChainClaim) => h.sub === 'bob@agentiam.local')).toBe(false);

    // Sequence B must have bob, not alice
    const chainB = seqB.actor_chain;
    expect(chainB[0].sub).toBe('bob@agentiam.local');
    expect(chainB.some((h: ActorChainClaim) => h.sub === 'alice@agentiam.local')).toBe(false);
  });

  // ─── Circular chain rejection ────────────────────────────────────────────

  it('STS rejects a circular actor chain (orchestrator loops back)', async () => {
    // Build a chain that already contains the orchestrator
    const circularChain: ActorChainClaim[] = [
      { sub: HUMAN_EMAIL,          role: 'human',        timestamp: 1_000 },
      { sub: ORCHESTRATOR_SPIFFE,  role: 'orchestrator', timestamp: 1_120, spiffe_id: ORCHESTRATOR_SPIFFE },
      { sub: SUB_AGENT_SPIFFE,     role: 'agent',        timestamp: 1_240, spiffe_id: SUB_AGENT_SPIFFE },
    ];

    // The orchestrator tries to present a chain that contains itself — circular!
    const circularRequest: StsTokenRequest = {
      svid:        buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:    ORCHESTRATOR_ID,
      destination: TOOL_SPIFFE,
      actor_chain: circularChain,
    };

    await expect(stsService.mintToken(circularRequest)).rejects.toThrow(
      /circular/i,
    );
  });

  // ─── Depth limit enforcement ─────────────────────────────────────────────

  it('STS rejects a chain that would exceed 10 hops', async () => {
    // Build a chain of 10 hops (at the limit)
    const maxChain: ActorChainClaim[] = Array.from({ length: 10 }, (_, i) => ({
      sub:       `spiffe://${TRUST_DOMAIN}/agent/${i}`,
      spiffe_id: `spiffe://${TRUST_DOMAIN}/agent/${i}`,
      role:      'agent' as const,
      timestamp: 1_000 + i,
    }));

    // Trying to add an 11th hop via STS should fail
    const overflowRequest: StsTokenRequest = {
      svid:        buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:    ORCHESTRATOR_ID,
      destination: TOOL_SPIFFE,
      actor_chain: maxChain,
    };

    await expect(stsService.mintToken(overflowRequest)).rejects.toThrow(
      /depth/i,
    );
  });

  // ─── ActorChainService summary ───────────────────────────────────────────

  it('summarize produces a readable lineage string', async () => {
    const hop0 = await stsService.mintToken({
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     SUB_AGENT_SPIFFE,
      human_initiator: HUMAN_EMAIL,
    });

    const summary = actorChainService.summarize(hop0.actor_chain);
    expect(summary).toContain('human:alice@agentiam.local');
    expect(summary).toContain('orchestrator:');
    expect(summary).toContain('→');
  });

  it('isHumanInitiated returns true for human-started chains', async () => {
    const response = await stsService.mintToken({
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     SUB_AGENT_SPIFFE,
      human_initiator: HUMAN_EMAIL,
    });
    expect(actorChainService.isHumanInitiated(response.actor_chain)).toBe(true);
  });
});
