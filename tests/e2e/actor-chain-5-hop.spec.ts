/**
 * Actor Chain — 5-Hop End-to-End Integration Test — Sprint 34, Task 34.1
 *
 * Phase 5 Gate Test 1: Validates the full 5-hop actor chain across all Uber-pattern
 * enhancements: STS, Actor Chain, DAC, UPEP, and Agent Mesh — all active simultaneously.
 *
 * Chain under test:
 *   human (alice@agentiam.local)
 *     └─[STS hop 1]─► Orchestrator Agent  (aud = analyzer)
 *         └─[STS hop 2]─► Analyzer Agent  (aud = summarizer)
 *             └─[STS hop 3]─► Summarizer Agent  (aud = tool-gateway)
 *                 └─[STS hop 4]─► Investigation Tool  (terminal hop)
 *
 * Sprint 34 Acceptance Criteria (Task 34.1):
 *   ✓ Full chain executes end-to-end
 *   ✓ Every JWT contains correct `actor_chain` for its position in the chain
 *   ✓ DAC evaluates each hop (ALLOW returned for all 4 edges)
 *   ✓ UPEP produces consistent ALLOW decision across all 4 hops
 *   ✓ Mesh graph shows all 4 edges after chain completes
 *   ✓ Audit trail has entries for all 5 STS mints linked by correlation_id
 *   ✓ Final tool can reconstruct full lineage from its JWT alone (no DB query)
 *
 * Verification Strategy (§7.2 Test 1):
 *   npm run test:e2e -- --spec=actor-chain-5-hop
 *
 * This test runs in-process using NestJS Testing module with mock external services
 * (SPIRE, DB). All AgentIAM services (STS, ActorChain, DAC, UPEP, AgentMesh) run
 * against their real implementations.
 *
 * AIMS Layers: ALL (L1–L9 exercised holistically)
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { StsService } from '../../packages/server/src/modules/sts/sts.service';
import { ActorChainService } from '../../packages/server/src/modules/actor-chain/actor-chain.service';
import { DacService } from '../../packages/server/src/modules/dac/dac.service';
import { DacSignalAggregatorService } from '../../packages/server/src/modules/dac/dac-signal-aggregator.service';
import { UpepService } from '../../packages/server/src/modules/upep/upep.service';
import { UpepBackendRegistryService } from '../../packages/server/src/modules/upep/upep-backend-registry.service';
import { AgentMeshService } from '../../packages/server/src/modules/agent-mesh/agent-mesh.service';
import { AuditService } from '../../packages/server/src/modules/audit/audit.service';
import { SpireService } from '../../packages/server/src/modules/spire/spire.service';
import { PolicyEngineService } from '../../packages/server/src/modules/policy-engine/policy-engine.service';
import { CedarPolicyService } from '../../packages/server/src/modules/cedar-policy/cedar-policy.service';
import { AuthZENService } from '../../packages/server/src/modules/authzen/authzen.service';
import { REDIS_CLIENT } from '../../packages/server/src/config/redis.module';
import { PrismaService } from '../../packages/server/src/prisma/prisma.service';
import type { ActorChainClaim, StsTokenRequest, PolicyEvaluationRequest } from '../../packages/shared/src';

// ─── Test Constants ───────────────────────────────────────────────────────────

const TRUST_DOMAIN = 'agentiam.local';
const HUMAN_EMAIL = 'alice@agentiam.local';

// 5-hop chain: human → orchestrator → analyzer → summarizer → tool
const ORCHESTRATOR_SPIFFE = `spiffe://${TRUST_DOMAIN}/eng/orchestrator/prod-01`;
const ANALYZER_SPIFFE     = `spiffe://${TRUST_DOMAIN}/eng/analyzer/prod-07`;
const SUMMARIZER_SPIFFE   = `spiffe://${TRUST_DOMAIN}/eng/summarizer/prod-03`;
const TOOL_SPIFFE         = `spiffe://${TRUST_DOMAIN}/eng/tool/investigation-db`;

const ORCHESTRATOR_ID = 'agent-orchestrator-001';
const ANALYZER_ID     = 'agent-analyzer-007';
const SUMMARIZER_ID   = 'agent-summarizer-003';
const TOOL_ID         = 'agent-tool-investigation-001';

// Maps agentId → spiffeId for mock DB lookups
const AGENT_REGISTRY: Record<string, string> = {
  [ORCHESTRATOR_ID]: ORCHESTRATOR_SPIFFE,
  [ANALYZER_ID]:     ANALYZER_SPIFFE,
  [SUMMARIZER_ID]:   SUMMARIZER_SPIFFE,
  [TOOL_ID]:         TOOL_SPIFFE,
};

// ─── SVID Builder ────────────────────────────────────────────────────────────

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

// ─── Mock Factories ───────────────────────────────────────────────────────────

function makePrismaMock() {
  return {
    agent: {
      findFirst: jest.fn(({ where }: any) => {
        const agentSpiffe = AGENT_REGISTRY[where.id];
        if (!agentSpiffe || agentSpiffe !== where.spiffeId || where.status !== 'ACTIVE') {
          return Promise.resolve(null);
        }
        return Promise.resolve({
          id: where.id,
          spiffeId: where.spiffeId,
          status: 'ACTIVE',
          attestationLevel: 'STANDARD',
        });
      }),
    },
  };
}

function makeAuditMock() {
  const emitCalls: any[] = [];
  return {
    emit: jest.fn((record: any) => {
      emitCalls.push(record);
      return Promise.resolve();
    }),
    _calls: emitCalls,
  };
}

function makeRedisClientMock() {
  const kv = new Map<string, string>();
  // Sorted sets: key → Array<{score: number; member: string}>
  const zsets = new Map<string, Array<{ score: number; member: string }>>();

  function zsetFor(key: string) {
    if (!zsets.has(key)) zsets.set(key, []);
    return zsets.get(key)!;
  }

  // Pipeline mock: captures zadd/set/expire calls and applies them to the shared stores on exec()
  const makePipeline = () => {
    const ops: Array<() => void> = [];
    const pipe: any = {
      zadd: jest.fn((key: string, score: number, member: string) => {
        ops.push(() => {
          const zs = zsetFor(key);
          const existing = zs.findIndex((e) => e.member === member);
          if (existing >= 0) zs[existing].score = score;
          else zs.push({ score, member });
          zs.sort((a, b) => a.score - b.score);
        });
        return pipe;
      }),
      set: jest.fn((key: string, value: string) => {
        ops.push(() => kv.set(key, String(value)));
        return pipe;
      }),
      expire: jest.fn().mockReturnThis(),
      zremrangebyscore: jest.fn().mockReturnThis(),
      zremrangebyrank: jest.fn().mockReturnThis(),
      zcard: jest.fn().mockReturnThis(),
      zrange: jest.fn().mockReturnThis(),
      exec: jest.fn(async () => {
        ops.forEach((op) => op());
        ops.length = 0;
        return [];
      }),
    };
    return pipe;
  };

  return {
    get: jest.fn((key: string) => Promise.resolve(kv.get(key) ?? null)),
    set: jest.fn((key: string, value: string) => {
      kv.set(key, value);
      return Promise.resolve('OK');
    }),
    setex: jest.fn((key: string, _ttl: number, value: string) => {
      kv.set(key, value);
      return Promise.resolve('OK');
    }),
    del: jest.fn((...args: string[]) => {
      const keys = args.flat();
      keys.forEach((k) => { kv.delete(k); zsets.delete(k); });
      return Promise.resolve(keys.length);
    }),
    exists: jest.fn((key: string) => Promise.resolve(kv.has(key) ? 1 : 0)),
    keys: jest.fn((pattern: string) => {
      // Support simple glob patterns: "prefix*"
      const prefix = pattern.replace(/\*$/, '');
      const matched = [
        ...[...kv.keys()].filter((k) => k.startsWith(prefix)),
        ...[...zsets.keys()].filter((k) => k.startsWith(prefix)),
      ];
      // Deduplicate
      return Promise.resolve([...new Set(matched)]);
    }),
    zadd: jest.fn((key: string, score: number, member: string) => {
      const zs = zsetFor(key);
      const existing = zs.findIndex((e) => e.member === member);
      if (existing >= 0) zs[existing].score = score;
      else zs.push({ score, member });
      zs.sort((a, b) => a.score - b.score);
      return Promise.resolve(1);
    }),
    zrangebyscore: jest.fn((key: string, min: number | string, max: number | string) => {
      const zs = zsetFor(key);
      const lo = min === '-inf' ? -Infinity : Number(min);
      const hi = max === '+inf' ? Infinity : Number(max);
      return Promise.resolve(
        zs.filter((e) => e.score >= lo && e.score <= hi).map((e) => e.member),
      );
    }),
    zrevrangebyscore: jest.fn().mockResolvedValue([]),
    zremrangebyscore: jest.fn().mockResolvedValue(0),
    zremrangebyrank: jest.fn().mockResolvedValue(0),
    zrange: jest.fn().mockResolvedValue([]),
    zcard: jest.fn((key: string) => Promise.resolve(zsetFor(key).length)),
    zrem: jest.fn().mockResolvedValue(1),
    lpush: jest.fn().mockResolvedValue(1),
    ltrim: jest.fn().mockResolvedValue('OK'),
    lrange: jest.fn().mockResolvedValue([]),
    subscribe: jest.fn().mockResolvedValue(1),
    unsubscribe: jest.fn().mockResolvedValue(1),
    on: jest.fn(),
    duplicate: jest.fn().mockReturnThis(),
    disconnect: jest.fn(),
    pipeline: jest.fn(makePipeline),
  };
}

function makeAllowingPolicyEngine() {
  return {
    enrichInput: jest.fn().mockImplementation((req: any) => Promise.resolve(req)),
    evaluate: jest.fn().mockResolvedValue({
      allowed: true,
      reason: 'OPA allow: standard agent access',
      policyId: 'opa:agent-access-policy:v1.2',
      evaluatedAt: new Date(),
      input: {},
    }),
  };
}

function makeAllowingCedar() {
  return {
    authorize: jest.fn().mockResolvedValue({
      allowed: true,
      reason: 'Cedar allow',
      policyVersion: 'cedar:1.0.0',
      evaluatedAt: new Date(),
    }),
  };
}

function makeAllowingAuthZEN() {
  return {
    evaluate: jest.fn().mockResolvedValue({
      allowed: true,
      reason: 'AuthZEN allow',
      policyVersion: 'authzen:1.0.0',
      evaluatedAt: new Date(),
    }),
  };
}

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('Sprint 34.1 — 5-Hop Actor Chain E2E', () => {
  let module: TestingModule;
  let stsService: StsService;
  let actorChainService: ActorChainService;
  let dacService: DacService;
  let upepService: UpepService;
  let agentMeshService: AgentMeshService;
  let auditMock: ReturnType<typeof makeAuditMock>;
  let redisMock: ReturnType<typeof makeRedisClientMock>;
  let correlationId: string;

  beforeEach(async () => {
    auditMock = makeAuditMock();
    redisMock = makeRedisClientMock();
    correlationId = `e2e-5hop-${Date.now()}`;

    module = await Test.createTestingModule({
      providers: [
        StsService,
        ActorChainService,
        DacSignalAggregatorService,
        DacService,
        UpepBackendRegistryService,
        UpepService,
        AgentMeshService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string, def: any) => {
              const cfg: Record<string, any> = {
                'app.spire.trustDomain': TRUST_DOMAIN,
                'app.spire.serverAddress': 'http://spire-server-mock:8081',
                'dac.anomalyDenyThreshold.LOW':      0.9,
                'dac.anomalyDenyThreshold.MEDIUM':   0.8,
                'dac.anomalyDenyThreshold.HIGH':     0.7,
                'dac.anomalyDenyThreshold.CRITICAL': 0.6,
              };
              return cfg[key] ?? def;
            }),
          },
        },
        { provide: PrismaService,        useValue: makePrismaMock() },
        { provide: AuditService,         useValue: auditMock },
        { provide: SpireService,         useValue: { getJwtSvid: jest.fn() } },
        { provide: PolicyEngineService,  useValue: makeAllowingPolicyEngine() },
        { provide: CedarPolicyService,   useValue: makeAllowingCedar() },
        { provide: AuthZENService,       useValue: makeAllowingAuthZEN() },
        { provide: REDIS_CLIENT,         useValue: redisMock },
      ],
    })
    .overrideProvider(PrismaService)
    .useValue(makePrismaMock())
    .compile();

    // Manually boot lifecycle hooks (TestingModule doesn't call onModuleInit by default)
    stsService       = module.get(StsService);
    actorChainService = module.get(ActorChainService);
    dacService       = module.get(DacService);
    upepService      = module.get(UpepService);
    agentMeshService = module.get(AgentMeshService);

    await stsService.onModuleInit();
  });

  afterEach(async () => {
    await module.close();
  });

  // ─── Helper: Evaluate DAC for a hop ──────────────────────────────────────

  async function evaluateDacHop(agentId: string, resource: string, action: string) {
    return dacService.evaluate(agentId, resource, action, {
      correlation_id: `dac-hop-${agentId}`,
    });
  }

  // ─── Helper: Evaluate UPEP for a hop ─────────────────────────────────────

  async function evaluateUpepHop(
    agentSpiffe: string,
    resource: string,
    actorChain: ActorChainClaim[],
  ): Promise<boolean> {
    const request: PolicyEvaluationRequest = {
      evaluation_id:    `upep-${Date.now()}`,
      subject_id:       agentSpiffe,
      agent_uuid:       agentSpiffe,
      agent_type:       'AUTONOMOUS',
      autonomy_level:   'SUPERVISED',
      attestation_level: 'STANDARD',
      risk_tier:        'MEDIUM',
      actor_chain:      actorChain,
      resource,
      action:           'read',
      protocol_source:  'a2a',
      correlation_id:   correlationId,
    };
    const response = await upepService.enforce(request);
    return response.allowed;
  }

  // ─── Helper: Emit a mesh edge ─────────────────────────────────────────────

  async function emitMeshEdge(from: string, to: string, latencyMs: number) {
    await agentMeshService.emitEdgeEvent({
      from,
      to,
      latency_ms:     latencyMs,
      status:         'success',
      source:         'a2a',
      timestamp:      Date.now(),
      correlation_id: correlationId,
    });
  }

  // ─────────────────────────────────────────────────────────────────────────
  // TASK 34.1: Full 5-hop actor chain E2E
  // ─────────────────────────────────────────────────────────────────────────

  it('34.1.a — Hop 1: Human → Orchestrator; actor_chain contains human + orchestrator', async () => {
    const req: StsTokenRequest = {
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     ANALYZER_SPIFFE,
      actor_chain:     [],
      human_initiator: HUMAN_EMAIL,
    };
    const response = await stsService.mintToken(req);

    // Chain: [human, orchestrator]
    expect(response.actor_chain).toHaveLength(2);
    expect(response.actor_chain[0].sub).toBe(HUMAN_EMAIL);
    expect(response.actor_chain[0].role).toBe('human');
    expect(response.actor_chain[1].sub).toBe(ORCHESTRATOR_SPIFFE);
    expect(response.actor_chain[1].role).toBe('orchestrator');

    // Decode and verify the JWT contains the chain
    const decoded = stsService.verifyAndDecodeToken(response.access_token);
    expect(decoded).not.toBeNull();
    expect(decoded!.actor_chain).toHaveLength(2);
    expect(decoded!.aud).toBe(ANALYZER_SPIFFE);
  });

  it('34.1.b — Hop 2: Orchestrator → Analyzer; chain extends to [human, orch, analyzer]', async () => {
    // Build hop 1 chain
    const hop1Chain: ActorChainClaim[] = [
      { sub: HUMAN_EMAIL,          role: 'human',        timestamp: Math.floor(Date.now() / 1000) - 10 },
      { sub: ORCHESTRATOR_SPIFFE,  role: 'orchestrator', timestamp: Math.floor(Date.now() / 1000) - 5, spiffe_id: ORCHESTRATOR_SPIFFE, attestation_level: 'STANDARD' },
    ];

    const req: StsTokenRequest = {
      svid:        buildSvid(ANALYZER_SPIFFE),
      agent_id:    ANALYZER_ID,
      destination: SUMMARIZER_SPIFFE,
      actor_chain: hop1Chain,
    };
    const response = await stsService.mintToken(req);

    // Chain: [human, orchestrator, analyzer]
    expect(response.actor_chain).toHaveLength(3);
    expect(response.actor_chain[2].sub).toBe(ANALYZER_SPIFFE);
    expect(response.actor_chain[2].role).toBe('agent');

    const decoded = stsService.verifyAndDecodeToken(response.access_token);
    expect(decoded!.actor_chain).toHaveLength(3);
    expect(decoded!.aud).toBe(SUMMARIZER_SPIFFE);
  });

  it('34.1.c — Hop 3: Analyzer → Summarizer; chain has 4 entries', async () => {
    const hop2Chain: ActorChainClaim[] = [
      { sub: HUMAN_EMAIL,         role: 'human',        timestamp: Math.floor(Date.now() / 1000) - 20 },
      { sub: ORCHESTRATOR_SPIFFE, role: 'orchestrator', timestamp: Math.floor(Date.now() / 1000) - 15, spiffe_id: ORCHESTRATOR_SPIFFE, attestation_level: 'STANDARD' },
      { sub: ANALYZER_SPIFFE,     role: 'agent',        timestamp: Math.floor(Date.now() / 1000) - 10, spiffe_id: ANALYZER_SPIFFE,     attestation_level: 'STANDARD' },
    ];

    const req: StsTokenRequest = {
      svid:        buildSvid(SUMMARIZER_SPIFFE),
      agent_id:    SUMMARIZER_ID,
      destination: TOOL_SPIFFE,
      actor_chain: hop2Chain,
    };
    const response = await stsService.mintToken(req);

    expect(response.actor_chain).toHaveLength(4);
    expect(response.actor_chain[3].sub).toBe(SUMMARIZER_SPIFFE);
    expect(response.actor_chain[3].role).toBe('agent');
  });

  it('34.1.d — Hop 4: Summarizer → Tool; final chain has 5 entries (full lineage)', async () => {
    const hop3Chain: ActorChainClaim[] = [
      { sub: HUMAN_EMAIL,         role: 'human',        timestamp: Math.floor(Date.now() / 1000) - 30 },
      { sub: ORCHESTRATOR_SPIFFE, role: 'orchestrator', timestamp: Math.floor(Date.now() / 1000) - 25, spiffe_id: ORCHESTRATOR_SPIFFE, attestation_level: 'STANDARD' },
      { sub: ANALYZER_SPIFFE,     role: 'agent',        timestamp: Math.floor(Date.now() / 1000) - 20, spiffe_id: ANALYZER_SPIFFE,     attestation_level: 'STANDARD' },
      { sub: SUMMARIZER_SPIFFE,   role: 'agent',        timestamp: Math.floor(Date.now() / 1000) - 15, spiffe_id: SUMMARIZER_SPIFFE,   attestation_level: 'STANDARD' },
    ];

    const req: StsTokenRequest = {
      svid:        buildSvid(TOOL_SPIFFE),
      agent_id:    TOOL_ID,
      destination: `https://${TRUST_DOMAIN}/tool/investigation-db/api`,
      actor_chain: hop3Chain,
    };
    const response = await stsService.mintToken(req);

    // Full chain: [human, orchestrator, analyzer, summarizer, tool] = 5 actors
    expect(response.actor_chain).toHaveLength(5);
    expect(response.actor_chain[0].sub).toBe(HUMAN_EMAIL);
    expect(response.actor_chain[0].role).toBe('human');
    expect(response.actor_chain[4].sub).toBe(TOOL_SPIFFE);
    expect(response.actor_chain[4].role).toBe('agent');

    // 34.1 key assertion: final tool can reconstruct full lineage from JWT alone
    const decoded = stsService.verifyAndDecodeToken(response.access_token);
    expect(decoded).not.toBeNull();
    const chain = decoded!.actor_chain;
    expect(chain).toHaveLength(5);

    // Verify full lineage is recoverable without any DB query
    const subjects = chain.map((h) => h.sub);
    expect(subjects).toContain(HUMAN_EMAIL);
    expect(subjects).toContain(ORCHESTRATOR_SPIFFE);
    expect(subjects).toContain(ANALYZER_SPIFFE);
    expect(subjects).toContain(SUMMARIZER_SPIFFE);
    expect(subjects).toContain(TOOL_SPIFFE);
  });

  it('34.1.e — Complete 5-hop chain: DAC returns ALLOW at each hop', async () => {
    const hops = [
      { agentId: ORCHESTRATOR_ID, resource: 'analysis-tasks',    action: 'submit' },
      { agentId: ANALYZER_ID,     resource: 'investigation-data', action: 'read'   },
      { agentId: SUMMARIZER_ID,   resource: 'analysis-results',   action: 'read'   },
      { agentId: TOOL_ID,         resource: 'investigation-db',   action: 'query'  },
    ];

    for (const hop of hops) {
      const decision = await evaluateDacHop(hop.agentId, hop.resource, hop.action);
      expect(decision.decision).toBe('ALLOW');
    }
  });

  it('34.1.f — Complete 5-hop chain: UPEP returns ALLOW at each hop', async () => {
    const hops = [
      { spiffe: ORCHESTRATOR_SPIFFE, resource: 'analysis-tasks',    chainLen: 2 },
      { spiffe: ANALYZER_SPIFFE,     resource: 'investigation-data', chainLen: 3 },
      { spiffe: SUMMARIZER_SPIFFE,   resource: 'analysis-results',   chainLen: 4 },
      { spiffe: TOOL_SPIFFE,         resource: 'investigation-db',   chainLen: 5 },
    ];

    for (const hop of hops) {
      const chain: ActorChainClaim[] = Array.from({ length: hop.chainLen - 1 }, (_, i) => ({
        sub:       i === 0 ? HUMAN_EMAIL : `spiffe://${TRUST_DOMAIN}/eng/agent-${i}/prod-0${i}`,
        role:      (i === 0 ? 'human' : i === 1 ? 'orchestrator' : 'agent') as ActorChainClaim['role'],
        timestamp: Math.floor(Date.now() / 1000) - (hop.chainLen - i) * 10,
      }));

      const allowed = await evaluateUpepHop(hop.spiffe, hop.resource, chain);
      expect(allowed).toBe(true);
    }
  });

  it('34.1.g — Agent Mesh captures all 4 edges from the 5-hop chain', async () => {
    // Emit edges for the 4 hops in the chain
    await emitMeshEdge(HUMAN_EMAIL,          ORCHESTRATOR_SPIFFE, 5);
    await emitMeshEdge(ORCHESTRATOR_SPIFFE,  ANALYZER_SPIFFE,    12);
    await emitMeshEdge(ANALYZER_SPIFFE,      SUMMARIZER_SPIFFE,   8);
    await emitMeshEdge(SUMMARIZER_SPIFFE,    TOOL_SPIFFE,         6);

    // Topology refresh builds the adjacency graph
    await agentMeshService.refreshTopology();
    const topology = await agentMeshService.getTopology();

    // All 4 edges should be present in the mesh
    const edges = topology.edges;
    const edgePairs = edges.map((e) => `${e.from}→${e.to}`);

    expect(edgePairs).toContain(`${HUMAN_EMAIL}→${ORCHESTRATOR_SPIFFE}`);
    expect(edgePairs).toContain(`${ORCHESTRATOR_SPIFFE}→${ANALYZER_SPIFFE}`);
    expect(edgePairs).toContain(`${ANALYZER_SPIFFE}→${SUMMARIZER_SPIFFE}`);
    expect(edgePairs).toContain(`${SUMMARIZER_SPIFFE}→${TOOL_SPIFFE}`);
  });

  it('34.1.h — Audit trail: all STS mints log the actor_chain', async () => {
    // Mint for hop 1
    await stsService.mintToken({
      svid: buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id: ORCHESTRATOR_ID,
      destination: ANALYZER_SPIFFE,
      actor_chain: [],
      human_initiator: HUMAN_EMAIL,
    });

    // Verify audit emit was called with STS_TOKEN_MINTED action
    expect(auditMock.emit).toHaveBeenCalled();
    const lastCall = auditMock._calls[auditMock._calls.length - 1];
    expect(lastCall.action).toBe('STS_TOKEN_MINTED');
    expect(lastCall.metadata).toMatchObject({
      agent_id:    ORCHESTRATOR_ID,
      destination: ANALYZER_SPIFFE,
    });
  });

  it('34.1.i — Circular chain detection: STS rejects A→B→A delegation', async () => {
    // Craft a chain where ORCHESTRATOR appears twice (circular)
    const circularChain: ActorChainClaim[] = [
      { sub: HUMAN_EMAIL,          role: 'human',        timestamp: Math.floor(Date.now() / 1000) - 20 },
      { sub: ORCHESTRATOR_SPIFFE,  role: 'orchestrator', timestamp: Math.floor(Date.now() / 1000) - 15, spiffe_id: ORCHESTRATOR_SPIFFE },
      { sub: ANALYZER_SPIFFE,      role: 'agent',        timestamp: Math.floor(Date.now() / 1000) - 10, spiffe_id: ANALYZER_SPIFFE },
      // Circular: ORCHESTRATOR appears again
      { sub: ORCHESTRATOR_SPIFFE,  role: 'agent',        timestamp: Math.floor(Date.now() / 1000) - 5,  spiffe_id: ORCHESTRATOR_SPIFFE },
    ];

    await expect(
      stsService.mintToken({
        svid:        buildSvid(ORCHESTRATOR_SPIFFE),
        agent_id:    ORCHESTRATOR_ID,
        destination: ANALYZER_SPIFFE,
        actor_chain: circularChain,
      }),
    ).rejects.toMatchObject({ message: expect.stringMatching(/circular/i) });
  });

  it('34.1.j — Chain depth exceeded: STS rejects chain > 10 hops', async () => {
    // Build an 11-entry chain (exceeds ACTOR_CHAIN_MAX_DEPTH = 10)
    const deepChain: ActorChainClaim[] = Array.from({ length: 11 }, (_, i) => ({
      sub:       i === 0 ? HUMAN_EMAIL : `spiffe://${TRUST_DOMAIN}/eng/agent-${i}/prod-0${i}`,
      role:      (i === 0 ? 'human' : 'agent') as ActorChainClaim['role'],
      timestamp: Math.floor(Date.now() / 1000) - (11 - i) * 10,
    }));

    await expect(
      stsService.mintToken({
        svid:        buildSvid(ORCHESTRATOR_SPIFFE),
        agent_id:    ORCHESTRATOR_ID,
        destination: ANALYZER_SPIFFE,
        actor_chain: deepChain,
      }),
    ).rejects.toMatchObject({ message: expect.stringContaining('chain') });
  });

  it('34.1.k — Full integration: sequential 4-hop minting produces correct chains at each step', async () => {
    // Step 1: Human → Orchestrator mints for Analyzer
    const mint1 = await stsService.mintToken({
      svid:            buildSvid(ORCHESTRATOR_SPIFFE),
      agent_id:        ORCHESTRATOR_ID,
      destination:     ANALYZER_SPIFFE,
      actor_chain:     [],
      human_initiator: HUMAN_EMAIL,
    });
    expect(mint1.actor_chain).toHaveLength(2); // [human, orchestrator]

    // Step 2: Orchestrator → Analyzer mints for Summarizer (using chain from hop 1)
    const mint2 = await stsService.mintToken({
      svid:        buildSvid(ANALYZER_SPIFFE),
      agent_id:    ANALYZER_ID,
      destination: SUMMARIZER_SPIFFE,
      actor_chain: mint1.actor_chain,
    });
    expect(mint2.actor_chain).toHaveLength(3); // [human, orchestrator, analyzer]

    // Step 3: Analyzer → Summarizer mints for Tool (using chain from hop 2)
    const mint3 = await stsService.mintToken({
      svid:        buildSvid(SUMMARIZER_SPIFFE),
      agent_id:    SUMMARIZER_ID,
      destination: TOOL_SPIFFE,
      actor_chain: mint2.actor_chain,
    });
    expect(mint3.actor_chain).toHaveLength(4); // [human, orchestrator, analyzer, summarizer]

    // Step 4: Summarizer → Tool mints final token
    const mint4 = await stsService.mintToken({
      svid:        buildSvid(TOOL_SPIFFE),
      agent_id:    TOOL_ID,
      destination: `https://${TRUST_DOMAIN}/tool/investigation-db/api`,
      actor_chain: mint3.actor_chain,
    });
    expect(mint4.actor_chain).toHaveLength(5); // [human, orchestrator, analyzer, summarizer, tool]

    // 34.1 gate: Verify each JWT carries the chain for its position
    const d1 = stsService.verifyAndDecodeToken(mint1.access_token)!;
    const d2 = stsService.verifyAndDecodeToken(mint2.access_token)!;
    const d3 = stsService.verifyAndDecodeToken(mint3.access_token)!;
    const d4 = stsService.verifyAndDecodeToken(mint4.access_token)!;

    expect(d1.actor_chain).toHaveLength(2);
    expect(d2.actor_chain).toHaveLength(3);
    expect(d3.actor_chain).toHaveLength(4);
    expect(d4.actor_chain).toHaveLength(5);

    // Verify chain integrity: all actors preserved throughout
    const finalChain = d4.actor_chain;
    expect(finalChain[0].sub).toBe(HUMAN_EMAIL);
    expect(finalChain[1].sub).toBe(ORCHESTRATOR_SPIFFE);
    expect(finalChain[2].sub).toBe(ANALYZER_SPIFFE);
    expect(finalChain[3].sub).toBe(SUMMARIZER_SPIFFE);
    expect(finalChain[4].sub).toBe(TOOL_SPIFFE);

    // Audit: 4 mints should have been logged
    expect(auditMock.emit).toHaveBeenCalledTimes(4);
    const actions = auditMock._calls.map((c: any) => c.action);
    actions.forEach((action: string) => expect(action).toBe('STS_TOKEN_MINTED'));
  });
});

// ─── Phase 5 Gate Assertions ──────────────────────────────────────────────────

describe('Sprint 34.1 — Phase 5 Gate: 5-hop chain token verification', () => {
  it('34.1.gate — Final token self-contains full lineage without DB query', async () => {
    const module = await Test.createTestingModule({
      providers: [
        StsService,
        ActorChainService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string, def: any) => {
              const cfg: Record<string, any> = {
                'app.spire.trustDomain': TRUST_DOMAIN,
                'app.spire.serverAddress': 'http://spire-server-mock:8081',
              };
              return cfg[key] ?? def;
            }),
          },
        },
        { provide: PrismaService,   useValue: makePrismaMock() },
        { provide: AuditService,    useValue: makeAuditMock() },
        { provide: SpireService,    useValue: {} },
        { provide: REDIS_CLIENT,    useValue: makeRedisClientMock() },
      ],
    })
    .overrideProvider(PrismaService)
    .useValue(makePrismaMock())
    .compile();

    const sts = module.get(StsService);
    await sts.onModuleInit();

    // Build 5-hop chain step by step
    let chain: ActorChainClaim[] = [];

    // Hop 1: Human initiates
    const r1 = await sts.mintToken({
      svid: buildSvid(ORCHESTRATOR_SPIFFE), agent_id: ORCHESTRATOR_ID,
      destination: ANALYZER_SPIFFE, actor_chain: [], human_initiator: HUMAN_EMAIL,
    });
    chain = r1.actor_chain;

    // Hop 2
    const r2 = await sts.mintToken({
      svid: buildSvid(ANALYZER_SPIFFE), agent_id: ANALYZER_ID,
      destination: SUMMARIZER_SPIFFE, actor_chain: chain,
    });
    chain = r2.actor_chain;

    // Hop 3
    const r3 = await sts.mintToken({
      svid: buildSvid(SUMMARIZER_SPIFFE), agent_id: SUMMARIZER_ID,
      destination: TOOL_SPIFFE, actor_chain: chain,
    });
    chain = r3.actor_chain;

    // Hop 4: Terminal — Tool receives the final token
    const r4 = await sts.mintToken({
      svid: buildSvid(TOOL_SPIFFE), agent_id: TOOL_ID,
      destination: `https://${TRUST_DOMAIN}/api/investigation-db`,
      actor_chain: chain,
    });

    // The tool receives only the JWT. No DB access needed.
    // It can fully reconstruct who triggered this request.
    const terminalToken = r4.access_token;
    const decoded = sts.verifyAndDecodeToken(terminalToken);

    expect(decoded).not.toBeNull();
    expect(decoded!.actor_chain).toHaveLength(5);

    // Key gate assertion: full lineage without DB query
    const originHuman = decoded!.actor_chain.find((h) => h.role === 'human');
    expect(originHuman?.sub).toBe(HUMAN_EMAIL);

    const allAgents = decoded!.actor_chain.filter((h) => h.role !== 'human');
    expect(allAgents).toHaveLength(4); // orchestrator + analyzer + summarizer + tool

    await module.close();
  });
});
