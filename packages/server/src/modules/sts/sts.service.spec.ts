/**
 * StsService Unit Tests — Sprint 25 (Phase 5)
 *
 * Tests covering all Sprint 25 acceptance criteria:
 *
 * Task 25.2 — SVID validation:
 *   ✓ Valid synthetic SVID accepted
 *   ✓ Expired SVID → 401
 *   ✓ Tampered SVID (wrong trust domain) → 401
 *   ✓ alg:none SVID → 401
 *   ✓ Malformed SVID (not JWT) → 401
 *
 * Task 25.3 — Agent Registry cross-check:
 *   ✓ Authorized agent_id + matching workload → proceeds
 *   ✓ Unauthorized agent_id → 403
 *   ✓ Inactive agent → 403
 *
 * Task 25.4 — Per-hop JWT issuance:
 *   ✓ JWT issued with aud = destination
 *   ✓ TTL = 300s
 *   ✓ actor_chain embedded (seeded for first-hop)
 *   ✓ Token verifiable with STS public key (JWKS)
 *
 * Task 25.5 — JWKS:
 *   ✓ JWKS returns RSA key with correct kid
 *   ✓ n and e are base64url-encoded integers
 *
 * Task 25.7 — Audit logging:
 *   ✓ AuditService.emit() called with correct fields on mint
 *   ✓ action = STS_TOKEN_MINTED
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UnauthorizedException, ForbiddenException } from '@nestjs/common';
import { StsService } from './sts.service';
import { ActorChainService } from '../actor-chain/actor-chain.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';
import type { StsTokenRequest } from '@agentiam/shared';
import { STS_TOKEN_TTL_SECONDS, STS_TOKEN_TYPE } from '@agentiam/shared';

// ─── Helpers ──────────────────────────────────────────────────────────────────

const TRUST_DOMAIN = 'agentiam.local';

function buildSvid(overrides: Record<string, unknown> = {}, expired = false): string {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: 'RS256', typ: 'JWT' };
  const payload = {
    sub: `spiffe://${TRUST_DOMAIN}/acme/eng/orchestrator/prod-01`,
    aud: [`https://${TRUST_DOMAIN}/sts`],
    iss: `spiffe://${TRUST_DOMAIN}`,
    iat: now,
    exp: expired ? now - 60 : now + 3600,
    ...overrides,
  };
  const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${headerB64}.${payloadB64}.SYNTHETIC_SIGNATURE`;
}

// ─── Mocks ────────────────────────────────────────────────────────────────────

const AGENT_ID = 'agent-uuid-sts-test-001';
const AGENT_SPIFFE_ID = `spiffe://${TRUST_DOMAIN}/acme/eng/orchestrator/prod-01`;
const DESTINATION = `spiffe://${TRUST_DOMAIN}/acme/eng/analyzer/prod-07`;

const mockActiveAgent = {
  id: AGENT_ID,
  spiffeId: AGENT_SPIFFE_ID,
  status: 'ACTIVE',
  attestationLevel: 'STANDARD',
};

const mockPrisma: Partial<PrismaService> = {
  agent: {
    findFirst: jest.fn().mockResolvedValue(mockActiveAgent),
  } as any,
};

const mockAuditService: Partial<AuditService> = {
  emit: jest.fn().mockResolvedValue({ id: 'audit-event-001' }),
};

const mockConfigService = {
  get: jest.fn((key: string, defaultValue?: unknown) => {
    const config: Record<string, unknown> = {
      'app.spire.trustDomain': TRUST_DOMAIN,
      'app.spire.serverAddress': 'http://spire-server:8081',
    };
    return key in config ? config[key] : defaultValue;
  }),
};

const mockSpireService: Partial<SpireService> = {};

// Real ActorChainService (no mock needed — it's pure logic)
// Using the real implementation allows integration-level testing of Sprint 26 behavior.

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('StsService', () => {
  let service: StsService;
  let auditEmit: jest.Mock;

  beforeEach(async () => {
    jest.clearAllMocks();
    (mockPrisma.agent as any).findFirst = jest.fn().mockResolvedValue(mockActiveAgent);
    auditEmit = mockAuditService.emit as jest.Mock;

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        StsService,
        ActorChainService, // Sprint 26: real implementation (pure logic, no external deps)
        { provide: ConfigService, useValue: mockConfigService },
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: SpireService, useValue: mockSpireService },
      ],
    }).compile();

    service = module.get<StsService>(StsService);
    // Manually trigger onModuleInit (no network calls in test)
    await service.onModuleInit();
  });

  // ─── SVID Validation (Task 25.2) ──────────────────────────────────────────

  describe('validateSvid', () => {
    it('accepts a valid synthetic SVID', async () => {
      const result = await service.validateSvid(buildSvid());
      expect(result.valid).toBe(true);
      expect(result.spiffeId).toBe(AGENT_SPIFFE_ID);
      expect(result.expiresAt).toBeInstanceOf(Date);
    });

    it('rejects an expired SVID', async () => {
      const result = await service.validateSvid(buildSvid({}, true));
      expect(result.valid).toBe(false);
      expect(result.error).toMatch(/expired/i);
    });

    it('rejects an SVID with a wrong trust domain', async () => {
      const result = await service.validateSvid(
        buildSvid({ sub: 'spiffe://evil.domain/agent/foo' }),
      );
      expect(result.valid).toBe(false);
      expect(result.error).toMatch(/trust domain/i);
    });

    it('rejects an SVID with alg:none', async () => {
      const now = Math.floor(Date.now() / 1000);
      const header = { alg: 'none', typ: 'JWT' };
      const payload = {
        sub: AGENT_SPIFFE_ID,
        exp: now + 3600,
        iat: now,
      };
      const h = Buffer.from(JSON.stringify(header)).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const result = await service.validateSvid(`${h}.${p}.`);
      expect(result.valid).toBe(false);
      expect(result.error).toMatch(/none/i);
    });

    it('rejects a non-JWT string', async () => {
      const result = await service.validateSvid('not.a.jwt.string.here');
      expect(result.valid).toBe(false);
    });

    it('rejects an SVID missing required claims', async () => {
      const now = Math.floor(Date.now() / 1000);
      const header = { alg: 'RS256', typ: 'JWT' };
      const payload = { sub: AGENT_SPIFFE_ID }; // missing exp/iat
      const h = Buffer.from(JSON.stringify(header)).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const result = await service.validateSvid(`${h}.${p}.SYNTHETIC_SIGNATURE`);
      expect(result.valid).toBe(false);
    });
  });

  // ─── Agent Registry Cross-Check (Task 25.3) ─────────────────────────────

  describe('crossCheckAgentRegistry', () => {
    it('returns authorized for a known active agent matching the workload SPIFFE ID', async () => {
      const result = await service.crossCheckAgentRegistry(AGENT_ID, AGENT_SPIFFE_ID);
      expect(result.authorized).toBe(true);
      expect(result.agentId).toBe(AGENT_ID);
    });

    it('returns unauthorized when no agent matches', async () => {
      (mockPrisma.agent as any).findFirst = jest.fn().mockResolvedValue(null);
      const result = await service.crossCheckAgentRegistry('bad-agent-id', AGENT_SPIFFE_ID);
      expect(result.authorized).toBe(false);
      expect(result.error).toMatch(/No active agent/i);
    });

    it('returns unauthorized when agent is suspended', async () => {
      (mockPrisma.agent as any).findFirst = jest.fn().mockResolvedValue(null);
      // A suspended agent won't match status: 'ACTIVE' in the query
      const result = await service.crossCheckAgentRegistry(AGENT_ID, AGENT_SPIFFE_ID);
      expect(result.authorized).toBe(false);
    });
  });

  // ─── Per-Hop JWT Issuance (Task 25.4) ────────────────────────────────────

  describe('mintToken', () => {
    const validRequest: StsTokenRequest = {
      svid: buildSvid(),
      agent_id: AGENT_ID,
      destination: DESTINATION,
    };

    it('issues a JWT with correct aud and ttl', async () => {
      const response = await service.mintToken(validRequest);

      expect(response.access_token).toBeTruthy();
      expect(response.token_type).toBe('Bearer');
      expect(response.expires_in).toBe(STS_TOKEN_TTL_SECONDS);

      // Decode and verify claims
      const claims = service.verifyAndDecodeToken(response.access_token);
      expect(claims).not.toBeNull();
      expect(claims!.aud).toBe(DESTINATION);
      expect(claims!.sub).toBe(AGENT_SPIFFE_ID);
      expect(claims!.token_type).toBe(STS_TOKEN_TYPE);
      expect(claims!.agent_id).toBe(AGENT_ID);

      const now = Math.floor(Date.now() / 1000);
      expect(claims!.exp).toBeGreaterThan(now + 290);
      expect(claims!.exp).toBeLessThanOrEqual(now + STS_TOKEN_TTL_SECONDS + 2);
    });

    it('embeds an actor chain in the issued token', async () => {
      const response = await service.mintToken(validRequest);
      expect(response.actor_chain).toBeInstanceOf(Array);
      expect(response.actor_chain.length).toBeGreaterThan(0);

      const claims = service.verifyAndDecodeToken(response.access_token);
      expect(claims!.actor_chain).toEqual(response.actor_chain);
    });

    it('seeds chain with human_initiator on first hop', async () => {
      const request: StsTokenRequest = {
        ...validRequest,
        human_initiator: 'alice@agentiam.local',
      };
      const response = await service.mintToken(request);
      const humanEntry = response.actor_chain.find((h) => h.role === 'human');
      expect(humanEntry).toBeDefined();
      expect(humanEntry!.sub).toBe('alice@agentiam.local');
    });

    it('propagates and extends the inbound actor chain', async () => {
      const inboundChain = [
        {
          sub: 'alice@agentiam.local',
          role: 'human' as const,
          timestamp: Math.floor(Date.now() / 1000) - 60,
        },
      ];
      const request: StsTokenRequest = { ...validRequest, actor_chain: inboundChain };
      const response = await service.mintToken(request);

      expect(response.actor_chain.length).toBe(2);
      expect(response.actor_chain[0].sub).toBe('alice@agentiam.local');
      expect(response.actor_chain[1].sub).toBe(AGENT_SPIFFE_ID);
    });

    it('throws UnauthorizedException for an expired SVID', async () => {
      const request: StsTokenRequest = {
        ...validRequest,
        svid: buildSvid({}, true),
      };
      await expect(service.mintToken(request)).rejects.toThrow(UnauthorizedException);
    });

    it('throws ForbiddenException when agent_id is not authorized', async () => {
      (mockPrisma.agent as any).findFirst = jest.fn().mockResolvedValue(null);
      await expect(service.mintToken(validRequest)).rejects.toThrow(ForbiddenException);
    });

    it('emits an audit event with required fields on successful mint', async () => {
      await service.mintToken(validRequest);

      expect(auditEmit).toHaveBeenCalledTimes(1);
      const auditCall = auditEmit.mock.calls[0][0];
      expect(auditCall.action).toBe('STS_TOKEN_MINTED');
      expect(auditCall.agentId).toBe(AGENT_ID);
      expect(auditCall.authorizationDecision).toBe('ALLOW');
      expect(auditCall.metadata).toMatchObject({
        workload: AGENT_SPIFFE_ID,
        agent_id: AGENT_ID,
        destination: DESTINATION,
      });
    });
  });

  // ─── Token Verification (Task 25.4 — verifiable with JWKS key) ──────────

  describe('validateToken', () => {
    it('validates a freshly minted token', async () => {
      const response = await service.mintToken({
        svid: buildSvid(),
        agent_id: AGENT_ID,
        destination: DESTINATION,
      });

      const validation = await service.validateToken(response.access_token, DESTINATION);
      expect(validation.valid).toBe(true);
      expect(validation.agentSpiffeId).toBe(AGENT_SPIFFE_ID);
      expect(validation.agentId).toBe(AGENT_ID);
    });

    it('rejects a token with wrong audience', async () => {
      const response = await service.mintToken({
        svid: buildSvid(),
        agent_id: AGENT_ID,
        destination: DESTINATION,
      });

      const validation = await service.validateToken(response.access_token, 'spiffe://other/service');
      expect(validation.valid).toBe(false);
      expect(validation.failureReason).toBe('AUDIENCE_MISMATCH');
    });

    it('rejects a tampered token', async () => {
      const response = await service.mintToken({
        svid: buildSvid(),
        agent_id: AGENT_ID,
        destination: DESTINATION,
      });

      // Tamper the payload
      const parts = response.access_token.split('.');
      const tamperedPayload = Buffer.from(
        JSON.stringify({ aud: 'spiffe://evil/service', sub: 'hacker' }),
      ).toString('base64url');
      const tampered = `${parts[0]}.${tamperedPayload}.${parts[2]}`;

      const validation = await service.validateToken(tampered);
      expect(validation.valid).toBe(false);
      expect(validation.failureReason).toBe('INVALID_SIGNATURE');
    });
  });

  // ─── JWKS (Task 25.5) ────────────────────────────────────────────────────

  describe('getJwks', () => {
    it('returns a JWKS with one RSA key', () => {
      const jwks = service.getJwks();
      expect(jwks.keys).toHaveLength(1);
      const key = jwks.keys[0];
      expect(key.kty).toBe('RSA');
      expect(key.alg).toBe('RS256');
      expect(key.use).toBe('sig');
      expect(key.kid).toBeDefined();
    });

    it('JWKS key has valid base64url n and e', () => {
      const jwks = service.getJwks();
      const key = jwks.keys[0];
      // n and e should be valid base64url strings
      expect(() => Buffer.from(key.n, 'base64url')).not.toThrow();
      expect(() => Buffer.from(key.e, 'base64url')).not.toThrow();
      // n should be non-trivially long (RSA-2048 modulus = 256 bytes)
      const nBytes = Buffer.from(key.n, 'base64url');
      expect(nBytes.length).toBeGreaterThan(100);
    });

    it('JWKS kid matches the kid in issued tokens', async () => {
      const jwks = service.getJwks();
      const response = await service.mintToken({
        svid: buildSvid(),
        agent_id: AGENT_ID,
        destination: DESTINATION,
      });

      const headerB64 = response.access_token.split('.')[0];
      const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString());
      expect(header.kid).toBe(jwks.keys[0].kid);
    });
  });

  // ─── Actor Chain Builder ─────────────────────────────────────────────────

  describe('buildActorChain', () => {
    it('creates an empty-to-orchestrator chain on first hop', () => {
      const chain = service.buildActorChain([], AGENT_SPIFFE_ID, 'STANDARD');
      expect(chain).toHaveLength(1);
      expect(chain[0].role).toBe('orchestrator');
      expect(chain[0].sub).toBe(AGENT_SPIFFE_ID);
    });

    it('adds human seed then agent on first human-initiated hop', () => {
      const chain = service.buildActorChain([], AGENT_SPIFFE_ID, 'STANDARD', 'alice@agentiam.local');
      expect(chain).toHaveLength(2);
      expect(chain[0].role).toBe('human');
      expect(chain[1].role).toBe('orchestrator');
    });

    it('appends agent to existing chain', () => {
      const existing = [
        { sub: 'alice@agentiam.local', role: 'human' as const, timestamp: 1000 },
        { sub: 'spiffe://agentiam.local/acme/eng/orchestrator/prod-01', role: 'orchestrator' as const, timestamp: 1001 },
      ];
      const chain = service.buildActorChain(existing, DESTINATION, 'BASIC');
      expect(chain).toHaveLength(3);
      expect(chain[2].role).toBe('agent');
      expect(chain[2].sub).toBe(DESTINATION);
    });

    it('throws ForbiddenException when adding a hop would exceed STS_MAX_ACTOR_CHAIN_DEPTH (Sprint 26)', () => {
      // Sprint 25 (truncation) → Sprint 26 (hard reject via ActorChainService)
      const deep = Array.from({ length: 10 }, (_, i) => ({
        sub: `spiffe://agentiam.local/agent/${i}`,
        role: 'agent' as const,
        timestamp: 1000 + i,
      }));
      // Adding DESTINATION as hop 11 should throw ForbiddenException
      expect(() => service.buildActorChain(deep, DESTINATION)).toThrow(ForbiddenException);
    });
  });

  // ─── Health ───────────────────────────────────────────────────────────────

  describe('getIssuer', () => {
    it('returns the correct issuer URI', () => {
      expect(service.getIssuer()).toBe(`https://${TRUST_DOMAIN}/sts`);
    });
  });

  // ─── Sprint 26: Actor Chain Validation via ActorChainService ─────────────

  describe('buildActorChain — Sprint 26 integration (Task 26.2 / 26.3)', () => {
    it('uses buildInitialChain for cold-start (human_initiator + empty inbound chain)', () => {
      const chain = service.buildActorChain([], AGENT_SPIFFE_ID, 'STANDARD', 'alice@agentiam.local');
      expect(chain).toHaveLength(2);
      expect(chain[0].role).toBe('human');
      expect(chain[0].sub).toBe('alice@agentiam.local');
      expect(chain[1].role).toBe('orchestrator');
    });

    it('rejects a circular actor chain with ForbiddenException', () => {
      // Build a chain that already contains AGENT_SPIFFE_ID
      const circularChain = [
        { sub: 'alice@agentiam.local', role: 'human' as const, timestamp: 1000 },
        { sub: AGENT_SPIFFE_ID, spiffe_id: AGENT_SPIFFE_ID, role: 'orchestrator' as const, timestamp: 1100 },
        { sub: DESTINATION, spiffe_id: DESTINATION, role: 'agent' as const, timestamp: 1200 },
      ];
      // AGENT_SPIFFE_ID tries to extend a chain that already contains it — circular!
      expect(() => service.buildActorChain(circularChain, AGENT_SPIFFE_ID)).toThrow(ForbiddenException);
    });

    it('rejects a chain exceeding max depth (10 hops) with ForbiddenException', () => {
      const deepChain = Array.from({ length: 10 }, (_, i) => ({
        sub: `spiffe://${TRUST_DOMAIN}/agent/${i}`,
        role: 'agent' as const,
        timestamp: 1000 + i,
      }));
      expect(() => service.buildActorChain(deepChain, DESTINATION)).toThrow(ForbiddenException);
    });

    it('correctly determines role: orchestrator for first agent, agent for subsequent', () => {
      const withHuman = [{ sub: 'alice@agentiam.local', role: 'human' as const, timestamp: 1000 }];
      const chain1 = service.buildActorChain(withHuman, AGENT_SPIFFE_ID, 'STANDARD');
      expect(chain1[chain1.length - 1].role).toBe('orchestrator');

      const chain2 = service.buildActorChain(chain1, DESTINATION, 'BASIC');
      expect(chain2[chain2.length - 1].role).toBe('agent');
    });
  });
});
