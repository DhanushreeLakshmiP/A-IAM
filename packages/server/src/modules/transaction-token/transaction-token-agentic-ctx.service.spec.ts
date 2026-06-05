/**
 * TransactionTokenService — Sprint 28 Agentic Context Unit Tests
 *
 * Validates the implementation of draft-oauth-transaction-tokens-for-agents-06:
 *   - Issue flow: agentic_ctx, act, req_wl populated
 *   - Replacement flow: immutability, hop_count, min_assurance_level attenuation
 *   - Max hop count enforcement
 *   - Scope attenuation enforcement
 *   - Egress preparation: internal fields stripped
 *   - Autonomous vs. delegated agent flows
 *
 * Chain under test (3-hop):
 *   external-agent (HIGH)
 *     → [replace] → orchestrator (STANDARD)
 *       → [replace] → billing-svc (BASIC)
 *
 * Expected min_assurance_level: high → medium → low (monotonic attenuation)
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { TransactionTokenService } from './transaction-token.service';
import { AuditService } from '../audit/audit.service';
import { PrismaService } from '../../prisma/prisma.service';
import {
  mapAttestationToAssuranceLevel,
  minAssuranceLevel,
} from '@agentiam/shared';
import type {
  TransactionTokenRequest,
  TransactionTokenReplacementRequest,
  TransactionTokenClaims,
  AgenticContext,
} from '@agentiam/shared';

// ─── Constants ────────────────────────────────────────────────────────────────

const TRUST_DOMAIN = 'agentiam.local';
const USER_SUB = 'user_8821@example.com';
const SIGNING_KEY = 'x'.repeat(64);

const EXTERNAL_AGENT_SPIFFE = `spiffe://${TRUST_DOMAIN}/partner/assistant/ext-99`;
const ORCHESTRATOR_SPIFFE   = `spiffe://${TRUST_DOMAIN}/eng/orchestrator/prod-01`;
const BILLING_SVC_SPIFFE    = `spiffe://${TRUST_DOMAIN}/eng/billing/processor/prod-02`;

const EXTERNAL_AGENT_CLIENT_ID = 'external-assistant-client';
const ORCHESTRATOR_CLIENT_ID   = 'orchestrator-client';
const BILLING_SVC_CLIENT_ID    = 'billing-svc-client';

const EXTERNAL_AGENT_ID = 'agent-uuid-ext-99';
const ORCHESTRATOR_ID   = 'agent-uuid-orch-01';
const BILLING_SVC_ID    = 'agent-uuid-bill-02';

const AUDIENCE = 'https://billing.internal/api/v1';

// ─── Mock Helpers ─────────────────────────────────────────────────────────────

function mockAgent(
  id: string,
  spiffeId: string,
  clientId: string,
  attestationLevel: 'HIGH' | 'STANDARD' | 'BASIC',
  status = 'ACTIVE',
) {
  return {
    id,
    spiffeId,
    clientId,
    attestationLevel,
    assuranceLevel: mapAttestationToAssuranceLevel(attestationLevel),
    status,
    humanSponsor: { email: 'sponsor@example.com' },
  };
}

function buildFakeAccessToken(payload: Record<string, unknown>): string {
  const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${p}.fakesig`;
}

function buildIssueRequest(
  accessToken: string,
  agentSpiffeId: string,
  agentId: string,
  scopes = ['billing.process', 'billing.read'],
): TransactionTokenRequest {
  return {
    accessToken,
    audience: AUDIENCE,
    requestedScopes: scopes,
    callerContext: { agentSpiffeId, agentId, ipAddress: '10.0.0.1', attestationLevel: 'HIGH', authMethod: 'MTLS' },
    transactionContext: { operationType: 'tool_invocation', resourcePath: '/api/v1/billing', httpMethod: 'POST' },
  };
}

function decodeClaims(token: string): TransactionTokenClaims {
  const parts = token.split('.');
  return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;
}

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('TransactionTokenService — Sprint 28 Agentic Context', () => {
  let service: TransactionTokenService;

  const agentDb: Record<string, any> = {
    [EXTERNAL_AGENT_SPIFFE]: mockAgent(EXTERNAL_AGENT_ID, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_CLIENT_ID, 'HIGH'),
    [ORCHESTRATOR_SPIFFE]:   mockAgent(ORCHESTRATOR_ID,   ORCHESTRATOR_SPIFFE,   ORCHESTRATOR_CLIENT_ID,   'STANDARD'),
    [BILLING_SVC_SPIFFE]:    mockAgent(BILLING_SVC_ID,    BILLING_SVC_SPIFFE,    BILLING_SVC_CLIENT_ID,    'BASIC'),
  };

  const mockPrisma = {
    agent: {
      findFirst: jest.fn(({ where }: any) => {
        const orClauses = where?.OR ?? [];
        for (const clause of orClauses) {
          if (clause.spiffeId && agentDb[clause.spiffeId]) return Promise.resolve(agentDb[clause.spiffeId]);
          if (clause.clientId) {
            const found = Object.values(agentDb).find((a: any) => a.clientId === clause.clientId);
            if (found) return Promise.resolve(found);
          }
          if (clause.id) {
            const found = Object.values(agentDb).find((a: any) => a.id === clause.id);
            if (found) return Promise.resolve(found);
          }
        }
        return Promise.resolve(null);
      }),
    },
  };

  const mockAudit = { emit: jest.fn().mockResolvedValue(undefined) };

  const mockConfig = {
    get: (key: string, def?: any) => {
      if (key === 'TRANSACTION_TOKEN_SIGNING_KEY') return SIGNING_KEY;
      if (key === 'app.trustDomain') return TRUST_DOMAIN;
      return def ?? null;
    },
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        TransactionTokenService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAudit },
        { provide: ConfigService, useValue: mockConfig },
      ],
    }).compile();

    service = module.get<TransactionTokenService>(TransactionTokenService);
  });

  // ─── Helper ─────────────────────────────────────────────────────────────────

  async function issueHop1(opts: {
    agentSpiffeId?: string;
    agentId?: string;
    sub?: string;
    clientId?: string;
    act?: { sub: string };
    scopes?: string[];
  } = {}): Promise<{ token: string; claims: TransactionTokenClaims }> {
    const now = Math.floor(Date.now() / 1000);
    const payload: Record<string, unknown> = {
      sub: opts.sub ?? EXTERNAL_AGENT_SPIFFE,
      scope: (opts.scopes ?? ['billing.process', 'billing.read']).join(' '),
      client_id: opts.clientId ?? EXTERNAL_AGENT_CLIENT_ID,
      exp: now + 3600,
      iat: now - 5,
      alg: 'RS256',
      ...(opts.act ? { act: opts.act } : {}),
    };
    const fakeToken = buildFakeAccessToken(payload);
    const resp = await service.issueTransactionToken(
      buildIssueRequest(
        fakeToken,
        opts.agentSpiffeId ?? EXTERNAL_AGENT_SPIFFE,
        opts.agentId ?? EXTERNAL_AGENT_ID,
        opts.scopes,
      ),
    );
    return { token: resp.transactionToken, claims: decodeClaims(resp.transactionToken) };
  }

  // ══════════════════════════════════════════════════════════════════════════
  // 1. Issue Flow
  // ══════════════════════════════════════════════════════════════════════════

  describe('Issue flow — agentic_ctx', () => {
    it('populates agentic_ctx with current_actor = originator at issuance', async () => {
      const { claims } = await issueHop1();
      expect(claims.agentic_ctx?.current_actor).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(claims.agentic_ctx?.originator).toBe(EXTERNAL_AGENT_SPIFFE);
    });

    it('sets hop_count = 1 at initial issuance', async () => {
      const { claims } = await issueHop1();
      expect(claims.agentic_ctx?.chain_metadata.hop_count).toBe(1);
    });

    it('sets min_assurance_level from agent registry (HIGH → high)', async () => {
      const { claims } = await issueHop1();
      expect(claims.agentic_ctx?.chain_metadata.min_assurance_level).toBe('high');
    });

    it('sets min_assurance_level to low for BASIC-attested agent', async () => {
      const { claims } = await issueHop1({
        agentSpiffeId: BILLING_SVC_SPIFFE,
        agentId: BILLING_SVC_ID,
        clientId: BILLING_SVC_CLIENT_ID,
      });
      expect(claims.agentic_ctx?.chain_metadata.min_assurance_level).toBe('low');
    });

    it('populates req_wl with the agent SPIFFE ID', async () => {
      const { claims } = await issueHop1();
      expect(claims.req_wl).toContain(EXTERNAL_AGENT_SPIFFE);
    });

    it('extracts act claim from access token in user-delegated flow', async () => {
      const { claims } = await issueHop1({
        sub: USER_SUB,
        act: { sub: EXTERNAL_AGENT_SPIFFE },
      });
      expect(claims.sub).toBe(USER_SUB);
      expect(claims.act).toEqual({ sub: EXTERNAL_AGENT_SPIFFE });
    });

    it('omits act claim in autonomous agent flow', async () => {
      const { claims } = await issueHop1({ sub: EXTERNAL_AGENT_SPIFFE });
      expect(claims.act).toBeUndefined();
    });

    it('looks up agent by client_id from access token', async () => {
      // client_id in token → registry lookup → BILLING_SVC (BASIC) → assurance = low
      const { claims } = await issueHop1({
        agentSpiffeId: BILLING_SVC_SPIFFE,
        agentId: BILLING_SVC_ID,
        clientId: BILLING_SVC_CLIENT_ID,
      });
      expect(claims.agentic_ctx?.chain_metadata.min_assurance_level).toBe('low');
    });
  });

  // ══════════════════════════════════════════════════════════════════════════
  // 2. Replacement Flow — Immutability & Monotonic Attenuation
  // ══════════════════════════════════════════════════════════════════════════

  describe('Replacement flow', () => {
    it('updates current_actor to new agent on replacement', async () => {
      const { token } = await issueHop1();
      const resp = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      const claims = decodeClaims(resp.transactionToken);
      expect(claims.agentic_ctx?.current_actor).toBe(ORCHESTRATOR_SPIFFE);
    });

    it('keeps originator immutable across all replacements', async () => {
      const { token: hop1 } = await issueHop1();
      const hop2 = await service.replaceTransactionToken({
        inboundToken: hop1,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      const hop3 = await service.replaceTransactionToken({
        inboundToken: hop2.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });
      const c3 = decodeClaims(hop3.transactionToken);
      expect(c3.agentic_ctx?.originator).toBe(EXTERNAL_AGENT_SPIFFE);
    });

    it('increments hop_count by 1 on each replacement', async () => {
      const { token } = await issueHop1();
      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      expect(r2.hopCount).toBe(2);
      const r3 = await service.replaceTransactionToken({
        inboundToken: r2.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });
      expect(r3.hopCount).toBe(3);
    });

    it('attenuates min_assurance_level monotonically: high → medium → low', async () => {
      const { token } = await issueHop1();
      // hop 1 claims
      const hop1Claims = decodeClaims(token);
      expect(hop1Claims.agentic_ctx?.chain_metadata.min_assurance_level).toBe('high');

      // hop 2: orchestrator STANDARD → medium
      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      expect(r2.minAssuranceLevel).toBe('medium');

      // hop 3: billing svc BASIC → low
      const r3 = await service.replaceTransactionToken({
        inboundToken: r2.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });
      expect(r3.minAssuranceLevel).toBe('low');
    });

    it('keeps act claim immutable across all replacements', async () => {
      const { token } = await issueHop1({
        sub: USER_SUB,
        act: { sub: EXTERNAL_AGENT_SPIFFE },
      });
      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      const r3 = await service.replaceTransactionToken({
        inboundToken: r2.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });
      const c3 = decodeClaims(r3.transactionToken);
      expect(c3.act).toEqual({ sub: EXTERNAL_AGENT_SPIFFE });
    });

    it('keeps sub (user principal) immutable across replacements', async () => {
      const { token } = await issueHop1({ sub: USER_SUB, act: { sub: EXTERNAL_AGENT_SPIFFE } });
      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      const c2 = decodeClaims(r2.transactionToken);
      expect(c2.sub).toBe(USER_SUB);
    });

    it('keeps txn_id immutable across replacements', async () => {
      const { token, claims: hop1Claims } = await issueHop1();
      const originalTxnId = hop1Claims.txn_id;

      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      expect(r2.transactionId).toBe(originalTxnId);
      const c2 = decodeClaims(r2.transactionToken);
      expect(c2.txn_id).toBe(originalTxnId);
    });

    it('appends new workload to req_wl on each replacement', async () => {
      const { token } = await issueHop1();
      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      const c2 = decodeClaims(r2.transactionToken);
      expect(c2.req_wl).toContain(EXTERNAL_AGENT_SPIFFE);
      expect(c2.req_wl).toContain(ORCHESTRATOR_SPIFFE);
    });

    it('allows scope attenuation (narrowing is OK)', async () => {
      const { token } = await issueHop1({ scopes: ['billing.process', 'billing.read'] });
      // Narrow scopes on replacement
      const r2 = await service.replaceTransactionToken({
        inboundToken: token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
        requestedScopes: ['billing.read'], // subset of original
      });
      const c2 = decodeClaims(r2.transactionToken);
      expect(c2.scope).toBe('billing.read');
    });
  });

  // ══════════════════════════════════════════════════════════════════════════
  // 3. Security Rejections
  // ══════════════════════════════════════════════════════════════════════════

  describe('Security — rejection of invalid requests', () => {
    it('rejects replacement when hop_count would exceed maximum (10)', async () => {
      // Exhaust 9 replacements to reach hop_count = 10
      let currentToken = (await issueHop1()).token;
      for (let i = 0; i < 9; i++) {
        const actor  = i % 2 === 0 ? ORCHESTRATOR_SPIFFE : BILLING_SVC_SPIFFE;
        const client = i % 2 === 0 ? ORCHESTRATOR_CLIENT_ID : BILLING_SVC_CLIENT_ID;
        const r = await service.replaceTransactionToken({
          inboundToken: currentToken,
          newActorSpiffeId: actor,
          newActorClientId: client,
        });
        currentToken = r.transactionToken;
      }

      // 11th replacement: hop_count would become 11 → reject
      await expect(
        service.replaceTransactionToken({
          inboundToken: currentToken,
          newActorSpiffeId: ORCHESTRATOR_SPIFFE,
          newActorClientId: ORCHESTRATOR_CLIENT_ID,
        }),
      ).rejects.toThrow();
    }, 30000);

    it('rejects replacement that expands scope beyond inbound token', async () => {
      const { token } = await issueHop1({ scopes: ['billing.read'] });

      await expect(
        service.replaceTransactionToken({
          inboundToken: token,
          newActorSpiffeId: ORCHESTRATOR_SPIFFE,
          newActorClientId: ORCHESTRATOR_CLIENT_ID,
          requestedScopes: ['billing.read', 'billing.write'], // billing.write NOT in original
        }),
      ).rejects.toThrow(/scope expansion/i);
    });

    it('rejects replacement of an invalid token', async () => {
      await expect(
        service.replaceTransactionToken({
          inboundToken: 'invalid.token.string',
          newActorSpiffeId: ORCHESTRATOR_SPIFFE,
          newActorClientId: ORCHESTRATOR_CLIENT_ID,
        }),
      ).rejects.toThrow(/invalid|expired/i);
    });
  });

  // ══════════════════════════════════════════════════════════════════════════
  // 4. Egress Preparation
  // ══════════════════════════════════════════════════════════════════════════

  describe('Egress preparation — data leakage prevention', () => {
    it('preserves standard agentic_ctx fields (current_actor, originator, chain_metadata)', async () => {
      const { token } = await issueHop1();
      const egress = service.prepareEgressToken({ token, targetDomain: 'partner.example.com' });
      const claims = decodeClaims(egress.egressToken);
      expect(claims.agentic_ctx?.current_actor).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(claims.agentic_ctx?.originator).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(claims.agentic_ctx?.chain_metadata.hop_count).toBe(1);
    });

    it('does not include posture in egress token', async () => {
      const { token } = await issueHop1();
      const egress = service.prepareEgressToken({ token, targetDomain: 'external.io' });
      const claims = decodeClaims(egress.egressToken);
      expect(claims.agentic_ctx?.posture).toBeUndefined();
      expect(claims.agentic_ctx?.provenance).toBeUndefined();
    });

    it('reports stripped fields in the response', async () => {
      const { token } = await issueHop1();
      // No posture/provenance in a freshly issued token → strippedFields empty
      const egress = service.prepareEgressToken({ token, targetDomain: 'external.io' });
      expect(Array.isArray(egress.strippedFields)).toBe(true);
      expect(egress.strippedFields.length).toBe(0);
    });

    it('rejects egress preparation of an invalid token', () => {
      expect(() =>
        service.prepareEgressToken({ token: 'bad.token', targetDomain: 'external.io' }),
      ).toThrow(/invalid/i);
    });
  });

  // ══════════════════════════════════════════════════════════════════════════
  // 5. Utility: AgentAssuranceLevel helpers
  // ══════════════════════════════════════════════════════════════════════════

  describe('Utility — AgentAssuranceLevel', () => {
    it('maps HIGH → high, STANDARD → medium, BASIC → low', () => {
      expect(mapAttestationToAssuranceLevel('HIGH')).toBe('high');
      expect(mapAttestationToAssuranceLevel('STANDARD')).toBe('medium');
      expect(mapAttestationToAssuranceLevel('BASIC')).toBe('low');
    });

    it('maps unknown/empty → low (conservative default)', () => {
      expect(mapAttestationToAssuranceLevel(undefined)).toBe('low');
      expect(mapAttestationToAssuranceLevel('')).toBe('low');
      expect(mapAttestationToAssuranceLevel('UNKNOWN')).toBe('low');
    });

    it('computes minimum level correctly', () => {
      expect(minAssuranceLevel('high', 'high')).toBe('high');
      expect(minAssuranceLevel('high', 'medium')).toBe('medium');
      expect(minAssuranceLevel('high', 'low')).toBe('low');
      expect(minAssuranceLevel('medium', 'medium')).toBe('medium');
      expect(minAssuranceLevel('medium', 'low')).toBe('low');
      expect(minAssuranceLevel('low', 'low')).toBe('low');
      // commutative
      expect(minAssuranceLevel('medium', 'high')).toBe('medium');
    });
  });
});
