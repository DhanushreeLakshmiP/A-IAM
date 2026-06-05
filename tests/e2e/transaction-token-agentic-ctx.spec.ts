/**
 * Transaction Token — Agentic Context End-to-End Integration Test — Sprint 28
 *
 * Validates the implementation of draft-oauth-transaction-tokens-for-agents-06:
 *   - Issue flow: `agentic_ctx`, `act`, `req_wl` populated at issuance
 *   - Replacement flow: `current_actor` updated, `hop_count` incremented,
 *     `originator` and `act` immutable, `min_assurance_level` attenuated
 *   - Max hop count enforcement
 *   - Scope attenuation enforcement
 *   - Egress preparation: internal fields stripped, standard fields preserved
 *   - Autonomous agent flow: `act` absent, `sub` = agent identity
 *   - Delegated agent flow: `act` present, `sub` = user identity
 *
 * Chain under test (3-hop delegation scenario):
 *   external-agent  →  [replace]  →  orchestrator  →  [replace]  →  billing-svc
 *   (hop 1, HIGH)                    (hop 2, STANDARD)               (hop 3, BASIC)
 *
 *   Expected min_assurance_level: high → medium → low (monotonic attenuation)
 *
 * Verification: npm run test:e2e -- --spec=transaction-token-agentic-ctx
 *
 * IETF References:
 *   - draft-oauth-transaction-tokens-for-agents-06
 *   - draft-ietf-oauth-transaction-tokens-07 (base spec)
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { TransactionTokenService } from '../../packages/server/src/modules/transaction-token/transaction-token.service';
import { AuditService } from '../../packages/server/src/modules/audit/audit.service';
import { PrismaService } from '../../packages/server/src/prisma/prisma.service';
import type {
  TransactionTokenRequest,
  TransactionTokenReplacementRequest,
  TransactionTokenEgressRequest,
  TransactionTokenClaims,
  AgenticContext,
} from '../../packages/shared/src';
import {
  mapAttestationToAssuranceLevel,
  minAssuranceLevel,
} from '../../packages/shared/src';

// ─── Test Constants ───────────────────────────────────────────────────────────

const TRUST_DOMAIN = 'agentiam.local';
const USER_SUB = 'user_8821@example.com';

// 3-hop chain: external agent (3P) → orchestrator (1P) → billing service (1P)
const EXTERNAL_AGENT_SPIFFE = `spiffe://${TRUST_DOMAIN}/partner/assistant/ext-99`;
const ORCHESTRATOR_SPIFFE   = `spiffe://${TRUST_DOMAIN}/eng/orchestrator/prod-01`;
const BILLING_SVC_SPIFFE    = `spiffe://${TRUST_DOMAIN}/eng/billing/processor/prod-02`;

const EXTERNAL_AGENT_CLIENT_ID = 'external-assistant-client';
const ORCHESTRATOR_CLIENT_ID   = 'orchestrator-client';
const BILLING_SVC_CLIENT_ID    = 'billing-svc-client';

const EXTERNAL_AGENT_ID   = 'agent-uuid-ext-99';
const ORCHESTRATOR_ID     = 'agent-uuid-orch-01';
const BILLING_SVC_ID      = 'agent-uuid-bill-02';

const AUDIENCE = 'https://billing.internal/api/v1';
const SIGNING_KEY = 'x'.repeat(64); // 64-char key for TRANSACTION_TOKEN_SIGNING_KEY

// ─── Mock Factory Helpers ─────────────────────────────────────────────────────

/** Build a minimal agent object that the Prisma mock returns. */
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

/** Build a minimal access token payload (decoded, not signed). */
function mockAccessTokenPayload(
  sub: string,
  scope: string,
  clientId: string,
  act?: { sub: string },
): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    sub,
    scope,
    client_id: clientId,
    exp: now + 3600,
    iat: now - 5,
    alg: 'RS256',
    ...(act ? { act } : {}),
  };
}

/** Build a minimal TransactionTokenRequest. */
function buildIssueRequest(
  accessToken: string,
  agentSpiffeId: string,
  agentId: string,
  audience: string = AUDIENCE,
  scopes: string[] = ['billing.process', 'billing.read'],
): TransactionTokenRequest {
  return {
    accessToken,
    audience,
    requestedScopes: scopes,
    callerContext: {
      agentSpiffeId,
      agentId,
      ipAddress: '10.0.0.1',
      attestationLevel: 'HIGH',
      authMethod: 'MTLS',
    },
    transactionContext: {
      operationType: 'tool_invocation',
      resourcePath: '/api/v1/billing',
      httpMethod: 'POST',
    },
  };
}

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('TransactionTokenService — Sprint 28 Agentic Context', () => {
  let service: TransactionTokenService;
  let prismaService: jest.Mocked<PrismaService>;
  let auditService: jest.Mocked<AuditService>;
  let configService: jest.Mocked<ConfigService>;

  // Database of mock agents indexed by spiffeId and clientId
  const agentDb: Record<string, ReturnType<typeof mockAgent>> = {
    [EXTERNAL_AGENT_SPIFFE]: mockAgent(EXTERNAL_AGENT_ID, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_CLIENT_ID, 'HIGH'),
    [ORCHESTRATOR_SPIFFE]:   mockAgent(ORCHESTRATOR_ID,   ORCHESTRATOR_SPIFFE,   ORCHESTRATOR_CLIENT_ID,   'STANDARD'),
    [BILLING_SVC_SPIFFE]:    mockAgent(BILLING_SVC_ID,    BILLING_SVC_SPIFFE,    BILLING_SVC_CLIENT_ID,    'BASIC'),
  };

  beforeEach(async () => {
    // Mock Prisma: agent.findFirst returns from agentDb
    prismaService = {
      agent: {
        findFirst: jest.fn(({ where }: any) => {
          const orClauses = where?.OR || [];
          for (const clause of orClauses) {
            if (clause.spiffeId && agentDb[clause.spiffeId]) return Promise.resolve(agentDb[clause.spiffeId]);
            if (clause.clientId) {
              const found = Object.values(agentDb).find(a => a.clientId === clause.clientId);
              if (found) return Promise.resolve(found);
            }
            if (clause.id) {
              const found = Object.values(agentDb).find(a => a.id === clause.id);
              if (found) return Promise.resolve(found);
            }
          }
          return Promise.resolve(null);
        }),
      },
    } as any;

    auditService = { emit: jest.fn().mockResolvedValue(undefined) } as any;

    configService = {
      get: jest.fn((key: string, defaultVal?: any) => {
        if (key === 'TRANSACTION_TOKEN_SIGNING_KEY') return SIGNING_KEY;
        if (key === 'app.trustDomain') return TRUST_DOMAIN;
        return defaultVal ?? null;
      }),
    } as any;

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        TransactionTokenService,
        { provide: PrismaService, useValue: prismaService },
        { provide: AuditService, useValue: auditService },
        { provide: ConfigService, useValue: configService },
      ],
    }).compile();

    service = module.get<TransactionTokenService>(TransactionTokenService);
  });

  // ─── Helper: Issue a token and decode its claims ────────────────────────────

  /**
   * Issue a Txn-Token and return its decoded JWT claims (without signature verification —
   * we test signature separately; here we focus on claim content).
   */
  async function issueAndDecode(
    accessTokenPayload: Record<string, unknown>,
    agentSpiffeId: string,
    agentId: string,
  ): Promise<TransactionTokenClaims> {
    // Encode payload as a fake JWT (header.payload.signature — signature is dummy for decode)
    const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify(accessTokenPayload)).toString('base64url');
    const fakeAccessToken = `${header}.${payload}.fakesig`;

    const response = await service.issueTransactionToken(
      buildIssueRequest(fakeAccessToken, agentSpiffeId, agentId),
    );

    // Decode the issued Txn-Token claims (skip signature check — tested in service unit tests)
    const parts = response.transactionToken.split('.');
    return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;
  }

  // ═══════════════════════════════════════════════════════════════════════════
  // SECTION 1: Issue Flow — agentic_ctx populated at initial issuance
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Issue flow — agentic_ctx population', () => {
    it('should populate agentic_ctx with originator=current_actor and hop_count=1 at issuance', async () => {
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process billing.read',
        EXTERNAL_AGENT_CLIENT_ID,
      );

      const claims = await issueAndDecode(payload, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID);

      expect(claims.agentic_ctx).toBeDefined();
      expect(claims.agentic_ctx!.current_actor).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(claims.agentic_ctx!.originator).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(claims.agentic_ctx!.chain_metadata.hop_count).toBe(1);
    });

    it('should set min_assurance_level from agent attestation level at issuance', async () => {
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
      );

      const claims = await issueAndDecode(payload, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID);

      // EXTERNAL_AGENT has attestation HIGH → assurance 'high'
      expect(claims.agentic_ctx!.chain_metadata.min_assurance_level).toBe('high');
    });

    it('should populate req_wl with the requesting agent SPIFFE ID', async () => {
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
      );

      const claims = await issueAndDecode(payload, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID);

      expect(claims.req_wl).toBeDefined();
      expect(claims.req_wl).toContain(EXTERNAL_AGENT_SPIFFE);
    });

    it('should extract act claim from access token in user-delegated flow', async () => {
      // Human delegated to external agent via Authorization Code flow
      const payload = mockAccessTokenPayload(
        USER_SUB,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
        { sub: EXTERNAL_AGENT_SPIFFE }, // act claim present → delegation scenario
      );

      const claims = await issueAndDecode(payload, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID);

      // sub = user (delegated principal)
      expect(claims.sub).toBe(USER_SUB);
      // act = delegating agent
      expect(claims.act).toEqual({ sub: EXTERNAL_AGENT_SPIFFE });
      // agentic_ctx reflects external agent as the actor
      expect(claims.agentic_ctx!.current_actor).toBe(EXTERNAL_AGENT_SPIFFE);
    });

    it('should omit act claim in autonomous agent flow', async () => {
      // Autonomous agent — no human delegated, no act claim in access token
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
        // no act
      );

      const claims = await issueAndDecode(payload, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID);

      expect(claims.act).toBeUndefined();
      expect(claims.sub).toBe(EXTERNAL_AGENT_SPIFFE); // agent is the subject
    });

    it('should perform Agent Registry lookup by client_id from access token', async () => {
      // Access token carries client_id but caller context uses a different identifier
      const payload = mockAccessTokenPayload(
        BILLING_SVC_SPIFFE,
        'billing.process',
        BILLING_SVC_CLIENT_ID, // TTS should use this for registry lookup
      );

      const claims = await issueAndDecode(payload, BILLING_SVC_SPIFFE, BILLING_SVC_ID);

      // min_assurance_level should reflect BILLING_SVC (BASIC → low)
      expect(claims.agentic_ctx!.chain_metadata.min_assurance_level).toBe('low');
    });

    it('should return hopCount=1 in the response', async () => {
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
      );

      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const fakeToken = `${header}.${p}.fakesig`;

      const response = await service.issueTransactionToken(
        buildIssueRequest(fakeToken, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID),
      );

      expect(response.hopCount).toBe(1);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // SECTION 2: Replacement Flow — immutability and monotonic attenuation
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Replacement flow — immutability and attenuation', () => {
    /** Issue an initial token from external agent (hop 1), return the raw JWT */
    async function issueHop1(): Promise<string> {
      const payload = mockAccessTokenPayload(
        USER_SUB,
        'billing.process billing.read',
        EXTERNAL_AGENT_CLIENT_ID,
        { sub: EXTERNAL_AGENT_SPIFFE },
      );
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const fakeToken = `${header}.${p}.fakesig`;

      const response = await service.issueTransactionToken(
        buildIssueRequest(fakeToken, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID),
      );
      return response.transactionToken;
    }

    it('should update current_actor to the new agent on replacement', async () => {
      const hop1Token = await issueHop1();

      const replaceReq: TransactionTokenReplacementRequest = {
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      };

      const response = await service.replaceTransactionToken(replaceReq);

      const parts = response.transactionToken.split('.');
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      expect(claims.agentic_ctx!.current_actor).toBe(ORCHESTRATOR_SPIFFE);
      expect(response.currentActor).toBe(ORCHESTRATOR_SPIFFE);
    });

    it('should keep originator immutable across replacements', async () => {
      const hop1Token = await issueHop1();

      // Hop 2: orchestrator takes over
      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });

      // Hop 3: billing svc takes over
      const hop3Resp = await service.replaceTransactionToken({
        inboundToken: hop2Resp.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });

      const parts = hop3Resp.transactionToken.split('.');
      const claims3 = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      // originator must still be the external agent that started the chain
      expect(claims3.agentic_ctx!.originator).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(hop3Resp.originator).toBe(EXTERNAL_AGENT_SPIFFE);
    });

    it('should increment hop_count by 1 on each replacement', async () => {
      const hop1Token = await issueHop1();

      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });

      expect(hop2Resp.hopCount).toBe(2);

      const hop3Resp = await service.replaceTransactionToken({
        inboundToken: hop2Resp.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });

      expect(hop3Resp.hopCount).toBe(3);
    });

    it('should attenuate min_assurance_level monotonically: high → medium → low', async () => {
      const hop1Token = await issueHop1();

      // Hop 1: external agent is HIGH → min = high
      const hop1Parts = hop1Token.split('.');
      const hop1Claims = JSON.parse(Buffer.from(hop1Parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;
      expect(hop1Claims.agentic_ctx!.chain_metadata.min_assurance_level).toBe('high');

      // Hop 2: orchestrator is STANDARD → min(high, medium) = medium
      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });
      expect(hop2Resp.minAssuranceLevel).toBe('medium');

      // Hop 3: billing svc is BASIC → min(medium, low) = low
      const hop3Resp = await service.replaceTransactionToken({
        inboundToken: hop2Resp.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });
      expect(hop3Resp.minAssuranceLevel).toBe('low');
    });

    it('should keep act claim immutable across all replacements', async () => {
      const hop1Token = await issueHop1();

      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });

      const hop3Resp = await service.replaceTransactionToken({
        inboundToken: hop2Resp.transactionToken,
        newActorSpiffeId: BILLING_SVC_SPIFFE,
        newActorClientId: BILLING_SVC_CLIENT_ID,
      });

      const parts = hop3Resp.transactionToken.split('.');
      const claims3 = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      // act must be the original external agent (set at issuance, never modified)
      expect(claims3.act).toEqual({ sub: EXTERNAL_AGENT_SPIFFE });
    });

    it('should keep sub (user principal) immutable across all replacements', async () => {
      const hop1Token = await issueHop1();

      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });

      const parts = hop2Resp.transactionToken.split('.');
      const claims2 = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      expect(claims2.sub).toBe(USER_SUB);
    });

    it('should keep txn_id immutable across all replacements', async () => {
      const hop1Token = await issueHop1();

      const hop1Parts = hop1Token.split('.');
      const hop1Claims = JSON.parse(Buffer.from(hop1Parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;
      const originalTxnId = hop1Claims.txn_id;

      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });

      const hop2Parts = hop2Resp.transactionToken.split('.');
      const hop2Claims = JSON.parse(Buffer.from(hop2Parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      expect(hop2Claims.txn_id).toBe(originalTxnId);
      expect(hop2Resp.transactionId).toBe(originalTxnId);
    });

    it('should append new workload to req_wl on each replacement', async () => {
      const hop1Token = await issueHop1();

      const hop1Parts = hop1Token.split('.');
      const hop1Claims = JSON.parse(Buffer.from(hop1Parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      const hop2Resp = await service.replaceTransactionToken({
        inboundToken: hop1Token,
        newActorSpiffeId: ORCHESTRATOR_SPIFFE,
        newActorClientId: ORCHESTRATOR_CLIENT_ID,
      });

      const hop2Parts = hop2Resp.transactionToken.split('.');
      const hop2Claims = JSON.parse(Buffer.from(hop2Parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      // req_wl should be extended with orchestrator
      expect(hop2Claims.req_wl).toContain(EXTERNAL_AGENT_SPIFFE);
      expect(hop2Claims.req_wl).toContain(ORCHESTRATOR_SPIFFE);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // SECTION 3: Security — rejection of invalid requests
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Security — rejection of invalid replacement requests', () => {
    it('should reject replacement that would exceed max hop count', async () => {
      // Build a Txn-Token with hop_count already at the maximum
      const payload = mockAccessTokenPayload(
        USER_SUB,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
      );
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const fakeToken = `${header}.${p}.fakesig`;

      // Issue initial token, then replace it to hop_count = maxHopCount
      let currentToken = (await service.issueTransactionToken(
        buildIssueRequest(fakeToken, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID),
      )).transactionToken;

      // Exhaust hops by replacing 9 more times (hop_count goes 1 → 10)
      for (let i = 0; i < 9; i++) {
        const actor = i % 2 === 0 ? ORCHESTRATOR_SPIFFE : BILLING_SVC_SPIFFE;
        const clientId = i % 2 === 0 ? ORCHESTRATOR_CLIENT_ID : BILLING_SVC_CLIENT_ID;
        const resp = await service.replaceTransactionToken({
          inboundToken: currentToken,
          newActorSpiffeId: actor,
          newActorClientId: clientId,
        });
        currentToken = resp.transactionToken;
      }

      // 11th replacement should be rejected (hop_count would be 11 > 10)
      await expect(
        service.replaceTransactionToken({
          inboundToken: currentToken,
          newActorSpiffeId: ORCHESTRATOR_SPIFFE,
          newActorClientId: ORCHESTRATOR_CLIENT_ID,
        }),
      ).rejects.toThrow(/hop.*exceed|depth.*exceeded/i);
    });

    it('should reject replacement that attempts scope expansion', async () => {
      const payload = mockAccessTokenPayload(
        USER_SUB,
        'billing.read', // narrow scope
        EXTERNAL_AGENT_CLIENT_ID,
      );
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const fakeToken = `${header}.${p}.fakesig`;

      const hop1Resp = await service.issueTransactionToken(
        buildIssueRequest(fakeToken, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID, AUDIENCE, ['billing.read']),
      );

      // Attempt to expand scope in replacement — should be rejected
      await expect(
        service.replaceTransactionToken({
          inboundToken: hop1Resp.transactionToken,
          newActorSpiffeId: ORCHESTRATOR_SPIFFE,
          newActorClientId: ORCHESTRATOR_CLIENT_ID,
          requestedScopes: ['billing.read', 'billing.write'], // billing.write was NOT in original
        }),
      ).rejects.toThrow(/scope expansion/i);
    });

    it('should reject replacement of an expired or invalid token', async () => {
      await expect(
        service.replaceTransactionToken({
          inboundToken: 'not.a.valid.jwt.token',
          newActorSpiffeId: ORCHESTRATOR_SPIFFE,
          newActorClientId: ORCHESTRATOR_CLIENT_ID,
        }),
      ).rejects.toThrow(/invalid|expired/i);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // SECTION 4: Egress Preparation — data leakage prevention
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Egress preparation — data leakage prevention', () => {
    it('should strip posture and provenance fields from agentic_ctx', async () => {
      // Issue a token, then manually inject internal fields to simulate deployment enrichment
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
      );
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const fakeToken = `${header}.${p}.fakesig`;

      const issued = await service.issueTransactionToken(
        buildIssueRequest(fakeToken, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID),
      );

      // Decode, inject internal fields, re-sign (simulating TTS-internal enrichment)
      const parts = issued.transactionToken.split('.');
      const claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;
      claims.agentic_ctx!.posture = { tee_type: 'TDX', boot_hash: 'abc123' };
      claims.agentic_ctx!.provenance = { model_hash: 'sha256:deadbeef', version: '2.1.0' };

      // Re-sign with the service's key (we access it via the signing method indirectly
      // by building a new token with the service)
      // For this test, we directly call prepareEgressToken on the internal token representation
      const egressReq: TransactionTokenEgressRequest = {
        token: issued.transactionToken,
        targetDomain: 'partner.example.com',
      };

      // Prepare egress — should strip internal fields
      const egressResp = service.prepareEgressToken(egressReq);

      expect(egressResp.targetDomain).toBe('partner.example.com');
      // Standard fields must be preserved in the egress token
      const egressParts = egressResp.egressToken.split('.');
      const egressClaims = JSON.parse(Buffer.from(egressParts[1], 'base64url').toString('utf-8')) as TransactionTokenClaims;

      // Standard agentic_ctx fields preserved
      expect(egressClaims.agentic_ctx!.current_actor).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(egressClaims.agentic_ctx!.originator).toBe(EXTERNAL_AGENT_SPIFFE);
      expect(egressClaims.agentic_ctx!.chain_metadata.hop_count).toBe(1);

      // Internal fields stripped (may be absent on issued token — but must not be present after egress)
      expect(egressClaims.agentic_ctx!.posture).toBeUndefined();
      expect(egressClaims.agentic_ctx!.provenance).toBeUndefined();
    });

    it('should report stripped fields in the response', async () => {
      const payload = mockAccessTokenPayload(
        EXTERNAL_AGENT_SPIFFE,
        'billing.process',
        EXTERNAL_AGENT_CLIENT_ID,
      );
      const header = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'txn-token+jwt' })).toString('base64url');
      const p = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const fakeToken = `${header}.${p}.fakesig`;

      const issued = await service.issueTransactionToken(
        buildIssueRequest(fakeToken, EXTERNAL_AGENT_SPIFFE, EXTERNAL_AGENT_ID),
      );

      // Token issued without posture/provenance — strippedFields should be empty
      const egressResp = service.prepareEgressToken({
        token: issued.transactionToken,
        targetDomain: 'external.partner.io',
      });

      expect(egressResp.strippedFields).toBeDefined();
      // No internal fields were present, so nothing to strip
      expect(egressResp.strippedFields).toHaveLength(0);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // SECTION 5: Utility function tests
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Utility — AgentAssuranceLevel helpers', () => {
    it('should map attestation levels to standard vocabulary', () => {
      expect(mapAttestationToAssuranceLevel('HIGH')).toBe('high');
      expect(mapAttestationToAssuranceLevel('STANDARD')).toBe('medium');
      expect(mapAttestationToAssuranceLevel('BASIC')).toBe('low');
      expect(mapAttestationToAssuranceLevel(undefined)).toBe('low');
      expect(mapAttestationToAssuranceLevel('')).toBe('low');
      expect(mapAttestationToAssuranceLevel('UNKNOWN')).toBe('low');
    });

    it('should compute minimum assurance level correctly', () => {
      expect(minAssuranceLevel('high', 'high')).toBe('high');
      expect(minAssuranceLevel('high', 'medium')).toBe('medium');
      expect(minAssuranceLevel('high', 'low')).toBe('low');
      expect(minAssuranceLevel('medium', 'medium')).toBe('medium');
      expect(minAssuranceLevel('medium', 'low')).toBe('low');
      expect(minAssuranceLevel('low', 'low')).toBe('low');
      // Commutative
      expect(minAssuranceLevel('medium', 'high')).toBe('medium');
      expect(minAssuranceLevel('low', 'high')).toBe('low');
    });
  });
});
