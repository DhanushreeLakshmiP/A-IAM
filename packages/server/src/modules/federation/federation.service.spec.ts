import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { FederationService } from './federation.service';
import { SpireFederationService } from './spire-federation.service';
import { FederatedIdentityChainService } from './federated-identity-chain.service';
import { FederatedPolicyService } from './federated-policy.service';
import { CrossDomainAuditService } from './cross-domain-audit.service';
import { HttpMessageSignatureService } from './http-message-signature.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Sprint 20 — Cross-Organizational Federation: Unit Test Suite
 *
 * 28 tests covering all five tasks:
 *   Task 20.1 — SPIRE trust bundle exchange          (6 tests)
 *   Task 20.2 — Cross-domain OAuth Identity Chaining  (5 tests)
 *   Task 20.3 — Federated policy engine               (9 tests)
 *   Task 20.4 — Cross-domain audit correlation        (4 tests)
 *   Task 20.5 — HTTP Message Signatures / WIMSE       (4 tests)
 */

// ─── Mock Factories ──────────────────────────────────────────────────────────

const mockPrisma = {
  federationTrustDomain: {
    findUnique: jest.fn(),
    findMany: jest.fn(),
    create: jest.fn(),
    update: jest.fn(),
    count: jest.fn(),
  },
  crossDomainExchangeRecord: {
    create: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
  },
  crossDomainAuditEntry: {
    create: jest.fn(),
    findMany: jest.fn(),
    findFirst: jest.fn(),
    count: jest.fn(),
  },
  httpMessageSignatureRecord: {
    create: jest.fn(),
    findMany: jest.fn(),
    count: jest.fn(),
  },
  auditEvent: {
    count: jest.fn(),
    findMany: jest.fn(),
  },
  agent: {
    findFirst: jest.fn(),
  },
};

const mockAuditService = {
  emit: jest.fn().mockResolvedValue(undefined),
};

const mockConfigService = {
  get: jest.fn((key: string, defaultVal?: any) => {
    const map: Record<string, string> = {
      'app.spire.serverAddress': 'http://spire-server:8081',
      'app.spire.trustDomain': 'agentiam.local',
      'app.keycloak.url': 'http://keycloak:8080',
    };
    return map[key] ?? defaultVal;
  }),
};

// ─── Shared fixtures ─────────────────────────────────────────────────────────

const SYSTEM_AGENT_ID = '00000000-0000-0000-0000-000000000000';
const ORG_A = 'org-a.example.com';
const ORG_B = 'org-b.example.com';
const AGENT_SPIFFE_ID = `spiffe://${ORG_A}/test/agent/001`;

const federationDbRow = {
  id: 'fed-001',
  trustDomain: ORG_B,
  organizationName: 'Org B',
  bundleEndpointUrl: `https://${ORG_B}/spiffe/bundle`,
  bundleEndpointProfile: 'https_web',
  trustLevel: 'PARTIAL',
  status: 'ACTIVE',
  interOrgAgreementRef: null,
  allowedPaths: ['/test/'],
  maxCrossDomainDelegationDepth: 2,
  bundleFingerprint: 'abc123',
  bundleLastRefreshedAt: new Date(),
  bundleExpiresAt: new Date(Date.now() + 86400 * 1000 * 7),
  bundleRefreshCount: 1,
  createdAt: new Date(),
  updatedAt: new Date(),
};

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('Sprint 20 — Cross-Organizational Federation', () => {
  let module: TestingModule;
  let federationService: FederationService;
  let spireFederationService: SpireFederationService;
  let federatedPolicyService: FederatedPolicyService;
  let crossDomainAuditService: CrossDomainAuditService;
  let httpMessageSignatureService: HttpMessageSignatureService;
  let federatedIdentityChainService: FederatedIdentityChainService;

  beforeEach(async () => {
    jest.clearAllMocks();

    module = await Test.createTestingModule({
      providers: [
        FederationService,
        SpireFederationService,
        FederatedIdentityChainService,
        FederatedPolicyService,
        CrossDomainAuditService,
        HttpMessageSignatureService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    federationService = module.get(FederationService);
    spireFederationService = module.get(SpireFederationService);
    federatedPolicyService = module.get(FederatedPolicyService);
    crossDomainAuditService = module.get(CrossDomainAuditService);
    httpMessageSignatureService = module.get(HttpMessageSignatureService);
    federatedIdentityChainService = module.get(FederatedIdentityChainService);
  });

  afterAll(async () => {
    await module.close();
  });

  // ─── Task 20.1: SPIRE Trust Bundle Exchange ─────────────────────────────────

  describe('Task 20.1 — SPIRE Trust Bundle Exchange', () => {
    it('should establish a new federation and return remote + local bundles', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(null);
      mockPrisma.federationTrustDomain.create.mockResolvedValue(federationDbRow);

      const result = await spireFederationService.establishFederation(
        {
          trustDomain: ORG_B,
          organizationName: 'Org B',
          bundleEndpointUrl: `https://${ORG_B}/spiffe/bundle`,
          trustLevel: 'PARTIAL',
          allowedPaths: ['/test/'],
        },
        SYSTEM_AGENT_ID,
      );

      expect(result.federation.trustDomain).toBe(ORG_B);
      expect(result.federation.trustLevel).toBe('PARTIAL');
      expect(result.remoteBundle).toBeDefined();
      expect(result.remoteBundle.fingerprint).toBeTruthy();
      expect(result.localBundle).toBeDefined();
      expect(result.correlationId).toBeTruthy();
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'FEDERATION_ESTABLISHED' }),
      );
    });

    it('should upsert an existing federation on re-establishment', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(federationDbRow);
      mockPrisma.federationTrustDomain.update.mockResolvedValue({
        ...federationDbRow,
        bundleRefreshCount: 2,
      });

      const result = await spireFederationService.establishFederation(
        {
          trustDomain: ORG_B,
          organizationName: 'Org B',
          bundleEndpointUrl: `https://${ORG_B}/spiffe/bundle`,
          trustLevel: 'PARTIAL',
        },
        SYSTEM_AGENT_ID,
      );

      expect(mockPrisma.federationTrustDomain.update).toHaveBeenCalled();
      expect(mockPrisma.federationTrustDomain.create).not.toHaveBeenCalled();
      expect(result.federation.trustDomain).toBe(ORG_B);
    });

    it('should verify a cross-domain SPIFFE ID from an active federation', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(federationDbRow);

      const result = await spireFederationService.verifyFederatedSpiffeId(
        AGENT_SPIFFE_ID,
        ORG_B,
      );

      expect(result.verified).toBe(true);
      expect(result.trustLevel).toBe('PARTIAL');
      expect(result.spiffeId).toBe(AGENT_SPIFFE_ID);
    });

    it('should reject a SPIFFE ID from an unknown trust domain', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(null);

      const result = await spireFederationService.verifyFederatedSpiffeId(
        `spiffe://unknown.example.com/agent/001`,
        ORG_B,
      );

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('No federation configured');
    });

    it('should reject a SPIFFE ID from a suspended federation', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue({
        ...federationDbRow,
        status: 'SUSPENDED',
      });

      const result = await spireFederationService.verifyFederatedSpiffeId(
        AGENT_SPIFFE_ID,
        ORG_B,
      );

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('not active');
    });

    it('should accept a local-domain SPIFFE ID without a federation lookup', async () => {
      const localSpiffeId = `spiffe://agentiam.local/platform/agent/001`;

      const result = await spireFederationService.verifyFederatedSpiffeId(
        localSpiffeId,
        'agentiam.local',
      );

      expect(result.verified).toBe(true);
      expect(result.trustLevel).toBe('FULL');
      expect(mockPrisma.federationTrustDomain.findUnique).not.toHaveBeenCalled();
    });
  });

  // ─── Task 20.2: Cross-Domain OAuth Identity Chaining ──────────────────────

  describe('Task 20.2 — Cross-Domain OAuth Identity Chaining', () => {
    it('should exchange a source-domain token for a target-domain token with scope downscoping', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(federationDbRow);
      mockPrisma.crossDomainExchangeRecord.create.mockResolvedValue({ id: 'exchange-001' });

      const result = await federatedIdentityChainService.exchangeToken(
        {
          sourceAccessToken: 'source-token-org-a',
          agentSpiffeId: AGENT_SPIFFE_ID,
          sourceDomain: ORG_A,
          targetDomain: ORG_B,
          requestedScopes: ['read:data', 'write:reports'],
          audience: `https://api.${ORG_B}/v1`,
          correlationId: 'corr-001',
          exchangeType: 'cross_domain',
        },
        SYSTEM_AGENT_ID,
      );

      // PARTIAL trust: write: scope must be stripped
      expect(result.scope).not.toContain('write:reports');
      expect(result.scope).toContain('read:data');
      expect(result.agentSpiffeId).toBe(AGENT_SPIFFE_ID);
      expect(result.federationTrustLevel).toBe('PARTIAL');
      expect(result.crossDomainChainId).toBeTruthy();
      expect(result.correlationId).toBe('corr-001');
    });

    it('should grant all scopes for a FULL-trust federation', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue({
        ...federationDbRow,
        trustLevel: 'FULL',
      });
      mockPrisma.crossDomainExchangeRecord.create.mockResolvedValue({ id: 'exchange-002' });

      const result = await federatedIdentityChainService.exchangeToken(
        {
          sourceAccessToken: 'source-token',
          agentSpiffeId: AGENT_SPIFFE_ID,
          sourceDomain: ORG_A,
          targetDomain: ORG_B,
          requestedScopes: ['read:data', 'write:reports', 'admin:users'],
          audience: `https://api.${ORG_B}/v1`,
          correlationId: 'corr-002',
        },
        SYSTEM_AGENT_ID,
      );

      expect(result.scope).toContain('read:data');
      expect(result.scope).toContain('write:reports');
      expect(result.scope).toContain('admin:users');
      expect(result.federationTrustLevel).toBe('FULL');
    });

    it('should throw NotFoundException for an unknown target domain', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(null);

      await expect(
        federatedIdentityChainService.exchangeToken(
          {
            sourceAccessToken: 'token',
            agentSpiffeId: AGENT_SPIFFE_ID,
            sourceDomain: ORG_A,
            targetDomain: 'unknown.example.com',
            requestedScopes: ['read:data'],
            audience: 'https://api.unknown.example.com',
            correlationId: 'corr-003',
          },
          SYSTEM_AGENT_ID,
        ),
      ).rejects.toThrow('No federation configured');
    });

    it('should reject token exchange for an UNTRUSTED federation', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue({
        ...federationDbRow,
        trustLevel: 'UNTRUSTED',
      });

      await expect(
        federatedIdentityChainService.exchangeToken(
          {
            sourceAccessToken: 'token',
            agentSpiffeId: AGENT_SPIFFE_ID,
            sourceDomain: ORG_A,
            targetDomain: ORG_B,
            requestedScopes: ['read:data'],
            audience: `https://api.${ORG_B}/v1`,
            correlationId: 'corr-004',
          },
          SYSTEM_AGENT_ID,
        ),
      ).rejects.toThrow('UNTRUSTED');
    });

    it('should emit a FEDERATED_TOKEN_EXCHANGE audit event', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(federationDbRow);
      mockPrisma.crossDomainExchangeRecord.create.mockResolvedValue({ id: 'exchange-003' });

      await federatedIdentityChainService.exchangeToken(
        {
          sourceAccessToken: 'source-token',
          agentSpiffeId: AGENT_SPIFFE_ID,
          sourceDomain: ORG_A,
          targetDomain: ORG_B,
          requestedScopes: ['read:data'],
          audience: `https://api.${ORG_B}/v1`,
          correlationId: 'corr-005',
        },
        SYSTEM_AGENT_ID,
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'FEDERATED_TOKEN_EXCHANGE' }),
      );
    });
  });

  // ─── Task 20.3: Federated Policy Engine ───────────────────────────────────

  describe('Task 20.3 — Federated Policy Engine', () => {
    const baseContext = {
      agentSpiffeId: AGENT_SPIFFE_ID,
      sourceDomain: ORG_A,
      resource: `https://api.${ORG_B}/v1/data`,
      requestedScopes: ['read:data'],
      isCrossDomain: true,
      attestationLevel: 'STANDARD' as const,
      correlationId: 'policy-corr-001',
    };

    it('should ALLOW a cross-domain read action for PARTIAL trust (STANDARD attestation)', async () => {
      const decision = await federatedPolicyService.evaluate(
        { ...baseContext, action: 'read:data', federationTrustLevel: 'PARTIAL' },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(true);
      expect(decision.decision).toBe('ALLOW');
      expect(decision.policyScope).toBe('CROSS_DOMAIN');
      expect(decision.effectiveTrustLevel).toBe('PARTIAL');
    });

    it('should DENY a cross-domain write action for PARTIAL trust with no CIBA path', async () => {
      const decision = await federatedPolicyService.evaluate(
        { ...baseContext, action: 'write:data', federationTrustLevel: 'PARTIAL' },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(false);
      expect(decision.decision).toBe('DENY');
      // Critical: PARTIAL trust must NOT offer CIBA escalation (PR #49 fix)
      expect(decision.escalationAction).toBeUndefined();
    });

    it('should DENY all actions for UNTRUSTED federation', async () => {
      const decision = await federatedPolicyService.evaluate(
        { ...baseContext, action: 'read:data', federationTrustLevel: 'UNTRUSTED' },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(false);
      expect(decision.decision).toBe('DENY');
      expect(decision.appliedPolicies).toContain('cross-domain:untrusted-deny');
    });

    it('should ALLOW all actions for FULL trust federation', async () => {
      const decision = await federatedPolicyService.evaluate(
        {
          ...baseContext,
          action: 'write:reports',
          federationTrustLevel: 'FULL',
          requestedScopes: ['write:reports'],
        },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(true);
      expect(decision.decision).toBe('ALLOW');
      expect(decision.effectiveTrustLevel).toBe('FULL');
    });

    it('should ESCALATE high-risk operations for FULL trust via CIBA', async () => {
      const decision = await federatedPolicyService.evaluate(
        {
          ...baseContext,
          action: 'DELETE_AGENT',
          federationTrustLevel: 'FULL',
          requestedScopes: ['admin:agents'],
        },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(false);
      expect(decision.decision).toBe('ESCALATE');
      expect(decision.escalationAction).toBe('CIBA');
    });

    it('should ALLOW same-domain requests without cross-domain policy', async () => {
      const decision = await federatedPolicyService.evaluate(
        {
          ...baseContext,
          isCrossDomain: false,
          federationTrustLevel: 'FULL',
          action: 'write:anything',
        },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(true);
      expect(decision.policyScope).toBe('SAME_DOMAIN');
      expect(decision.appliedPolicies).toContain('same-domain:default-allow');
    });

    it('should DENY when agent attestation is insufficient for FULL trust', async () => {
      const decision = await federatedPolicyService.evaluate(
        {
          ...baseContext,
          attestationLevel: 'BASIC', // FULL requires STANDARD minimum
          federationTrustLevel: 'FULL',
          action: 'read:data',
        },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(false);
      expect(decision.decision).toBe('DENY');
      expect(decision.appliedPolicies).toContain(
        'cross-domain:attestation-insufficient',
      );
    });

    it('should DENY when scope count exceeds the trust-level limit', async () => {
      const manyScopes = Array.from({ length: 25 }, (_, i) => `read:scope${i}`);

      const decision = await federatedPolicyService.evaluate(
        {
          ...baseContext,
          action: 'read:data',
          federationTrustLevel: 'PARTIAL', // max = 20
          requestedScopes: manyScopes,
        },
        SYSTEM_AGENT_ID,
      );

      expect(decision.allowed).toBe(false);
      expect(decision.decision).toBe('DENY');
      expect(decision.appliedPolicies).toContain(
        'cross-domain:scope-limit-exceeded',
      );
    });

    it('should include cross-domain-audit-required condition for non-FULL trust', async () => {
      const decision = await federatedPolicyService.evaluate(
        { ...baseContext, action: 'read:data', federationTrustLevel: 'PARTIAL' },
        SYSTEM_AGENT_ID,
      );

      expect(decision.conditions).toContain('cross-domain-audit-required');
    });
  });

  // ─── Task 20.4: Cross-Domain Audit Correlation ────────────────────────────

  describe('Task 20.4 — Cross-Domain Audit Correlation & Chain Integrity', () => {
    it('should create a cross-domain audit entry with GENESIS as the first previousHash', async () => {
      mockPrisma.crossDomainAuditEntry.findFirst.mockResolvedValue(null);
      mockPrisma.crossDomainAuditEntry.create.mockImplementation(
        async ({ data }: any) => ({ id: 'entry-001', ...data, createdAt: new Date() }),
      );

      const entry = await crossDomainAuditService.createEntry({
        correlationId: 'corr-audit-001',
        crossDomainChainId: 'chain-001',
        sourceDomain: ORG_A,
        targetDomain: ORG_B,
        federationId: 'fed-001',
        agentSpiffeId: AGENT_SPIFFE_ID,
        action: 'READ_RESOURCE',
        resource: `https://api.${ORG_B}/v1/data`,
        decision: 'ALLOW',
        federationTrustLevel: 'PARTIAL',
        systemAgentId: SYSTEM_AGENT_ID,
      });

      expect(entry.previousHash).toBe('GENESIS');
      expect(entry.entryHash).toBeTruthy();
      expect(entry.entryHash).not.toBe('GENESIS');
    });

    it('should verify hash-chain integrity for a valid two-entry chain', async () => {
      const ts1 = new Date(Date.now() - 5000);
      const ts2 = new Date();
      const chainId = 'chain-verify-001';
      const corrId = 'corr-verify-001';

      const hash1 = CrossDomainAuditService.computeEntryHash({
        correlationId: corrId,
        crossDomainChainId: chainId,
        sourceDomain: ORG_A,
        targetDomain: ORG_B,
        agentSpiffeId: AGENT_SPIFFE_ID,
        action: 'READ_RESOURCE',
        resource: `https://api.${ORG_B}/v1/data`,
        decision: 'ALLOW',
        timestamp: ts1.toISOString(),
        previousHash: 'GENESIS',
      });

      const hash2 = CrossDomainAuditService.computeEntryHash({
        correlationId: corrId,
        crossDomainChainId: chainId,
        sourceDomain: ORG_B,
        targetDomain: ORG_A,
        agentSpiffeId: AGENT_SPIFFE_ID,
        action: 'WRITE_AUDIT',
        resource: `https://api.${ORG_A}/v1/audit`,
        decision: 'ALLOW',
        timestamp: ts2.toISOString(),
        previousHash: hash1,
      });

      mockPrisma.crossDomainAuditEntry.findMany.mockResolvedValue([
        {
          id: 'e1',
          correlationId: corrId,
          crossDomainChainId: chainId,
          sourceDomain: ORG_A,
          targetDomain: ORG_B,
          agentSpiffeId: AGENT_SPIFFE_ID,
          action: 'READ_RESOURCE',
          resource: `https://api.${ORG_B}/v1/data`,
          decision: 'ALLOW',
          timestamp: ts1,
          previousHash: 'GENESIS',
          entryHash: hash1,
        },
        {
          id: 'e2',
          correlationId: corrId,
          crossDomainChainId: chainId,
          sourceDomain: ORG_B,
          targetDomain: ORG_A,
          agentSpiffeId: AGENT_SPIFFE_ID,
          action: 'WRITE_AUDIT',
          resource: `https://api.${ORG_A}/v1/audit`,
          decision: 'ALLOW',
          timestamp: ts2,
          previousHash: hash1,
          entryHash: hash2,
        },
      ]);

      const result = await crossDomainAuditService.verifyChain(chainId, SYSTEM_AGENT_ID);

      expect(result.chainIntact).toBe(true);
      expect(result.totalEntries).toBe(2);
      expect(result.intactEntries).toBe(2);
      expect(result.tamperedEntryIds).toHaveLength(0);
    });

    it('should detect a tampered entry and mark the chain as broken', async () => {
      const chainId = 'chain-tampered-001';
      const corrId = 'corr-tampered-001';
      const ts = new Date();

      const originalHash = CrossDomainAuditService.computeEntryHash({
        correlationId: corrId,
        crossDomainChainId: chainId,
        sourceDomain: ORG_A,
        targetDomain: ORG_B,
        agentSpiffeId: AGENT_SPIFFE_ID,
        action: 'READ_RESOURCE',
        resource: `https://api.${ORG_B}/v1/data`,
        decision: 'ALLOW',
        timestamp: ts.toISOString(),
        previousHash: 'GENESIS',
      });

      mockPrisma.crossDomainAuditEntry.findMany.mockResolvedValue([
        {
          id: 'tampered-entry',
          correlationId: corrId,
          crossDomainChainId: chainId,
          sourceDomain: ORG_A,
          targetDomain: ORG_B,
          agentSpiffeId: AGENT_SPIFFE_ID,
          action: 'WRITE_DATA', // tampered — was READ_RESOURCE
          resource: `https://api.${ORG_B}/v1/data`,
          decision: 'ALLOW',
          timestamp: ts,
          previousHash: 'GENESIS',
          entryHash: originalHash, // stale hash from before tampering
        },
      ]);

      const result = await crossDomainAuditService.verifyChain(chainId, SYSTEM_AGENT_ID);

      expect(result.chainIntact).toBe(false);
      expect(result.tamperedEntryIds).toContain('tampered-entry');
    });

    it('should generate a unique cross-domain chain ID on each call', () => {
      const id1 = crossDomainAuditService.newCrossDomainChainId();
      const id2 = crossDomainAuditService.newCrossDomainChainId();

      expect(id1).toBeTruthy();
      expect(id1).not.toBe(id2);
      expect(id1).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
      );
    });
  });

  // ─── Task 20.5: HTTP Message Signatures / WIMSE ────────────────────────────

  describe('Task 20.5 — HTTP Message Signatures / WIMSE', () => {
    it('should sign an HTTP request and return valid Signature and Signature-Input headers', async () => {
      mockPrisma.httpMessageSignatureRecord.create.mockResolvedValue({ id: 'sig-001' });

      const result = await httpMessageSignatureService.sign(
        {
          method: 'GET',
          url: `https://api.${ORG_B}/v1/agents`,
          headers: {
            'content-type': 'application/json',
            'x-agent-spiffe-id': AGENT_SPIFFE_ID,
            'x-correlation-id': 'corr-sig-001',
          },
          agentSpiffeId: AGENT_SPIFFE_ID,
          signingCredential: 'test-jwt-svid',
        },
        SYSTEM_AGENT_ID,
        'corr-sig-001',
      );

      expect(result.signatureInput).toContain('sig1=');
      expect(result.signatureInput).toContain('@method');
      expect(result.signatureInput).toContain('created=');
      expect(result.signatureInput).toContain('expires=');
      expect(result.signature).toMatch(/^sig1=:[A-Za-z0-9+/=_-]+:$/);
      expect(result.agentSpiffeId).toBe(AGENT_SPIFFE_ID);
      expect(result.credentialFingerprint).toBeTruthy();
      expect(result.signedHeaders['signature']).toBeDefined();
      expect(result.signedHeaders['signature-input']).toBeDefined();
    });

    it('should verify a valid HTTP message signature and preserve agent identity', async () => {
      mockPrisma.federationTrustDomain.findUnique.mockResolvedValue(federationDbRow);
      mockPrisma.httpMessageSignatureRecord.create.mockResolvedValue({ id: 'sig-001' });

      const signResult = await httpMessageSignatureService.sign(
        {
          method: 'GET',
          url: `https://api.${ORG_B}/v1/agents`,
          headers: {
            'content-type': 'application/json',
            'x-agent-spiffe-id': AGENT_SPIFFE_ID,
            'x-correlation-id': 'corr-verify',
          },
          agentSpiffeId: AGENT_SPIFFE_ID,
          signingCredential: 'test-jwt-svid',
        },
        SYSTEM_AGENT_ID,
        'corr-verify',
      );

      mockPrisma.httpMessageSignatureRecord.create.mockResolvedValue({ id: 'verify-001' });
      const verifyResult = await httpMessageSignatureService.verify(
        {
          method: 'GET',
          url: `https://api.${ORG_B}/v1/agents`,
          headers: signResult.signedHeaders,
          verifyingDomain: ORG_B,
        },
        SYSTEM_AGENT_ID,
      );

      expect(verifyResult.verified).toBe(true);
      expect(verifyResult.agentSpiffeId).toBe(AGENT_SPIFFE_ID);
      expect(verifyResult.agentTrustDomain).toBe(ORG_A);
    });

    it('should fail verification when Signature header is absent', async () => {
      const result = await httpMessageSignatureService.verify(
        {
          method: 'GET',
          url: `https://api.${ORG_B}/v1/data`,
          headers: {
            'content-type': 'application/json',
            'x-agent-spiffe-id': AGENT_SPIFFE_ID,
            // missing: signature, signature-input
          },
          verifyingDomain: ORG_B,
        },
        SYSTEM_AGENT_ID,
      );

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('Missing Signature');
    });

    it('should fail verification for an expired signature', async () => {
      const past = Math.floor(Date.now() / 1000) - 600; // 10 minutes ago

      const result = await httpMessageSignatureService.verify(
        {
          method: 'GET',
          url: `https://api.${ORG_B}/v1/data`,
          headers: {
            'signature-input': `sig1=("@method");created=${past};expires=${past + 300}`,
            signature: 'sig1=:dGVzdA==:',
            'x-agent-spiffe-id': AGENT_SPIFFE_ID,
          },
          verifyingDomain: ORG_B,
          maxAgeSeconds: 300,
        },
        SYSTEM_AGENT_ID,
      );

      expect(result.verified).toBe(false);
      expect(result.failureReason).toContain('expired');
    });
  });
});

// ─── Test Helpers ─────────────────────────────────────────────────────────────

/**
 * Re-export the static hash helper so tests can call it without a service
 * instance.  Mirrors CrossDomainAuditService.computeEntryHash() exactly.
 */
function buildExpectedHash(fields: {
  correlationId: string;
  crossDomainChainId: string;
  sourceDomain: string;
  targetDomain: string;
  agentSpiffeId: string;
  action: string;
  resource: string;
  decision: string;
  timestamp: string;
  previousHash: string;
}): string {
  return CrossDomainAuditService.computeEntryHash(fields);
}
