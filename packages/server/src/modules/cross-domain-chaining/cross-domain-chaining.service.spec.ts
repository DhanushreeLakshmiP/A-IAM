/**
 * CrossDomainChainingService Unit Tests — Sprint 10
 *
 * Tests covering:
 * - Task 10.4: OAuth Identity and Authorization Chaining Across Domains
 * - Task 10.5: Identity Assertion JWT Authorization Grant
 * - Task 10.6: Cross-domain audit trail with correlation IDs
 *
 * Acceptance criteria:
 * - Agent with token from AS-A obtains access token from AS-B
 * - Identity preserved across domain boundary
 * - Enterprise SSO assertion used for cross-domain without user re-auth
 * - Audit entries from domain A and B linkable via correlation ID
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UnauthorizedException, BadRequestException } from '@nestjs/common';
import { CrossDomainChainingService } from './cross-domain-chaining.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

describe('CrossDomainChainingService', () => {
  let service: CrossDomainChainingService;

  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/xdomain-test-1';
  const agentId = 'agent-uuid-xdomain-test';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'xdomain-test-agent',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@acme.com' },
  };

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
    },
    crossDomainExchange: {
      create: jest.fn().mockResolvedValue({}),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
    getByCorrelationId: jest.fn().mockResolvedValue([]),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.trustDomain') return 'agentiam.local';
      return defaultValue;
    }),
  };

  // Helper: build a valid JWT
  function buildJwt(claims: Record<string, unknown> = {}): string {
    const header = { alg: 'none', typ: 'JWT' };
    const payload = {
      sub: spiffeId,
      scope: 'data:read data:write tool:execute',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iss: 'https://auth.agentiam.local/realms/agentiam',
      ...claims,
    };
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${headerB64}.${payloadB64}.fake-signature`;
  }

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        CrossDomainChainingService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<CrossDomainChainingService>(CrossDomainChainingService);
    jest.clearAllMocks();
    mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
  });

  // ─── Task 10.4: Cross-Domain Token Exchange ──────────────────────────────

  describe('exchangeTokenCrossDomain (Task 10.4)', () => {
    it('should exchange a source domain token for a target domain token', async () => {
      const result = await service.exchangeTokenCrossDomain({
        sourceAccessToken: buildJwt(),
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'xdomain-corr-123',
      });

      expect(result.accessToken).toBeDefined();
      expect(result.tokenType).toBe('Bearer');
      expect(result.expiresIn).toBeGreaterThan(0);
      expect(result.sourceDomain).toBe('agentiam.local');
      expect(result.targetDomain).toBe('partner.example.com');
      expect(result.agentSpiffeId).toBe(spiffeId);
      expect(result.correlationId).toBe('xdomain-corr-123');
    });

    it('should preserve identity across domain boundary', async () => {
      const result = await service.exchangeTokenCrossDomain({
        sourceAccessToken: buildJwt({ sub: 'user@acme.com' }),
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'xdomain-corr-456',
      });

      expect(result.agentSpiffeId).toBe(spiffeId);
      expect(result.jwtAuthorizationGrant).toBeDefined();

      // Decode the JWT grant to verify identity preservation
      const grantParts = result.jwtAuthorizationGrant!.split('.');
      const grantPayload = JSON.parse(
        Buffer.from(grantParts[1], 'base64url').toString('utf-8'),
      );
      expect(grantPayload.agent_spiffe_id).toBe(spiffeId);
      expect(grantPayload.sub).toBe('user@acme.com');
      expect(grantPayload.source_domain).toBe('agentiam.local');
    });

    it('should persist the exchange record in the database', async () => {
      await service.exchangeTokenCrossDomain({
        sourceAccessToken: buildJwt(),
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'xdomain-corr-789',
      });

      expect(mockPrisma.crossDomainExchange.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            agentSpiffeId: spiffeId,
            sourceDomain: 'agentiam.local',
            targetDomain: 'partner.example.com',
            exchangeType: 'TOKEN_EXCHANGE',
            isActive: true,
          }),
        }),
      );
    });

    it('should reject expired source access token', async () => {
      const expiredToken = buildJwt({ exp: Math.floor(Date.now() / 1000) - 100 });

      await expect(
        service.exchangeTokenCrossDomain({
          sourceAccessToken: expiredToken,
          agentSpiffeId: spiffeId,
          sourceDomain: 'agentiam.local',
          targetDomain: 'partner.example.com',
          requestedScopes: ['data:read'],
          audience: 'https://api.partner.example.com',
          correlationId: 'xdomain-corr-exp',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject request for inactive agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(
        service.exchangeTokenCrossDomain({
          sourceAccessToken: buildJwt(),
          agentSpiffeId: spiffeId,
          sourceDomain: 'agentiam.local',
          targetDomain: 'partner.example.com',
          requestedScopes: ['data:read'],
          audience: 'https://api.partner.example.com',
          correlationId: 'xdomain-corr-inactive',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject request for unregistered target domain', async () => {
      await expect(
        service.exchangeTokenCrossDomain({
          sourceAccessToken: buildJwt(),
          agentSpiffeId: spiffeId,
          sourceDomain: 'agentiam.local',
          targetDomain: 'unknown.example.com',
          requestedScopes: ['data:read'],
          audience: 'https://api.unknown.example.com',
          correlationId: 'xdomain-corr-unknown',
        }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should emit CROSS_DOMAIN_TOKEN_EXCHANGE audit event', async () => {
      await service.exchangeTokenCrossDomain({
        sourceAccessToken: buildJwt(),
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'xdomain-corr-audit',
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'CROSS_DOMAIN_TOKEN_EXCHANGE',
          authorizationDecision: 'ALLOW',
        }),
      );
    });

    it('should emit CROSS_DOMAIN_AUDIT_LINKED event for linkage tracking', async () => {
      await service.exchangeTokenCrossDomain({
        sourceAccessToken: buildJwt(),
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'xdomain-corr-link',
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'CROSS_DOMAIN_AUDIT_LINKED',
          correlationId: 'xdomain-corr-link',
        }),
      );
    });
  });

  // ─── Task 10.5: Identity Assertion JWT Authorization Grant ────────────────

  describe('identityAssertionGrant (Task 10.5)', () => {
    it('should issue access token from trusted IdP ID Token without re-auth', async () => {
      const idToken = buildJwt({
        iss: 'https://idp.acme.com',
        sub: 'user@acme.com',
      });

      const result = await service.identityAssertionGrant({
        idToken,
        agentSpiffeId: spiffeId,
        idpIssuer: 'https://idp.acme.com',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'assertion-corr-123',
      });

      expect(result.accessToken).toBeDefined();
      expect(result.tokenType).toBe('Bearer');
      expect(result.idpIssuer).toBe('https://idp.acme.com');
      expect(result.targetDomain).toBe('partner.example.com');
      expect(result.agentSpiffeId).toBe(spiffeId);
    });

    it('should persist the identity assertion exchange', async () => {
      const idToken = buildJwt({
        iss: 'https://idp.acme.com',
        sub: 'user@acme.com',
      });

      await service.identityAssertionGrant({
        idToken,
        agentSpiffeId: spiffeId,
        idpIssuer: 'https://idp.acme.com',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'assertion-corr-456',
      });

      expect(mockPrisma.crossDomainExchange.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            exchangeType: 'IDENTITY_ASSERTION',
            isActive: true,
          }),
        }),
      );
    });

    it('should reject expired ID Token', async () => {
      const expiredIdToken = buildJwt({
        iss: 'https://idp.acme.com',
        exp: Math.floor(Date.now() / 1000) - 100,
      });

      await expect(
        service.identityAssertionGrant({
          idToken: expiredIdToken,
          agentSpiffeId: spiffeId,
          idpIssuer: 'https://idp.acme.com',
          targetDomain: 'partner.example.com',
          requestedScopes: ['data:read'],
          audience: 'https://api.partner.example.com',
          correlationId: 'assertion-corr-exp',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject target domain that does not support identity assertions', async () => {
      const idToken = buildJwt({
        iss: 'https://idp.acme.com',
      });

      await expect(
        service.identityAssertionGrant({
          idToken,
          agentSpiffeId: spiffeId,
          idpIssuer: 'https://idp.acme.com',
          targetDomain: 'cloud.example.com', // trustedForIdentityAssertion: false
          requestedScopes: ['data:read'],
          audience: 'https://api.cloud.example.com',
          correlationId: 'assertion-corr-untrusted',
        }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should emit IDENTITY_ASSERTION_GRANT audit event', async () => {
      const idToken = buildJwt({
        iss: 'https://idp.acme.com',
        sub: 'user@acme.com',
      });

      await service.identityAssertionGrant({
        idToken,
        agentSpiffeId: spiffeId,
        idpIssuer: 'https://idp.acme.com',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId: 'assertion-corr-audit',
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'IDENTITY_ASSERTION_GRANT',
          authorizationDecision: 'ALLOW',
        }),
      );
    });
  });

  // ─── Task 10.6: Cross-Domain Audit Trail ──────────────────────────────────

  describe('cross-domain audit trail (Task 10.6)', () => {
    it('should query cross-domain exchanges with filters', async () => {
      await service.queryCrossDomainExchanges({
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
      });

      expect(mockPrisma.crossDomainExchange.findMany).toHaveBeenCalled();
      expect(mockPrisma.crossDomainExchange.count).toHaveBeenCalled();
    });

    it('should get cross-domain audit trail by correlation ID', async () => {
      const result = await service.getCrossDomainAuditTrail('xdomain-corr-123');

      expect(result.correlationId).toBe('xdomain-corr-123');
      expect(result.auditEvents).toBeDefined();
      expect(result.exchanges).toBeDefined();
      expect(mockAuditService.getByCorrelationId).toHaveBeenCalledWith('xdomain-corr-123');
    });

    it('should include shared correlation IDs in audit events during exchange', async () => {
      const correlationId = 'shared-corr-id-test';

      await service.exchangeTokenCrossDomain({
        sourceAccessToken: buildJwt(),
        agentSpiffeId: spiffeId,
        sourceDomain: 'agentiam.local',
        targetDomain: 'partner.example.com',
        requestedScopes: ['data:read'],
        audience: 'https://api.partner.example.com',
        correlationId,
      });

      // All audit events should share the same correlationId
      const auditCalls = mockAuditService.emit.mock.calls;
      auditCalls.forEach((call: any[]) => {
        expect(call[0].correlationId).toBe(correlationId);
      });
    });
  });

  // ─── Foreign Authorization Server Management ──────────────────────────────

  describe('foreign server management', () => {
    it('should list default foreign servers', () => {
      const servers = service.listForeignServers();

      expect(servers.length).toBeGreaterThanOrEqual(2);
      expect(servers.find((s) => s.domain === 'partner.example.com')).toBeDefined();
      expect(servers.find((s) => s.domain === 'cloud.example.com')).toBeDefined();
    });

    it('should register a custom foreign server', () => {
      service.registerForeignServer({
        id: 'custom-test',
        domain: 'custom.test.com',
        name: 'Custom Test AS',
        tokenEndpoint: 'https://auth.custom.test.com/token',
        jwksEndpoint: 'https://auth.custom.test.com/.well-known/jwks.json',
        issuer: 'https://auth.custom.test.com',
        trustedForIdentityAssertion: false,
        clientId: 'test-client',
        supportedGrantTypes: [],
        active: true,
      });

      const server = service.getForeignServer('custom.test.com');
      expect(server).toBeDefined();
      expect(server!.name).toBe('Custom Test AS');
    });

    it('should remove a foreign server', () => {
      service.registerForeignServer({
        id: 'temp-server',
        domain: 'temp.example.com',
        name: 'Temporary',
        tokenEndpoint: 'https://temp.example.com/token',
        jwksEndpoint: 'https://temp.example.com/jwks',
        issuer: 'https://temp.example.com',
        trustedForIdentityAssertion: false,
        clientId: 'temp-client',
        supportedGrantTypes: [],
        active: true,
      });

      const removed = service.removeForeignServer('temp.example.com');
      expect(removed).toBe(true);
      expect(service.getForeignServer('temp.example.com')).toBeUndefined();
    });
  });
});
