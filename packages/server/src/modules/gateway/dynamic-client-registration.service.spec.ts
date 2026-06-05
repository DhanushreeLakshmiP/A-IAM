/**
 * Dynamic Client Registration Service Tests — Sprint 11, Task 11.4
 *
 * Tests covering:
 * - RFC 7591 client registration with SPIFFE SVID
 * - Trust domain validation
 * - Anti-pattern enforcement (no static client secrets)
 * - Agent registry verification
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { BadRequestException, ConflictException, UnauthorizedException } from '@nestjs/common';
import { DynamicClientRegistrationService } from './dynamic-client-registration.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

describe('DynamicClientRegistrationService', () => {
  let service: DynamicClientRegistrationService;

  const spiffeId = 'spiffe://agentiam.local/acme/eng/autonomous/dcr-test';

  const mockAgent = {
    id: 'agent-uuid-dcr',
    spiffeId,
    name: 'DCR Test Agent',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@acme.com' },
    capabilityManifest: {
      capabilities: ['code-review'],
      allowedResources: ['agent:read'],
      riskTier: 'MEDIUM',
    },
  };

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
    },
  };

  const mockAuditService = { emit: jest.fn().mockResolvedValue({}) };
  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.spire.trustDomain') return 'agentiam.local';
      if (key === 'app.baseUrl') return 'https://agentiam.local';
      return defaultValue;
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        DynamicClientRegistrationService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get(DynamicClientRegistrationService);
    jest.clearAllMocks();
  });

  describe('registerClient (RFC 7591)', () => {
    it('should register a client with valid SPIFFE ID', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const result = await service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'Test Client',
        grantTypes: ['client_credentials'],
      });

      expect(result.clientId).toBe(spiffeId);
      expect(result.clientName).toBe('Test Client');
      expect(result.grantTypes).toContain('client_credentials');
      expect(result.tokenEndpointAuthMethod).toBe('private_key_jwt');
      expect(result.registrationAccessToken).toBeDefined();
      expect(result.registrationClientUri).toContain('/oauth/register/');
      expect(result.clientIdIssuedAt).toBeGreaterThan(0);
    });

    it('should accept JWT-SVID format', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      const payload = { sub: spiffeId, aud: 'agentiam', exp: Math.floor(Date.now() / 1000) + 3600 };
      const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
      const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
      const jwtSvid = `${headerB64}.${payloadB64}.fake-signature`;

      const result = await service.registerClient({
        spiffeSvid: jwtSvid,
        clientName: 'JWT Client',
        grantTypes: ['client_credentials'],
      });

      expect(result.clientId).toBe(spiffeId);
    });

    it('should reject invalid SVID', async () => {
      await expect(service.registerClient({
        spiffeSvid: 'not-a-valid-svid',
        clientName: 'Bad Client',
        grantTypes: ['client_credentials'],
      })).rejects.toThrow(UnauthorizedException);
    });

    it('should reject SPIFFE ID from wrong trust domain', async () => {
      await expect(service.registerClient({
        spiffeSvid: 'spiffe://foreign.domain/agent/1',
        clientName: 'Foreign Client',
        grantTypes: ['client_credentials'],
      })).rejects.toThrow(BadRequestException);
    });

    it('should reject duplicate registration', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      await service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'First Registration',
        grantTypes: ['client_credentials'],
      });

      await expect(service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'Duplicate',
        grantTypes: ['client_credentials'],
      })).rejects.toThrow(ConflictException);
    });

    it('should reject unregistered agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'No Agent',
        grantTypes: ['client_credentials'],
      })).rejects.toThrow(UnauthorizedException);
    });

    it('should reject inactive agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'Suspended',
        grantTypes: ['client_credentials'],
      })).rejects.toThrow(UnauthorizedException);
    });

    it('should reject static client secret auth methods (IETF anti-pattern)', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      await expect(service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'Secret Client',
        grantTypes: ['client_credentials'],
        tokenEndpointAuthMethod: 'client_secret_basic',
      })).rejects.toThrow('anti-pattern');
    });

    it('should emit audit event on successful registration', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      await service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'Audited Client',
        grantTypes: ['client_credentials'],
      });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'OAUTH_CLIENT_REGISTERED',
          authorizationDecision: 'ALLOW',
        }),
      );
    });
  });

  describe('client management', () => {
    it('should list registered clients', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      await service.registerClient({
        spiffeSvid: spiffeId,
        clientName: 'Listed Client',
        grantTypes: ['client_credentials'],
      });

      const clients = service.listClients();
      expect(clients.length).toBeGreaterThanOrEqual(1);
      expect(clients.find((c) => c.clientId === spiffeId)).toBeDefined();
    });
  });
});
