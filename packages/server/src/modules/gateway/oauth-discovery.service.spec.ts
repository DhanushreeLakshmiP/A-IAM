/**
 * OAuth Discovery Service Tests — Sprint 11, Task 11.3
 *
 * Tests covering:
 * - Authorization Server Metadata (RFC 8414)
 * - Protected Resource Metadata (RFC 9728)
 * - Client ID Metadata Documents for agent capability advertisement
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { NotFoundException } from '@nestjs/common';
import { OAuthDiscoveryService } from './oauth-discovery.service';
import { PrismaService } from '../../prisma/prisma.service';

describe('OAuthDiscoveryService', () => {
  let service: OAuthDiscoveryService;

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
    },
  };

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
        OAuthDiscoveryService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get(OAuthDiscoveryService);
    jest.clearAllMocks();
  });

  describe('Authorization Server Metadata (RFC 8414)', () => {
    it('should return well-formed metadata document', () => {
      const metadata = service.getAuthorizationServerMetadata();

      expect(metadata.issuer).toBe('https://agentiam.local');
      expect(metadata.authorization_endpoint).toContain('/oauth/authorize');
      expect(metadata.token_endpoint).toContain('/oauth/token');
      expect(metadata.jwks_uri).toContain('/.well-known/jwks.json');
      expect(metadata.registration_endpoint).toContain('/oauth/register');
    });

    it('should list supported grant types including agent-specific ones', () => {
      const metadata = service.getAuthorizationServerMetadata();

      expect(metadata.grant_types_supported).toContain('client_credentials');
      expect(metadata.grant_types_supported).toContain('authorization_code');
      expect(metadata.grant_types_supported).toContain('urn:ietf:params:oauth:grant-type:jwt-bearer');
      expect(metadata.grant_types_supported).toContain('urn:ietf:params:oauth:grant-type:token-exchange');
      expect(metadata.grant_types_supported).toContain('urn:openid:params:grant-type:ciba');
    });

    it('should not include static client secret auth methods', () => {
      const metadata = service.getAuthorizationServerMetadata();

      expect(metadata.token_endpoint_auth_methods_supported).not.toContain('client_secret_basic');
      expect(metadata.token_endpoint_auth_methods_supported).not.toContain('client_secret_post');
      expect(metadata.token_endpoint_auth_methods_supported).toContain('private_key_jwt');
      expect(metadata.token_endpoint_auth_methods_supported).toContain('tls_client_auth');
    });

    it('should include CIBA endpoint', () => {
      const metadata = service.getAuthorizationServerMetadata();
      expect(metadata.backchannel_authentication_endpoint).toContain('/oauth/ciba');
    });

    it('should support PKCE', () => {
      const metadata = service.getAuthorizationServerMetadata();
      expect(metadata.code_challenge_methods_supported).toContain('S256');
    });
  });

  describe('Protected Resource Metadata (RFC 9728)', () => {
    it('should register and retrieve resource metadata', () => {
      service.registerProtectedResource({
        resource: 'https://tools.example.com/mcp',
        authorization_servers: ['https://agentiam.local'],
        scopes_supported: ['tools:read', 'tools:execute'],
      });

      const metadata = service.getProtectedResourceMetadata('https://tools.example.com/mcp');
      expect(metadata.resource).toBe('https://tools.example.com/mcp');
      expect(metadata.scopes_supported).toContain('tools:read');
    });

    it('should list all protected resources', () => {
      service.registerProtectedResource({
        resource: 'https://api.example.com',
        authorization_servers: ['https://agentiam.local'],
      });

      const resources = service.listProtectedResources();
      expect(resources.length).toBeGreaterThanOrEqual(1);
    });

    it('should throw for non-existent resource', () => {
      expect(() => service.getProtectedResourceMetadata('nonexistent')).toThrow(NotFoundException);
    });
  });

  describe('Client ID Metadata Documents', () => {
    const mockAgent = {
      id: 'agent-uuid-1',
      spiffeId: 'spiffe://agentiam.local/acme/eng/autonomous/agent-1',
      name: 'Test Agent',
      agentType: 'AUTONOMOUS',
      autonomyLevel: 'SEMI_AUTONOMOUS',
      attestationLevel: 'STANDARD',
      humanSponsor: { email: 'sponsor@acme.com' },
      capabilityManifest: {
        capabilities: ['code-review', 'data-query'],
        allowedResources: ['agent:read', 'tools:execute'],
        riskTier: 'MEDIUM',
      },
    };

    it('should return agent metadata for registered agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const metadata = await service.getClientIdMetadata(mockAgent.spiffeId);

      expect(metadata.client_id).toBe(mockAgent.spiffeId);
      expect(metadata.client_name).toBe('Test Agent');
      expect(metadata.client_type).toBe('AUTONOMOUS');
      expect(metadata.token_endpoint_auth_method).toBe('private_key_jwt');
      expect(metadata.grant_types).toContain('client_credentials');
      expect(metadata.agent_capabilities).toContain('code-review');
      expect(metadata.agent_risk_tier).toBe('MEDIUM');
      expect(metadata.agent_human_sponsor).toBe('sponsor@acme.com');
    });

    it('should resolve grant types based on agent type', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        agentType: 'DELEGATED',
      });

      const metadata = await service.getClientIdMetadata(mockAgent.spiffeId);

      expect(metadata.grant_types).toContain('authorization_code');
      expect(metadata.grant_types).toContain('urn:ietf:params:oauth:grant-type:token-exchange');
      expect(metadata.grant_types).toContain('urn:openid:params:grant-type:ciba');
    });

    it('should throw for non-existent agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(
        service.getClientIdMetadata('spiffe://agentiam.local/nonexistent'),
      ).rejects.toThrow(NotFoundException);
    });
  });
});
