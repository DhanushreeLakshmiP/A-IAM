import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { OAuthClientCredentialsService } from './oauth-client-credentials.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * OAuth Client Credentials Service Tests — Sprint 6 Task 6.6
 *
 * Validates:
 * - SVID-backed JWT assertion authentication (no static secrets)
 * - JWT structure validation
 * - Agent lookup and status verification
 * - Synthetic token generation in dev mode
 * - Audit event emission for credential issuance
 */
describe('OAuthClientCredentialsService', () => {
  let service: OAuthClientCredentialsService;
  let prisma: any;
  let auditService: any;

  // Valid JWT-SVID test fixture
  const validJwtHeader = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const validJwtPayload = Buffer.from(JSON.stringify({
    sub: 'spiffe://agentiam.local/eng/platform/autonomous/abc123',
    aud: 'https://api.example.com',
    exp: Math.floor(Date.now() / 1000) + 3600,
    iat: Math.floor(Date.now() / 1000),
  })).toString('base64url');
  const validJwtSvid = `${validJwtHeader}.${validJwtPayload}.test-signature`;

  const mockAgent = {
    id: 'agent-uuid-123',
    spiffeId: 'spiffe://agentiam.local/eng/platform/autonomous/abc123',
    name: 'test-agent',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@example.com' },
    capabilityManifest: { riskTier: 'MEDIUM' },
  };

  beforeEach(async () => {
    prisma = {
      agent: {
        findUnique: jest.fn().mockResolvedValue(mockAgent),
      },
      agentCredential: {
        create: jest.fn().mockResolvedValue({ id: 'cred-1' }),
      },
    };

    auditService = { emit: jest.fn().mockResolvedValue({}) };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        OAuthClientCredentialsService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn().mockImplementation((key: string, defaultVal: string) => defaultVal),
          },
        },
        { provide: PrismaService, useValue: prisma },
        { provide: AuditService, useValue: auditService },
      ],
    }).compile();

    service = module.get<OAuthClientCredentialsService>(OAuthClientCredentialsService);
  });

  describe('authenticateWithSvidAssertion', () => {
    it('should reject invalid JWT format', async () => {
      await expect(
        service.authenticateWithSvidAssertion('not-a-jwt', ['read']),
      ).rejects.toThrow('Invalid JWT assertion format');
    });

    it('should reject JWT missing sub claim', async () => {
      const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
      const payloadB64 = Buffer.from(JSON.stringify({ exp: 9999999999 })).toString('base64url');
      const jwt = `${headerB64}.${payloadB64}.sig`;

      await expect(
        service.authenticateWithSvidAssertion(jwt, ['read']),
      ).rejects.toThrow('missing required "sub" claim');
    });

    it('should reject expired JWT assertion', async () => {
      const headerB64 = Buffer.from(JSON.stringify({ alg: 'RS256' })).toString('base64url');
      const payloadB64 = Buffer.from(JSON.stringify({
        sub: 'spiffe://agentiam.local/eng/platform/autonomous/abc123',
        exp: Math.floor(Date.now() / 1000) - 60, // expired
      })).toString('base64url');
      const jwt = `${headerB64}.${payloadB64}.sig`;

      await expect(
        service.authenticateWithSvidAssertion(jwt, ['read']),
      ).rejects.toThrow('expired');
    });

    it('should reject unregistered agents', async () => {
      prisma.agent.findUnique.mockResolvedValue(null);

      await expect(
        service.authenticateWithSvidAssertion(validJwtSvid, ['read']),
      ).rejects.toThrow('Agent not registered');
    });

    it('should reject inactive agents', async () => {
      prisma.agent.findUnique.mockResolvedValue({ ...mockAgent, status: 'SUSPENDED' });

      await expect(
        service.authenticateWithSvidAssertion(validJwtSvid, ['read']),
      ).rejects.toThrow('Agent is not active');
    });

    it('should issue synthetic token in dev mode for valid agent', async () => {
      // In dev mode with no Keycloak, synthetic token is issued
      const result = await service.authenticateWithSvidAssertion(validJwtSvid, ['read', 'write']);

      expect(result.accessToken).toBeTruthy();
      expect(result.tokenType).toBe('Bearer');
      expect(result.expiresIn).toBe(900);
      expect(result.agentId).toBe('agent-uuid-123');
      expect(result.spiffeId).toBe('spiffe://agentiam.local/eng/platform/autonomous/abc123');
    });

    it('should record credential issuance', async () => {
      await service.authenticateWithSvidAssertion(validJwtSvid, ['read']);

      expect(prisma.agentCredential.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          agentId: 'agent-uuid-123',
          credentialType: 'OAUTH_CLIENT_CREDENTIAL',
          status: 'ACTIVE',
        }),
      });
    });

    it('should emit audit event', async () => {
      await service.authenticateWithSvidAssertion(validJwtSvid, ['read']);

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId: 'agent-uuid-123',
          action: 'AUTHORIZATION_GRANTED',
          authorizationDecision: 'ALLOW',
        }),
      );
    });
  });
});
