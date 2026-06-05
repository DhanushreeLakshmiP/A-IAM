import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UnauthorizedException, ForbiddenException, BadRequestException } from '@nestjs/common';
import { OAuthAuthorizationService } from './oauth-authorization.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * OAuth Three-Scenario Authorization Service Tests — Sprint 7 Task 7.7
 *
 * Validates all three IETF-mandated authorization scenarios:
 * 1. User-Delegated Authorization (Authorization Code Grant)
 * 2. Agent-Autonomous Authorization (JWT Bearer Grant)
 * 3. Agent-as-Protected-Resource (OAuth resource server)
 *
 * Plus:
 * - Access token claims enrichment (Task 7.5)
 * - Token introspection (Task 7.6)
 * - Audit trail verification
 */
describe('OAuthAuthorizationService', () => {
  let service: OAuthAuthorizationService;
  let prisma: any;
  let auditService: any;

  // ─── Test fixtures ───────────────────────────────────────────────────────

  const mockAgent = {
    id: 'agent-uuid-001',
    spiffeId: 'spiffe://agentiam.local/eng/platform/autonomous/agent001',
    name: 'test-agent-001',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    agentType: 'AUTONOMOUS',
    autonomyLevel: 'SEMI_AUTONOMOUS',
    deploymentEnvironment: 'DEVELOPMENT',
    humanSponsor: {
      id: 'sponsor-uuid-001',
      email: 'sponsor@example.com',
      displayName: 'Test Sponsor',
    },
    capabilityManifest: {
      riskTier: 'MEDIUM',
      allowedTools: ['tool:search', 'tool:write'],
      allowedResources: ['resource:docs'],
    },
  };

  const mockResourceAgent = {
    ...mockAgent,
    id: 'agent-uuid-002',
    spiffeId: 'spiffe://agentiam.local/eng/platform/autonomous/resource-agent',
    name: 'resource-agent',
  };

  // Build valid JWT-SVID for agent-autonomous tests
  const buildJwtSvid = (overrides: Record<string, any> = {}) => {
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        sub: mockAgent.spiffeId,
        aud: 'https://api.example.com',
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
        ...overrides,
      }),
    ).toString('base64url');
    return `${header}.${payload}.test-signature`;
  };

  // ─── Setup ──────────────────────────────────────────────────────────────

  beforeEach(async () => {
    prisma = {
      agent: {
        findUnique: jest.fn().mockImplementation(({ where }: any) => {
          if (where.spiffeId === mockAgent.spiffeId) return Promise.resolve(mockAgent);
          if (where.spiffeId === mockResourceAgent.spiffeId) return Promise.resolve(mockResourceAgent);
          return Promise.resolve(null);
        }),
      },
      agentCredential: {
        create: jest.fn().mockResolvedValue({ id: 'cred-uuid-001' }),
      },
    };

    auditService = {
      emit: jest.fn().mockResolvedValue({ id: 'audit-uuid-001' }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        OAuthAuthorizationService,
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

    service = module.get<OAuthAuthorizationService>(OAuthAuthorizationService);
  });

  // ─── Task 7.1: User-Delegated Authorization Tests ──────────────────────

  describe('User-Delegated Authorization (Task 7.1)', () => {
    describe('initiateUserDelegatedAuth', () => {
      it('should generate a valid Keycloak authorization URL', async () => {
        const result = await service.initiateUserDelegatedAuth({
          agentSpiffeId: mockAgent.spiffeId,
          scopes: ['openid', 'profile', 'read'],
          redirectUri: 'https://app.example.com/callback',
        });

        expect(result.authorizationUrl).toContain('/realms/agentiam/protocol/openid-connect/auth');
        expect(result.authorizationUrl).toContain('response_type=code');
        expect(result.authorizationUrl).toContain('scope=openid+profile+read');
        expect(result.authorizationUrl).toContain(encodeURIComponent('https://app.example.com/callback'));
        expect(result.state).toBeTruthy();
      });

      it('should include PKCE code challenge when provided', async () => {
        const result = await service.initiateUserDelegatedAuth({
          agentSpiffeId: mockAgent.spiffeId,
          scopes: ['openid'],
          redirectUri: 'https://app.example.com/callback',
          codeChallenge: 'test-challenge-abc123',
          codeChallengeMethod: 'S256',
        });

        expect(result.authorizationUrl).toContain('code_challenge=test-challenge-abc123');
        expect(result.authorizationUrl).toContain('code_challenge_method=S256');
      });

      it('should use provided state parameter', async () => {
        const result = await service.initiateUserDelegatedAuth({
          agentSpiffeId: mockAgent.spiffeId,
          scopes: ['read'],
          redirectUri: 'https://app.example.com/callback',
          state: 'custom-state-123',
        });

        expect(result.state).toBe('custom-state-123');
        expect(result.authorizationUrl).toContain('state=custom-state-123');
      });

      it('should reject unregistered agent', async () => {
        await expect(
          service.initiateUserDelegatedAuth({
            agentSpiffeId: 'spiffe://agentiam.local/unknown/agent',
            scopes: ['read'],
            redirectUri: 'https://app.example.com/callback',
          }),
        ).rejects.toThrow(UnauthorizedException);
      });

      it('should reject inactive agent', async () => {
        prisma.agent.findUnique.mockResolvedValueOnce({
          ...mockAgent,
          status: 'SUSPENDED',
        });

        await expect(
          service.initiateUserDelegatedAuth({
            agentSpiffeId: mockAgent.spiffeId,
            scopes: ['read'],
            redirectUri: 'https://app.example.com/callback',
          }),
        ).rejects.toThrow(ForbiddenException);
      });

      it('should emit USER_DELEGATED_AUTH_INITIATED audit event', async () => {
        await service.initiateUserDelegatedAuth({
          agentSpiffeId: mockAgent.spiffeId,
          scopes: ['openid', 'read'],
          redirectUri: 'https://app.example.com/callback',
        });

        expect(auditService.emit).toHaveBeenCalledWith(
          expect.objectContaining({
            agentId: mockAgent.id,
            action: 'USER_DELEGATED_AUTH_INITIATED',
            resource: 'oauth-authorization:user-delegated',
            metadata: expect.objectContaining({
              scenario: 'USER_DELEGATED',
              scopes: ['openid', 'read'],
            }),
          }),
        );
      });
    });

    describe('exchangeAuthorizationCode', () => {
      it('should exchange code and return enriched token (dev mode)', async () => {
        const result = await service.exchangeAuthorizationCode({
          code: 'test-auth-code-123',
          redirectUri: 'https://app.example.com/callback',
          agentSpiffeId: mockAgent.spiffeId,
        });

        // Verify enriched token structure (Task 7.5)
        expect(result.accessToken).toBeTruthy();
        expect(result.tokenType).toBe('Bearer');
        expect(result.expiresIn).toBeGreaterThan(0);
        expect(result.scenario).toBe('USER_DELEGATED');
        expect(result.agentSpiffeId).toBe(mockAgent.spiffeId);
        expect(result.agentId).toBe(mockAgent.id);
        expect(result.humanSponsor).toBe('sponsor@example.com');
        expect(result.attestationLevel).toBe('STANDARD');
      });

      it('should include refresh_token for user-delegated flow', async () => {
        const result = await service.exchangeAuthorizationCode({
          code: 'test-auth-code-123',
          redirectUri: 'https://app.example.com/callback',
          agentSpiffeId: mockAgent.spiffeId,
        });

        expect(result.refreshToken).toBeTruthy();
      });

      it('should record credential issuance', async () => {
        await service.exchangeAuthorizationCode({
          code: 'test-auth-code-123',
          redirectUri: 'https://app.example.com/callback',
          agentSpiffeId: mockAgent.spiffeId,
        });

        expect(prisma.agentCredential.create).toHaveBeenCalledWith({
          data: expect.objectContaining({
            agentId: mockAgent.id,
            credentialType: 'OAUTH_CLIENT_CREDENTIAL',
            status: 'ACTIVE',
            metadata: expect.objectContaining({
              scenario: 'USER_DELEGATED',
            }),
          }),
        });
      });

      it('should emit USER_DELEGATED_AUTH_COMPLETED audit event', async () => {
        await service.exchangeAuthorizationCode({
          code: 'test-auth-code-123',
          redirectUri: 'https://app.example.com/callback',
          agentSpiffeId: mockAgent.spiffeId,
        });

        expect(auditService.emit).toHaveBeenCalledWith(
          expect.objectContaining({
            agentId: mockAgent.id,
            action: 'USER_DELEGATED_AUTH_COMPLETED',
            authorizationDecision: 'ALLOW',
            metadata: expect.objectContaining({
              scenario: 'USER_DELEGATED',
            }),
          }),
        );
      });
    });
  });

  // ─── Task 7.2: Agent-Autonomous Authorization Tests ───────────────────

  describe('Agent-Autonomous Authorization (Task 7.2)', () => {
    it('should authenticate agent with valid JWT-SVID assertion', async () => {
      const jwtSvid = buildJwtSvid();

      const result = await service.authenticateAgentAutonomous({
        jwtAssertion: jwtSvid,
        scopes: ['read', 'write'],
      });

      expect(result.accessToken).toBeTruthy();
      expect(result.tokenType).toBe('Bearer');
      expect(result.scenario).toBe('AGENT_AUTONOMOUS');
      expect(result.agentSpiffeId).toBe(mockAgent.spiffeId);
      expect(result.agentId).toBe(mockAgent.id);
      expect(result.humanSponsor).toBe('sponsor@example.com');
      expect(result.attestationLevel).toBe('STANDARD');
      // Agent-autonomous should NOT have a delegated subject
      expect(result.delegatedSubject).toBeUndefined();
    });

    it('should reject invalid JWT format', async () => {
      await expect(
        service.authenticateAgentAutonomous({
          jwtAssertion: 'not-a-valid-jwt',
          scopes: ['read'],
        }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject JWT missing sub claim', async () => {
      const jwt = buildJwtSvid({ sub: undefined });
      // Remove sub from the payload
      const parts = jwt.split('.');
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString());
      delete payload.sub;
      const fixedJwt = `${parts[0]}.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.${parts[2]}`;

      await expect(
        service.authenticateAgentAutonomous({
          jwtAssertion: fixedJwt,
          scopes: ['read'],
        }),
      ).rejects.toThrow('missing required "sub" claim');
    });

    it('should reject expired JWT assertion', async () => {
      const jwt = buildJwtSvid({ exp: Math.floor(Date.now() / 1000) - 60 });

      await expect(
        service.authenticateAgentAutonomous({
          jwtAssertion: jwt,
          scopes: ['read'],
        }),
      ).rejects.toThrow('expired');
    });

    it('should reject unregistered agent', async () => {
      const jwt = buildJwtSvid({ sub: 'spiffe://agentiam.local/unknown/agent' });

      await expect(
        service.authenticateAgentAutonomous({
          jwtAssertion: jwt,
          scopes: ['read'],
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject inactive agent', async () => {
      prisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
      });

      const jwt = buildJwtSvid();

      await expect(
        service.authenticateAgentAutonomous({
          jwtAssertion: jwt,
          scopes: ['read'],
        }),
      ).rejects.toThrow(ForbiddenException);
    });

    it('should record credential issuance for agent-autonomous flow', async () => {
      await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read'],
      });

      expect(prisma.agentCredential.create).toHaveBeenCalledWith({
        data: expect.objectContaining({
          agentId: mockAgent.id,
          credentialType: 'OAUTH_CLIENT_CREDENTIAL',
          metadata: expect.objectContaining({
            scenario: 'AGENT_AUTONOMOUS',
          }),
        }),
      });
    });

    it('should emit AGENT_AUTONOMOUS_AUTH_COMPLETED audit event', async () => {
      await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read', 'execute'],
        audience: 'https://api.example.com',
      });

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId: mockAgent.id,
          action: 'AGENT_AUTONOMOUS_AUTH_COMPLETED',
          authorizationDecision: 'ALLOW',
          metadata: expect.objectContaining({
            scenario: 'AGENT_AUTONOMOUS',
            grantType: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
            audience: 'https://api.example.com',
          }),
        }),
      );
    });
  });

  // ─── Task 7.3: Agent-as-Protected-Resource Tests ──────────────────────

  describe('Agent-as-Protected-Resource (Task 7.3)', () => {
    let validAccessToken: string;

    beforeEach(async () => {
      // Issue a token first so we have a valid one to validate
      const result = await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read', 'write'],
      });
      validAccessToken = result.accessToken;
    });

    it('should authorize valid token with matching scopes', async () => {
      const result = await service.validateAgentResourceAccess({
        accessToken: validAccessToken,
        requiredScopes: ['read'],
        resourceAgentSpiffeId: mockResourceAgent.spiffeId,
      });

      expect(result.authorized).toBe(true);
      expect(result.callerIdentity).toBeDefined();
      expect(result.callerIdentity!.spiffeId).toBe(mockAgent.spiffeId);
      expect(result.callerIdentity!.scopes).toContain('read');
    });

    it('should deny token missing required scopes', async () => {
      const result = await service.validateAgentResourceAccess({
        accessToken: validAccessToken,
        requiredScopes: ['admin', 'delete'],
        resourceAgentSpiffeId: mockResourceAgent.spiffeId,
      });

      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('Missing required scopes');
    });

    it('should deny invalid/unknown token', async () => {
      const result = await service.validateAgentResourceAccess({
        accessToken: 'invalid-token-abc123',
        requiredScopes: ['read'],
        resourceAgentSpiffeId: mockResourceAgent.spiffeId,
      });

      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('not active');
    });

    it('should reject unregistered resource agent', async () => {
      await expect(
        service.validateAgentResourceAccess({
          accessToken: validAccessToken,
          resourceAgentSpiffeId: 'spiffe://agentiam.local/unknown/resource',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should emit AGENT_RESOURCE_VALIDATION audit event for allowed', async () => {
      await service.validateAgentResourceAccess({
        accessToken: validAccessToken,
        resourceAgentSpiffeId: mockResourceAgent.spiffeId,
      });

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId: mockResourceAgent.id,
          action: 'AGENT_RESOURCE_VALIDATION',
          authorizationDecision: 'ALLOW',
          metadata: expect.objectContaining({
            scenario: 'AGENT_AS_RESOURCE',
          }),
        }),
      );
    });

    it('should emit AGENT_RESOURCE_VALIDATION audit event for denied', async () => {
      await service.validateAgentResourceAccess({
        accessToken: 'invalid-token',
        resourceAgentSpiffeId: mockResourceAgent.spiffeId,
      });

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId: mockResourceAgent.id,
          action: 'AGENT_RESOURCE_VALIDATION',
          authorizationDecision: 'DENY',
        }),
      );
    });
  });

  // ─── Task 7.5: Access Token Claims Enrichment Tests ───────────────────

  describe('Access Token Claims Enrichment (Task 7.5)', () => {
    it('should enrich user-delegated tokens with agent identity', async () => {
      const result = await service.exchangeAuthorizationCode({
        code: 'test-code',
        redirectUri: 'https://app.example.com/callback',
        agentSpiffeId: mockAgent.spiffeId,
      });

      // IETF-mandated identity claims
      expect(result.agentSpiffeId).toBe(mockAgent.spiffeId);
      expect(result.agentId).toBe(mockAgent.id);
      expect(result.humanSponsor).toBe('sponsor@example.com');
      expect(result.attestationLevel).toBe('STANDARD');
      expect(result.scenario).toBe('USER_DELEGATED');
    });

    it('should enrich agent-autonomous tokens with agent identity', async () => {
      const result = await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read'],
      });

      expect(result.agentSpiffeId).toBe(mockAgent.spiffeId);
      expect(result.agentId).toBe(mockAgent.id);
      expect(result.humanSponsor).toBe('sponsor@example.com');
      expect(result.attestationLevel).toBe('STANDARD');
      expect(result.scenario).toBe('AGENT_AUTONOMOUS');
    });

    it('should emit TOKEN_CLAIMS_ENRICHED audit event', async () => {
      await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read'],
      });

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'TOKEN_CLAIMS_ENRICHED',
          metadata: expect.objectContaining({
            agentSpiffeId: mockAgent.spiffeId,
            attestationLevel: 'STANDARD',
            humanSponsor: 'sponsor@example.com',
          }),
        }),
      );
    });
  });

  // ─── Task 7.6: Token Introspection Tests ──────────────────────────────

  describe('Token Introspection (Task 7.6)', () => {
    let issuedToken: string;

    beforeEach(async () => {
      const result = await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read', 'write'],
      });
      issuedToken = result.accessToken;
    });

    it('should return active=true for valid token from local store', async () => {
      const introspection = await service.introspectToken({ token: issuedToken });

      expect(introspection.active).toBe(true);
      expect(introspection.client_id).toBe(mockAgent.spiffeId);
      expect(introspection.agent_id).toBe(mockAgent.id);
      expect(introspection.agent_spiffe_id).toBe(mockAgent.spiffeId);
      expect(introspection.attestation_level).toBe('STANDARD');
      expect(introspection.human_sponsor).toBe('sponsor@example.com');
      expect(introspection.authorization_scenario).toBe('AGENT_AUTONOMOUS');
      expect(introspection.scope).toContain('read');
      expect(introspection.scope).toContain('write');
    });

    it('should return active=false for unknown token', async () => {
      const introspection = await service.introspectToken({
        token: 'unknown-token-123',
      });

      expect(introspection.active).toBe(false);
    });

    it('should include delegation subject for user-delegated tokens', async () => {
      const delegatedResult = await service.exchangeAuthorizationCode({
        code: 'test-code',
        redirectUri: 'https://app.example.com/callback',
        agentSpiffeId: mockAgent.spiffeId,
      });

      const introspection = await service.introspectToken({
        token: delegatedResult.accessToken,
      });

      expect(introspection.active).toBe(true);
      expect(introspection.authorization_scenario).toBe('USER_DELEGATED');
      expect(introspection.delegated_subject).toBeDefined();
    });

    it('should emit TOKEN_INTROSPECTED audit event', async () => {
      await service.introspectToken({ token: issuedToken });

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'TOKEN_INTROSPECTED',
          metadata: expect.objectContaining({
            active: true,
            source: 'local_store',
          }),
        }),
      );
    });

    it('should return introspection result with correct expiration', async () => {
      const introspection = await service.introspectToken({ token: issuedToken });

      expect(introspection.exp).toBeDefined();
      expect(introspection.iat).toBeDefined();
      expect(introspection.exp!).toBeGreaterThan(introspection.iat!);
    });
  });

  // ─── Task 7.4: Keycloak Configuration Tests ──────────────────────────

  describe('Keycloak Agent Client Configuration (Task 7.4)', () => {
    it('should configure agent client (dev mode)', async () => {
      const result = await service.configureKeycloakAgentClient({
        agentSpiffeId: mockAgent.spiffeId,
        scopes: ['read', 'write', 'execute'],
      });

      expect(result.configured).toBe(true);
      expect(result.clientId).toBe(mockAgent.spiffeId);
      expect(result.scopes).toEqual(['read', 'write', 'execute']);
    });

    it('should reject unregistered agent for client configuration', async () => {
      await expect(
        service.configureKeycloakAgentClient({
          agentSpiffeId: 'spiffe://agentiam.local/unknown/agent',
          scopes: ['read'],
        }),
      ).rejects.toThrow(UnauthorizedException);
    });
  });

  // ─── Cross-scenario audit trail verification ──────────────────────────

  describe('Audit Trail Verification (Task 7.7)', () => {
    it('should produce audit events for user-delegated flow', async () => {
      await service.initiateUserDelegatedAuth({
        agentSpiffeId: mockAgent.spiffeId,
        scopes: ['openid'],
        redirectUri: 'https://app.example.com/callback',
      });

      await service.exchangeAuthorizationCode({
        code: 'test-code',
        redirectUri: 'https://app.example.com/callback',
        agentSpiffeId: mockAgent.spiffeId,
      });

      // Should have: INITIATED, TOKEN_CLAIMS_ENRICHED, COMPLETED (+ credential events)
      const auditCalls = auditService.emit.mock.calls.map((c: any) => c[0].action);
      expect(auditCalls).toContain('USER_DELEGATED_AUTH_INITIATED');
      expect(auditCalls).toContain('USER_DELEGATED_AUTH_COMPLETED');
      expect(auditCalls).toContain('TOKEN_CLAIMS_ENRICHED');
    });

    it('should produce audit events for agent-autonomous flow', async () => {
      await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read'],
      });

      const auditCalls = auditService.emit.mock.calls.map((c: any) => c[0].action);
      expect(auditCalls).toContain('AGENT_AUTONOMOUS_AUTH_COMPLETED');
      expect(auditCalls).toContain('TOKEN_CLAIMS_ENRICHED');
    });

    it('should produce audit events for agent-as-resource flow', async () => {
      const tokenResult = await service.authenticateAgentAutonomous({
        jwtAssertion: buildJwtSvid(),
        scopes: ['read'],
      });

      auditService.emit.mockClear();

      await service.validateAgentResourceAccess({
        accessToken: tokenResult.accessToken,
        resourceAgentSpiffeId: mockResourceAgent.spiffeId,
      });

      const auditCalls = auditService.emit.mock.calls.map((c: any) => c[0].action);
      expect(auditCalls).toContain('TOKEN_INTROSPECTED');
      expect(auditCalls).toContain('AGENT_RESOURCE_VALIDATION');
    });
  });
});
