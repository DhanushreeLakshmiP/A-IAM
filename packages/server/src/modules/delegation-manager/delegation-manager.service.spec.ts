import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { DelegationManagerService } from './delegation-manager.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Unit tests for Delegation Manager Service — Sprint 9
 *
 * Tests:
 * - Task 9.1: OBO token exchange (RFC 8693)
 * - Task 9.2: Delegation depth limits and scope attenuation
 * - Task 9.3: Delegation chain serialization
 * - Task 9.4: Delegation tree visualization
 */
describe('DelegationManagerService', () => {
  let service: DelegationManagerService;
  let prisma: jest.Mocked<PrismaService>;
  let auditService: jest.Mocked<AuditService>;

  const mockAgent = {
    id: 'agent-uuid-1',
    spiffeId: 'spiffe://agentiam.local/org/team/autonomous/agent-1',
    name: 'Test Agent',
    status: 'ACTIVE',
    agentType: 'AUTONOMOUS',
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@example.com' },
    capabilityManifest: {
      maxDelegationDepth: 3,
      allowedTools: ['tool-1', 'tool-2'],
      allowedResources: ['resource-1'],
      riskTier: 'MEDIUM',
    },
  };

  /**
   * Generate a valid test JWT token.
   */
  function generateTestToken(claims: Record<string, any> = {}): string {
    const defaultClaims = {
      sub: 'user:alice@example.com',
      scope: 'read write admin',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iat: Math.floor(Date.now() / 1000),
      iss: 'https://auth.example.com',
    };
    const merged = { ...defaultClaims, ...claims };
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify(merged)).toString('base64url');
    return `${header}.${payload}.test-signature`;
  }

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        DelegationManagerService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string, defaultVal: any) => defaultVal),
          },
        },
        {
          provide: PrismaService,
          useValue: {
            agent: {
              findUnique: jest.fn(),
              findMany: jest.fn(),
            },
            delegationChain: {
              create: jest.fn(),
              findMany: jest.fn(),
              findFirst: jest.fn(),
              updateMany: jest.fn(),
              count: jest.fn(),
            },
          },
        },
        {
          provide: AuditService,
          useValue: {
            emit: jest.fn(),
          },
        },
      ],
    }).compile();

    service = module.get<DelegationManagerService>(DelegationManagerService);
    prisma = module.get(PrismaService) as jest.Mocked<PrismaService>;
    auditService = module.get(AuditService) as jest.Mocked<AuditService>;
  });

  describe('exchangeOboToken (Task 9.1)', () => {
    it('should issue an OBO token with act claim chain and preserve original user in sub', async () => {
      const subjectToken = generateTestToken({ sub: 'user:alice@example.com', scope: 'read write' });
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(mockAgent);
      (prisma.delegationChain.create as jest.Mock).mockResolvedValue({ id: 'chain-1' });

      const result = await service.exchangeOboToken({
        subjectToken,
        subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
        agentSpiffeId: mockAgent.spiffeId,
        requestedScopes: ['read'],
        audience: 'https://tool.example.com',
      });

      // OBO token should preserve original user in delegatedSubject
      expect(result.delegatedSubject).toBe('user:alice@example.com');
      expect(result.agentSpiffeId).toBe(mockAgent.spiffeId);
      expect(result.scope).toBe('read');
      expect(result.delegationChain).toBeDefined();
      expect(result.delegationChain.hops).toHaveLength(1);
      expect(result.delegationChain.hops[0].actor).toBe(mockAgent.spiffeId);
      expect(result.delegationChain.root_delegator).toBe('user:alice@example.com');
      expect(result.delegationChain.leaf_delegatee).toBe(mockAgent.spiffeId);

      // Verify delegation chain was recorded
      expect(prisma.delegationChain.create).toHaveBeenCalled();
      // Verify audit events were emitted
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'OBO_TOKEN_ISSUED' }),
      );
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'DELEGATION_CHAIN_CREATED' }),
      );
    });

    it('should reject exchange when agent is not registered', async () => {
      const subjectToken = generateTestToken();
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(null);

      await expect(
        service.exchangeOboToken({
          subjectToken,
          subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
          agentSpiffeId: 'spiffe://unknown/agent',
          requestedScopes: ['read'],
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject exchange when agent is not active', async () => {
      const subjectToken = generateTestToken();
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(
        service.exchangeOboToken({
          subjectToken,
          subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
          agentSpiffeId: mockAgent.spiffeId,
          requestedScopes: ['read'],
        }),
      ).rejects.toThrow(ForbiddenException);
    });
  });

  describe('validateDelegation (Task 9.2)', () => {
    it('should reject delegation when depth exceeds max', () => {
      const result = service.validateDelegation({
        currentDepth: 3,
        maxDepth: 3,
        requestedScopes: ['read'],
        parentScopes: ['read', 'write'],
        agentSpiffeId: mockAgent.spiffeId,
      });

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('DEPTH_EXCEEDED');
    });

    it('should reject scope widening (scopes can only narrow)', () => {
      const result = service.validateDelegation({
        currentDepth: 0,
        maxDepth: 3,
        requestedScopes: ['read', 'admin'],
        parentScopes: ['read', 'write'],
        agentSpiffeId: mockAgent.spiffeId,
      });

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('SCOPE_WIDENING');
    });

    it('should allow valid scope attenuation (narrowing)', () => {
      const result = service.validateDelegation({
        currentDepth: 1,
        maxDepth: 3,
        requestedScopes: ['read'],
        parentScopes: ['read', 'write', 'admin'],
        agentSpiffeId: mockAgent.spiffeId,
      });

      expect(result.valid).toBe(true);
      expect(result.effectiveScopes).toEqual(['read']);
    });

    it('should allow delegation at depth 0 (first hop)', () => {
      const result = service.validateDelegation({
        currentDepth: 0,
        maxDepth: 3,
        requestedScopes: ['read', 'write'],
        parentScopes: ['read', 'write', 'admin'],
        agentSpiffeId: mockAgent.spiffeId,
      });

      expect(result.valid).toBe(true);
      expect(result.effectiveScopes).toEqual(['read', 'write']);
    });

    it('should allow all parent scopes when no specific scopes requested', () => {
      const result = service.validateDelegation({
        currentDepth: 0,
        maxDepth: 5,
        requestedScopes: ['read', 'write'],
        parentScopes: ['read', 'write'],
        agentSpiffeId: mockAgent.spiffeId,
      });

      expect(result.valid).toBe(true);
      expect(result.effectiveScopes).toEqual(['read', 'write']);
    });
  });

  describe('introspectDelegationChain (Task 9.3)', () => {
    it('should return null for a token without delegation chain', () => {
      const token = generateTestToken({ sub: 'user:alice' });
      const result = service.introspectDelegationChain(token);
      expect(result).toBeNull();
    });

    it('should extract delegation chain from token with delegation_chain claim', () => {
      const chain = {
        chain_id: 'chain-1',
        hops: [
          {
            actor: 'spiffe://local/agent-1',
            delegator: 'user:alice',
            scope: ['read'],
            timestamp: new Date().toISOString(),
            depth: 0,
          },
        ],
        max_depth: 3,
        current_depth: 1,
        root_delegator: 'user:alice',
        leaf_delegatee: 'spiffe://local/agent-1',
      };

      const token = generateTestToken({ delegation_chain: chain });
      const result = service.introspectDelegationChain(token);

      expect(result).toBeDefined();
      expect(result!.chain_id).toBe('chain-1');
      expect(result!.hops).toHaveLength(1);
      expect(result!.root_delegator).toBe('user:alice');
    });

    it('should extract delegation chain from act claim', () => {
      const token = generateTestToken({
        sub: 'user:alice',
        act: { sub: 'spiffe://local/agent-1', scope: 'read' },
      });
      const result = service.introspectDelegationChain(token);

      expect(result).toBeDefined();
      expect(result!.hops).toHaveLength(1);
      expect(result!.root_delegator).toBe('user:alice');
    });
  });

  describe('getDelegationTree (Task 9.4)', () => {
    it('should return delegation tree for a chain', async () => {
      const chainRecords = [
        {
          chainId: 'chain-1',
          depth: 0,
          delegatorId: 'user:alice',
          delegateeId: mockAgent.spiffeId,
          scopes: ['read', 'write'],
          isActive: true,
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 3600000),
        },
      ];

      (prisma.delegationChain.findMany as jest.Mock).mockResolvedValue(chainRecords);
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([
        { spiffeId: mockAgent.spiffeId, name: 'Test Agent', agentType: 'AUTONOMOUS' },
      ]);

      const trees = await service.getDelegationTree({ chainId: 'chain-1' });

      expect(trees).toHaveLength(1);
      expect(trees[0].agentSpiffeId).toBe('user:alice');
      expect(trees[0].children).toHaveLength(1);
      expect(trees[0].children[0].agentSpiffeId).toBe(mockAgent.spiffeId);
    });
  });

  describe('revokeDelegationChain', () => {
    it('should revoke all hops in a delegation chain', async () => {
      const chains = [
        { chainId: 'chain-1', depth: 0, delegateeId: 'agent-1', delegatorId: 'user:alice', correlationId: 'corr-1' },
        { chainId: 'chain-1', depth: 1, delegateeId: 'agent-2', delegatorId: 'agent-1', correlationId: 'corr-1' },
      ];

      (prisma.delegationChain.findMany as jest.Mock).mockResolvedValue(chains);
      (prisma.delegationChain.updateMany as jest.Mock).mockResolvedValue({ count: 2 });

      await service.revokeDelegationChain('chain-1', 'Security incident');

      expect(prisma.delegationChain.updateMany).toHaveBeenCalledWith({
        where: { chainId: 'chain-1' },
        data: { isActive: false },
      });

      // Should emit audit events for each hop
      expect(auditService.emit).toHaveBeenCalledTimes(2);
    });
  });
});
