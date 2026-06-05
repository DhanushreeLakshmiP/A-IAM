/**
 * TransactionTokenService Unit Tests — Sprint 8
 *
 * Tests covering:
 * - Task 8.1: Transaction Token issuance with all required fields
 * - Task 8.2: Transaction Token validation (signature, expiry, audience, replay)
 * - Task 8.4: Anti-pattern detection (access token forwarding)
 *
 * Acceptance criteria:
 * - Transaction Token issued with all required fields; downscoped; non-reusable
 * - Valid txn tokens accepted; replayed/modified/expired tokens rejected
 * - Access tokens in inter-service calls trigger policy violation
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UnauthorizedException, BadRequestException } from '@nestjs/common';
import { TransactionTokenService } from './transaction-token.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { TRANSACTION_TOKEN_TYPE } from '@agentiam/shared';
import * as crypto from 'crypto';

describe('TransactionTokenService', () => {
  let service: TransactionTokenService;

  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/txn-test-1';
  const agentId = 'agent-uuid-txn-test';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'txn-test-agent',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@acme.com' },
  };

  const mockPrisma: any = {
    agent: {
      findFirst: jest.fn(),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.trustDomain') return 'agentiam.local';
      return defaultValue;
    }),
  };

  // Helper: build a valid access token (JWT)
  function buildAccessToken(claims: Record<string, unknown> = {}): string {
    const header = { alg: 'none', typ: 'JWT' };
    const payload = {
      sub: spiffeId,
      scope: 'tool:read tool:execute data:read',
      exp: Math.floor(Date.now() / 1000) + 3600,
      iss: 'https://keycloak.agentiam.local/realms/agentiam',
      ...claims,
    };
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${headerB64}.${payloadB64}.fake-signature`;
  }

  const validRequest = {
    accessToken: '',
    audience: 'https://mcp-tool.example.com',
    requestedScopes: ['tool:read', 'tool:execute'],
    callerContext: {
      ipAddress: '10.0.0.1',
      agentSpiffeId: spiffeId,
      agentId,
      humanSponsor: 'sponsor@acme.com',
      attestationLevel: 'STANDARD',
      authMethod: 'WPT',
    },
    transactionContext: {
      operationType: 'tool_invocation',
      resourcePath: '/api/tools/execute',
      httpMethod: 'POST',
      parameters: { toolName: 'search', query: 'test' },
    },
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        TransactionTokenService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<TransactionTokenService>(TransactionTokenService);
    validRequest.accessToken = buildAccessToken();

    jest.clearAllMocks();
    mockPrisma.agent.findFirst.mockResolvedValue(mockAgent);
  });

  // ─── Task 8.1: Transaction Token Issuance ──────────────────────────────

  describe('issueTransactionToken (Task 8.1)', () => {
    it('should issue a Transaction Token with all required fields', async () => {
      const result = await service.issueTransactionToken(validRequest);

      expect(result.transactionToken).toBeDefined();
      expect(result.tokenType).toBe('txn-token');
      expect(result.expiresIn).toBe(30);
      expect(result.transactionId).toBeDefined();
      expect(result.scope).toBe('tool:read tool:execute');
      expect(result.issuedAt).toBeInstanceOf(Date);
      expect(result.expiresAt).toBeInstanceOf(Date);
    });

    it('should produce a valid JWT with correct claims structure', async () => {
      const result = await service.issueTransactionToken(validRequest);

      // Decode the token to verify claims
      const parts = result.transactionToken.split('.');
      expect(parts.length).toBe(3);

      const header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf-8'));
      expect(header.typ).toBe('txn-token+jwt');
      expect(header.alg).toBe('HS256');

      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));
      expect(payload.iss).toContain('agentiam.local');
      expect(payload.sub).toBe(spiffeId);
      expect(payload.aud).toBe('https://mcp-tool.example.com');
      expect(payload.exp).toBeDefined();
      expect(payload.iat).toBeDefined();
      expect(payload.jti).toBeDefined();
      expect(payload.txn_id).toBe(result.transactionId);
      expect(payload.token_type).toBe(TRANSACTION_TOKEN_TYPE);
      expect(payload.scope).toBe('tool:read tool:execute');
    });

    it('should include caller context in token claims', async () => {
      const result = await service.issueTransactionToken(validRequest);
      const parts = result.transactionToken.split('.');
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));

      expect(payload.caller_context).toBeDefined();
      expect(payload.caller_context.ip_address).toBe('10.0.0.1');
      expect(payload.caller_context.agent_spiffe_id).toBe(spiffeId);
      expect(payload.caller_context.agent_id).toBe(agentId);
      expect(payload.caller_context.human_sponsor).toBe('sponsor@acme.com');
      expect(payload.caller_context.attestation_level).toBe('STANDARD');
    });

    it('should include transaction context in token claims', async () => {
      const result = await service.issueTransactionToken(validRequest);
      const parts = result.transactionToken.split('.');
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));

      expect(payload.txn_context).toBeDefined();
      expect(payload.txn_context.operation_type).toBe('tool_invocation');
      expect(payload.txn_context.resource_path).toBe('/api/tools/execute');
      expect(payload.txn_context.http_method).toBe('POST');
      expect(payload.txn_context.parameters).toEqual({ toolName: 'search', query: 'test' });
    });

    it('should downscope — requested scopes must be subset of access token scopes', async () => {
      const request = {
        ...validRequest,
        requestedScopes: ['tool:read', 'tool:execute', 'admin:full'],
      };

      await expect(service.issueTransactionToken(request)).rejects.toThrow(
        BadRequestException,
      );
    });

    it('should reject expired access token', async () => {
      const expiredToken = buildAccessToken({ exp: Math.floor(Date.now() / 1000) - 100 });
      const request = { ...validRequest, accessToken: expiredToken };

      await expect(service.issueTransactionToken(request)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should reject request for inactive agent', async () => {
      mockPrisma.agent.findFirst.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(service.issueTransactionToken(validRequest)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should reject request for unregistered agent', async () => {
      mockPrisma.agent.findFirst.mockResolvedValue(null);

      await expect(service.issueTransactionToken(validRequest)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should emit TRANSACTION_TOKEN_ISSUED audit event', async () => {
      await service.issueTransactionToken(validRequest);

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId,
          action: 'TRANSACTION_TOKEN_ISSUED',
          authorizationDecision: 'ALLOW',
        }),
      );
    });

    it('should generate unique transaction IDs for each issuance', async () => {
      const result1 = await service.issueTransactionToken(validRequest);
      const result2 = await service.issueTransactionToken(validRequest);

      expect(result1.transactionId).not.toBe(result2.transactionId);
    });
  });

  // ─── Task 8.2: Transaction Token Validation ────────────────────────────

  describe('validateTransactionToken (Task 8.2)', () => {
    it('should accept a valid transaction token', async () => {
      const issued = await service.issueTransactionToken(validRequest);
      const result = await service.validateTransactionToken(
        issued.transactionToken,
        'https://mcp-tool.example.com',
      );

      expect(result.valid).toBe(true);
      expect(result.claims).toBeDefined();
      expect(result.agentSpiffeId).toBe(spiffeId);
      expect(result.transactionId).toBe(issued.transactionId);
    });

    it('should reject a modified (tampered) token', async () => {
      const issued = await service.issueTransactionToken(validRequest);
      const tamperedToken = issued.transactionToken.slice(0, -5) + 'XXXXX';

      const result = await service.validateTransactionToken(
        tamperedToken,
        'https://mcp-tool.example.com',
      );

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('INVALID_SIGNATURE');
    });

    it('should reject a replayed token (same jti used twice)', async () => {
      const issued = await service.issueTransactionToken(validRequest);

      // First validation should succeed
      const result1 = await service.validateTransactionToken(
        issued.transactionToken,
        'https://mcp-tool.example.com',
      );
      expect(result1.valid).toBe(true);

      // Second validation should detect replay
      const result2 = await service.validateTransactionToken(
        issued.transactionToken,
        'https://mcp-tool.example.com',
      );
      expect(result2.valid).toBe(false);
      expect(result2.failureReason).toBe('REPLAY_DETECTED');
    });

    it('should reject token with wrong audience', async () => {
      const issued = await service.issueTransactionToken(validRequest);

      const result = await service.validateTransactionToken(
        issued.transactionToken,
        'https://wrong-audience.example.com',
      );

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('AUDIENCE_MISMATCH');
    });

    it('should reject malformed token', async () => {
      const result = await service.validateTransactionToken(
        'not-a-valid-token',
        'https://mcp-tool.example.com',
      );

      expect(result.valid).toBe(false);
    });

    it('should emit audit event for rejected tokens', async () => {
      const issued = await service.issueTransactionToken(validRequest);
      jest.clearAllMocks();

      // Use the token once
      await service.validateTransactionToken(
        issued.transactionToken,
        'https://mcp-tool.example.com',
      );

      // Replay it
      await service.validateTransactionToken(
        issued.transactionToken,
        'https://mcp-tool.example.com',
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'TRANSACTION_TOKEN_REJECTED',
          authorizationDecision: 'DENY',
        }),
      );
    });
  });

  // ─── Task 8.4: Anti-Pattern Detection ──────────────────────────────────

  describe('detectAccessTokenForwarding (Task 8.4)', () => {
    it('should detect access token forwarding without Transaction Token', () => {
      const headers = {
        authorization: 'Bearer some-access-token',
      } as Record<string, string | undefined>;

      const violation = service.detectAccessTokenForwarding(
        headers,
        '/internal/service-a/api/data',
        'corr-123',
      );

      expect(violation).not.toBeNull();
      expect(violation!.type).toBe('ACCESS_TOKEN_FORWARDING');
      expect(violation!.action).toBe('BLOCK');
    });

    it('should not flag request with Transaction Token present', () => {
      const headers = {
        authorization: 'Bearer some-access-token',
        'x-transaction-token': 'valid-txn-token',
      } as Record<string, string | undefined>;

      const violation = service.detectAccessTokenForwarding(
        headers,
        '/internal/service-a/api/data',
        'corr-123',
      );

      expect(violation).toBeNull();
    });

    it('should not flag request without any Bearer token', () => {
      const headers = {} as Record<string, string | undefined>;

      const violation = service.detectAccessTokenForwarding(
        headers,
        '/internal/service-a/api/data',
        'corr-123',
      );

      expect(violation).toBeNull();
    });

    it('should use WARN mode when configured', () => {
      service.setEnforcementMode('WARN' as any);

      const headers = {
        authorization: 'Bearer some-access-token',
      } as Record<string, string | undefined>;

      const violation = service.detectAccessTokenForwarding(
        headers,
        '/internal/service-a/api/data',
        'corr-123',
      );

      expect(violation).not.toBeNull();
      expect(violation!.action).toBe('WARN');

      // Reset to BLOCK for other tests
      service.setEnforcementMode('BLOCK' as any);
    });
  });

  // ─── Enforcement Mode ──────────────────────────────────────────────────

  describe('enforcement mode', () => {
    it('should default to BLOCK mode', () => {
      expect(service.getEnforcementMode()).toBe('BLOCK');
    });

    it('should allow changing enforcement mode', () => {
      service.setEnforcementMode('WARN' as any);
      expect(service.getEnforcementMode()).toBe('WARN');

      service.setEnforcementMode('DISABLED' as any);
      expect(service.getEnforcementMode()).toBe('DISABLED');

      service.setEnforcementMode('BLOCK' as any);
      expect(service.getEnforcementMode()).toBe('BLOCK');
    });
  });
});
