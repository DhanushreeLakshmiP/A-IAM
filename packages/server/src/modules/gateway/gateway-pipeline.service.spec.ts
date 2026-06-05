/**
 * Gateway Pipeline Service Tests — Sprint 11, Task 11.1
 *
 * Tests covering:
 * - End-to-end pipeline: authenticate → policy → token exchange → audit
 * - Transaction Token issuance in pipeline
 * - CIBA escalation triggering
 * - Rate limit enforcement
 * - Policy evaluation integration
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { ForbiddenException, UnauthorizedException } from '@nestjs/common';
import { GatewayPipelineService } from './gateway-pipeline.service';
import { GatewayService, GatewayRequest } from './gateway.service';
import { TransactionTokenService } from '../transaction-token/transaction-token.service';
import { CibaService } from '../ciba/ciba.service';
import { DelegationManagerService } from '../delegation-manager/delegation-manager.service';
import { CrossDomainChainingService } from '../cross-domain-chaining/cross-domain-chaining.service';
import { PolicyEngineService } from '../policy-engine/policy-engine.service';
import { GatewayRateLimitService } from './gateway-rate-limit.service';
import { GatewayMetricsService } from './gateway-metrics.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

describe('GatewayPipelineService', () => {
  let service: GatewayPipelineService;

  const spiffeId = 'spiffe://agentiam.local/acme/eng/autonomous/pipeline-test-1';
  const agentId = 'agent-uuid-pipeline';

  const mockGatewayService = {
    processRequest: jest.fn(),
  };

  const mockTransactionTokenService = {
    issueTransactionToken: jest.fn(),
    detectAccessTokenForwarding: jest.fn().mockReturnValue(null),
  };

  const mockCibaService = {
    evaluateEscalation: jest.fn(),
    initiateCibaRequest: jest.fn(),
  };

  const mockDelegationManagerService = {
    exchangeOboToken: jest.fn(),
  };

  const mockCrossDomainChainingService = {
    exchangeTokenCrossDomain: jest.fn(),
  };

  const mockPolicyEngineService = {
    evaluate: jest.fn(),
    enrichInput: jest.fn(),
  };

  const mockRateLimitService = {
    checkRateLimit: jest.fn(),
  };

  const mockMetricsService = {
    recordRequest: jest.fn(),
    recordAuthFailure: jest.fn(),
    recordAuthzFailure: jest.fn(),
    recordRateLimitRejection: jest.fn(),
    recordCibaEscalation: jest.fn(),
    recordTransactionTokenIssued: jest.fn(),
  };

  const mockPrisma: any = {};
  const mockAuditService = { emit: jest.fn().mockResolvedValue({}) };
  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => defaultValue),
  };

  const authSuccessResult = {
    authenticated: true,
    agentContext: {
      spiffeId,
      authMethod: 'WPT',
      attestationLevel: 'STANDARD',
      humanSponsor: 'sponsor@acme.com',
      authenticatedAt: new Date(),
      correlationId: 'test-correlation',
    },
    enrichedHeaders: {
      'X-Agent-Identity': spiffeId,
      'X-Attestation-Level': 'STANDARD',
      'X-Human-Sponsor': 'sponsor@acme.com',
      'X-Auth-Method': 'WPT',
      'X-Correlation-Id': 'test-correlation',
      'X-Agent-Id': agentId,
    },
    route: { id: 'test-route' },
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        GatewayPipelineService,
        { provide: ConfigService, useValue: mockConfigService },
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: GatewayService, useValue: mockGatewayService },
        { provide: TransactionTokenService, useValue: mockTransactionTokenService },
        { provide: CibaService, useValue: mockCibaService },
        { provide: DelegationManagerService, useValue: mockDelegationManagerService },
        { provide: CrossDomainChainingService, useValue: mockCrossDomainChainingService },
        { provide: PolicyEngineService, useValue: mockPolicyEngineService },
        { provide: GatewayRateLimitService, useValue: mockRateLimitService },
        { provide: GatewayMetricsService, useValue: mockMetricsService },
      ],
    }).compile();

    service = module.get(GatewayPipelineService);
    jest.clearAllMocks();
  });

  const makeRequest = (): GatewayRequest => ({
    path: '/api/v1/tools/code-review',
    method: 'POST',
    headers: { 'workload-proof-token': 'valid-token' },
    host: 'localhost',
  });

  describe('processFullPipeline (Task 11.1)', () => {
    beforeEach(() => {
      mockGatewayService.processRequest.mockResolvedValue(authSuccessResult);
      mockRateLimitService.checkRateLimit.mockResolvedValue({
        allowed: true, currentCount: 1, limit: 60, remaining: 59, resetAt: 0, throttled: false,
      });
      mockPolicyEngineService.enrichInput.mockResolvedValue({
        agentId: spiffeId, resource: '/api/v1/tools/code-review', action: 'post',
      });
      mockPolicyEngineService.evaluate.mockResolvedValue({
        allowed: true, reason: 'Default allow', policyId: 'default-allow',
      });
      mockCibaService.evaluateEscalation.mockResolvedValue({
        escalationRequired: false, reason: 'No escalation needed',
      });
    });

    it('should process full pipeline: authenticate → policy → authorize', async () => {
      const result = await service.processFullPipeline(makeRequest());

      expect(result.authenticated).toBe(true);
      expect(result.authorized).toBe(true);
      expect(result.agentSpiffeId).toBe(spiffeId);
      expect(result.agentId).toBe(agentId);
      expect(result.correlationId).toBeDefined();
      expect(result.policyDecision).toBe('ALLOW');
      expect(result.cibaEscalated).toBe(false);
      expect(result.latencyMs).toBeGreaterThanOrEqual(0);
    });

    it('should emit audit event for complete pipeline', async () => {
      await service.processFullPipeline(makeRequest());

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'GATEWAY_PIPELINE_COMPLETE',
          authorizationDecision: 'ALLOW',
        }),
      );
    });

    it('should record metrics for the request', async () => {
      await service.processFullPipeline(makeRequest());

      expect(mockMetricsService.recordRequest).toHaveBeenCalledWith(
        spiffeId,
        '/api/v1/tools/code-review',
        200,
        expect.any(Number),
      );
    });

    it('should issue Transaction Token when requested', async () => {
      mockTransactionTokenService.issueTransactionToken.mockResolvedValue({
        transactionToken: 'txn-token-123',
        transactionId: 'txn-id-123',
        tokenType: 'txn-token',
        expiresIn: 30,
      });

      const result = await service.processFullPipeline(makeRequest(), {
        issueTransactionToken: true,
        transactionTokenAudience: 'https://tools.example.com',
      });

      expect(result.transactionToken).toBe('txn-token-123');
      expect(result.transactionId).toBe('txn-id-123');
      expect(result.enrichedHeaders['X-Transaction-Token']).toBe('txn-token-123');
      expect(mockMetricsService.recordTransactionTokenIssued).toHaveBeenCalledWith(spiffeId);
    });

    it('should trigger CIBA escalation when policy requires it', async () => {
      mockCibaService.evaluateEscalation.mockResolvedValue({
        escalationRequired: true,
        triggeredPolicy: { id: 'high-risk', name: 'High Risk' },
        reason: 'CIBA required',
      });
      mockCibaService.initiateCibaRequest.mockResolvedValue({
        authReqId: 'ciba-req-123',
        interval: 5,
        expiresIn: 120,
      });

      const result = await service.processFullPipeline(makeRequest());

      expect(result.authenticated).toBe(true);
      expect(result.authorized).toBe(false);
      expect(result.cibaEscalated).toBe(true);
      expect(result.cibaAuthReqId).toBe('ciba-req-123');
      expect(result.policyDecision).toBe('ESCALATE');
      expect(mockMetricsService.recordCibaEscalation).toHaveBeenCalledWith(spiffeId);
    });

    it('should reject when rate limit exceeded', async () => {
      mockRateLimitService.checkRateLimit.mockResolvedValue({
        allowed: false, currentCount: 61, limit: 60, remaining: 0, resetAt: 0, throttled: true,
      });

      await expect(service.processFullPipeline(makeRequest()))
        .rejects.toThrow(ForbiddenException);

      expect(mockMetricsService.recordRateLimitRejection).toHaveBeenCalledWith(spiffeId);
    });

    it('should reject when policy denies', async () => {
      mockPolicyEngineService.evaluate.mockResolvedValue({
        allowed: false, reason: 'Insufficient attestation', policyId: 'attestation-check',
      });

      await expect(service.processFullPipeline(makeRequest()))
        .rejects.toThrow(ForbiddenException);

      expect(mockMetricsService.recordAuthzFailure).toHaveBeenCalledWith(spiffeId);
    });

    it('should skip rate limiting when option set', async () => {
      const result = await service.processFullPipeline(makeRequest(), { skipRateLimit: true });

      expect(result.authorized).toBe(true);
      expect(mockRateLimitService.checkRateLimit).not.toHaveBeenCalled();
    });

    it('should propagate authentication errors', async () => {
      mockGatewayService.processRequest.mockRejectedValue(
        new UnauthorizedException('No valid credentials'),
      );

      await expect(service.processFullPipeline(makeRequest()))
        .rejects.toThrow(UnauthorizedException);
    });
  });

  describe('processWithDelegation', () => {
    beforeEach(() => {
      mockGatewayService.processRequest.mockResolvedValue(authSuccessResult);
      mockRateLimitService.checkRateLimit.mockResolvedValue({ allowed: true, currentCount: 1, limit: 60, remaining: 59, resetAt: 0, throttled: false });
      mockPolicyEngineService.enrichInput.mockResolvedValue({ agentId: spiffeId, resource: '/test', action: 'post' });
      mockPolicyEngineService.evaluate.mockResolvedValue({ allowed: true, reason: 'OK', policyId: 'ok' });
      mockCibaService.evaluateEscalation.mockResolvedValue({ escalationRequired: false });
    });

    it('should exchange OBO token after pipeline passes', async () => {
      mockDelegationManagerService.exchangeOboToken.mockResolvedValue({
        accessToken: 'obo-token-123',
        delegationChain: { chain_id: 'chain-1', hops: [] },
      });

      const result = await service.processWithDelegation(
        makeRequest(),
        { subjectToken: 'user-access-token', requestedScopes: ['read'] },
      );

      expect(result.oboToken).toBe('obo-token-123');
      expect(result.enrichedHeaders['X-OBO-Token']).toBe('obo-token-123');
      expect(result.enrichedHeaders['X-Delegation-Chain-Id']).toBe('chain-1');
    });
  });

  describe('processWithCrossDomainChaining', () => {
    beforeEach(() => {
      mockGatewayService.processRequest.mockResolvedValue(authSuccessResult);
      mockRateLimitService.checkRateLimit.mockResolvedValue({ allowed: true, currentCount: 1, limit: 60, remaining: 59, resetAt: 0, throttled: false });
      mockPolicyEngineService.enrichInput.mockResolvedValue({ agentId: spiffeId, resource: '/test', action: 'post' });
      mockPolicyEngineService.evaluate.mockResolvedValue({ allowed: true, reason: 'OK', policyId: 'ok' });
      mockCibaService.evaluateEscalation.mockResolvedValue({ escalationRequired: false });
    });

    it('should exchange cross-domain token after pipeline passes', async () => {
      mockCrossDomainChainingService.exchangeTokenCrossDomain.mockResolvedValue({
        accessToken: 'cd-token-123',
        sourceDomain: 'local.example.com',
        targetDomain: 'partner.example.com',
        correlationId: 'cd-correlation',
      });

      const result = await service.processWithCrossDomainChaining(
        makeRequest(),
        {
          sourceAccessToken: 'source-token',
          sourceDomain: 'local.example.com',
          targetDomain: 'partner.example.com',
          requestedScopes: ['read'],
          audience: 'https://partner.example.com',
        },
      );

      expect(result.crossDomainToken).toBe('cd-token-123');
      expect(result.enrichedHeaders['X-Cross-Domain-Token']).toBe('cd-token-123');
      expect(result.enrichedHeaders['X-Source-Domain']).toBe('local.example.com');
      expect(result.enrichedHeaders['X-Target-Domain']).toBe('partner.example.com');
    });
  });
});
