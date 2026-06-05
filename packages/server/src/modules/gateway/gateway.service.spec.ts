/**
 * GatewayService Unit Tests — Sprint 5, Tasks 5.5 & 5.6
 *
 * Tests covering:
 * - Task 5.5: Gateway routes requests; auth plugins loaded; health check
 * - Task 5.6: Downstream services receive enriched headers
 *   (X-Agent-Identity, X-Attestation-Level, X-Human-Sponsor)
 *
 * Sprint 5 acceptance criteria:
 * - Gateway routes requests and loads mTLS/WPT auth plugins
 * - Health check endpoint responsive
 * - Downstream services receive enriched identity context headers
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UnauthorizedException } from '@nestjs/common';
import { GatewayService, GatewayRequest } from './gateway.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { MtlsAuthService } from '../mtls-auth/mtls-auth.service';
import { WptService } from '../wpt/wpt.service';
import { AGENT_IDENTITY_HEADER, ATTESTATION_LEVEL_HEADER, HUMAN_SPONSOR_HEADER } from '@agentiam/shared';

describe('GatewayService', () => {
  let service: GatewayService;

  const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/gw-test-1';
  const agentId = 'agent-uuid-gateway';

  const mockAgent = {
    id: agentId,
    spiffeId,
    name: 'gateway-test-agent',
    status: 'ACTIVE',
    deletedAt: null,
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@acme.com' },
  };

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockMtlsAuthService = {
    authenticateClient: jest.fn(),
  };

  const mockWptService = {
    validate: jest.fn(),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.spire.trustDomain') return 'agentiam.local';
      return defaultValue;
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        GatewayService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: MtlsAuthService, useValue: mockMtlsAuthService },
        { provide: WptService, useValue: mockWptService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<GatewayService>(GatewayService);

    jest.clearAllMocks();
  });

  describe('processRequest (Task 5.5)', () => {
    it('should authenticate via WPT and return enriched headers', async () => {
      mockWptService.validate.mockResolvedValue({
        valid: true,
        spiffeId,
        claims: { iss: spiffeId, jti: 'test-jti', aud: 'https://localhost' },
      });
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const request: GatewayRequest = {
        path: '/api/v1/agents/test',
        method: 'GET',
        headers: { 'workload-proof-token': 'valid-wpt-token' },
        host: 'localhost',
      };

      const result = await service.processRequest(request);

      expect(result.authenticated).toBe(true);
      expect(result.agentContext.spiffeId).toBe(spiffeId);
      expect(result.enrichedHeaders[AGENT_IDENTITY_HEADER]).toBe(spiffeId);
      expect(result.enrichedHeaders[ATTESTATION_LEVEL_HEADER]).toBe('STANDARD');
      expect(result.enrichedHeaders[HUMAN_SPONSOR_HEADER]).toBe('sponsor@acme.com');
      expect(result.enrichedHeaders['X-Auth-Method']).toBe('WPT');
      expect(result.enrichedHeaders['X-Correlation-Id']).toBeDefined();
    });

    it('should reject request with no authentication credentials', async () => {
      const request: GatewayRequest = {
        path: '/api/v1/data',
        method: 'GET',
        headers: {},
        host: 'localhost',
      };

      mockWptService.validate.mockResolvedValue({ valid: false });

      await expect(service.processRequest(request)).rejects.toThrow(
        UnauthorizedException,
      );
    });

    it('should reject request for non-active agent', async () => {
      mockWptService.validate.mockResolvedValue({
        valid: true,
        spiffeId,
        claims: { iss: spiffeId },
      });
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      const request: GatewayRequest = {
        path: '/api/v1/data',
        method: 'GET',
        headers: { 'workload-proof-token': 'valid-token' },
        host: 'localhost',
      };

      await expect(service.processRequest(request)).rejects.toThrow(
        'not active',
      );
    });

    it('should reject unregistered agent', async () => {
      mockWptService.validate.mockResolvedValue({
        valid: true,
        spiffeId: 'spiffe://agentiam.local/unknown',
        claims: { iss: 'spiffe://agentiam.local/unknown' },
      });
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      const request: GatewayRequest = {
        path: '/api/v1/data',
        method: 'GET',
        headers: { 'workload-proof-token': 'valid-token' },
        host: 'localhost',
      };

      await expect(service.processRequest(request)).rejects.toThrow(
        'not registered',
      );
    });

    it('should emit audit event on successful authentication', async () => {
      mockWptService.validate.mockResolvedValue({
        valid: true,
        spiffeId,
        claims: { iss: spiffeId, jti: 'test-jti', aud: 'https://localhost' },
      });
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const request: GatewayRequest = {
        path: '/api/v1/data',
        method: 'POST',
        headers: { 'workload-proof-token': 'valid-token' },
        host: 'localhost',
      };

      await service.processRequest(request);

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId,
          action: 'AUTH_SUCCESS',
          authorizationDecision: 'ALLOW',
        }),
      );
    });
  });

  describe('route management (Task 5.5)', () => {
    it('should register and list routes', () => {
      service.registerRoute({
        id: 'test-route',
        pathPattern: '/test/*',
        upstream: 'http://test:8080',
        requiredAuth: ['WPT' as any],
        enrichHeaders: true,
      });

      const routes = service.listRoutes();
      const testRoute = routes.find((r) => r.id === 'test-route');
      expect(testRoute).toBeDefined();
      expect(testRoute!.pathPattern).toBe('/test/*');
      expect(testRoute!.upstream).toBe('http://test:8080');
    });

    it('should remove routes', () => {
      service.registerRoute({
        id: 'temp-route',
        pathPattern: '/temp/*',
        upstream: 'http://temp:8080',
        requiredAuth: [],
        enrichHeaders: false,
      });

      const removed = service.removeRoute('temp-route');
      expect(removed).toBe(true);

      const routes = service.listRoutes();
      expect(routes.find((r) => r.id === 'temp-route')).toBeUndefined();
    });

    it('should return false when removing non-existent route', () => {
      const removed = service.removeRoute('nonexistent');
      expect(removed).toBe(false);
    });

    it('should initialize with default routes', () => {
      const routes = service.listRoutes();
      expect(routes.length).toBeGreaterThanOrEqual(3); // api-agents, api-auth, health
    });
  });

  describe('health (Task 5.5)', () => {
    it('should return health status', () => {
      const health = service.getHealth();

      expect(health.status).toBe('healthy');
      expect(health.routeCount).toBeGreaterThan(0);
      expect(health.trustDomain).toBe('agentiam.local');
      expect(health.supportedAuth).toContain('MTLS');
      expect(health.supportedAuth).toContain('WPT');
      expect(health.supportedAuth).toContain('MTLS_AND_WPT');
    });
  });

  describe('enriched headers (Task 5.6)', () => {
    it('should include all required enrichment headers', async () => {
      mockWptService.validate.mockResolvedValue({
        valid: true,
        spiffeId,
        claims: { iss: spiffeId, jti: 'test-jti', aud: 'https://localhost' },
      });
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const request: GatewayRequest = {
        path: '/api/v1/data',
        method: 'GET',
        headers: { 'workload-proof-token': 'valid-token' },
        host: 'localhost',
      };

      const result = await service.processRequest(request);

      // Task 5.6 required headers
      expect(result.enrichedHeaders).toHaveProperty(AGENT_IDENTITY_HEADER);
      expect(result.enrichedHeaders).toHaveProperty(ATTESTATION_LEVEL_HEADER);
      expect(result.enrichedHeaders).toHaveProperty(HUMAN_SPONSOR_HEADER);
      expect(result.enrichedHeaders).toHaveProperty('X-Auth-Method');
      expect(result.enrichedHeaders).toHaveProperty('X-Correlation-Id');
      expect(result.enrichedHeaders).toHaveProperty('X-Agent-Id');
    });

    it('should verify minimum attestation level when route requires it', async () => {
      // Register a route requiring HIGH attestation
      service.registerRoute({
        id: 'high-sec-route',
        pathPattern: '/api/v1/sensitive',
        upstream: 'http://sensitive:8080',
        requiredAuth: ['WPT' as any],
        enrichHeaders: true,
        minAttestationLevel: 'HIGH',
      });

      mockWptService.validate.mockResolvedValue({
        valid: true,
        spiffeId,
        claims: { iss: spiffeId, jti: 'test-jti', aud: 'https://localhost' },
      });
      // Agent has STANDARD level, route requires HIGH
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        attestationLevel: 'STANDARD',
      });

      const request: GatewayRequest = {
        path: '/api/v1/sensitive',
        method: 'GET',
        headers: { 'workload-proof-token': 'valid-token' },
        host: 'localhost',
      };

      await expect(service.processRequest(request)).rejects.toThrow(
        'Insufficient attestation level',
      );
    });
  });
});
