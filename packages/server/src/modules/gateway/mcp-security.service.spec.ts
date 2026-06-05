/**
 * MCP Security Service Tests — Sprint 11, Task 11.2
 *
 * Tests covering:
 * - Tool access validation with scope checking
 * - Unauthorized tool calls blocked
 * - Protected Resource Metadata (RFC 9728) generation
 * - MCP server registration and management
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { McpSecurityService } from './mcp-security.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { MCP_TOOL_SCOPE_PREFIX, MCP_SERVER_SCOPE_PREFIX } from '@agentiam/shared';

describe('McpSecurityService', () => {
  let service: McpSecurityService;

  const mockPrisma: any = {};
  const mockAuditService = { emit: jest.fn().mockResolvedValue({}) };
  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      if (key === 'app.spire.trustDomain') return 'agentiam.local';
      return defaultValue;
    }),
  };

  const spiffeId = 'spiffe://agentiam.local/acme/eng/autonomous/mcp-test';

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        McpSecurityService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get(McpSecurityService);
    jest.clearAllMocks();
  });

  describe('validateToolAccess', () => {
    it('should grant access when agent has the exact tool scope', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-review',
        [`${MCP_TOOL_SCOPE_PREFIX}code-tools:code-review`],
      );

      expect(result.authorized).toBe(true);
      expect(result.tool).toBeDefined();
      expect(result.tool!.name).toBe('code-review');
    });

    it('should grant access when agent has server-wide scope', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-review',
        [`${MCP_SERVER_SCOPE_PREFIX}code-tools`],
      );

      expect(result.authorized).toBe(true);
    });

    it('should grant access when agent has wildcard scope', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-review',
        ['mcp:*'],
      );

      expect(result.authorized).toBe(true);
    });

    it('should deny access when agent lacks required scope', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-deploy',
        ['unrelated:scope'],
      );

      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('lacks required scope');
    });

    it('should indicate when tool requires CIBA', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-deploy',
        [`${MCP_TOOL_SCOPE_PREFIX}code-tools:code-deploy`],
      );

      expect(result.authorized).toBe(true);
      expect(result.requiresCiba).toBe(true);
    });

    it('should deny access for non-existent MCP server', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'nonexistent-server',
        'some-tool',
        ['some:scope'],
      );

      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('MCP server not found');
    });

    it('should deny access for non-existent tool', async () => {
      const result = await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'nonexistent-tool',
        ['mcp:*'],
      );

      expect(result.authorized).toBe(false);
      expect(result.reason).toContain('Tool not found');
    });

    it('should emit audit event on access grant', async () => {
      await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-review',
        [`${MCP_TOOL_SCOPE_PREFIX}code-tools:code-review`],
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'MCP_TOOL_ACCESS_GRANTED',
          authorizationDecision: 'ALLOW',
        }),
      );
    });

    it('should emit audit event on access denial', async () => {
      await service.validateToolAccess(
        spiffeId,
        'code-tools',
        'code-deploy',
        ['wrong:scope'],
      );

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'MCP_TOOL_ACCESS_DENIED',
          authorizationDecision: 'DENY',
        }),
      );
    });
  });

  describe('MCP server management', () => {
    it('should initialize with default servers', () => {
      const servers = service.listMcpServers();
      expect(servers.length).toBeGreaterThanOrEqual(2);
      expect(servers.find((s) => s.id === 'code-tools')).toBeDefined();
      expect(servers.find((s) => s.id === 'data-tools')).toBeDefined();
    });

    it('should register and remove MCP servers', () => {
      service.registerMcpServer({
        id: 'test-server',
        name: 'Test MCP Server',
        endpoint: 'http://test:9090/mcp',
        tools: [{ name: 'test-tool', description: 'Test', requiredScope: 'mcp:tool:test', riskLevel: 'LOW', requiresCiba: false }],
        resourceMetadata: { resource: 'http://test:9090/mcp', authorization_servers: [] },
        active: true,
        requiredAuth: ['WPT'],
      });

      expect(service.getMcpServer('test-server')).toBeDefined();
      expect(service.removeMcpServer('test-server')).toBe(true);
      expect(service.getMcpServer('test-server')).toBeUndefined();
    });

    it('should list all tools across servers', () => {
      const tools = service.listAllTools();
      expect(tools.length).toBeGreaterThanOrEqual(4); // code-tools(3) + data-tools(2)
      expect(tools.some((t) => t.serverId === 'code-tools' && t.name === 'code-review')).toBe(true);
    });
  });

  describe('Protected Resource Metadata (RFC 9728)', () => {
    it('should return resource metadata for a registered server', () => {
      const metadata = service.getResourceMetadata('code-tools');

      expect(metadata.resource).toBeDefined();
      expect(metadata.authorization_servers).toBeDefined();
      expect(metadata.scopes_supported).toBeDefined();
      expect(metadata.scopes_supported!.length).toBeGreaterThan(0);
    });

    it('should throw for non-existent server', () => {
      expect(() => service.getResourceMetadata('nonexistent')).toThrow();
    });
  });
});
