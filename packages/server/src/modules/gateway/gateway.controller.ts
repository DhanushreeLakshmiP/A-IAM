import {
  Controller,
  Post,
  Get,
  Delete,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Req,
  Header,
  Res,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { Request, Response } from 'express';
import { GatewayService } from './gateway.service';
import { GatewayPipelineService } from './gateway-pipeline.service';
import { McpSecurityService } from './mcp-security.service';
import { OAuthDiscoveryService } from './oauth-discovery.service';
import { DynamicClientRegistrationService } from './dynamic-client-registration.service';
import { GatewayRateLimitService } from './gateway-rate-limit.service';
import { GatewayMetricsService } from './gateway-metrics.service';
import {
  RegisterRouteDto,
  GatewayPipelineRequestDto,
  McpToolAccessDto,
  RegisterMcpServerDto,
  DynamicClientRegistrationDto,
  SetRateLimitDto,
} from './dto/gateway.dto';
import {
  RATE_LIMIT_LIMIT_HEADER,
  RATE_LIMIT_REMAINING_HEADER,
  RATE_LIMIT_RESET_HEADER,
} from '@agentiam/shared';

/**
 * Agent Identity Gateway Controller — Sprint 11
 *
 * Exposes the full gateway pipeline including:
 * - Task 11.1: Full pipeline (auth → policy → token exchange → audit)
 * - Task 11.2: MCP server security (tool access validation)
 * - Task 11.3: OAuth 2.0 Discovery endpoints
 * - Task 11.4: Dynamic Client Registration (RFC 7591)
 * - Task 11.5: Rate limiting management
 * - Task 11.6: Gateway observability (metrics/prometheus)
 */
@ApiTags('gateway')
@Controller('gateway')
export class GatewayController {
  constructor(
    private readonly gatewayService: GatewayService,
    private readonly pipelineService: GatewayPipelineService,
    private readonly mcpSecurityService: McpSecurityService,
    private readonly oauthDiscoveryService: OAuthDiscoveryService,
    private readonly dynamicClientRegistrationService: DynamicClientRegistrationService,
    private readonly rateLimitService: GatewayRateLimitService,
    private readonly metricsService: GatewayMetricsService,
  ) {}

  // ─── Task 11.1: Full Gateway Pipeline ──────────────────────────────────────

  /**
   * Process a request through the full gateway pipeline.
   *
   * End-to-end: authenticate → rate-limit → policy → CIBA check →
   * token exchange → audit → metrics
   */
  @Post('pipeline')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Process request through full gateway pipeline',
    description:
      'Authenticates the agent, evaluates policy, checks CIBA escalation, ' +
      'optionally issues Transaction Tokens, and returns enriched headers for downstream.',
  })
  @ApiResponse({ status: 200, description: 'Request processed successfully' })
  @ApiResponse({ status: 202, description: 'CIBA escalation triggered — awaiting human approval' })
  @ApiResponse({ status: 401, description: 'Authentication failed' })
  @ApiResponse({ status: 403, description: 'Authorization denied or rate limited' })
  async processPipeline(@Req() req: Request, @Body() dto: GatewayPipelineRequestDto) {
    const gatewayRequest = {
      path: dto.path || req.path,
      method: dto.method || req.method,
      headers: req.headers as Record<string, string | undefined>,
      host: req.get('host') || 'localhost',
    };

    return this.pipelineService.processFullPipeline(gatewayRequest, {
      issueTransactionToken: dto.issueTransactionToken,
      transactionTokenAudience: dto.transactionTokenAudience,
      evaluateCibaEscalation: dto.evaluateCibaEscalation,
      requestedScopes: dto.requestedScopes,
    });
  }

  /**
   * Process an authentication-only request through the gateway (Sprint 5 compat).
   */
  @Post('authenticate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Authenticate request through the gateway',
    description: 'Authenticates the agent via mTLS/WPT and returns enriched headers.',
  })
  @ApiResponse({ status: 200, description: 'Agent authenticated' })
  @ApiResponse({ status: 401, description: 'Authentication failed' })
  async authenticate(@Req() req: Request) {
    const gatewayRequest = {
      path: req.body?.path || req.path,
      method: req.body?.method || req.method,
      headers: req.headers as Record<string, string | undefined>,
      host: req.get('host') || 'localhost',
    };

    return this.gatewayService.processRequest(gatewayRequest);
  }

  // ─── Route Management ──────────────────────────────────────────────────────

  @Post('routes')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register a gateway route' })
  @ApiResponse({ status: 201, description: 'Route registered' })
  async registerRoute(@Body() dto: RegisterRouteDto) {
    this.gatewayService.registerRoute({
      id: dto.id,
      pathPattern: dto.pathPattern,
      upstream: dto.upstream,
      requiredAuth: dto.requiredAuth as any[],
      enrichHeaders: dto.enrichHeaders ?? true,
      minAttestationLevel: dto.minAttestationLevel,
    });
    return { registered: true, routeId: dto.id };
  }

  @Get('routes')
  @ApiOperation({ summary: 'List gateway routes' })
  async listRoutes() {
    return { routes: this.gatewayService.listRoutes() };
  }

  @Delete('routes/:id')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Remove a gateway route' })
  async removeRoute(@Param('id') id: string) {
    return { removed: this.gatewayService.removeRoute(id), routeId: id };
  }

  // ─── Task 11.2: MCP Server Security ────────────────────────────────────────

  /**
   * Validate agent authorization for a specific MCP tool.
   */
  @Post('mcp/validate-tool')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Validate agent tool access',
    description: 'Checks if an agent has the required scope to invoke a specific MCP tool.',
  })
  @ApiResponse({ status: 200, description: 'Validation result returned' })
  async validateToolAccess(@Req() req: Request, @Body() dto: McpToolAccessDto) {
    const agentSpiffeId = req.headers['x-agent-identity'] as string || 'unknown';
    return this.mcpSecurityService.validateToolAccess(
      agentSpiffeId,
      dto.mcpServerId,
      dto.toolName,
      dto.agentScopes,
    );
  }

  @Post('mcp/servers')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register an MCP server' })
  async registerMcpServer(@Body() dto: RegisterMcpServerDto) {
    this.mcpSecurityService.registerMcpServer({
      id: dto.id,
      name: dto.name,
      endpoint: dto.endpoint,
      tools: dto.tools as any[],
      resourceMetadata: undefined as any,
      active: true,
      requiredAuth: dto.requiredAuth || ['WPT'],
    });
    return { registered: true, serverId: dto.id };
  }

  @Get('mcp/servers')
  @ApiOperation({ summary: 'List registered MCP servers' })
  async listMcpServers() {
    return { servers: this.mcpSecurityService.listMcpServers() };
  }

  @Delete('mcp/servers/:id')
  @ApiOperation({ summary: 'Remove an MCP server' })
  async removeMcpServer(@Param('id') id: string) {
    return { removed: this.mcpSecurityService.removeMcpServer(id), serverId: id };
  }

  @Get('mcp/servers/:id/metadata')
  @ApiOperation({ summary: 'Get Protected Resource Metadata (RFC 9728) for an MCP server' })
  async getMcpResourceMetadata(@Param('id') id: string) {
    return this.mcpSecurityService.getResourceMetadata(id);
  }

  @Get('mcp/tools')
  @ApiOperation({ summary: 'List all MCP tools across all servers' })
  async listAllTools() {
    return { tools: this.mcpSecurityService.listAllTools() };
  }

  // ─── Task 11.3: OAuth 2.0 Discovery ────────────────────────────────────────

  @Get('oauth/authorization-server-metadata')
  @ApiOperation({
    summary: 'Authorization Server Metadata (RFC 8414)',
    description: 'Returns the OAuth 2.0 Authorization Server Metadata document.',
  })
  async getAuthorizationServerMetadata() {
    return this.oauthDiscoveryService.getAuthorizationServerMetadata();
  }

  @Get('oauth/protected-resources')
  @ApiOperation({ summary: 'List all Protected Resource Metadata entries' })
  async listProtectedResources() {
    return { resources: this.oauthDiscoveryService.listProtectedResources() };
  }

  @Get('oauth/client-metadata/:agentSpiffeId')
  @ApiOperation({
    summary: 'Client ID Metadata Document',
    description: 'Returns agent capability advertisement in OAuth client metadata format.',
  })
  async getClientIdMetadata(@Param('agentSpiffeId') agentSpiffeId: string) {
    return this.oauthDiscoveryService.getClientIdMetadata(decodeURIComponent(agentSpiffeId));
  }

  // ─── Task 11.4: Dynamic Client Registration ───────────────────────────────

  @Post('oauth/register')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Dynamic Client Registration (RFC 7591)',
    description:
      'Agents with valid SPIFFE SVIDs can self-register as OAuth clients. ' +
      'Static client secrets are rejected per IETF anti-pattern guidance.',
  })
  @ApiResponse({ status: 201, description: 'Client registered' })
  @ApiResponse({ status: 400, description: 'Invalid request' })
  @ApiResponse({ status: 401, description: 'Invalid SVID' })
  @ApiResponse({ status: 409, description: 'Client already registered' })
  async registerDynamicClient(@Body() dto: DynamicClientRegistrationDto) {
    return this.dynamicClientRegistrationService.registerClient({
      spiffeSvid: dto.spiffeSvid,
      clientName: dto.clientName,
      grantTypes: dto.grantTypes,
      scope: dto.scope,
      redirectUris: dto.redirectUris,
      tokenEndpointAuthMethod: dto.tokenEndpointAuthMethod,
    });
  }

  @Get('oauth/register')
  @ApiOperation({ summary: 'List dynamically registered clients' })
  async listDynamicClients() {
    return { clients: this.dynamicClientRegistrationService.listClients() };
  }

  // ─── Task 11.5: Rate Limiting ──────────────────────────────────────────────

  @Post('rate-limits')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Set custom rate limit for an agent',
    description: 'Override the tier-based rate limit with a custom per-agent limit.',
  })
  async setRateLimit(@Body() dto: SetRateLimitDto) {
    this.rateLimitService.setCustomLimit({
      agentSpiffeId: dto.agentSpiffeId,
      requestsPerMinute: dto.requestsPerMinute,
      burstCapacity: dto.burstCapacity || dto.requestsPerMinute,
      enabled: dto.enabled ?? true,
    });
    return { set: true, agentSpiffeId: dto.agentSpiffeId, requestsPerMinute: dto.requestsPerMinute };
  }

  @Get('rate-limits')
  @ApiOperation({ summary: 'List all custom rate limits' })
  async listRateLimits() {
    return { rateLimits: this.rateLimitService.listCustomLimits() };
  }

  @Delete('rate-limits/:agentSpiffeId')
  @ApiOperation({ summary: 'Remove custom rate limit (reverts to tier-based)' })
  async removeRateLimit(@Param('agentSpiffeId') agentSpiffeId: string) {
    return {
      removed: this.rateLimitService.removeCustomLimit(decodeURIComponent(agentSpiffeId)),
      agentSpiffeId,
    };
  }

  // ─── Task 11.6: Gateway Observability ──────────────────────────────────────

  @Get('metrics')
  @ApiOperation({
    summary: 'Gateway metrics (JSON)',
    description: 'Returns request volume, latency P50/P95/P99, error rates per agent.',
  })
  async getMetrics() {
    return this.metricsService.getMetrics();
  }

  @Get('metrics/prometheus')
  @ApiOperation({
    summary: 'Gateway metrics (Prometheus format)',
    description: 'Returns metrics in Prometheus text exposition format for scraping.',
  })
  async getPrometheusMetrics(@Res() res: Response) {
    res.set('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
    res.send(this.metricsService.getPrometheusMetrics());
  }

  @Post('metrics/reset')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Reset gateway metrics (for testing)' })
  async resetMetrics() {
    this.metricsService.resetMetrics();
    return { reset: true };
  }

  // ─── Health ────────────────────────────────────────────────────────────────

  @Get('health')
  @ApiOperation({ summary: 'Gateway health check' })
  async health() {
    const baseHealth = this.gatewayService.getHealth();
    const metrics = this.metricsService.getMetrics();
    return {
      ...baseHealth,
      pipeline: 'operational',
      mcpServers: this.mcpSecurityService.listMcpServers().length,
      registeredClients: this.dynamicClientRegistrationService.listClients().length,
      totalRequests: metrics.totalRequests,
      uptimeSeconds: metrics.uptimeSeconds,
      latencyP99Ms: metrics.latency.p99,
      errorRate: metrics.errorRate,
    };
  }
}
