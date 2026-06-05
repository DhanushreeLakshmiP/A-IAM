import { Controller, Get, Param, Query, ParseUUIDPipe } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam, ApiQuery } from '@nestjs/swagger';
import { AuditService } from './audit.service';

/**
 * Audit Controller — Sprint 6 Task 6.1
 *
 * REST endpoints for IETF-mandated tamper-evident audit trail (FR-12).
 * Supports per-agent trails, correlation-based chain reconstruction,
 * advanced querying, integrity verification, statistics, and compliance export.
 */
@ApiTags('audit')
@Controller('audit')
export class AuditController {
  constructor(private readonly auditService: AuditService) {}

  @Get('agents/:agentId')
  @ApiOperation({
    summary: 'Get audit trail for an agent',
    description:
      'Returns tamper-evident audit events for the specified agent, including all IETF-mandated fields.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiQuery({ name: 'page', required: false, type: Number })
  @ApiQuery({ name: 'limit', required: false, type: Number })
  @ApiResponse({ status: 200, description: 'Paginated audit events' })
  async getAgentAuditTrail(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.auditService.getAgentAuditTrail(agentId, page || 1, limit || 50);
  }

  @Get('correlation/:correlationId')
  @ApiOperation({
    summary: 'Get audit events by correlation ID',
    description: 'Reconstructs complete execution chain across service boundaries.',
  })
  @ApiParam({ name: 'correlationId', description: 'Correlation UUID' })
  @ApiResponse({ status: 200, description: 'Correlated audit events' })
  async getByCorrelationId(@Param('correlationId') correlationId: string) {
    return this.auditService.getByCorrelationId(correlationId);
  }

  @Get('agents/:agentId/verify')
  @ApiOperation({
    summary: 'Verify audit chain integrity for an agent',
    description: 'Verifies the hash chain integrity of an agent\'s audit trail for tamper detection.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Chain integrity result with events checked count' })
  async verifyAgentChainIntegrity(@Param('agentId', ParseUUIDPipe) agentId: string) {
    return this.auditService.verifyChainIntegrity(agentId);
  }

  @Get('verify')
  @ApiOperation({
    summary: 'Verify global audit chain integrity',
    description: 'Verifies the hash chain integrity of the entire audit trail across all agents.',
  })
  @ApiResponse({ status: 200, description: 'Global chain integrity result' })
  async verifyGlobalChainIntegrity() {
    return this.auditService.verifyChainIntegrity();
  }

  @Get('query')
  @ApiOperation({
    summary: 'Advanced audit event query',
    description: 'Query audit events with multiple filters: action, resource, decision, date range.',
  })
  @ApiQuery({ name: 'agentId', required: false })
  @ApiQuery({ name: 'action', required: false })
  @ApiQuery({ name: 'resource', required: false })
  @ApiQuery({ name: 'authorizationDecision', required: false, enum: ['ALLOW', 'DENY', 'ESCALATE'] })
  @ApiQuery({ name: 'startDate', required: false, type: String, description: 'ISO 8601 date' })
  @ApiQuery({ name: 'endDate', required: false, type: String, description: 'ISO 8601 date' })
  @ApiQuery({ name: 'page', required: false, type: Number })
  @ApiQuery({ name: 'limit', required: false, type: Number })
  @ApiResponse({ status: 200, description: 'Filtered audit events' })
  async queryAuditEvents(
    @Query('agentId') agentId?: string,
    @Query('action') action?: string,
    @Query('resource') resource?: string,
    @Query('authorizationDecision') authorizationDecision?: string,
    @Query('startDate') startDate?: string,
    @Query('endDate') endDate?: string,
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.auditService.queryAuditEvents({
      agentId,
      action,
      resource,
      authorizationDecision,
      startDate: startDate ? new Date(startDate) : undefined,
      endDate: endDate ? new Date(endDate) : undefined,
      page: page || 1,
      limit: limit || 50,
    });
  }

  @Get('stats')
  @ApiOperation({
    summary: 'Get audit statistics',
    description: 'Returns aggregate audit statistics by action type and authorization decision for compliance reporting.',
  })
  @ApiQuery({ name: 'agentId', required: false })
  @ApiResponse({ status: 200, description: 'Audit statistics' })
  async getAuditStats(@Query('agentId') agentId?: string) {
    return this.auditService.getAuditStats(agentId);
  }

  @Get('export')
  @ApiOperation({
    summary: 'Export audit events for compliance',
    description: 'Export audit events in flat format suitable for SIEM ingestion and compliance reporting.',
  })
  @ApiQuery({ name: 'agentId', required: false })
  @ApiQuery({ name: 'startDate', required: false, type: String })
  @ApiQuery({ name: 'endDate', required: false, type: String })
  @ApiResponse({ status: 200, description: 'Exported audit events' })
  async exportAuditEvents(
    @Query('agentId') agentId?: string,
    @Query('startDate') startDate?: string,
    @Query('endDate') endDate?: string,
  ) {
    return this.auditService.exportAuditEvents(
      agentId,
      startDate ? new Date(startDate) : undefined,
      endDate ? new Date(endDate) : undefined,
    );
  }
}
