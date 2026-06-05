import {
  Controller,
  Get,
  Post,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Res,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { Response } from 'express';
import { ForensicService } from './forensic.service';
import {
  ForensicChainQueryDto,
  ForensicChainByCorrelationDto,
  ListAgentChainsDto,
} from './dto/forensic.dto';

/**
 * Forensic Investigation Controller — Sprint 16, Task 16.7
 *
 * REST API for:
 * - Reconstructing complete execution chains by correlation ID
 * - Listing an agent's historical chains
 * - Exporting chains in JSON or CSV format
 *
 * Per FR-12 (AIMS Layer 7):
 * "The platform SHALL enable reconstruction of complete execution chains across
 * service boundaries, including delegated authority, intermediate calls, and
 * resulting actions."
 *
 * Acceptance criteria (Task 16.7):
 * - Given a correlation ID, tool returns full execution chain with timeline
 * - Exportable as JSON/CSV
 */
@ApiTags('Forensic Investigation')
@Controller('forensic')
export class ForensicController {
  constructor(private readonly forensicService: ForensicService) {}

  /**
   * GET /v1/forensic/chains/:correlationId — Reconstruct execution chain by correlation ID.
   *
   * Primary forensic investigation endpoint. Given a correlation ID from any
   * audit event, reconstructs the complete execution chain including all
   * events, delegation hops, SSF signals, and risk assessment.
   */
  @Get('chains/:correlationId')
  @ApiOperation({
    summary: 'Reconstruct execution chain by correlation ID (Task 16.7)',
    description:
      'Given a correlation ID, reconstructs the complete execution chain across all service ' +
      'boundaries. Combines audit events, delegation chains, SSF signals, CIBA requests, ' +
      'cross-domain exchanges, and revocation events into a chronological timeline. ' +
      'Returns full chain with risk assessment and integrity verification.',
  })
  @ApiParam({ name: 'correlationId', description: 'Correlation ID to reconstruct chain for' })
  @ApiResponse({
    status: 200,
    description: 'Complete forensic execution chain with timeline and risk assessment.',
  })
  @ApiResponse({ status: 404, description: 'No events found for correlation ID.' })
  async getChain(@Param('correlationId') correlationId: string) {
    return this.forensicService.reconstructChain(correlationId);
  }

  /**
   * GET /v1/forensic/chains/:correlationId/export — Export execution chain.
   *
   * Download the forensic chain as JSON or CSV for:
   * - SIEM import (CSV)
   * - Compliance evidence packages (JSON)
   * - Audit reports (either format)
   */
  @Get('chains/:correlationId/export')
  @ApiOperation({
    summary: 'Export forensic chain as JSON or CSV (Task 16.7)',
    description:
      'Downloads the forensic execution chain in the requested format. ' +
      'JSON: complete chain structure with all fields. ' +
      'CSV: flattened timeline suitable for SIEM import or spreadsheet analysis.',
  })
  @ApiParam({ name: 'correlationId', description: 'Correlation ID to export chain for' })
  @ApiResponse({ status: 200, description: 'File download: JSON or CSV.' })
  async exportChain(
    @Param('correlationId') correlationId: string,
    @Query('format') format: 'JSON' | 'CSV' = 'JSON',
    @Res() res: Response,
  ) {
    const result = await this.forensicService.exportChain(correlationId, format);

    res.setHeader('Content-Type', result.contentType);
    res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
    res.send(result.data);
  }

  /**
   * GET /v1/forensic/agents/:spiffeId/chains — List all chains for an agent.
   *
   * Returns a paginated list of correlation IDs for an agent's activities.
   * Useful as starting points for forensic investigation.
   */
  @Get('agents/:spiffeId/chains')
  @ApiOperation({
    summary: 'List all execution chains for an agent (Task 16.7)',
    description:
      'Returns a paginated list of correlation IDs for an agent\'s activities, ' +
      'ordered by timestamp. Each entry shows the first action and resource in the chain. ' +
      'Use to discover chains for forensic investigation.',
  })
  @ApiParam({
    name: 'spiffeId',
    description: 'Agent SPIFFE ID (URL-encoded)',
    example: 'spiffe:%2F%2Fagentiam.local%2Forg1%2Fteam1%2Fagent%2Finstance1',
  })
  @ApiResponse({ status: 200, description: 'Paginated list of correlation IDs for the agent.' })
  async listAgentChains(
    @Param('spiffeId') spiffeId: string,
    @Query() query: ListAgentChainsDto,
  ) {
    // Decode URL-encoded SPIFFE ID
    const decodedSpiffeId = decodeURIComponent(spiffeId);
    return this.forensicService.listAgentChains(decodedSpiffeId, {
      page: query.page,
      limit: query.limit,
      startDate: query.startDate,
      endDate: query.endDate,
    });
  }
}
