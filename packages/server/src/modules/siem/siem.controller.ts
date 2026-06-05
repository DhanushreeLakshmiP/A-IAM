import {
  Controller,
  Get,
  Post,
  Body,
  Query,
  HttpCode,
  HttpStatus,
  UseGuards,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { SiemService } from './siem.service';
import {
  ForwardAuditEventsDto,
  TestSiemConnectivityDto,
  QuerySiemForwardHistoryDto,
} from './dto/siem.dto';
import { SiemRateLimitGuard } from './siem-rate-limit.guard';

/**
 * SIEM Integration Controller — Sprint 16 (Tasks 16.1–16.3)
 *
 * REST API for:
 * - Forwarding audit events to Splunk, Sentinel, and Chronicle
 * - Testing SIEM platform connectivity
 * - Querying forwarding history and health status
 *
 * Dashboard templates:
 * - Splunk: see docs/siem/splunk-dashboard.xml
 * - Sentinel: see docs/siem/sentinel-workbook.json + docs/siem/sentinel-kql-queries.kql
 * - Chronicle: see docs/siem/chronicle-detection-rules.yaral
 *
 * Per FR-11 (AIMS Layer 7): "The platform SHALL implement SIEM integration
 * connectors (Splunk, Sentinel, Chronicle)."
 */
@ApiTags('SIEM Integration')
@Controller('siem')
@UseGuards(SiemRateLimitGuard)  // A04: rate-limit all SIEM endpoints per-IP
export class SiemController {
  constructor(private readonly siemService: SiemService) {}

  /**
   * POST /v1/siem/forward — Forward audit events to SIEM platform(s).
   *
   * Acceptance criteria (Tasks 16.1–16.3):
   * - Events appear in Splunk with CIM fields
   * - Events searchable in Sentinel with KQL
   * - Events ingested by Chronicle in UDM format
   */
  @Post('forward')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Forward audit events to SIEM platforms (Tasks 16.1–16.3)',
    description:
      'Normalizes AgentIAM audit events and forwards them to configured SIEM platforms ' +
      '(Splunk via HEC, Sentinel via Azure Monitor API, Chronicle via UDM ingestion API). ' +
      'Returns forwarding results per platform including event counts and latency.',
  })
  @ApiResponse({
    status: 202,
    description: 'Events accepted for forwarding. Returns per-platform results.',
  })
  async forwardAuditEvents(@Body() dto: ForwardAuditEventsDto) {
    return this.siemService.forwardAuditEvents(dto);
  }

  /**
   * POST /v1/siem/test-connectivity — Test connectivity to a SIEM platform.
   */
  @Post('test-connectivity')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Test connectivity to a SIEM platform',
    description:
      'Sends a test event to verify the SIEM platform is reachable and credentials are valid. ' +
      'Returns connectivity status and round-trip latency.',
  })
  @ApiResponse({ status: 200, description: 'Connectivity test result.' })
  async testConnectivity(@Body() dto: TestSiemConnectivityDto) {
    return this.siemService.testConnectivity(dto.platform);
  }

  /**
   * GET /v1/siem/status — Get SIEM integration health and metrics.
   */
  @Get('status')
  @ApiOperation({
    summary: 'Get SIEM integration status',
    description:
      'Returns health metrics for all SIEM connectors: event counts, latency averages, ' +
      'consecutive failures, and last success/failure timestamps.',
  })
  @ApiResponse({ status: 200, description: 'SIEM integration status overview.' })
  async getIntegrationStatus() {
    return this.siemService.getIntegrationStatus();
  }

  /**
   * GET /v1/siem/history — Query SIEM forwarding history.
   */
  @Get('history')
  @ApiOperation({
    summary: 'Query SIEM forwarding history',
    description:
      'Returns paginated history of SIEM forwarding operations with status and latency.',
  })
  @ApiResponse({ status: 200, description: 'Forwarding history results.' })
  async getForwardHistory(@Query() query: QuerySiemForwardHistoryDto) {
    return this.siemService.getForwardHistory({
      platform: query.platform,
      status: query.status,
      startDate: query.startDate,
      endDate: query.endDate,
      page: query.page,
      limit: query.limit,
    });
  }
}
