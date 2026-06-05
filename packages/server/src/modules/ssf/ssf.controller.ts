import {
  Controller,
  Get,
  Post,
  Delete,
  Param,
  Body,
  Query,
  ParseUUIDPipe,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam, ApiQuery } from '@nestjs/swagger';
import { SsfHubService } from './ssf-hub.service';
import { SsfSubscriberService } from './ssf-subscriber.service';
import { RemediationEngineService } from './remediation-engine.service';
import { PublishSsfEventDto, RegisterSubscriberDto } from './dto';

/**
 * SSF Controller — Sprint 13
 *
 * REST endpoints for OpenID Shared Signals Framework (FR-11):
 * - Event publishing (CAEP + RISC signals)
 * - Event querying
 * - Subscriber management
 * - Remediation history
 * - Hub status / health
 */
@ApiTags('ssf')
@Controller('ssf')
export class SsfController {
  constructor(
    private readonly ssfHubService: SsfHubService,
    private readonly subscriberService: SsfSubscriberService,
    private readonly remediationEngine: RemediationEngineService,
  ) {}

  // ─── Event Endpoints ───────────────────────────────────────────────────────

  @Post('events')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Publish an SSF event',
    description:
      'Publish a CAEP or RISC signal. The hub processes the signal, triggers remediation for high-severity events, and distributes to all matching subscribers.',
  })
  @ApiResponse({ status: 201, description: 'Event published and distributed' })
  @ApiResponse({ status: 400, description: 'Invalid signal type or payload' })
  async publishEvent(@Body() dto: PublishSsfEventDto) {
    return this.ssfHubService.publishEvent({
      signalType: dto.signalType as any,
      severity: dto.severity as any,
      subjectId: dto.subjectId,
      subjectType: dto.subjectType as any,
      payload: dto.payload,
      correlationId: dto.correlationId,
      sourceDomain: dto.sourceDomain,
    });
  }

  @Get('events')
  @ApiOperation({
    summary: 'Query SSF events',
    description: 'Query SSF events with filters and pagination.',
  })
  @ApiQuery({ name: 'signalType', required: false })
  @ApiQuery({ name: 'severity', required: false, enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] })
  @ApiQuery({ name: 'subjectId', required: false })
  @ApiQuery({ name: 'status', required: false, enum: ['PENDING', 'PROCESSING', 'DISTRIBUTED', 'FAILED'] })
  @ApiQuery({ name: 'startDate', required: false, type: String })
  @ApiQuery({ name: 'endDate', required: false, type: String })
  @ApiQuery({ name: 'page', required: false, type: Number })
  @ApiQuery({ name: 'limit', required: false, type: Number })
  @ApiResponse({ status: 200, description: 'Paginated SSF events' })
  async queryEvents(
    @Query('signalType') signalType?: string,
    @Query('severity') severity?: string,
    @Query('subjectId') subjectId?: string,
    @Query('status') status?: string,
    @Query('startDate') startDate?: string,
    @Query('endDate') endDate?: string,
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.ssfHubService.queryEvents({
      signalType: signalType as any,
      severity: severity as any,
      subjectId,
      status: status as any,
      startDate: startDate ? new Date(startDate) : undefined,
      endDate: endDate ? new Date(endDate) : undefined,
      page: page || 1,
      limit: limit || 20,
    });
  }

  @Get('events/:eventId')
  @ApiOperation({ summary: 'Get an SSF event by ID' })
  @ApiParam({ name: 'eventId', description: 'SSF Event UUID' })
  @ApiResponse({ status: 200, description: 'SSF event details' })
  async getEvent(@Param('eventId', ParseUUIDPipe) eventId: string) {
    return this.ssfHubService.getEvent(eventId);
  }

  @Get('events/subject/:subjectId')
  @ApiOperation({
    summary: 'Get SSF events for a subject',
    description: 'Returns recent SSF events for a specific subject (agent SPIFFE ID).',
  })
  @ApiParam({ name: 'subjectId', description: 'Subject identifier (SPIFFE ID)' })
  @ApiQuery({ name: 'limit', required: false, type: Number })
  @ApiResponse({ status: 200, description: 'Subject SSF events' })
  async getSubjectEvents(
    @Param('subjectId') subjectId: string,
    @Query('limit') limit?: number,
  ) {
    return this.ssfHubService.getSubjectEvents(subjectId, limit || 20);
  }

  // ─── Subscriber Endpoints ──────────────────────────────────────────────────

  @Post('subscribers')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register an SSF subscriber',
    description: 'Register a platform component or external system to receive SSF events.',
  })
  @ApiResponse({ status: 201, description: 'Subscriber registered' })
  @ApiResponse({ status: 400, description: 'Invalid signal types' })
  async registerSubscriber(@Body() dto: RegisterSubscriberDto) {
    return this.subscriberService.registerSubscriber({
      name: dto.name,
      signalTypes: dto.signalTypes as any[],
      callbackUrl: dto.callbackUrl,
      deliveryMethod: (dto.deliveryMethod as any) || 'PUSH',
      maxFailures: dto.maxFailures,
    });
  }

  @Get('subscribers')
  @ApiOperation({ summary: 'List all SSF subscribers' })
  @ApiResponse({ status: 200, description: 'All subscribers' })
  async listSubscribers() {
    return this.subscriberService.listSubscribers();
  }

  @Get('subscribers/:name')
  @ApiOperation({ summary: 'Get subscriber by name' })
  @ApiParam({ name: 'name', description: 'Subscriber name' })
  @ApiResponse({ status: 200, description: 'Subscriber details' })
  async getSubscriber(@Param('name') name: string) {
    return this.subscriberService.getSubscriber(name);
  }

  @Post('subscribers/:id/pause')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Pause a subscriber' })
  @ApiParam({ name: 'id', description: 'Subscriber UUID' })
  @ApiResponse({ status: 200, description: 'Subscriber paused' })
  async pauseSubscriber(@Param('id', ParseUUIDPipe) id: string) {
    return this.subscriberService.pauseSubscriber(id);
  }

  @Post('subscribers/:id/resume')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Resume a paused subscriber' })
  @ApiParam({ name: 'id', description: 'Subscriber UUID' })
  @ApiResponse({ status: 200, description: 'Subscriber resumed' })
  async resumeSubscriber(@Param('id', ParseUUIDPipe) id: string) {
    return this.subscriberService.resumeSubscriber(id);
  }

  @Delete('subscribers/:id')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Unregister a subscriber' })
  @ApiParam({ name: 'id', description: 'Subscriber UUID' })
  @ApiResponse({ status: 200, description: 'Subscriber removed' })
  async unregisterSubscriber(@Param('id', ParseUUIDPipe) id: string) {
    return this.subscriberService.unregisterSubscriber(id);
  }

  @Post('subscribers/health-check')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Health check all active subscribers',
    description: 'Perform health check on all active PUSH subscribers.',
  })
  @ApiResponse({ status: 200, description: 'Health check results' })
  async healthCheckSubscribers() {
    return this.subscriberService.healthCheckAll();
  }

  // ─── Remediation Endpoints ─────────────────────────────────────────────────

  @Get('remediations/:subjectId')
  @ApiOperation({
    summary: 'Get remediation history for a subject',
    description: 'Returns remediation actions executed for a specific subject.',
  })
  @ApiParam({ name: 'subjectId', description: 'Subject identifier (SPIFFE ID)' })
  @ApiQuery({ name: 'limit', required: false, type: Number })
  @ApiResponse({ status: 200, description: 'Remediation history' })
  async getRemediationHistory(
    @Param('subjectId') subjectId: string,
    @Query('limit') limit?: number,
  ) {
    return this.remediationEngine.getRemediationHistory(subjectId, limit || 20);
  }

  // ─── Hub Status ────────────────────────────────────────────────────────────

  @Get('status')
  @ApiOperation({
    summary: 'Get SSF Hub status',
    description: 'Returns hub health information including subscriber count, event count, and average latency.',
  })
  @ApiResponse({ status: 200, description: 'Hub status' })
  async getHubStatus() {
    return this.ssfHubService.getHubStatus();
  }
}
