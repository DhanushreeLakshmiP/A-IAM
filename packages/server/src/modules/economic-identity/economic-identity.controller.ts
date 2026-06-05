import {
  Controller,
  Post,
  Get,
  Body,
  Param,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { EconomicIdentityService } from './economic-identity.service';
import {
  IssueEconomicCredentialDto,
  CreateTransactionIntentDto,
  RunFapi2GapAnalysisDto,
} from './dto/economic-identity.dto';

/**
 * Agent Economic Identity Controller — Sprint 23
 *
 * REST API for AIMS Layer 6 economic identity foundation (Task 23.5):
 * - Economic identity credential issuance (FAPI 2.0 aligned)
 * - Transaction Intent Token creation
 * - FAPI 2.0 gap analysis
 */
@Controller('api/v1/economic-identity')
export class EconomicIdentityController {
  constructor(private readonly economicIdentityService: EconomicIdentityService) {}

  /**
   * POST /api/v1/economic-identity/credentials
   * Issue an economic identity credential for an agent.
   */
  @Post('credentials')
  @HttpCode(HttpStatus.CREATED)
  async issueCredential(@Body() dto: IssueEconomicCredentialDto) {
    return this.economicIdentityService.issueEconomicCredential(dto);
  }

  /**
   * POST /api/v1/economic-identity/transaction-intents
   * Create a Transaction Intent Token for a financial operation.
   */
  @Post('transaction-intents')
  @HttpCode(HttpStatus.CREATED)
  async createTransactionIntent(@Body() dto: CreateTransactionIntentDto) {
    return this.economicIdentityService.createTransactionIntent(dto);
  }

  /**
   * POST /api/v1/economic-identity/fapi2-gap-analysis
   * Run FAPI 2.0 gap analysis (platform-wide or agent-specific).
   */
  @Post('fapi2-gap-analysis')
  @HttpCode(HttpStatus.OK)
  async runFapi2GapAnalysis(@Body() dto: RunFapi2GapAnalysisDto) {
    return this.economicIdentityService.runFapi2GapAnalysis({
      agentSpiffeId: dto.agentSpiffeId,
      profile: dto.profile,
    });
  }

  /**
   * GET /api/v1/economic-identity/agents/:spiffeId/summary
   * Get economic identity usage summary for an agent.
   */
  @Get('agents/:spiffeId(*)/summary')
  async getSummary(@Param('spiffeId') spiffeId: string) {
    return this.economicIdentityService.getEconomicIdentitySummary(spiffeId);
  }
}
