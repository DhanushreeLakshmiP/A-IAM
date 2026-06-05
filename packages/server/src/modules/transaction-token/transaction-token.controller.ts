import {
  Controller,
  Post,
  Get,
  Put,
  Body,
  HttpCode,
  HttpStatus,
  Headers,
  Req,
  Logger,
  ForbiddenException,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { Request } from 'express';
import { v4 as uuidv4 } from 'uuid';
import { TransactionTokenService } from './transaction-token.service';
import { AuditService } from '../audit/audit.service';
import {
  IssueTransactionTokenDto,
  ValidateTransactionTokenDto,
  GatewayExchangeDto,
  AntiPatternEnforcementConfigDto,
  ReplaceTransactionTokenDto,
  EgressPrepareDto,
} from './dto/transaction-token.dto';
import type { AntiPatternEnforcementMode } from '@agentiam/shared';

/**
 * Transaction Token Controller — Sprint 8
 *
 * REST API for the Transaction Token Service:
 * - Task 8.1: Issue Transaction Tokens (token exchange)
 * - Task 8.2: Validate Transaction Tokens
 * - Task 8.3: Gateway-mediated token exchange at tool/service boundaries
 * - Task 8.4: Anti-pattern enforcement configuration
 */
@ApiTags('transaction-tokens')
@Controller('transaction-tokens')
export class TransactionTokenController {
  private readonly logger = new Logger(TransactionTokenController.name);

  constructor(
    private readonly transactionTokenService: TransactionTokenService,
    private readonly auditService: AuditService,
  ) {}

  /**
   * Task 8.1: Issue a Transaction Token by exchanging an access token.
   *
   * Per draft-ietf-oauth-transaction-tokens-07: exchanges an access token for
   * a Transaction Token enriched with caller context, transaction context,
   * identity info, and a unique transaction ID.
   */
  @Post('issue')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Issue a Transaction Token',
    description:
      'Exchanges an access token for a Transaction Token per draft-ietf-oauth-transaction-tokens-07. ' +
      'The Transaction Token is downscoped, enriched with caller/transaction context, ' +
      'and bound to a specific transaction via txn_id. Short-lived (30s default).',
  })
  @ApiResponse({ status: 200, description: 'Transaction Token issued' })
  @ApiResponse({ status: 401, description: 'Invalid or expired access token' })
  @ApiResponse({ status: 400, description: 'Scope downscoping violation' })
  async issueToken(@Body() dto: IssueTransactionTokenDto) {
    return this.transactionTokenService.issueTransactionToken({
      accessToken: dto.accessToken,
      audience: dto.audience,
      requestedScopes: dto.requestedScopes,
      callerContext: {
        ipAddress: dto.callerContext.ipAddress,
        agentSpiffeId: dto.callerContext.agentSpiffeId,
        agentId: dto.callerContext.agentId,
        humanSponsor: dto.callerContext.humanSponsor,
        attestationLevel: dto.callerContext.attestationLevel,
        authMethod: dto.callerContext.authMethod,
      },
      transactionContext: {
        operationType: dto.transactionContext.operationType,
        resourcePath: dto.transactionContext.resourcePath,
        httpMethod: dto.transactionContext.httpMethod,
        parameters: dto.transactionContext.parameters,
      },
    });
  }

  /**
   * Task 8.2: Validate a Transaction Token.
   *
   * Verifies signature, expiration, audience, replay prevention (jti uniqueness),
   * and required claims. Returns the decoded claims if valid.
   */
  @Post('validate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Validate a Transaction Token',
    description:
      'Validates a Transaction Token by checking signature, expiration, audience match, ' +
      'jti replay prevention (tracked in Redis), and required claims presence.',
  })
  @ApiResponse({ status: 200, description: 'Validation result' })
  async validateToken(@Body() dto: ValidateTransactionTokenDto) {
    return this.transactionTokenService.validateTransactionToken(
      dto.transactionToken,
      dto.expectedAudience,
    );
  }

  /**
   * Task 8.3: Gateway-mediated Transaction Token exchange.
   *
   * Called by the Agent Identity Gateway when an agent makes a tool/service call.
   * Automatically exchanges the agent's access token for a Transaction Token
   * bound to the specific tool invocation.
   */
  @Post('gateway-exchange')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Gateway-mediated Transaction Token exchange',
    description:
      'The Agent Identity Gateway calls this endpoint to automatically exchange an agent\'s ' +
      'access token for a Transaction Token at tool/service boundaries. The gateway extracts ' +
      'caller context from the authenticated request.',
  })
  @ApiResponse({ status: 200, description: 'Transaction Token issued for tool call' })
  @ApiResponse({ status: 401, description: 'Invalid access token or unregistered agent' })
  async gatewayExchange(@Body() dto: GatewayExchangeDto, @Req() req: Request) {
    // Extract caller context from gateway-enriched headers
    const agentSpiffeId = req.headers['x-agent-identity'] as string || 'unknown';
    const agentId = req.headers['x-agent-id'] as string || 'unknown';
    const humanSponsor = req.headers['x-human-sponsor'] as string;
    const attestationLevel = req.headers['x-attestation-level'] as string;
    const authMethod = req.headers['x-auth-method'] as string;
    const clientIp = req.headers['x-forwarded-for'] as string || req.ip || 'unknown';

    return this.transactionTokenService.issueTransactionToken({
      accessToken: dto.accessToken,
      audience: dto.targetAudience,
      callerContext: {
        ipAddress: clientIp,
        agentSpiffeId,
        agentId,
        humanSponsor,
        attestationLevel,
        authMethod,
      },
      transactionContext: {
        operationType: dto.operationType || 'tool_invocation',
        resourcePath: dto.resourcePath,
        httpMethod: dto.httpMethod,
      },
    });
  }

  /**
   * Task 8.4: Check for anti-pattern violations in a request.
   *
   * Detects access token forwarding between internal services — an anti-pattern
   * per IETF draft-klrc-aiagent-auth-00.
   */
  @Post('check-anti-pattern')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Check request for anti-pattern violations',
    description:
      'Detects access token forwarding between internal services — an anti-pattern ' +
      'per IETF draft-klrc-aiagent-auth-00. Returns violation details if detected.',
  })
  @ApiResponse({ status: 200, description: 'Anti-pattern check result' })
  async checkAntiPattern(@Req() req: Request) {
    const correlationId = req.headers['x-correlation-id'] as string || uuidv4();
    const sourcePath = req.body?.sourcePath || req.path;

    const violation = this.transactionTokenService.detectAccessTokenForwarding(
      req.headers as Record<string, string | undefined>,
      sourcePath,
      correlationId,
    );

    if (violation) {
      await this.auditService.emit({
        agentId: violation.agentSpiffeId || 'unknown',
        resource: `anti-pattern:${violation.detectedAt}`,
        action: violation.action === 'BLOCK' ? 'ANTI_PATTERN_BLOCKED' : 'ANTI_PATTERN_DETECTED',
        authorizationDecision: violation.action === 'BLOCK' ? 'DENY' : 'ALLOW',
        correlationId,
        metadata: {
          antiPatternType: violation.type,
          tokenType: violation.tokenType,
          enforcementAction: violation.action,
        },
      });

      if (violation.action === 'BLOCK') {
        throw new ForbiddenException({
          error: 'anti_pattern_violation',
          message: 'Access token forwarding between services is prohibited. Use Transaction Tokens.',
          violation,
        });
      }
    }

    return {
      violation: violation || null,
      compliant: !violation,
      enforcementMode: this.transactionTokenService.getEnforcementMode(),
    };
  }

  /**
   * Task 8.4: Configure anti-pattern enforcement mode.
   */
  @Put('enforcement-mode')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Set anti-pattern enforcement mode',
    description: 'Configure whether access token forwarding anti-pattern is blocked, warned, or disabled.',
  })
  @ApiResponse({ status: 200, description: 'Enforcement mode updated' })
  async setEnforcementMode(@Body() dto: AntiPatternEnforcementConfigDto) {
    this.transactionTokenService.setEnforcementMode(dto.mode as AntiPatternEnforcementMode);
    return {
      enforcementMode: dto.mode,
      message: `Anti-pattern enforcement mode set to ${dto.mode}`,
    };
  }

  /**
   * Get current enforcement configuration.
   */
  @Get('enforcement-mode')
  @ApiOperation({
    summary: 'Get anti-pattern enforcement mode',
    description: 'Returns the current enforcement mode for anti-pattern detection.',
  })
  @ApiResponse({ status: 200, description: 'Current enforcement mode' })
  getEnforcementMode() {
    return {
      enforcementMode: this.transactionTokenService.getEnforcementMode(),
    };
  }

  // ─── Sprint 28: draft-oauth-transaction-tokens-for-agents endpoints ───────────

  /**
   * Sprint 28: Replace a Txn-Token with one reflecting a new acting agent.
   *
   * Implements the Token Replacement Flow from draft-oauth-transaction-tokens-for-agents
   * Section 3.4. Called when an internal agent receives a Txn-Token and needs to issue
   * a replacement that updates `current_actor`, increments `hop_count`, and attenuates
   * `min_assurance_level` — while preserving immutable fields (`sub`, `txn_id`, `act`,
   * `originator`).
   *
   * Use this endpoint when an orchestrator agent hands off work to a sub-agent:
   *   1. Orchestrator receives Txn-Token at its API boundary
   *   2. Orchestrator calls POST /transaction-tokens/replace
   *   3. TTS issues replacement with orchestrator as new current_actor
   *   4. Orchestrator forwards replacement token to the downstream sub-agent
   */
  @Post('replace')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Replace a Transaction Token (agent chain handoff)',
    description:
      'Issues a replacement Txn-Token when an agent hands off work to another agent in the chain. ' +
      'Per draft-oauth-transaction-tokens-for-agents Section 3.4: updates current_actor, ' +
      'increments hop_count, attenuates min_assurance_level, appends req_wl — while ' +
      'preserving immutable fields (sub, txn_id, aud, act, originator). ' +
      'Rejects requests that would exceed the max hop count (default: 10).',
  })
  @ApiResponse({
    status: 200,
    description: 'Replacement Txn-Token issued with updated agentic_ctx',
  })
  @ApiResponse({
    status: 400,
    description: 'Max hop count exceeded or scope expansion attempted',
  })
  @ApiResponse({
    status: 401,
    description: 'Inbound token invalid/expired or new actor not registered',
  })
  async replaceToken(@Body() dto: ReplaceTransactionTokenDto) {
    return this.transactionTokenService.replaceTransactionToken({
      inboundToken: dto.inboundToken,
      newActorSpiffeId: dto.newActorSpiffeId,
      newActorClientId: dto.newActorClientId,
      requestedScopes: dto.requestedScopes,
    });
  }

  /**
   * Sprint 28: Prepare a Txn-Token for egress across a trust domain boundary.
   *
   * Per draft-oauth-transaction-tokens-for-agents Section 5.8 (Data Leakage Prevention):
   * strips internal deployment-specific fields (`posture`, `provenance`) from
   * `agentic_ctx` before the token is forwarded to an external 3P service.
   *
   * Call this endpoint before forwarding a Txn-Token outside the trust domain.
   * The standardized fields (current_actor, originator, chain_metadata) are safe
   * to share and are preserved in the egress token.
   */
  @Post('egress-prepare')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Prepare Transaction Token for trust domain egress',
    description:
      'Strips internal deployment-specific fields from agentic_ctx before forwarding the token ' +
      'to an external service outside the trust domain. Per draft-oauth-transaction-tokens-for-agents ' +
      'Section 5.8: removes posture and provenance fields that could leak internal infrastructure ' +
      'details. Standard fields (current_actor, originator, chain_metadata) are preserved.',
  })
  @ApiResponse({
    status: 200,
    description: 'Stripped egress token with list of removed fields',
  })
  @ApiResponse({
    status: 401,
    description: 'Token is invalid or expired',
  })
  prepareEgress(@Body() dto: EgressPrepareDto) {
    return this.transactionTokenService.prepareEgressToken({
      token: dto.token,
      targetDomain: dto.targetDomain,
    });
  }
}
