import {
  Controller,
  Post,
  Get,
  Delete,
  Body,
  Query,
  Param,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { DelegationManagerService } from './delegation-manager.service';
import {
  OboTokenExchangeDto,
  QueryDelegationChainsDto,
  IntrospectDelegationChainDto,
  RevokeDelegationChainDto,
} from './dto/delegation.dto';

/**
 * Delegation Manager Controller — Sprint 9
 *
 * REST API for OBO token exchange (Task 9.1), delegation chain management
 * (Task 9.2), chain introspection (Task 9.3), and visualization (Task 9.4).
 *
 * Endpoints:
 * - POST /delegation/obo-exchange   — Exchange token for OBO token (RFC 8693)
 * - POST /delegation/introspect     — Introspect delegation chain in a token
 * - GET  /delegation/chains         — Query delegation chains
 * - GET  /delegation/tree           — Get delegation tree visualization
 * - DELETE /delegation/chains/:id   — Revoke a delegation chain
 */
@ApiTags('Delegation Manager (Sprint 9)')
@Controller('delegation')
export class DelegationManagerController {
  constructor(private readonly delegationService: DelegationManagerService) {}

  /**
   * Task 9.1: OBO Token Exchange (RFC 8693).
   *
   * Exchange a subject token (user's or parent agent's) for a scoped
   * OBO token with delegation chain tracking.
   */
  @Post('obo-exchange')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'On-Behalf-Of token exchange (RFC 8693)',
    description:
      'Exchange a subject token for a scoped OBO token preserving delegation chain. ' +
      'The original user is preserved in `sub`; the agent is recorded in `act.sub`. ' +
      'Scope attenuation is enforced — scopes can only narrow, never widen.',
  })
  @ApiResponse({ status: 200, description: 'OBO token issued successfully' })
  @ApiResponse({ status: 401, description: 'Invalid or expired subject token' })
  @ApiResponse({ status: 403, description: 'Delegation depth exceeded or scope widening rejected' })
  async exchangeOboToken(@Body() dto: OboTokenExchangeDto) {
    return this.delegationService.exchangeOboToken({
      subjectToken: dto.subjectToken,
      subjectTokenType: dto.subjectTokenType,
      actorToken: dto.actorToken,
      actorTokenType: dto.actorTokenType,
      agentSpiffeId: dto.agentSpiffeId,
      requestedScopes: dto.requestedScopes,
      audience: dto.audience,
      justification: dto.justification,
    });
  }

  /**
   * Task 9.3: Introspect delegation chain from an access token.
   *
   * Returns the full delegation chain serialization including all
   * {actor, delegator, scope, timestamp} tuples.
   */
  @Post('introspect')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Introspect delegation chain in a token',
    description:
      'Extracts and returns the full delegation chain from an access token. ' +
      'Returns chain_id, all hops with scopes, depths, and timestamps.',
  })
  @ApiResponse({ status: 200, description: 'Delegation chain extracted' })
  async introspectDelegationChain(@Body() dto: IntrospectDelegationChainDto) {
    const chain = this.delegationService.introspectDelegationChain(dto.accessToken);
    return {
      hasDelegationChain: !!chain,
      delegationChain: chain,
    };
  }

  /**
   * Task 9.4: Query delegation chains with filters.
   */
  @Get('chains')
  @ApiOperation({
    summary: 'Query delegation chains',
    description: 'List delegation chains with optional filters by delegator, delegatee, or chain ID.',
  })
  @ApiResponse({ status: 200, description: 'Delegation chains returned' })
  async queryDelegationChains(@Query() dto: QueryDelegationChainsDto) {
    return this.delegationService.queryDelegationChains({
      delegatorId: dto.delegatorId,
      delegateeId: dto.delegateeId,
      chainId: dto.chainId,
      activeOnly: dto.activeOnly,
      limit: dto.limit,
      offset: dto.offset,
    });
  }

  /**
   * Task 9.4: Get delegation tree visualization.
   *
   * Returns a tree view showing agent → sub-agent → tool delegation chains
   * with scope narrowing at each hop.
   */
  @Get('tree')
  @ApiOperation({
    summary: 'Get delegation tree visualization',
    description:
      'Returns a tree view of delegation chains. Filter by chain ID or agent SPIFFE ID. ' +
      'Each node shows scopes, depth, active status, and child delegations.',
  })
  @ApiResponse({ status: 200, description: 'Delegation tree returned' })
  async getDelegationTree(
    @Query('chainId') chainId?: string,
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('activeOnly') activeOnly?: string,
  ) {
    return this.delegationService.getDelegationTree({
      chainId,
      agentSpiffeId,
      activeOnly: activeOnly !== 'false',
    });
  }

  /**
   * Revoke a delegation chain.
   */
  @Delete('chains/:chainId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Revoke a delegation chain',
    description: 'Revokes all hops in a delegation chain, invalidating all OBO tokens issued under it.',
  })
  @ApiResponse({ status: 204, description: 'Delegation chain revoked' })
  @ApiResponse({ status: 404, description: 'Chain not found' })
  async revokeDelegationChain(
    @Param('chainId') chainId: string,
    @Query('reason') reason?: string,
  ) {
    await this.delegationService.revokeDelegationChain(chainId, reason);
  }
}
