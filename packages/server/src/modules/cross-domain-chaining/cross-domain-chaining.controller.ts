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
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { CrossDomainChainingService } from './cross-domain-chaining.service';
import {
  CrossDomainTokenExchangeDto,
  IdentityAssertionGrantDto,
  RegisterForeignAuthServerDto,
  QueryCrossDomainExchangesDto,
} from './dto/cross-domain.dto';
import { v4 as uuidv4 } from 'uuid';

/**
 * Cross-Domain Authorization Chaining Controller — Sprint 10
 *
 * REST API for cross-domain flows (Tasks 10.4–10.6):
 * - Token exchange across domains
 * - Identity assertion JWT grants
 * - Foreign authorization server management
 * - Cross-domain audit trail
 */
@ApiTags('Cross-Domain Authorization Chaining')
@Controller('api/v1/cross-domain')
export class CrossDomainChainingController {
  constructor(private readonly crossDomainService: CrossDomainChainingService) {}

  // ─── Task 10.4: Cross-Domain Token Exchange ──────────────────────────────

  @Post('exchange')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Exchange access token for cross-domain access' })
  @ApiResponse({ status: 200, description: 'Cross-domain access token issued' })
  async exchangeToken(@Body() dto: CrossDomainTokenExchangeDto) {
    return this.crossDomainService.exchangeTokenCrossDomain({
      sourceAccessToken: dto.sourceAccessToken,
      agentSpiffeId: dto.agentSpiffeId,
      sourceDomain: dto.sourceDomain,
      targetDomain: dto.targetDomain,
      requestedScopes: dto.requestedScopes,
      audience: dto.audience,
      correlationId: uuidv4(),
    });
  }

  // ─── Task 10.5: Identity Assertion Grant ─────────────────────────────────

  @Post('identity-assertion')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Identity assertion JWT authorization grant (optimized cross-domain)' })
  @ApiResponse({ status: 200, description: 'Access token issued via identity assertion' })
  async identityAssertionGrant(@Body() dto: IdentityAssertionGrantDto) {
    return this.crossDomainService.identityAssertionGrant({
      idToken: dto.idToken,
      agentSpiffeId: dto.agentSpiffeId,
      idpIssuer: dto.idpIssuer,
      targetDomain: dto.targetDomain,
      requestedScopes: dto.requestedScopes,
      audience: dto.audience,
      correlationId: uuidv4(),
    });
  }

  // ─── Foreign Authorization Server Management ─────────────────────────────

  @Get('servers')
  @ApiOperation({ summary: 'List registered foreign authorization servers' })
  @ApiResponse({ status: 200, description: 'List of foreign AS configurations' })
  async listForeignServers() {
    return this.crossDomainService.listForeignServers();
  }

  @Get('servers/:domain')
  @ApiOperation({ summary: 'Get a foreign authorization server configuration' })
  @ApiResponse({ status: 200, description: 'Foreign AS configuration' })
  async getForeignServer(@Param('domain') domain: string) {
    return this.crossDomainService.getForeignServer(domain);
  }

  @Post('servers')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register a foreign authorization server' })
  @ApiResponse({ status: 201, description: 'Foreign AS registered' })
  async registerForeignServer(@Body() dto: RegisterForeignAuthServerDto) {
    const serverId = uuidv4();
    this.crossDomainService.registerForeignServer({
      id: serverId,
      domain: dto.domain,
      name: dto.name,
      tokenEndpoint: dto.tokenEndpoint,
      authorizationEndpoint: dto.authorizationEndpoint,
      jwksEndpoint: dto.jwksEndpoint,
      issuer: dto.issuer,
      trustedForIdentityAssertion: dto.trustedForIdentityAssertion ?? false,
      clientId: dto.clientId,
      clientSecret: dto.clientSecret,
      supportedGrantTypes: dto.supportedGrantTypes || [],
      active: true,
    });
    return { id: serverId, domain: dto.domain, status: 'registered' };
  }

  @Delete('servers/:domain')
  @ApiOperation({ summary: 'Remove a foreign authorization server' })
  @ApiResponse({ status: 200, description: 'Foreign AS removed' })
  async removeForeignServer(@Param('domain') domain: string) {
    const removed = this.crossDomainService.removeForeignServer(domain);
    return { domain, removed };
  }

  // ─── Task 10.6: Cross-Domain Audit Trail ─────────────────────────────────

  @Get('exchanges')
  @ApiOperation({ summary: 'Query cross-domain exchange history' })
  @ApiResponse({ status: 200, description: 'Cross-domain exchange history' })
  async queryExchanges(
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('sourceDomain') sourceDomain?: string,
    @Query('targetDomain') targetDomain?: string,
    @Query('correlationId') correlationId?: string,
    @Query('limit') limit?: string,
    @Query('offset') offset?: string,
  ) {
    return this.crossDomainService.queryCrossDomainExchanges({
      agentSpiffeId,
      sourceDomain,
      targetDomain,
      correlationId,
      limit: limit ? parseInt(limit, 10) : undefined,
      offset: offset ? parseInt(offset, 10) : undefined,
    });
  }

  @Get('audit/:correlationId')
  @ApiOperation({ summary: 'Get cross-domain audit trail by correlation ID' })
  @ApiResponse({ status: 200, description: 'Full cross-domain audit trail' })
  async getCrossDomainAuditTrail(@Param('correlationId') correlationId: string) {
    return this.crossDomainService.getCrossDomainAuditTrail(correlationId);
  }
}
