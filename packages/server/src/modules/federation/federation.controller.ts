import {
  Controller,
  Get,
  Post,
  Patch,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { FederationService } from './federation.service';
import {
  EstablishFederationDto,
  UpdateFederationStatusDto,
  FederatedTokenExchangeDto,
  FederatedPolicyEvaluateDto,
  SignHttpMessageDto,
  VerifyHttpMessageSignatureDto,
} from './dto/federation.dto';

/**
 * FederationController — Sprint 20
 *
 * REST API for the cross-organizational federation subsystem.
 *
 * Endpoints:
 *   POST   /federation/trust-domains                — Task 20.1: Establish federation
 *   GET    /federation/trust-domains                — Task 20.6: List federations
 *   GET    /federation/trust-domains/:domain        — Task 20.6: Get federation
 *   POST   /federation/trust-domains/:domain/refresh — Task 20.1: Refresh bundle
 *   PATCH  /federation/trust-domains/:domain/status — Task 20.1: Update status
 *   POST   /federation/verify-spiffe-id             — Task 20.1: Verify cross-domain SPIFFE
 *   POST   /federation/token-exchange               — Task 20.2: Cross-domain token exchange
 *   GET    /federation/exchanges                    — Task 20.2: List exchanges
 *   POST   /federation/policy/evaluate              — Task 20.3: Evaluate federated policy
 *   GET    /federation/policy/stats                 — Task 20.3: Policy stats
 *   POST   /federation/audit/entries                — Task 20.4: Create audit entry
 *   GET    /federation/audit/chain/:correlationId   — Task 20.4: Get audit chain
 *   GET    /federation/audit/by-chain/:chainId      — Task 20.4: Get chain by chain ID
 *   POST   /federation/audit/verify/:chainId        — Task 20.4: Verify chain integrity
 *   GET    /federation/audit/entries                — Task 20.4: List audit entries
 *   POST   /federation/http-sig/sign                — Task 20.5: Sign HTTP message
 *   POST   /federation/http-sig/verify              — Task 20.5: Verify HTTP signature
 *   GET    /federation/http-sig/records             — Task 20.5: List signature records
 *   GET    /federation/admin/stats                  — Task 20.6: Admin statistics
 *   GET    /federation/admin/federated-agents       — Task 20.6: Federated agents
 *   POST   /federation/integration-test             — Sprint 20 integration test
 */
@Controller('federation')
export class FederationController {
  private readonly logger = new Logger(FederationController.name);

  constructor(private readonly federationService: FederationService) {}

  // ─── SPIRE Federation Trust Domains (Task 20.1) ───────────────────────────────

  @Post('trust-domains')
  @HttpCode(HttpStatus.CREATED)
  async establishFederation(@Body() dto: EstablishFederationDto) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.establishFederation(
      {
        trustDomain: dto.trustDomain,
        organizationName: dto.organizationName,
        bundleEndpointUrl: dto.bundleEndpointUrl,
        bundleEndpointProfile: dto.bundleEndpointProfile,
        trustLevel: dto.trustLevel as any,
        interOrgAgreementRef: dto.interOrgAgreementRef,
        allowedPaths: dto.allowedPaths,
        maxCrossDomainDelegationDepth: dto.maxCrossDomainDelegationDepth,
      },
      systemAgentId,
    );
  }

  @Get('trust-domains')
  async listFederations(
    @Query('page') page?: string,
    @Query('limit') limit?: string,
    @Query('status') status?: string,
    @Query('trustLevel') trustLevel?: string,
  ) {
    return this.federationService.listFederations({
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
      status,
      trustLevel,
    });
  }

  @Get('trust-domains/:domain')
  async getFederation(@Param('domain') domain: string) {
    return this.federationService.getFederation(decodeURIComponent(domain));
  }

  @Post('trust-domains/:domain/refresh')
  @HttpCode(HttpStatus.OK)
  async refreshTrustBundle(@Param('domain') domain: string) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.refreshTrustBundle(
      decodeURIComponent(domain),
      systemAgentId,
    );
  }

  @Patch('trust-domains/:domain/status')
  async updateFederationStatus(
    @Param('domain') domain: string,
    @Body() dto: UpdateFederationStatusDto,
  ) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.updateFederationStatus(
      decodeURIComponent(domain),
      dto.status,
      systemAgentId,
    );
  }

  @Post('verify-spiffe-id')
  @HttpCode(HttpStatus.OK)
  async verifyFederatedSpiffeId(
    @Body() body: { spiffeId: string; verifyingDomain: string },
  ) {
    return this.federationService.verifyFederatedSpiffeId(
      body.spiffeId,
      body.verifyingDomain,
    );
  }

  // ─── Cross-Domain Token Exchange (Task 20.2) ──────────────────────────────────

  @Post('token-exchange')
  @HttpCode(HttpStatus.OK)
  async exchangeFederatedToken(@Body() dto: FederatedTokenExchangeDto) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.exchangeFederatedToken(
      {
        sourceAccessToken: dto.sourceAccessToken,
        agentSpiffeId: dto.agentSpiffeId,
        sourceDomain: dto.sourceDomain,
        targetDomain: dto.targetDomain,
        requestedScopes: dto.requestedScopes,
        audience: dto.audience,
        correlationId: dto.correlationId ?? '',
        exchangeType: dto.exchangeType,
        idToken: dto.idToken,
        idpIssuer: dto.idpIssuer,
      },
      systemAgentId,
    );
  }

  @Get('exchanges')
  async listCrossDomainExchanges(
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('sourceDomain') sourceDomain?: string,
    @Query('targetDomain') targetDomain?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.federationService.listCrossDomainExchanges({
      agentSpiffeId,
      sourceDomain,
      targetDomain,
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
    });
  }

  // ─── Federated Policy Engine (Task 20.3) ─────────────────────────────────────

  @Post('policy/evaluate')
  @HttpCode(HttpStatus.OK)
  async evaluateFederatedPolicy(@Body() dto: FederatedPolicyEvaluateDto) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.evaluateFederatedPolicy(
      {
        agentSpiffeId: dto.agentSpiffeId,
        sourceDomain: dto.sourceDomain,
        resource: dto.resource,
        action: dto.action,
        requestedScopes: dto.requestedScopes,
        federationTrustLevel: dto.federationTrustLevel as any,
        isCrossDomain: true,
        attestationLevel: dto.attestationLevel as any,
        interOrgAgreementRef: dto.interOrgAgreementRef,
        correlationId: dto.correlationId,
      },
      systemAgentId,
    );
  }

  @Get('policy/stats')
  async getCrossDomainPolicyStats(@Query('since') since?: string) {
    const sinceDate = since ? new Date(since) : new Date(Date.now() - 24 * 60 * 60 * 1000);
    return this.federationService.getCrossDomainPolicyStats(sinceDate);
  }

  // ─── Cross-Domain Audit Correlation (Task 20.4) ───────────────────────────────

  @Post('audit/entries')
  @HttpCode(HttpStatus.CREATED)
  async createAuditEntry(
    @Body() body: {
      correlationId: string;
      crossDomainChainId: string;
      sourceDomain: string;
      targetDomain: string;
      federationId: string;
      agentSpiffeId: string;
      delegatedSubject?: string;
      action: string;
      resource: string;
      decision: 'ALLOW' | 'DENY' | 'ESCALATE';
      federationTrustLevel: string;
      sourceTokenFingerprint?: string;
      targetTokenFingerprint?: string;
      metadata?: Record<string, unknown>;
    },
  ) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.createCrossDomainAuditEntry({
      ...body,
      federationTrustLevel: body.federationTrustLevel as any,
      systemAgentId,
    });
  }

  @Get('audit/chain/:correlationId')
  async getAuditChain(@Param('correlationId') correlationId: string) {
    return this.federationService.getAuditChainByCorrelationId(correlationId);
  }

  @Get('audit/by-chain/:chainId')
  async getAuditChainByChainId(@Param('chainId') chainId: string) {
    return this.federationService.getAuditChainByChainId(chainId);
  }

  @Post('audit/verify/:chainId')
  @HttpCode(HttpStatus.OK)
  async verifyAuditChain(@Param('chainId') chainId: string) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.verifyAuditChain(chainId, systemAgentId);
  }

  @Get('audit/entries')
  async listAuditEntries(
    @Query('correlationId') correlationId?: string,
    @Query('crossDomainChainId') crossDomainChainId?: string,
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('sourceDomain') sourceDomain?: string,
    @Query('targetDomain') targetDomain?: string,
    @Query('since') since?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.federationService.listCrossDomainAuditEntries({
      correlationId,
      crossDomainChainId,
      agentSpiffeId,
      sourceDomain,
      targetDomain,
      since: since ? new Date(since) : undefined,
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 50,
    });
  }

  // ─── HTTP Message Signatures (Task 20.5) ─────────────────────────────────────

  @Post('http-sig/sign')
  @HttpCode(HttpStatus.OK)
  async signHttpMessage(@Body() dto: SignHttpMessageDto) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.signHttpMessage(
      {
        method: dto.method,
        url: dto.url,
        headers: dto.headers,
        agentSpiffeId: dto.agentSpiffeId,
        signingCredential: dto.signingCredential,
        signatureComponents: dto.signatureComponents as any,
      },
      systemAgentId,
      dto.correlationId,
    );
  }

  @Post('http-sig/verify')
  @HttpCode(HttpStatus.OK)
  async verifyHttpMessageSignature(@Body() dto: VerifyHttpMessageSignatureDto) {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.verifyHttpMessageSignature(
      {
        method: dto.method,
        url: dto.url,
        headers: dto.headers,
        verifyingDomain: dto.verifyingDomain,
        maxAgeSeconds: dto.maxAgeSeconds,
      },
      systemAgentId,
    );
  }

  @Get('http-sig/records')
  async listSignatureRecords(
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('operationType') operationType?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.federationService.listSignatureRecords({
      agentSpiffeId,
      operationType,
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
    });
  }

  // ─── Admin Console (Task 20.6) ────────────────────────────────────────────────

  @Get('admin/stats')
  async getAdminStats() {
    return this.federationService.getAdminStats();
  }

  @Get('admin/federated-agents')
  async getFederatedAgents(
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.federationService.getFederatedAgents({
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
    });
  }

  // ─── Integration Test ─────────────────────────────────────────────────────────

  @Post('integration-test')
  @HttpCode(HttpStatus.OK)
  async runIntegrationTest() {
    const systemAgentId = await this.getSystemAgentId();
    return this.federationService.runIntegrationTest(systemAgentId);
  }

  // ─── Helpers ─────────────────────────────────────────────────────────────────

  private async getSystemAgentId(): Promise<string> {
    return '00000000-0000-0000-0000-000000000000';
  }
}
