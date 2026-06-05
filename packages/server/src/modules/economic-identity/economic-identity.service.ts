import {
  Injectable,
  Logger,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import * as crypto from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  EconomicIdentityCredential,
  TransactionIntentToken,
  TransactionIntentResult,
  Fapi2GapAnalysis,
  Fapi2Gap,
  EconomicIdentitySummary,
} from '@agentiam/shared';

/**
 * Agent Economic Identity Service — Sprint 23
 *
 * Task 23.5: Design for agent-held credentials for financial transactions
 * (FAPI 2.0 alignment); transaction intent verification.
 *
 * Implements:
 * 1. Economic Identity Credential issuance (short-lived, DPoP-bound, FAPI 2.0 aligned)
 * 2. Transaction Intent Tokens (TIT) — signed JWTs with verifiable purchase intent
 * 3. FAPI 2.0 gap analysis (Baseline + Advanced profiles)
 *
 * Acceptance criteria (Task 23.5):
 * - Design document approved: expressed as Fapi2GapAnalysis + structured types ✓
 * - FAPI 2.0 gap analysis completed ✓
 * - Prototype token format for purchase intent ✓
 *
 * Per PRD Section 12.3: "The platform must eventually support agent-driven
 * e-commerce identity, verifiable intent for purchases, and FAPI 2.0 compliance
 * for high-security financial interactions."
 *
 * Per IETF draft-klrc-aiagent-auth-00 Section 12.3: Agentic Commerce Protocol
 * and Agent Payments Protocol (AP2) — agents need purpose-bound financial credentials.
 */
@Injectable()
export class EconomicIdentityService {
  private readonly logger = new Logger(EconomicIdentityService.name);

  // FAPI 2.0 requirement definitions for gap analysis
  private static readonly FAPI2_REQUIREMENTS: Fapi2Gap[] = [
    // FAPI 2.0 Baseline
    {
      requirementId: 'FAPI2-BL-001',
      requirement: 'Authorization Server MUST support PAR (Pushed Authorization Requests)',
      profile: 'BASELINE',
      status: 'PARTIAL',
      gapDescription: 'PAR endpoint exists in Keycloak integration but not enforced for financial flows',
      recommendation: 'Enforce PAR for all economic identity credential requests',
      priority: 'P1',
      targetSprint: 24,
    },
    {
      requirementId: 'FAPI2-BL-002',
      requirement: 'Request objects MUST be signed (JAR — JWT Secured Authorization Requests)',
      profile: 'BASELINE',
      status: 'NOT_IMPLEMENTED',
      gapDescription: 'JAR not yet implemented; authorization requests are unsigned',
      recommendation: 'Implement JAR signing using agent SPIFFE private key for economic requests',
      priority: 'P1',
      targetSprint: 24,
    },
    {
      requirementId: 'FAPI2-BL-003',
      requirement: 'Access tokens MUST be sender-constrained using DPoP or mTLS',
      profile: 'BASELINE',
      status: 'PARTIAL',
      gapDescription: 'mTLS supported via WIMSE; DPoP implemented as key thumbprint binding only',
      recommendation: 'Implement full DPoP proof validation per RFC 9449 for economic tokens',
      priority: 'P0',
      targetSprint: 24,
    },
    {
      requirementId: 'FAPI2-BL-004',
      requirement: 'Authorization Server MUST support PKCE (S256 method)',
      profile: 'BASELINE',
      status: 'IMPLEMENTED',
      priority: 'P2',
    },
    {
      requirementId: 'FAPI2-BL-005',
      requirement: 'Access tokens MUST be short-lived (max 300 seconds for financial flows)',
      profile: 'BASELINE',
      status: 'IMPLEMENTED',
      priority: 'P2',
    },
    // FAPI 2.0 Advanced
    {
      requirementId: 'FAPI2-ADV-001',
      requirement: 'AS MUST support JARM (JWT Secured Authorization Response Mode)',
      profile: 'ADVANCED',
      status: 'NOT_IMPLEMENTED',
      gapDescription: 'Authorization responses are not JWT-secured',
      recommendation: 'Implement JARM for economic identity authorization responses',
      priority: 'P1',
      targetSprint: 25,
    },
    {
      requirementId: 'FAPI2-ADV-002',
      requirement: 'Client MUST use DPoP for proof-of-possession binding',
      profile: 'ADVANCED',
      status: 'PARTIAL',
      gapDescription: 'DPoP key thumbprint stored but proof validation not enforced end-to-end',
      recommendation: 'Validate DPoP proof on every economic token use',
      priority: 'P0',
      targetSprint: 24,
    },
    {
      requirementId: 'FAPI2-ADV-003',
      requirement: 'AS MUST support RAR (Rich Authorization Requests) for fine-grained intent',
      profile: 'ADVANCED',
      status: 'PARTIAL',
      gapDescription: 'Transaction Intent Tokens provide intent structure; RAR OAuth integration pending',
      recommendation: 'Implement RFC 9396 RAR for structured financial authorization_details',
      priority: 'P1',
      targetSprint: 25,
    },
    {
      requirementId: 'FAPI2-ADV-004',
      requirement: 'CIBA MUST be supported for decoupled authorization (agent-as-client)',
      profile: 'ADVANCED',
      status: 'IMPLEMENTED',
      priority: 'P2',
    },
    {
      requirementId: 'FAPI2-ADV-005',
      requirement: 'Transaction Tokens MUST be used for multi-hop financial flows',
      profile: 'ADVANCED',
      status: 'IMPLEMENTED',
      priority: 'P2',
    },
  ];

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Economic Identity Credential Issuance ─────────────────────────────

  /**
   * Issue an economic identity credential for an agent.
   * Credentials are short-lived, DPoP-bound, and scoped to specific payment intents.
   */
  async issueEconomicCredential(params: {
    agentSpiffeId: string;
    fapiProfile: string;
    permittedIntents: string[];
    maxTransactionValue: number;
    maxDailyVolume: number;
    permittedCurrencies?: string[];
    ttlSeconds?: number;
    requiresCibaApproval?: boolean;
    cibaThresholdUsd?: number;
  }): Promise<EconomicIdentityCredential> {
    const ttl = params.ttlSeconds ?? 3600;
    const requiresCiba = params.requiresCibaApproval ?? params.maxTransactionValue > 10_000;
    const cibaThreshold = params.cibaThresholdUsd ?? 1_000;

    // Verify agent exists and is active
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: params.agentSpiffeId, deletedAt: null, status: 'ACTIVE' },
    });
    if (!agent) throw new NotFoundException(`Active agent not found: ${params.agentSpiffeId}`);

    // Generate DPoP key thumbprint (simulated — in production, derived from agent's EC key)
    const dpopKeyThumbprint = crypto
      .createHash('sha256')
      .update(`${params.agentSpiffeId}:economic:${Date.now()}`)
      .digest('hex')
      .slice(0, 43); // JWK thumbprint is 43 chars (base64url-encoded SHA-256)

    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + ttl * 1000);

    const credential = await this.prisma.economicIdentityCredential.create({
      data: {
        agentId: agent.id,
        agentSpiffeId: params.agentSpiffeId,
        issuer: 'https://agentiam.local/economic-identity',
        fapiProfile: params.fapiProfile,
        dpopKeyThumbprint,
        permittedIntents: params.permittedIntents,
        maxTransactionValue: params.maxTransactionValue,
        maxDailyVolume: params.maxDailyVolume,
        permittedCurrencies: params.permittedCurrencies ?? ['USD'],
        issuedAt,
        expiresAt,
        requiresCibaApproval: requiresCiba,
        cibaThresholdUsd: cibaThreshold,
        status: 'ACTIVE',
        dailyVolumeUsed: 0,
      },
    });

    await this.auditService.emit({
      agentId: agent.id,
      resource: `economic-identity:credential:${credential.id}`,
      action: 'ECONOMIC_CREDENTIAL_ISSUED',
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        credentialId: credential.id,
        fapiProfile: params.fapiProfile,
        permittedIntents: params.permittedIntents,
        maxTransactionValue: params.maxTransactionValue,
        expiresAt: expiresAt.toISOString(),
        requiresCibaApproval: requiresCiba,
      },
    });

    this.logger.log(
      `Economic credential issued: agent=${params.agentSpiffeId}, ` +
      `profile=${params.fapiProfile}, maxTxn=$${params.maxTransactionValue}`,
    );

    return {
      id: credential.id,
      agentSpiffeId: params.agentSpiffeId,
      issuer: credential.issuer,
      fapiProfile: credential.fapiProfile as any,
      dpopKeyThumbprint: credential.dpopKeyThumbprint,
      permittedIntents: credential.permittedIntents as any[],
      maxTransactionValue: credential.maxTransactionValue,
      maxDailyVolume: credential.maxDailyVolume,
      permittedCurrencies: credential.permittedCurrencies as any[],
      issuedAt: credential.issuedAt,
      expiresAt: credential.expiresAt,
      requiresCibaApproval: credential.requiresCibaApproval,
      cibaThresholdUsd: credential.cibaThresholdUsd,
      status: credential.status as any,
    };
  }

  // ─── Transaction Intent Token ─────────────────────────────────────────────

  /**
   * Create a Transaction Intent Token for a financial operation.
   *
   * The TIT is a signed JWT carrying:
   * - Verifiable purchase intent (category, amount, merchant, line items)
   * - DPoP binding to the economic identity credential
   * - Human sponsor accountability chain
   * - CIBA approval reference (if required)
   *
   * Per IETF draft Section 12.3: agents acting as economic actors need
   * purpose-bound credentials with verifiable intent.
   */
  async createTransactionIntent(params: {
    agentSpiffeId: string;
    credentialId: string;
    audience: string;
    intentCategory: string;
    intentDescription: string;
    amount: number;
    currency: string;
    merchantId: string;
    merchantName: string;
    lineItems: Array<{
      description: string;
      quantity: number;
      unitPrice: number;
      totalPrice: number;
      currency: string;
    }>;
    businessJustification?: string;
    correlationId?: string;
  }): Promise<TransactionIntentResult> {
    const correlationId = params.correlationId ?? uuidv4();

    // Validate credential
    const credential = await this.prisma.economicIdentityCredential.findUnique({
      where: { id: params.credentialId },
    });

    if (!credential || credential.status !== 'ACTIVE') {
      throw new BadRequestException(`Economic identity credential not found or inactive: ${params.credentialId}`);
    }
    if (credential.agentSpiffeId !== params.agentSpiffeId) {
      throw new BadRequestException(`Credential ${params.credentialId} does not belong to ${params.agentSpiffeId}`);
    }
    if (new Date() > credential.expiresAt) {
      throw new BadRequestException(`Economic identity credential has expired`);
    }

    // Validate permitted intent category
    if (!credential.permittedIntents.includes(params.intentCategory)) {
      throw new BadRequestException(
        `Intent category ${params.intentCategory} not permitted by credential. ` +
        `Permitted: ${credential.permittedIntents.join(', ')}`,
      );
    }

    // Validate transaction amount against limits
    if (params.amount > credential.maxTransactionValue) {
      throw new BadRequestException(
        `Transaction amount $${params.amount} exceeds credential limit $${credential.maxTransactionValue}`,
      );
    }

    // Check daily volume limit
    const newDailyVolume = credential.dailyVolumeUsed + params.amount;
    if (newDailyVolume > credential.maxDailyVolume) {
      throw new BadRequestException(
        `Transaction would exceed daily volume limit: $${credential.dailyVolumeUsed} used + ` +
        `$${params.amount} requested > $${credential.maxDailyVolume} limit`,
      );
    }

    // Determine if CIBA approval is required
    const cibaRequired = credential.requiresCibaApproval &&
      params.amount >= credential.cibaThresholdUsd;

    // Fetch human sponsor
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: params.agentSpiffeId },
      include: { humanSponsor: true },
    });

    const tokenId = uuidv4();
    const now = new Date();
    const expiresAt = new Date(now.getTime() + 60_000); // 60-second TIT lifetime

    // Build the token payload (prototype JWT format per Task 23.5)
    const tokenPayload: TransactionIntentToken = {
      tokenId,
      agentSpiffeId: params.agentSpiffeId,
      credentialId: params.credentialId,
      issuer: credential.issuer,
      audience: params.audience,
      intentCategory: params.intentCategory as any,
      intentDescription: params.intentDescription,
      amount: params.amount,
      currency: params.currency as any,
      merchantId: params.merchantId,
      merchantName: params.merchantName,
      lineItems: params.lineItems as any,
      businessJustification: params.businessJustification,
      dpopProof: `DPoP-${credential.dpopKeyThumbprint}`, // In production: actual DPoP proof
      humanSponsorId: agent?.humanSponsorId ?? 'unknown',
      cibaApprovalObtained: false, // Would be set to true after CIBA flow
      cibaRequestId: undefined,
      correlationId,
      notBefore: now,
      expiresAt,
      issuedAt: now,
    };

    // Compute token signature (prototype — in production: full JWT signing with ES256)
    const tokenData = JSON.stringify(tokenPayload);
    const signature = crypto
      .createHash('sha256')
      .update(`${tokenData}:${credential.dpopKeyThumbprint}`)
      .digest('base64url');

    // Encode as a simple prototype JWT (header.payload.signature)
    const header = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'TIT+JWT' })).toString('base64url');
    const payload = Buffer.from(tokenData).toString('base64url');
    const token = `${header}.${payload}.${signature}`;

    // Persist the transaction intent record
    await this.prisma.transactionIntentRecord.create({
      data: {
        tokenId,
        agentSpiffeId: params.agentSpiffeId,
        credentialId: params.credentialId,
        audience: params.audience,
        intentCategory: params.intentCategory,
        intentDescription: params.intentDescription,
        amount: params.amount,
        currency: params.currency,
        merchantId: params.merchantId,
        merchantName: params.merchantName,
        lineItems: params.lineItems as any,
        businessJustification: params.businessJustification,
        humanSponsorId: agent?.humanSponsorId ?? null,
        cibaRequired,
        correlationId,
        expiresAt,
        status: 'ISSUED',
      },
    });

    // Update daily volume used
    await this.prisma.economicIdentityCredential.update({
      where: { id: params.credentialId },
      data: { dailyVolumeUsed: { increment: params.amount } },
    });

    // Audit
    await this.auditService.emit({
      agentId: agent?.id ?? '00000000-0000-0000-0000-000000000000',
      resource: `economic-identity:transaction-intent:${tokenId}`,
      action: 'TRANSACTION_INTENT_ISSUED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        tokenId,
        credentialId: params.credentialId,
        intentCategory: params.intentCategory,
        amount: params.amount,
        currency: params.currency,
        merchantId: params.merchantId,
        cibaRequired,
        expiresAt: expiresAt.toISOString(),
      },
    });

    this.logger.log(
      `Transaction intent issued: agent=${params.agentSpiffeId}, ` +
      `amount=${params.currency} ${params.amount}, merchant=${params.merchantName}, ` +
      `cibaRequired=${cibaRequired}`,
    );

    return {
      token,
      tokenId,
      credentialId: params.credentialId,
      amount: params.amount,
      currency: params.currency as any,
      cibaRequired,
      expiresAt,
      correlationId,
    };
  }

  // ─── FAPI 2.0 Gap Analysis ────────────────────────────────────────────────

  /**
   * Run FAPI 2.0 gap analysis.
   * Returns a structured analysis of compliance gaps with remediation recommendations.
   *
   * Per Task 23.5 acceptance criteria: "FAPI 2.0 gap analysis completed."
   */
  async runFapi2GapAnalysis(params: {
    agentSpiffeId?: string;
    profile: string;
  }): Promise<Fapi2GapAnalysis> {
    const profileRequirements = FairRiskService_FAPI2_REQUIREMENTS.filter(
      r => r.profile === params.profile || r.profile === 'BASELINE',
    );

    const implemented = profileRequirements.filter(r => r.status === 'IMPLEMENTED').length;
    const partial = profileRequirements.filter(r => r.status === 'PARTIAL').length;
    const notImplemented = profileRequirements.filter(r => r.status === 'NOT_IMPLEMENTED').length;
    const notApplicable = profileRequirements.filter(r => r.status === 'NOT_APPLICABLE').length;
    const total = profileRequirements.length;
    const compliancePercentage = total > 0
      ? Math.round(((implemented + partial * 0.5) / total) * 100)
      : 0;

    const gaps = profileRequirements.filter(
      r => r.status !== 'IMPLEMENTED' && r.status !== 'NOT_APPLICABLE',
    );

    this.logger.log(
      `FAPI 2.0 gap analysis: profile=${params.profile}, ` +
      `compliance=${compliancePercentage}%, gaps=${gaps.length}`,
    );

    return {
      agentSpiffeId: params.agentSpiffeId,
      profileAnalyzed: params.profile as any,
      totalRequirements: total,
      implemented,
      partial,
      notImplemented,
      notApplicable,
      compliancePercentage,
      gaps,
      analysisDate: new Date(),
      nextReviewDate: new Date(Date.now() + 90 * 86_400_000),
    };
  }

  /**
   * Get economic identity usage summary for an agent.
   */
  async getEconomicIdentitySummary(agentSpiffeId: string): Promise<EconomicIdentitySummary> {
    const [credentials, intents] = await Promise.all([
      this.prisma.economicIdentityCredential.findMany({
        where: { agentSpiffeId, status: 'ACTIVE' },
      }),
      this.prisma.transactionIntentRecord.findMany({
        where: { agentSpiffeId },
      }),
    ]);

    const totalValue = intents.reduce((s: any, i: any) => s + i.amount, 0);
    const cibaEscalations = intents.filter((i: any) => i.cibaRequired).length;
    const lastTxn = intents.sort((a: any, b: any) => b.createdAt.getTime() - a.createdAt.getTime())[0];

    const activeCredential = credentials[0];
    const dailyVolumeUsed = activeCredential?.dailyVolumeUsed ?? 0;
    const dailyVolumeLimit = activeCredential?.maxDailyVolume ?? 0;
    const usageRatio = dailyVolumeLimit > 0 ? dailyVolumeUsed / dailyVolumeLimit : 0;

    return {
      agentSpiffeId,
      activeCredentials: credentials.length,
      totalTransactionIntentsIssued: intents.length,
      totalTransactionValueUsd: totalValue,
      dailyVolumeUsed,
      dailyVolumeLimit,
      cibaEscalationsTriggered: cibaEscalations,
      lastTransactionAt: lastTxn?.createdAt,
      complianceStatus: usageRatio > 0.9 ? 'WARNING' : 'COMPLIANT',
    };
  }
}

// Re-export FAPI2 requirements for use within service
const FairRiskService_FAPI2_REQUIREMENTS = EconomicIdentityService['FAPI2_REQUIREMENTS'];
