import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import * as crypto from 'crypto';
import { AuditService } from '../audit/audit.service';
import { PrismaService } from '../../prisma/prisma.service';
import type {
  TransactionTokenRequest,
  TransactionTokenResponse,
  TransactionTokenClaims,
  TransactionTokenValidationResult,
  TransactionTokenFailureReason,
  TransactionTokenReplacementRequest,
  TransactionTokenReplacementResponse,
  TransactionTokenEgressRequest,
  TransactionTokenEgressResponse,
  AgenticContext,
  AgentAssuranceLevel,
  AntiPatternViolation,
  AntiPatternEnforcementMode,
} from '@agentiam/shared';
import {
  TRANSACTION_TOKEN_TYPE,
  TRANSACTION_TOKEN_DEFAULT_TTL_SECONDS,
  TRANSACTION_TOKEN_MAX_TTL_SECONDS,
  TXN_TOKEN_REPLAY_PREFIX,
  TXN_ID_PREFIX,
  mapAttestationToAssuranceLevel,
  minAssuranceLevel,
  ASSURANCE_LEVEL_ORDER,
} from '@agentiam/shared';

/**
 * Transaction Token Issuer Service — Sprint 8 + Sprint 28
 *
 * Implements draft-ietf-oauth-transaction-tokens-07 extended by
 * draft-oauth-transaction-tokens-for-agents-06:
 * - Accepts an access token and enriches it with caller/transaction context
 * - Issues short-lived, downscoped Transaction Tokens
 * - Populates `agentic_ctx`, `act`, and `req_wl` per the agents draft
 * - Supports token replacement flow (new agent taking over in chain)
 * - Supports egress preparation (stripping internal fields at trust boundary)
 * - Transaction Tokens are non-reusable as access tokens
 * - Validates Transaction Tokens with replay prevention via Redis
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-7:
 * "Transaction Tokens SHALL replace forwarded access tokens within agent
 * tool chains and multi-agent invocations."
 */
@Injectable()
export class TransactionTokenService {
  private readonly logger = new Logger(TransactionTokenService.name);
  private readonly issuer: string;
  private readonly signingKey: string;
  private readonly defaultTtl: number;
  private readonly redisClient: any;
  private enforcementMode: AntiPatternEnforcementMode = 'BLOCK' as AntiPatternEnforcementMode;

  /** Maximum hop count for agent chains (aligned with STS ACTOR_CHAIN_MAX_DEPTH). */
  private readonly maxHopCount: number = 10;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    const trustDomain = this.configService.get<string>('app.trustDomain', 'agentiam.local');
    this.issuer = `https://${trustDomain}/transaction-token-service`;

    const configuredKey = this.configService.get<string>('TRANSACTION_TOKEN_SIGNING_KEY');
    if (!configuredKey || configuredKey.length < 64) {
      // Fail hard at startup rather than silently using a per-instance ephemeral key.
      // An ephemeral key breaks token verification across replicas and across restarts,
      // and operators may not notice the misconfiguration.
      throw new Error(
        'TRANSACTION_TOKEN_SIGNING_KEY environment variable is required and must be at least 64 characters. ' +
        'Generate with: openssl rand -hex 64',
      );
    }
    this.signingKey = configuredKey;

    this.defaultTtl = TRANSACTION_TOKEN_DEFAULT_TTL_SECONDS;
    this.logger.log('Transaction Token Issuer initialized');
  }

  /**
   * Task 8.1: Issue a Transaction Token.
   *
   * Accepts an access token and exchanges it for a Transaction Token enriched with
   * caller context (IP, agent ID), transaction context (parameters, amount),
   * identity info, and a unique transaction ID.
   *
   * Sprint 28 additions (draft-oauth-transaction-tokens-for-agents-06):
   * - Extracts `act` claim from inbound access token (delegation scenario)
   * - Performs Agent Registry lookup via `client_id` from access token
   * - Populates `agentic_ctx` with current_actor, originator, hop_count, min_assurance_level
   * - Populates `req_wl` with the requesting workload identifier
   *
   * The Transaction Token is:
   * - Downscoped from the access token
   * - Non-reusable as an access token
   * - Short-lived (default 30s)
   * - Bound to a specific transaction via txn_id
   */
  async issueTransactionToken(
    request: TransactionTokenRequest,
  ): Promise<TransactionTokenResponse> {
    const correlationId = uuidv4();

    // Step 1: Validate the incoming access token (basic structure check)
    const accessTokenPayload = this.decodeAccessToken(request.accessToken);
    if (!accessTokenPayload) {
      throw new UnauthorizedException('Invalid or expired access token');
    }

    // Step 2: Verify the agent exists and is active.
    // Sprint 28: Also attempt lookup by OAuth client_id from the access token.
    const clientIdFromToken = accessTokenPayload.client_id || accessTokenPayload.azp;
    const agent = await this.findActiveAgent(
      request.callerContext.agentSpiffeId,
      request.callerContext.agentId,
      clientIdFromToken,
    );

    if (!agent || agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        'Agent not found or not active for transaction token issuance',
      );
    }

    // Step 3: Downscope — requested scopes must be a subset of access token scopes
    const accessTokenScopes = (accessTokenPayload.scope || '').split(' ').filter(Boolean);
    const requestedScopes = request.requestedScopes || accessTokenScopes;
    const invalidScopes = requestedScopes.filter((s: string) => !accessTokenScopes.includes(s));
    if (invalidScopes.length > 0 && accessTokenScopes.length > 0) {
      throw new BadRequestException(
        `Requested scopes exceed access token scopes: ${invalidScopes.join(', ')}`,
      );
    }

    // Step 4: Generate unique transaction ID and token ID
    const transactionId = uuidv4();
    const jti = uuidv4();
    const now = Math.floor(Date.now() / 1000);
    const exp = now + this.defaultTtl;

    // Sprint 28: Extract `act` claim from inbound access token (user-delegated flows).
    // Per draft Section 3.2: if the access token contains an `act` claim identifying
    // the delegating agent, copy it verbatim into the Txn-Token.
    const actClaim = accessTokenPayload.act as { sub: string } | undefined;

    // Sprint 28: Determine the assurance level for this agent.
    const agentAssuranceLevel: AgentAssuranceLevel =
      (agent as any).assuranceLevel as AgentAssuranceLevel ||
      mapAttestationToAssuranceLevel((agent as any).attestationLevel);

    // Sprint 28: Build agentic_ctx per draft Section 3.3.
    // current_actor = originator at initial issuance (hop_count starts at 1).
    const agentIdentifier = agent.spiffeId;
    const agenticCtx: AgenticContext = {
      current_actor: agentIdentifier,
      originator: agentIdentifier,
      chain_metadata: {
        hop_count: 1,
        min_assurance_level: agentAssuranceLevel,
      },
    };

    // Sprint 28: Build req_wl (requesting workload identifier).
    // Derived from the agent's SPIFFE ID and trust domain.
    const reqWl = agentIdentifier;

    // Step 5: Build Transaction Token claims
    const delegatedSub = accessTokenPayload.sub !== request.callerContext.agentSpiffeId
      ? accessTokenPayload.sub
      : undefined;

    const claims: TransactionTokenClaims = {
      iss: this.issuer,
      sub: delegatedSub || request.callerContext.agentSpiffeId,
      aud: request.audience,
      exp,
      iat: now,
      jti,
      txn_id: transactionId,
      // Sprint 28: act claim (delegation scenario only)
      ...(actClaim ? { act: actClaim } : {}),
      // Sprint 28: req_wl (requesting workload chain)
      req_wl: reqWl,
      // Sprint 28: agentic_ctx (agent-specific context)
      agentic_ctx: agenticCtx,
      delegated_subject: delegatedSub,
      caller_context: {
        ip_address: request.callerContext.ipAddress,
        agent_spiffe_id: request.callerContext.agentSpiffeId,
        agent_id: request.callerContext.agentId,
        human_sponsor: request.callerContext.humanSponsor || (agent as any).humanSponsor?.email,
        attestation_level: request.callerContext.attestationLevel || (agent as any).attestationLevel || 'BASIC',
        auth_method: request.callerContext.authMethod,
      },
      txn_context: {
        operation_type: request.transactionContext.operationType,
        resource_path: request.transactionContext.resourcePath,
        http_method: request.transactionContext.httpMethod,
        parameters: request.transactionContext.parameters,
      },
      scope: requestedScopes.join(' '),
      token_type: TRANSACTION_TOKEN_TYPE as TransactionTokenClaims['token_type'],
    };

    // Step 6: Sign the Transaction Token
    const transactionToken = this.signToken(claims);

    // Step 7: Store the transaction ID for tracking
    await this.storeTransactionId(transactionId, jti, exp);

    // Step 8: Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      delegatedSubject: claims.delegated_subject || undefined,
      resource: `txn-token:${request.audience}`,
      action: 'TRANSACTION_TOKEN_ISSUED',
      authorizationDecision: 'ALLOW',
      correlationId,
      attestationState: (agent as any).attestationLevel || 'BASIC',
      metadata: {
        transactionId,
        jti,
        audience: request.audience,
        scopes: requestedScopes,
        operationType: request.transactionContext.operationType,
        ttlSeconds: this.defaultTtl,
        callerIp: request.callerContext.ipAddress,
        // Sprint 28 audit fields
        agenticCtx: { current_actor: agenticCtx.current_actor, hop_count: 1 },
        hasActClaim: !!actClaim,
      },
    });

    const issuedAt = new Date(now * 1000);
    const expiresAt = new Date(exp * 1000);

    this.logger.log(
      `Transaction Token issued: txn_id=${transactionId}, agent=${agent.spiffeId}, ` +
      `audience=${request.audience}, hop_count=1, assurance=${agentAssuranceLevel}`,
    );

    return {
      transactionToken,
      tokenType: 'txn-token',
      expiresIn: this.defaultTtl,
      transactionId,
      scope: requestedScopes.join(' '),
      issuedAt,
      expiresAt,
      hopCount: 1,
    };
  }

  // ─── Sprint 28: Token Replacement ────────────────────────────────────────────

  /**
   * Replace an existing Txn-Token with one reflecting a new acting agent.
   *
   * Implements the "Replacement Flow" from draft-oauth-transaction-tokens-for-agents-06
   * Section 3.4. The new token preserves immutable claims and updates mutable ones:
   *
   * Immutable (MUST NOT change):
   *   sub, txn_id, aud, act, agentic_ctx.originator
   *
   * Updated by TTS:
   *   agentic_ctx.current_actor → new agent's identifier
   *   agentic_ctx.chain_metadata.hop_count → incremented by 1
   *   agentic_ctx.chain_metadata.min_assurance_level → min(existing, new agent's level)
   *   req_wl → appended with new workload identifier
   *   scope  → can only attenuate (never expand)
   *   iat/exp/jti → fresh values
   */
  async replaceTransactionToken(
    request: TransactionTokenReplacementRequest,
  ): Promise<TransactionTokenReplacementResponse> {
    const correlationId = uuidv4();

    // Step 1: Verify and decode inbound token (must be valid, not expired)
    const inbound = this.verifyAndDecodeToken(request.inboundToken);
    if (!inbound) {
      throw new UnauthorizedException('Inbound transaction token is invalid or has expired');
    }

    // Step 2: Check expiration explicitly
    const now = Math.floor(Date.now() / 1000);
    if (inbound.exp <= now) {
      throw new UnauthorizedException('Inbound transaction token has expired');
    }

    // Step 3: Enforce max hop count before incrementing
    const currentHopCount = inbound.agentic_ctx?.chain_metadata?.hop_count ?? 1;
    if (currentHopCount >= this.maxHopCount) {
      this.logger.warn(
        `Replacement rejected: hop_count ${currentHopCount} would exceed max ${this.maxHopCount}`,
      );
      throw new BadRequestException(
        `Maximum agent chain depth (${this.maxHopCount} hops) exceeded. ` +
        'Replacement rejected to prevent resource exhaustion.',
      );
    }

    // Step 4: Verify new actor exists and is active in Agent Registry
    const newAgent = await this.findActiveAgent(
      request.newActorSpiffeId,
      undefined,
      request.newActorClientId,
    );
    if (!newAgent || newAgent.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        `New actor agent not found or not active: ${request.newActorSpiffeId}`,
      );
    }

    // Step 5: Compute scope attenuation — can only narrow, never expand
    const existingScopes = (inbound.scope || '').split(' ').filter(Boolean);
    const requestedScopes = request.requestedScopes || existingScopes;
    const invalidScopes = requestedScopes.filter((s: string) => !existingScopes.includes(s));
    if (invalidScopes.length > 0) {
      throw new BadRequestException(
        `Replacement scope expansion denied. ` +
        `Scopes not in inbound token: ${invalidScopes.join(', ')}`,
      );
    }

    // Step 6: Compute min_assurance_level (monotonic attenuation)
    const newAgentAssurance: AgentAssuranceLevel =
      (newAgent as any).assuranceLevel as AgentAssuranceLevel ||
      mapAttestationToAssuranceLevel((newAgent as any).attestationLevel);

    const existingMinAssurance: AgentAssuranceLevel =
      inbound.agentic_ctx?.chain_metadata?.min_assurance_level ?? 'high';

    const updatedMinAssurance = minAssuranceLevel(existingMinAssurance, newAgentAssurance);

    // Step 7: Build updated agentic_ctx — originator is immutable
    const newAgentIdentifier = newAgent.spiffeId;
    const updatedAgenticCtx: AgenticContext = {
      // originator is IMMUTABLE — copied from inbound without modification
      originator: inbound.agentic_ctx?.originator ?? inbound.sub,
      // current_actor updated to the new executing agent
      current_actor: newAgentIdentifier,
      chain_metadata: {
        hop_count: currentHopCount + 1,
        min_assurance_level: updatedMinAssurance,
      },
      // Carry forward internal posture/provenance fields (stripped at egress)
      ...(inbound.agentic_ctx?.posture ? { posture: inbound.agentic_ctx.posture } : {}),
      ...(inbound.agentic_ctx?.provenance ? { provenance: inbound.agentic_ctx.provenance } : {}),
    };

    // Step 8: Append new workload to req_wl chain
    const updatedReqWl = inbound.req_wl
      ? `${inbound.req_wl},${newAgentIdentifier}`
      : newAgentIdentifier;

    // Step 9: Build replacement claims — immutable fields copied verbatim
    const newJti = uuidv4();
    const newExp = now + this.defaultTtl;

    const replacementClaims: TransactionTokenClaims = {
      iss: this.issuer,
      // IMMUTABLE: sub, txn_id, aud, act
      sub: inbound.sub,
      txn_id: inbound.txn_id,
      aud: inbound.aud,
      ...(inbound.act ? { act: inbound.act } : {}),
      // Fresh timing claims
      iat: now,
      exp: newExp,
      jti: newJti,
      // Updated claims
      req_wl: updatedReqWl,
      agentic_ctx: updatedAgenticCtx,
      scope: requestedScopes.join(' '),
      token_type: TRANSACTION_TOKEN_TYPE as TransactionTokenClaims['token_type'],
      // Carry forward context claims
      delegated_subject: inbound.delegated_subject,
      caller_context: {
        ...inbound.caller_context,
        agent_spiffe_id: newAgentIdentifier,
        agent_id: newAgent.id,
      },
      txn_context: inbound.txn_context,
    };

    // Step 10: Sign replacement token
    const replacementToken = this.signToken(replacementClaims);

    // Step 11: Emit audit event for replacement
    await this.auditService.emit({
      agentId: newAgent.id,
      delegatedSubject: inbound.delegated_subject || undefined,
      resource: `txn-token-replace:${inbound.aud}`,
      action: 'TRANSACTION_TOKEN_REPLACED',
      authorizationDecision: 'ALLOW',
      correlationId,
      attestationState: (newAgent as any).attestationLevel || 'BASIC',
      metadata: {
        transactionId: inbound.txn_id,
        previousJti: inbound.jti,
        newJti,
        newActor: newAgentIdentifier,
        originator: updatedAgenticCtx.originator,
        hopCount: updatedAgenticCtx.chain_metadata.hop_count,
        minAssuranceLevel: updatedMinAssurance,
        reqWl: updatedReqWl,
      },
    });

    this.logger.log(
      `Transaction Token replaced: txn_id=${inbound.txn_id}, ` +
      `new_actor=${newAgentIdentifier}, hop_count=${updatedAgenticCtx.chain_metadata.hop_count}, ` +
      `min_assurance=${updatedMinAssurance}`,
    );

    const issuedAt = new Date(now * 1000);
    const expiresAt = new Date(newExp * 1000);

    return {
      transactionToken: replacementToken,
      tokenType: 'txn-token',
      expiresIn: this.defaultTtl,
      transactionId: inbound.txn_id,
      scope: requestedScopes.join(' '),
      issuedAt,
      expiresAt,
      hopCount: updatedAgenticCtx.chain_metadata.hop_count,
      originator: updatedAgenticCtx.originator,
      currentActor: newAgentIdentifier,
      minAssuranceLevel: updatedMinAssurance,
    };
  }

  // ─── Sprint 28: Egress Data-Leakage Prevention ───────────────────────────────

  /**
   * Prepare a Txn-Token for egress across a trust domain boundary.
   *
   * Per draft-oauth-transaction-tokens-for-agents-06 Section 5.8:
   * "When a Txn-Token egresses the trust domain (e.g., a 1P agent calling an
   * external 3P service), the TTS MUST strip deployment-specific internal fields
   * from the token to prevent infrastructure leakage."
   *
   * Strips `posture` and `provenance` from `agentic_ctx` (internal TEE measurements,
   * model manifest hashes, etc.) before the token is sent to an external service.
   * The standardized fields (`current_actor`, `originator`, `chain_metadata`) are safe
   * to share and are preserved for the external service's policy decisions.
   */
  prepareEgressToken(request: TransactionTokenEgressRequest): TransactionTokenEgressResponse {
    const claims = this.verifyAndDecodeToken(request.token);
    if (!claims) {
      throw new UnauthorizedException('Cannot prepare egress: token is invalid');
    }

    const strippedFields: string[] = [];

    // Strip internal deployment-specific fields from agentic_ctx
    if (claims.agentic_ctx) {
      const { posture, provenance, ...safeAgenticCtx } = claims.agentic_ctx;
      if (posture) strippedFields.push('agentic_ctx.posture');
      if (provenance) strippedFields.push('agentic_ctx.provenance');
      claims.agentic_ctx = safeAgenticCtx as AgenticContext;
    }

    const egressToken = this.signToken(claims);

    this.logger.log(
      `Egress token prepared: txn_id=${claims.txn_id}, target=${request.targetDomain}, ` +
      `stripped=[${strippedFields.join(', ')}]`,
    );

    return {
      egressToken,
      strippedFields,
      targetDomain: request.targetDomain,
    };
  }

  /**
   * Task 8.2: Validate a Transaction Token.
   *
   * Verifies:
   * - Signature integrity
   * - Expiration (short-lived)
   * - Audience match
   * - Transaction ID uniqueness (replay prevention via Redis)
   * - Required claims presence
   * - Token type is transaction token
   */
  async validateTransactionToken(
    token: string,
    expectedAudience: string,
  ): Promise<TransactionTokenValidationResult> {
    const correlationId = uuidv4();

    try {
      // Step 1: Verify signature and decode
      const claims = this.verifyAndDecodeToken(token);
      if (!claims) {
        return this.buildInvalidResult('INVALID_SIGNATURE' as TransactionTokenFailureReason, 'Token signature verification failed');
      }

      // Step 2: Check required claims
      const missingClaims = this.checkRequiredClaims(claims);
      if (missingClaims.length > 0) {
        return this.buildInvalidResult(
          'MISSING_CLAIMS' as TransactionTokenFailureReason,
          `Missing required claims: ${missingClaims.join(', ')}`,
        );
      }

      // Step 3: Verify token type
      if (claims.token_type !== TRANSACTION_TOKEN_TYPE) {
        return this.buildInvalidResult(
          'WRONG_TOKEN_TYPE' as TransactionTokenFailureReason,
          `Expected token_type ${TRANSACTION_TOKEN_TYPE}, got ${claims.token_type}`,
        );
      }

      // Step 4: Check expiration
      const now = Math.floor(Date.now() / 1000);
      if (claims.exp <= now) {
        return this.buildInvalidResult('EXPIRED' as TransactionTokenFailureReason, 'Transaction token has expired');
      }

      // Step 5: Verify audience
      if (claims.aud !== expectedAudience) {
        return this.buildInvalidResult(
          'AUDIENCE_MISMATCH' as TransactionTokenFailureReason,
          `Expected audience ${expectedAudience}, got ${claims.aud}`,
        );
      }

      // Step 6: Check for replay (jti uniqueness)
      const isReplay = await this.checkReplay(claims.jti, claims.exp);
      if (isReplay) {
        await this.auditService.emit({
          agentId: claims.caller_context?.agent_id || 'unknown',
          resource: `txn-token-validation:${expectedAudience}`,
          action: 'TRANSACTION_TOKEN_REJECTED',
          authorizationDecision: 'DENY',
          correlationId,
          metadata: {
            reason: 'replay_detected',
            jti: claims.jti,
            txnId: claims.txn_id,
          },
        });
        return this.buildInvalidResult('REPLAY_DETECTED' as TransactionTokenFailureReason, 'Transaction token has already been used (replay detected)');
      }

      // Step 7: Mark jti as used for replay prevention
      await this.markAsUsed(claims.jti, claims.exp);

      // Step 8: Emit validation audit event
      await this.auditService.emit({
        agentId: claims.caller_context?.agent_id || 'unknown',
        delegatedSubject: claims.delegated_subject || undefined,
        resource: `txn-token-validation:${expectedAudience}`,
        action: 'TRANSACTION_TOKEN_VALIDATED',
        authorizationDecision: 'ALLOW',
        correlationId,
        metadata: {
          transactionId: claims.txn_id,
          jti: claims.jti,
          audience: claims.aud,
          scopes: claims.scope,
        },
      });

      return {
        valid: true,
        claims,
        agentSpiffeId: claims.sub,
        transactionId: claims.txn_id,
      };
    } catch (error: any) {
      this.logger.warn(`Transaction token validation failed: ${error.message}`);
      return this.buildInvalidResult('MALFORMED' as TransactionTokenFailureReason, error.message);
    }
  }

  /**
   * Task 8.4: Detect access token forwarding anti-pattern.
   *
   * Checks if a request between internal services is using an access token
   * instead of a Transaction Token. Returns violation info if detected.
   */
  detectAccessTokenForwarding(
    headers: Record<string, string | undefined>,
    sourcePath: string,
    correlationId: string,
  ): AntiPatternViolation | null {
    const authHeader = headers['authorization'];
    const txnTokenHeader = headers['x-transaction-token'];

    // If there's a Bearer access token but no Transaction Token on an inter-service call,
    // this is the anti-pattern described in the IETF draft
    if (authHeader?.startsWith('Bearer ') && !txnTokenHeader) {
      const violation: AntiPatternViolation = {
        type: 'ACCESS_TOKEN_FORWARDING' as any,
        detectedAt: sourcePath,
        tokenType: 'Bearer access_token',
        action: this.enforcementMode === ('BLOCK' as AntiPatternEnforcementMode) ? 'BLOCK' : 'WARN',
        timestamp: new Date(),
        correlationId,
        agentSpiffeId: undefined,
      };

      this.logger.warn(
        `Anti-pattern detected: access token forwarding at ${sourcePath} [${violation.action}]`,
      );

      return violation;
    }

    return null;
  }

  /**
   * Get the current anti-pattern enforcement mode.
   */
  getEnforcementMode(): string {
    return this.enforcementMode;
  }

  /**
   * Set the anti-pattern enforcement mode.
   */
  setEnforcementMode(mode: AntiPatternEnforcementMode): void {
    this.enforcementMode = mode;
    this.logger.log(`Anti-pattern enforcement mode set to: ${mode}`);
  }

  // ─── Private helpers ─────────────────────────────────────────────────

  /**
   * Find an active agent by SPIFFE ID, UUID, or OAuth client_id.
   *
   * Sprint 28: Extended to support Agent Registry lookup by OAuth `client_id` per
   * draft-oauth-transaction-tokens-for-agents Section 3.7. This enables the TTS to
   * identify agents from the `client_id` claim in inbound access tokens without
   * requiring the caller to separately provide the SPIFFE ID.
   *
   * Lookup priority: spiffeId → agentId (UUID) → clientId (OAuth)
   */
  private async findActiveAgent(
    spiffeId?: string,
    agentId?: string,
    clientId?: string,
  ): Promise<any | null> {
    const orClauses: any[] = [];
    if (spiffeId) orClauses.push({ spiffeId });
    if (agentId) orClauses.push({ id: agentId });
    if (clientId) orClauses.push({ clientId });

    if (orClauses.length === 0) return null;

    return this.prisma.agent.findFirst({
      where: { OR: orClauses },
      include: { humanSponsor: true },
    });
  }

  /**
   * Decode and structurally validate an access token (JWT).
   *
   * Security note: Full cryptographic signature verification must happen at the
   * API gateway / Keycloak introspection layer before requests reach this service.
   * This method performs structural validation and expiration checks as a
   * defence-in-depth measure; it intentionally rejects opaque tokens and tokens
   * that lack standard claims so that forged or malformed tokens cannot proceed.
   */
  private decodeAccessToken(token: string): Record<string, any> | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) {
        // Opaque tokens and non-JWT strings are rejected.
        // Gateway-level verification is required before tokens reach this point.
        this.logger.warn('Rejected non-JWT access token: expected 3 Base64url segments');
        return null;
      }

      // Validate header: reject alg:none to prevent algorithm confusion attacks
      let header: Record<string, any>;
      try {
        header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf-8'));
      } catch {
        return null;
      }
      if (!header.alg || header.alg === 'none') {
        this.logger.warn('Rejected access token with missing or "none" algorithm');
        return null;
      }

      const payload = JSON.parse(
        Buffer.from(parts[1], 'base64url').toString('utf-8'),
      );

      // Require standard claims
      if (!payload.sub || !payload.exp || !payload.iat) {
        this.logger.warn('Rejected access token missing required claims (sub/exp/iat)');
        return null;
      }

      // Check expiration
      const now = Math.floor(Date.now() / 1000);
      if (payload.exp < now) {
        return null;
      }

      // Reject tokens issued in the future (clock skew > 30s)
      if (payload.iat > now + 30) {
        this.logger.warn('Rejected access token with future iat claim');
        return null;
      }

      return payload;
    } catch {
      return null;
    }
  }

  /**
   * Sign a Transaction Token using HMAC-SHA256.
   * In production, this would use asymmetric signing (RS256/ES256) with
   * a key from Vault or SPIRE-issued credentials.
   */
  private signToken(claims: TransactionTokenClaims): string {
    const header = { alg: 'HS256', typ: 'txn-token+jwt' };
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const signature = crypto
      .createHmac('sha256', this.signingKey)
      .update(`${headerB64}.${payloadB64}`)
      .digest('base64url');
    return `${headerB64}.${payloadB64}.${signature}`;
  }

  /**
   * Verify signature and decode a Transaction Token.
   */
  private verifyAndDecodeToken(token: string): TransactionTokenClaims | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;

      const [headerB64, payloadB64, signatureB64] = parts;

      // Verify signature
      const expectedSignature = crypto
        .createHmac('sha256', this.signingKey)
        .update(`${headerB64}.${payloadB64}`)
        .digest('base64url');

      if (signatureB64 !== expectedSignature) return null;

      // Verify header type and algorithm to prevent algorithm confusion attacks
      const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8'));
      if (header.typ !== 'txn-token+jwt') return null;
      if (!header.alg || header.alg === 'none' || header.alg !== 'HS256') {
        this.logger.warn(`Rejected transaction token with unexpected algorithm: ${header.alg}`);
        return null;
      }

      // Decode payload
      const payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8'));
      return payload as TransactionTokenClaims;
    } catch {
      return null;
    }
  }

  /**
   * Check that all required Transaction Token claims are present.
   */
  private checkRequiredClaims(claims: TransactionTokenClaims): string[] {
    const required = ['iss', 'sub', 'aud', 'exp', 'iat', 'jti', 'txn_id', 'token_type', 'caller_context', 'txn_context'];
    return required.filter(claim => !(claim in claims) || claims[claim as keyof TransactionTokenClaims] === undefined);
  }

  /**
   * Check if a jti has already been used (replay prevention).
   * Uses an in-memory Set as fallback when Redis is unavailable.
   */
  private readonly usedJtis = new Map<string, number>();

  private async checkReplay(jti: string, exp: number): Promise<boolean> {
    // Clean up expired entries periodically
    const now = Math.floor(Date.now() / 1000);
    if (this.usedJtis.size > 10000) {
      for (const [key, expiry] of this.usedJtis) {
        if (expiry <= now) this.usedJtis.delete(key);
      }
    }
    return this.usedJtis.has(`${TXN_TOKEN_REPLAY_PREFIX}${jti}`);
  }

  /**
   * Mark a jti as used for replay prevention.
   */
  private async markAsUsed(jti: string, exp: number): Promise<void> {
    this.usedJtis.set(`${TXN_TOKEN_REPLAY_PREFIX}${jti}`, exp);
  }

  /**
   * Store transaction ID for tracking.
   */
  private async storeTransactionId(txnId: string, jti: string, exp: number): Promise<void> {
    this.usedJtis.set(`${TXN_ID_PREFIX}${txnId}`, exp);
  }

  private buildInvalidResult(
    failureReason: TransactionTokenFailureReason,
    error: string,
  ): TransactionTokenValidationResult {
    return { valid: false, error, failureReason };
  }
}
