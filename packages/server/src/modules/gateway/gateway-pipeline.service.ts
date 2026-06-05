import {
  Injectable,
  Logger,
  UnauthorizedException,
  ForbiddenException,
  Optional,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { GatewayService, GatewayRequest } from './gateway.service';
import { TransactionTokenService } from '../transaction-token/transaction-token.service';
import { CibaService } from '../ciba/ciba.service';
import { DelegationManagerService } from '../delegation-manager/delegation-manager.service';
import { CrossDomainChainingService } from '../cross-domain-chaining/cross-domain-chaining.service';
import { GatewayRateLimitService } from './gateway-rate-limit.service';
import { GatewayMetricsService } from './gateway-metrics.service';
// Sprint 25: STS integration — per-hop JWT minting
import { StsService } from '../sts/sts.service';
// Sprint 30: DAC integration — gateway enforcement point (Tasks 30.1, 30.4)
import { DacService } from '../dac/dac.service';
// Sprint 33: Agent Mesh instrumentation — emit MeshEdgeEvent per gateway hop (Task 33.1)
import { AgentMeshService } from '../agent-mesh/agent-mesh.service';
// Sprint 35: AI-Native Security Controls — pre-LLM enforcement (Task 35.6)
import { AiSecurityService } from '../ai-security/ai-security.service';
// Sprint 32: UPEP integration — unified policy enforcement (Tasks 32.2)
import { UpepService } from '../upep/upep.service';
import { GatewayPolicyAdapter } from '../upep/protocol-adapters/gateway-policy.adapter';
import type {
  GatewayPipelineResult,
  GatewayPipelineOptions,
} from '@agentiam/shared';
import {
  TRANSACTION_TOKEN_HEADER,
  GATEWAY_REQUEST_ID_HEADER,
  STS_TOKEN_HEADER,
  STS_ACTOR_CHAIN_HEADER,
} from '@agentiam/shared';

/**
 * Gateway Pipeline Service — Sprint 11 / Sprint 25 (STS) / Sprint 30 (DAC) / Sprint 32 (UPEP)
 *
 * Integrates the full AIMS Layer 5–6 enforcement pipeline:
 * 1.  Authenticate agent (mTLS/WPT) via GatewayService
 * 2.  Rate limit check (Task 11.5)
 * 3.  UPEP policy evaluation (Sprint 32 Task 32.2 — replaces direct OPA/Cedar calls)
 * 3.5 DAC evaluation (Sprint 30 — Tasks 30.1, 30.4): ALLOW→proceed | DENY→403 | ESCALATE→CIBA
 * 4.  CIBA escalation (legacy fallback — only used when DacService unavailable)
 * 5.  Transaction Token issuance for downstream calls (Sprint 8)
 * 5b. STS per-hop JWT issuance (Sprint 25: Task 25.6)
 * 6.  Access token forwarding detection
 * 7.  Build enriched headers
 * 8.  Audit logging
 * 9.  Metrics collection (Task 11.6)
 *
 * Sprint 30 changes (Tasks 30.1, 30.4):
 * - DacService injected @Optional(); when present, DAC evaluate() runs after UPEP.
 * - DENY from DAC → immediate 403 with audit entry.
 * - ESCALATE from DAC → CIBA initiated (Task 30.4: single escalation path; Step 4 skipped).
 * - When DacService available, direct CIBA evaluation (Step 4) is skipped entirely.
 *
 * Sprint 32 changes (Task 32.2):
 * - GatewayPipelineService now has ZERO direct OPA/Cedar backend calls.
 * - Step 3 routes through UpepService.enforce() via GatewayPolicyAdapter.
 * - Adapter translates gateway context → canonical PolicyEvaluationRequest.
 * - All three backends (OPA→Cedar→AuthZEN) evaluated consistently.
 * - LINT RULE: No imports of PolicyEngineService, CedarPolicyService, or AuthZENService
 *   in this file. All policy evaluation goes through UpepService.
 *
 * Sprint 35 changes (Task 35.6):
 * - AiSecurityService injected @Optional(); active only when AiSecurityModule is loaded.
 * - Step 3.6 added: AI security pre-flight AFTER DAC ALLOW and BEFORE token issuance.
 * - Only activates for requests targeting LLM API endpoints (header: X-AI-Model-Id).
 * - Controls: model access governance → token budget → prompt injection detection.
 * - DENY from AI security → 403 ForbiddenException with audit entry.
 * - Non-LLM requests bypass Step 3.6 entirely (zero performance impact).
 */
@Injectable()
export class GatewayPipelineService {
  private readonly logger = new Logger(GatewayPipelineService.name);
  private readonly trustDomain: string;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly gatewayService: GatewayService,
    private readonly transactionTokenService: TransactionTokenService,
    private readonly cibaService: CibaService,
    private readonly delegationManagerService: DelegationManagerService,
    private readonly crossDomainChainingService: CrossDomainChainingService,
    // Sprint 32 (Task 32.2): UPEP replaces direct OPA/Cedar calls — zero direct backend calls
    private readonly upepService: UpepService,
    private readonly gatewayPolicyAdapter: GatewayPolicyAdapter,
    private readonly rateLimitService: GatewayRateLimitService,
    private readonly metricsService: GatewayMetricsService,
    @Optional() private readonly stsService?: StsService,
    @Optional() private readonly dacService?: DacService,
    // Sprint 33: Agent Mesh — @Optional() to avoid circular dependency during bootstrap
    @Optional() private readonly agentMeshService?: AgentMeshService,
    // Sprint 35: AI-Native Security Controls — @Optional() for non-AI deployments
    @Optional() private readonly aiSecurityService?: AiSecurityService,
  ) {
    this.trustDomain = this.configService.get<string>('app.spire.trustDomain', 'agentiam.local');
    this.logger.log(
      `Gateway Pipeline initialized with full AIMS L5-L6 enforcement` +
        ' + Sprint 32 UPEP unified policy' +
        (this.stsService ? ' + Sprint 25 STS per-hop JWT' : ' (STS not yet wired)') +
        (this.dacService ? ' + Sprint 30 DAC evaluation' : ' (DAC not yet wired)') +
        (this.agentMeshService ? ' + Sprint 33 Agent Mesh instrumentation' : '') +
        (this.aiSecurityService ? ' + Sprint 35 AI-Native Security Controls' : ''),
    );
  }

  /**
   * Process a request through the full gateway pipeline.
   *
   * End-to-end flow:
   * authenticate → rate-limit → policy → CIBA check → token exchange → audit
   */
  async processFullPipeline(
    request: GatewayRequest,
    options: GatewayPipelineOptions = {},
  ): Promise<GatewayPipelineResult> {
    const startTime = Date.now();
    const correlationId = uuidv4();

    try {
      // Step 1: Authenticate agent via mTLS/WPT
      const authResult = await this.gatewayService.processRequest(request);

      const agentSpiffeId = authResult.agentContext.spiffeId;
      const agentId = authResult.enrichedHeaders['X-Agent-Id'];

      // Step 2: Rate limit check
      if (!options.skipRateLimit) {
        const rateLimitResult = await this.rateLimitService.checkRateLimit(agentSpiffeId);
        if (!rateLimitResult.allowed) {
          this.metricsService.recordRateLimitRejection(agentSpiffeId);
          await this.auditService.emit({
            agentId,
            resource: `gateway:${request.method} ${request.path}`,
            action: 'RATE_LIMIT_EXCEEDED',
            authorizationDecision: 'DENY',
            correlationId,
            metadata: {
              currentCount: rateLimitResult.currentCount,
              limit: rateLimitResult.limit,
              resetAt: rateLimitResult.resetAt,
            },
          });
          throw new ForbiddenException(
            `Rate limit exceeded: ${rateLimitResult.currentCount}/${rateLimitResult.limit} requests per minute`,
          );
        }
      }

      // Step 3: UPEP policy evaluation (Sprint 32 — Task 32.2)
      // All policy evaluation routes through UPEP — ZERO direct OPA/Cedar backend calls.
      // GatewayPolicyAdapter translates gateway context to canonical PolicyEvaluationRequest.
      // UPEP dispatches to OPA→Cedar→AuthZEN in priority order; first DENY wins.
      let policyDecision = 'ALLOW';
      if (options.evaluatePolicy !== false) {
        // Extract actor chain from inbound STS header for full lineage evaluation
        const chainHeader = request.headers[STS_ACTOR_CHAIN_HEADER.toLowerCase()];
        let actorChainForPolicy: Array<{ sub: string; role: 'human' | 'orchestrator' | 'agent' | 'tool'; timestamp: number; spiffe_id?: string; attestation_level?: string }> | undefined;
        if (chainHeader) {
          try {
            actorChainForPolicy = JSON.parse(
              typeof chainHeader === 'string' ? chainHeader : chainHeader[0],
            );
          } catch { /* ignore parse errors — chain simply absent */ }
        }

        const upepRequest = this.gatewayPolicyAdapter.buildRequest(
          agentSpiffeId,
          agentId,
          `gateway:${request.path}`,
          request.method,
          {
            correlationId,
            actorChain: actorChainForPolicy,
            purpose: options.cibaContext?.purpose as string | undefined,
            tenantId: request.headers['x-tenant-id'] as string | undefined,
            deploymentEnvironment: request.headers['x-deployment-env'] as string | undefined,
            ...(options.cibaContext as Record<string, unknown> | undefined),
          },
        );

        const upepResult = await this.upepService.enforce(upepRequest);
        policyDecision = upepResult.allowed ? 'ALLOW' : 'DENY';

        if (!upepResult.allowed) {
          this.metricsService.recordAuthzFailure(agentSpiffeId);
          await this.auditService.emit({
            agentId,
            resource: `gateway:${request.method} ${request.path}`,
            action: 'UPEP_GATEWAY_DENIED',
            authorizationDecision: 'DENY',
            correlationId,
            metadata: {
              upep_reason: upepResult.reason,
              upep_denying_backend: upepResult.denying_backend,
              upep_evaluation_id: upepResult.evaluation_id,
              upep_policy_version: upepResult.policy_version,
            },
          });
          throw new ForbiddenException(
            `UPEP policy denied: ${upepResult.reason}`,
          );
        }
      }

      // ── Step 3.5: DAC evaluation (Sprint 30 — Tasks 30.1 + 30.4) ───────────────
      // When DacService is available, evaluate dynamic access control signals.
      // DAC ESCALATE is the single path that triggers CIBA (Task 30.4).
      // Step 4 (direct CIBA evaluation) is skipped when DacService is present.
      let cibaEscalated = false;
      let cibaAuthReqId: string | undefined;
      let dacDecisionValue: string | undefined;

      if (this.dacService) {
        const dacResource = `gateway:${request.path}`;
        const dacAction = request.method.toLowerCase();
        const dacDecision = await this.dacService.evaluate(agentId, dacResource, dacAction, {
          spiffe_id: agentSpiffeId,
          correlation_id: correlationId,
          purpose: options.cibaContext?.purpose as string | undefined,
        });
        dacDecisionValue = dacDecision.decision;

        if (dacDecision.decision === 'DENY') {
          // Task 30.1: DAC DENY → 403
          this.metricsService.recordAuthzFailure(agentSpiffeId);
          await this.auditService.emit({
            agentId,
            resource: `gateway:${request.method} ${request.path}`,
            action: 'DAC_GATEWAY_DENIED',
            authorizationDecision: 'DENY',
            correlationId,
            metadata: {
              dac_reason: dacDecision.reason,
              dac_signals: dacDecision.signals_used,
              dac_evaluation_id: dacDecision.evaluation_id,
            },
          });
          throw new ForbiddenException(`DAC denied: ${dacDecision.reason}`);
        }

        if (dacDecision.decision === 'ESCALATE') {
          // Task 30.4: DAC ESCALATE → CIBA (single escalation path)
          cibaEscalated = true;
          this.metricsService.recordCibaEscalation(agentSpiffeId);

          const cibaResponse = await this.cibaService.initiateCibaRequest({
            agentSpiffeId,
            agentId,
            loginHint: authResult.agentContext.humanSponsor,
            resource: request.path,
            action: request.method,
            requestedScopes: options.requestedScopes || [],
            bindingMessage: `DAC escalation: approve ${request.method} ${request.path} for agent ${agentSpiffeId} (${dacDecision.reason})`,
            correlationId,
          });

          cibaAuthReqId = cibaResponse.authReqId;
          const latencyMs = Date.now() - startTime;
          this.metricsService.recordRequest(agentSpiffeId, request.path, 202, latencyMs);

          return {
            authenticated: true,
            authorized: false,
            agentSpiffeId,
            agentId,
            correlationId,
            enrichedHeaders: authResult.enrichedHeaders,
            cibaEscalated: true,
            cibaAuthReqId,
            policyDecision: 'ESCALATE',
            latencyMs,
          };
        }

        // dacDecision.decision === 'ALLOW' — continue pipeline (Step 4 skipped)
        this.logger.debug(
          `DAC ALLOW: agent=${agentId}, resource=${dacResource}, reason=${dacDecision.reason}`,
        );
      } else {
        // Step 4: Direct CIBA evaluation (legacy fallback — only when DAC is not wired)
        if (options.evaluateCibaEscalation !== false) {
          const escalationResult = await this.cibaService.evaluateEscalation(
            agentSpiffeId,
            request.path,
            request.method,
            options.cibaContext,
          );

          if (escalationResult.escalationRequired) {
            cibaEscalated = true;
            this.metricsService.recordCibaEscalation(agentSpiffeId);

            const cibaResponse = await this.cibaService.initiateCibaRequest({
              agentSpiffeId,
              agentId,
              loginHint: authResult.agentContext.humanSponsor,
              resource: request.path,
              action: request.method,
              requestedScopes: options.requestedScopes || [],
              bindingMessage: `Approve ${request.method} ${request.path} for agent ${agentSpiffeId}`,
              correlationId,
            });

            cibaAuthReqId = cibaResponse.authReqId;
            const latencyMs = Date.now() - startTime;
            this.metricsService.recordRequest(agentSpiffeId, request.path, 202, latencyMs);

            return {
              authenticated: true,
              authorized: false,
              agentSpiffeId,
              agentId,
              correlationId,
              enrichedHeaders: authResult.enrichedHeaders,
              cibaEscalated: true,
              cibaAuthReqId,
              policyDecision: 'ESCALATE',
              latencyMs,
            };
          }
        }
      }

      // Step 5: Transaction Token issuance for downstream
      let transactionToken: string | undefined;
      let transactionId: string | undefined;
      if (options.issueTransactionToken) {
        const accessToken = request.headers['authorization']?.replace('Bearer ', '') || '';
        const txnResult = await this.transactionTokenService.issueTransactionToken({
          accessToken: accessToken || this.buildSyntheticAccessToken(agentSpiffeId),
          audience: options.transactionTokenAudience || `https://${request.host}${request.path}`,
          callerContext: {
            ipAddress: request.headers['x-forwarded-for'] || request.headers['x-real-ip'] || '127.0.0.1',
            agentSpiffeId,
            agentId,
            humanSponsor: authResult.agentContext.humanSponsor,
            attestationLevel: authResult.agentContext.attestationLevel,
            authMethod: authResult.agentContext.authMethod,
          },
          transactionContext: {
            operationType: request.method,
            resourcePath: request.path,
            httpMethod: request.method,
            parameters: {},
          },
          requestedScopes: options.requestedScopes,
        });

        transactionToken = txnResult.transactionToken;
        transactionId = txnResult.transactionId;
        this.metricsService.recordTransactionTokenIssued(agentSpiffeId);
      }

      // Step 5b: STS per-hop JWT issuance (Sprint 25 — Task 25.6)
      // When the request carries a workload SVID (via x-svid header or pipeline options),
      // mint a per-hop JWT scoped to the downstream destination.
      // The STS token is forwarded alongside (not replacing) the Transaction Token.
      let stsToken: string | undefined;
      let stsActorChain: unknown[] | undefined;
      const svid = request.headers['x-svid'] || options.svid;
      const destination = options.stsDestination || request.headers['x-destination'];

      if (this.stsService && svid && destination && agentId) {
        try {
          // Extract inbound actor chain if present (for multi-hop propagation)
          const inboundChainHeader = request.headers[STS_ACTOR_CHAIN_HEADER.toLowerCase()];
          let inboundActorChain: any[] | undefined;
          if (inboundChainHeader) {
            try {
              inboundActorChain = JSON.parse(
                typeof inboundChainHeader === 'string' ? inboundChainHeader : inboundChainHeader[0],
              );
            } catch {
              this.logger.warn('Gateway: failed to parse inbound actor chain header — starting fresh chain');
            }
          }

          const stsResponse = await this.stsService.mintToken({
            svid: typeof svid === 'string' ? svid : svid[0],
            agent_id: agentId,
            destination: typeof destination === 'string' ? destination : destination[0],
            actor_chain: inboundActorChain,
            human_initiator: options.humanInitiator,
          });

          stsToken = stsResponse.access_token;
          stsActorChain = stsResponse.actor_chain;
          this.logger.debug(
            `STS per-hop JWT issued for agent ${agentId} → ${destination} ` +
              `(chain_depth=${stsResponse.actor_chain.length})`,
          );
        } catch (stsError: any) {
          // STS failure is logged and surfaced — never silently skipped
          this.logger.warn(`STS token issuance failed: ${stsError.message}`);
          throw new ForbiddenException(`STS per-hop JWT issuance failed: ${stsError.message}`);
        }
      }

      // Step 6: Detect access token forwarding anti-pattern
      if (request.headers['authorization'] && !request.headers[TRANSACTION_TOKEN_HEADER.toLowerCase()]) {
        const violation = this.transactionTokenService.detectAccessTokenForwarding(
          request.headers as Record<string, string | undefined>,
          request.path,
          correlationId,
        );
        if (violation && violation.action === 'BLOCK') {
          throw new ForbiddenException(
            'Access token forwarding detected. Use Transaction Tokens for inter-service calls.',
          );
        }
      }

      // Step 7: Build final enriched headers
      const enrichedHeaders: Record<string, string> = {
        ...authResult.enrichedHeaders,
        [GATEWAY_REQUEST_ID_HEADER]: correlationId,
      };
      if (transactionToken) {
        enrichedHeaders[TRANSACTION_TOKEN_HEADER] = transactionToken;
      }
      // Sprint 25: Attach STS per-hop JWT and actor chain to downstream headers
      if (stsToken) {
        enrichedHeaders[STS_TOKEN_HEADER] = stsToken;
      }
      if (stsActorChain) {
        enrichedHeaders[STS_ACTOR_CHAIN_HEADER] = JSON.stringify(stsActorChain);
      }

      // ── Step 7.5: AI-Native Security Controls (Sprint 35 — Task 35.6) ─────────────────
      // Runs AFTER enrichedHeaders is built (so AI evaluation IDs can be added to headers).
      // Only activates when AiSecurityService is available AND the request carries
      // X-AI-Model-Id (set by agent SDK for requests targeting LLM APIs).
      // Non-LLM requests bypass this step with zero performance impact.
      const aiModelId = request.headers?.['x-ai-model-id'] as string | undefined;
      if (this.aiSecurityService && aiModelId) {
        const aiPrompt = request.headers?.['x-ai-prompt'] as string | undefined;
        const aiEstimatedTokens = parseInt(
          (request.headers?.['x-ai-estimated-tokens'] as string | undefined) ?? '0',
          10,
        );
        const actorChainRaw = request.headers?.[STS_ACTOR_CHAIN_HEADER.toLowerCase()] as string | undefined;
        let actorChain: Array<{ sub: string; role: string; timestamp: number }> | undefined;
        if (actorChainRaw) {
          try { actorChain = JSON.parse(actorChainRaw); } catch { /* ignore malformed chain */ }
        }

        const aiCheckResult = await this.aiSecurityService.enforce({
          agent_spiffe_id: agentSpiffeId,
          model_id: aiModelId,
          prompt: aiPrompt ?? '',
          estimated_input_tokens: aiEstimatedTokens,
          correlation_id: correlationId,
          actor_chain: actorChain,
        });

        if (!aiCheckResult.allowed) {
          const reason = aiCheckResult.block_reason ?? 'AI security policy denied access';
          await this.auditService.emit({
            agentId: agentId ?? agentSpiffeId,
            resource: `ai-model:${aiModelId}`,
            action: 'AI_SECURITY_GATEWAY_DENY',
            authorizationDecision: 'DENY',
            correlationId,
            metadata: {
              ai_block_reason: reason,
              ai_model_id: aiModelId,
              injection_detected: aiCheckResult.injection_analysis?.injection_detected,
              requires_escalation: aiCheckResult.requires_escalation,
            },
          });

          if (aiCheckResult.requires_escalation) {
            const latencyMs = Date.now() - startTime;
            return {
              authenticated: true,
              authorized: false,
              agentSpiffeId,
              agentId: agentId ?? agentSpiffeId,
              correlationId,
              enrichedHeaders: authResult.enrichedHeaders,
              cibaEscalated: true,
              policyDecision: 'ESCALATE',
              latencyMs,
            };
          }

          throw new ForbiddenException(`AI Security: ${reason}`);
        }

        // Attach AI security evaluation IDs to enriched headers for downstream tracing
        enrichedHeaders['X-AI-Security-Evaluation-Id'] =
          aiCheckResult.injection_analysis?.analysis_id ?? correlationId;
        enrichedHeaders['X-AI-Model-Access'] = 'ALLOW';
        this.logger.debug(
          `AI security ALLOW: agent=${agentSpiffeId} model=${aiModelId} ` +
          `injection=${aiCheckResult.injection_analysis?.injection_detected}`,
        );
      }

      // Step 8: Audit the complete pipeline execution
      await this.auditService.emit({
        agentId,
        resource: `gateway-pipeline:${request.method} ${request.path}`,
        action: 'GATEWAY_PIPELINE_COMPLETE',
        authorizationDecision: 'ALLOW',
        correlationId,
        attestationState: authResult.agentContext.attestationLevel,
        metadata: {
          policyDecision,
          dacDecision: dacDecisionValue,
          cibaEscalated,
          transactionTokenIssued: !!transactionToken,
          transactionId,
          authMethod: authResult.agentContext.authMethod,
          route: authResult.route?.id || 'default',
          latencyMs: Date.now() - startTime,
        },
      });

      const latencyMs = Date.now() - startTime;
      this.metricsService.recordRequest(agentSpiffeId, request.path, 200, latencyMs);

      // Sprint 33 (Task 33.1): Emit mesh edge event for gateway hop instrumentation.
      // The "from" is the authenticated agent; the "to" is the target path/service.
      // Fire-and-forget — observability must not affect gateway latency.
      if (this.agentMeshService && agentSpiffeId) {
        const meshStatus = cibaEscalated
          ? ('escalated' as const)
          : ('success' as const);
        this.agentMeshService
          .emitEdgeEvent({
            from: agentSpiffeId,
            to: authResult.route?.id ?? request.path,
            latency_ms: latencyMs,
            status: meshStatus,
            source: 'gateway',
            timestamp: Date.now(),
            correlation_id: correlationId,
            token_refreshed: !!transactionToken,
          })
          .catch((err) => {
            this.logger.warn(
              `Mesh edge event (gateway) failed (non-fatal): ${err instanceof Error ? err.message : err}`,
            );
          });
      }

      return {
        authenticated: true,
        authorized: true,
        agentSpiffeId,
        agentId,
        correlationId,
        enrichedHeaders,
        transactionToken,
        transactionId,
        cibaEscalated,
        cibaAuthReqId,
        policyDecision,
        latencyMs,
      };
    } catch (error: any) {
      const latencyMs = Date.now() - startTime;
      const statusCode = error.status || 500;
      this.metricsService.recordRequest('unknown', request.path, statusCode, latencyMs);

      if (error instanceof UnauthorizedException) {
        this.metricsService.recordAuthFailure('unknown');
      }

      throw error;
    }
  }

  /**
   * Process a request with OBO (On-Behalf-Of) delegation context.
   *
   * Used when an agent acts on behalf of a user or another agent.
   */
  async processWithDelegation(
    request: GatewayRequest,
    delegationParams: {
      subjectToken: string;
      requestedScopes?: string[];
      audience?: string;
      justification?: string;
    },
    options: GatewayPipelineOptions = {},
  ): Promise<GatewayPipelineResult & { oboToken?: string }> {
    // First run the main pipeline
    const pipelineResult = await this.processFullPipeline(request, options);

    if (!pipelineResult.authorized) {
      return { ...pipelineResult, oboToken: undefined };
    }

    // Exchange for OBO token
    const oboResult = await this.delegationManagerService.exchangeOboToken({
      subjectToken: delegationParams.subjectToken,
      subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
      agentSpiffeId: pipelineResult.agentSpiffeId,
      requestedScopes: delegationParams.requestedScopes,
      audience: delegationParams.audience,
      justification: delegationParams.justification,
    });

    return {
      ...pipelineResult,
      oboToken: oboResult.accessToken,
      enrichedHeaders: {
        ...pipelineResult.enrichedHeaders,
        'X-OBO-Token': oboResult.accessToken,
        'X-Delegation-Chain-Id': oboResult.delegationChain.chain_id,
      },
    };
  }

  /**
   * Process a cross-domain request.
   *
   * Used when an agent needs to access resources in a foreign domain.
   */
  async processWithCrossDomainChaining(
    request: GatewayRequest,
    crossDomainParams: {
      sourceAccessToken: string;
      sourceDomain: string;
      targetDomain: string;
      requestedScopes: string[];
      audience: string;
    },
    options: GatewayPipelineOptions = {},
  ): Promise<GatewayPipelineResult & { crossDomainToken?: string }> {
    const pipelineResult = await this.processFullPipeline(request, options);

    if (!pipelineResult.authorized) {
      return { ...pipelineResult, crossDomainToken: undefined };
    }

    const cdResult = await this.crossDomainChainingService.exchangeTokenCrossDomain({
      sourceAccessToken: crossDomainParams.sourceAccessToken,
      sourceDomain: crossDomainParams.sourceDomain,
      targetDomain: crossDomainParams.targetDomain,
      agentSpiffeId: pipelineResult.agentSpiffeId,
      requestedScopes: crossDomainParams.requestedScopes,
      audience: crossDomainParams.audience,
      correlationId: pipelineResult.correlationId,
    });

    return {
      ...pipelineResult,
      crossDomainToken: cdResult.accessToken,
      enrichedHeaders: {
        ...pipelineResult.enrichedHeaders,
        'X-Cross-Domain-Token': cdResult.accessToken,
        'X-Source-Domain': crossDomainParams.sourceDomain,
        'X-Target-Domain': crossDomainParams.targetDomain,
      },
    };
  }

  /**
   * Build a synthetic access token for agents authenticating via mTLS/WPT
   * that don't carry an explicit Bearer token. This bridges the gateway
   * authentication to the Transaction Token issuance flow.
   */
  private buildSyntheticAccessToken(agentSpiffeId: string): string {
    const now = Math.floor(Date.now() / 1000);
    const payload = {
      sub: agentSpiffeId,
      iss: `https://${this.trustDomain}/gateway`,
      aud: `https://${this.trustDomain}`,
      exp: now + 300,
      iat: now,
      scope: 'gateway:authenticated',
    };
    const headerB64 = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return `${headerB64}.${payloadB64}.gateway-synthetic`;
  }
}
