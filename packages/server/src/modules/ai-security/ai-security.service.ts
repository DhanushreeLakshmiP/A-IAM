import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import { PromptInjectionDetectorService } from './prompt-injection-detector.service';
import { ModelGovernanceService } from './model-governance.service';
import { TokenBudgetService } from './token-budget.service';
import { AiOutputValidatorService } from './ai-output-validator.service';
import { AiAuditTrailService } from './ai-audit-trail.service';
import type {
  AiSecurityCheckRequest,
  AiSecurityCheckResult,
  AiInteractionAuditRecord,
  AiThreatSeverity,
  AiOutputValidationResult,
} from '@agentiam/shared';

/**
 * AI Security Service — Sprint 35 (Phase 6)
 *
 * The orchestration hub for all AI-native security controls. This is the
 * single entry point called by the gateway pipeline and any service that
 * needs to enforce AI security policy.
 *
 * Enforcement order (Task 35.6):
 * 1. Model access governance check (ALLOW/DENY — fast path; DENY = short-circuit)
 * 2. Token budget pre-flight check (DENY if exhausted + block_on_exhaustion)
 * 3. Prompt injection detection (BLOCK = deny; SANITIZE = allow with clean prompt)
 *
 * Controls 1 and 2 run in parallel (Promise.all) since they are independent.
 * Only control 3 runs sequentially after 1 & 2 succeed.
 *
 * Post-response validation (non-blocking):
 * - AiOutputValidatorService checks LLM output after it is received
 * - Results recorded in the AI audit trail
 * - Does NOT block gateway response (fire-and-forget via validateAndRecord())
 *
 * Performance target: P99 < 15ms for enforce() (gateway plugin budget)
 *
 * AIMS Layers: L5 (Authentication), L6 (Authorization), L7 (Observability), L8 (Policy)
 * Sprint 35 Task: 35.6
 */
@Injectable()
export class AiSecurityService {
  private readonly logger = new Logger(AiSecurityService.name);

  constructor(
    private readonly injectionDetector: PromptInjectionDetectorService,
    private readonly modelGovernance: ModelGovernanceService,
    private readonly tokenBudget: TokenBudgetService,
    private readonly outputValidator: AiOutputValidatorService,
    private readonly auditTrail: AiAuditTrailService,
  ) {
    this.logger.log(
      'AI Security Service initialized — ' +
      'model governance + token budgets + injection detection + output validation active',
    );
  }

  // ─── Pre-Request Enforcement ──────────────────────────────────────────────

  /**
   * Enforce all AI security controls before an AI API call is made.
   *
   * Returns an `AiSecurityCheckResult` indicating whether the call may proceed
   * and, if injection was detected but not blocked, the sanitized prompt.
   *
   * Acceptance criteria (Task 35.6):
   * - DENY from model governance → immediate block (injection + budget not evaluated)
   * - DENY from budget → block with cost/token reason
   * - BLOCK from injection → block with injection reason
   * - SANITIZE from injection → ALLOW with sanitized prompt
   * - Parallel execution of model access + budget checks
   * - P99 < 15ms with mocked sub-services
   */
  async enforce(request: AiSecurityCheckRequest): Promise<AiSecurityCheckResult> {
    const { agent_spiffe_id, model_id, prompt, estimated_input_tokens, correlation_id } = request;
    const startTime = Date.now();

    // Step 1 + 2: Model access and budget check in parallel
    const [modelAccess, budgetCheck] = await Promise.all([
      this.modelGovernance.checkAccess(agent_spiffe_id, model_id),
      (async () => {
        // Get cost per 1K tokens from model definition first
        const model = await this.modelGovernance.getModel(model_id);
        const costPer1K = model?.cost_per_1k_input_tokens ?? 0.001;
        return this.tokenBudget.checkBudget(
          agent_spiffe_id,
          model_id,
          estimated_input_tokens ?? 0,
          costPer1K,
        );
      })(),
    ]);

    // Short-circuit: model access denied
    if (!modelAccess.allowed) {
      const latency = Date.now() - startTime;
      this.logger.warn(
        `AI access denied (model governance): agent=${agent_spiffe_id} ` +
        `model=${model_id} reason="${modelAccess.reason}" latency=${latency}ms`,
      );

      return {
        allowed: false,
        block_reason: modelAccess.reason,
        injection_analysis: {
          analysis_id: randomUUID(),
          injection_detected: false,
          severity: 'LOW',
          overall_confidence: 0,
          indicators: [],
          recommended_action: 'ALLOW',
          analyzed_at: new Date().toISOString(),
          agent_spiffe_id,
          target_model: model_id,
        },
        model_access: modelAccess,
        budget_check: budgetCheck,
        requires_escalation: modelAccess.requires_escalation,
        severity: 'LOW',
      };
    }

    // Short-circuit: budget exhausted
    if (!budgetCheck.allowed) {
      const latency = Date.now() - startTime;
      this.logger.warn(
        `AI access denied (budget): agent=${agent_spiffe_id} model=${model_id} ` +
        `reason="${budgetCheck.reason}" latency=${latency}ms`,
      );

      return {
        allowed: false,
        block_reason: budgetCheck.reason,
        injection_analysis: {
          analysis_id: randomUUID(),
          injection_detected: false,
          severity: 'LOW',
          overall_confidence: 0,
          indicators: [],
          recommended_action: 'ALLOW',
          analyzed_at: new Date().toISOString(),
          agent_spiffe_id,
          target_model: model_id,
        },
        model_access: modelAccess,
        budget_check: budgetCheck,
        requires_escalation: false,
        severity: 'LOW',
      };
    }

    // Step 3: Prompt injection detection
    const injectionAnalysis = await this.injectionDetector.analyzePrompt(
      prompt,
      agent_spiffe_id,
      model_id,
    );

    if (injectionAnalysis.recommended_action === 'BLOCK') {
      const latency = Date.now() - startTime;
      this.logger.warn(
        `AI access denied (injection BLOCK): agent=${agent_spiffe_id} model=${model_id} ` +
        `confidence=${injectionAnalysis.overall_confidence} latency=${latency}ms`,
      );

      return {
        allowed: false,
        block_reason: `Prompt injection detected (confidence: ${injectionAnalysis.overall_confidence.toFixed(2)})`,
        injection_analysis: injectionAnalysis,
        model_access: modelAccess,
        budget_check: budgetCheck,
        requires_escalation: false, // BLOCK path — escalation handled in separate branch below
        severity: injectionAnalysis.severity,
      };
    }

    // ESCALATE: injection detected but sub-block threshold → CIBA escalation required
    if (injectionAnalysis.recommended_action === 'ESCALATE') {
      return {
        allowed: false,
        block_reason: `Prompt injection requires human approval (confidence: ${injectionAnalysis.overall_confidence.toFixed(2)})`,
        injection_analysis: injectionAnalysis,
        model_access: modelAccess,
        budget_check: budgetCheck,
        requires_escalation: true,
        severity: injectionAnalysis.severity,
      };
    }

    const latency = Date.now() - startTime;
    this.logger.debug(
      `AI access allowed: agent=${agent_spiffe_id} model=${model_id} ` +
      `injection=${injectionAnalysis.injection_detected} latency=${latency}ms`,
    );

    return {
      allowed: true,
      injection_analysis: injectionAnalysis,
      model_access: modelAccess,
      budget_check: budgetCheck,
      requires_escalation: modelAccess.requires_escalation,
      severity: injectionAnalysis.severity,
    };
  }

  // ─── Post-Response Validation ─────────────────────────────────────────────

  /**
   * Validate LLM output and record the complete AI interaction audit trail.
   *
   * This should be called AFTER the AI API response is received. It runs
   * non-blocking from the caller's perspective (fire-and-forget audit recording).
   *
   * Acceptance criteria (Task 35.5):
   * - Output validated for PII, credentials, harmful content
   * - Full AiInteractionAuditRecord stored with prompt hash (not raw prompt)
   * - AuditService.emit() called for tamper-evident chain
   */
  async validateAndRecord(params: {
    agentSpiffeId: string;
    modelId: string;
    rawOutput: string;
    inputTokens: number;
    outputTokens: number;
    costUsd: number;
    latencyMs: number;
    preCheckResult: AiSecurityCheckResult;
    prompt: string;  // used only for hashing, not stored
    correlationId?: string;
    actorChain?: Array<{ sub: string; role: string; timestamp: number }>;
  }): Promise<AiOutputValidationResult> {
    const {
      agentSpiffeId,
      modelId,
      rawOutput,
      inputTokens,
      outputTokens,
      costUsd,
      latencyMs,
      preCheckResult,
      prompt,
      correlationId,
      actorChain,
    } = params;

    // Validate output
    const outputValidation = await this.outputValidator.validateOutput(
      agentSpiffeId,
      modelId,
      rawOutput,
      correlationId,
    );

    const wasBlocked = !preCheckResult.allowed || outputValidation.action_taken === 'BLOCKED';
    const model = await this.modelGovernance.getModel(modelId);

    // Build audit record (prompt hash only — never raw prompt)
    const record: AiInteractionAuditRecord = {
      interaction_id: randomUUID(),
      correlation_id: correlationId,
      agent_spiffe_id: agentSpiffeId,
      actor_chain: actorChain,
      model_id: modelId,
      provider: model?.provider ?? 'CUSTOM',
      prompt_hash: AiAuditTrailService.hashPrompt(prompt),
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      injection_analysis: preCheckResult.injection_analysis
        ? {
            injection_detected: preCheckResult.injection_analysis.injection_detected,
            severity: preCheckResult.injection_analysis.severity,
            overall_confidence: preCheckResult.injection_analysis.overall_confidence,
          }
        : undefined,
      output_validation: {
        passed: outputValidation.passed,
        action_taken: outputValidation.action_taken,
        max_severity: outputValidation.max_severity,
      },
      cost_usd: costUsd,
      latency_ms: latencyMs,
      started_at: new Date(Date.now() - latencyMs).toISOString(),
      completed_at: new Date().toISOString(),
      was_blocked: wasBlocked,
      block_reason: wasBlocked
        ? (preCheckResult.block_reason ?? outputValidation.action_taken)
        : undefined,
    };

    // Fire-and-forget audit recording
    this.auditTrail.recordInteraction(record).catch((err: unknown) => {
      this.logger.error(`Audit trail recording failed: ${err instanceof Error ? err.message : err}`);
    });

    // Record token usage (fire-and-forget)
    this.tokenBudget.recordUsage({
      agent_spiffe_id: agentSpiffeId,
      model_id: modelId,
      input_tokens: inputTokens,
      output_tokens: outputTokens,
      cost_usd: costUsd,
      correlation_id: correlationId ?? record.interaction_id,
    }).catch((err: unknown) => {
      this.logger.error(`Token usage recording failed: ${err instanceof Error ? err.message : err}`);
    });

    return outputValidation;
  }

  // ─── Summary ──────────────────────────────────────────────────────────────

  /**
   * Get AI security health summary (used by the health and admin endpoints).
   */
  getHealthStatus(): { status: string; controls: Record<string, boolean> } {
    return {
      status: 'operational',
      controls: {
        prompt_injection_detection: true,
        model_governance: true,
        token_budget_management: true,
        output_validation: true,
        audit_trail: true,
      },
    };
  }

  private _maxSeverity(a: AiThreatSeverity, b: AiThreatSeverity): AiThreatSeverity {
    const order: AiThreatSeverity[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    return order.indexOf(a) >= order.indexOf(b) ? a : b;
  }
}
