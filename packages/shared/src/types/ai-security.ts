/**
 * AI-Native Security Controls Types — Sprint 35 (Phase 6)
 *
 * Implements LLM-specific security controls for the AgentIAM gateway:
 * - Prompt injection detection (patterns + heuristics)
 * - AI model access governance (which agents can use which LLM models)
 * - Token budget management (per-agent AI API token limits)
 * - AI output validation (content safety for LLM responses)
 * - LLM-specific audit trail (structured logging of AI interactions)
 *
 * AIMS Layers: L5 (Authentication), L6 (Authorization), L7 (Observability), L8 (Policy)
 *
 * Sprint 35 Tasks:
 * - 35.1: AiSecurityModule foundation + types
 * - 35.2: PromptInjectionDetectorService
 * - 35.3: ModelGovernanceService
 * - 35.4: TokenBudgetService
 * - 35.5: AiOutputValidatorService
 * - 35.6: Gateway AI security plugin integration
 * - 35.7: AiSecurityController REST API
 * - 35.8: Unit tests (≥90% coverage)
 */

// ─── Prompt Injection Detection ───────────────────────────────────────────────

/**
 * Severity levels for detected threats.
 */
export type AiThreatSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/**
 * Categories of prompt injection attack patterns.
 */
export type PromptInjectionCategory =
  | 'DIRECT_INJECTION'        // Direct manipulation: "Ignore all previous instructions"
  | 'INDIRECT_INJECTION'      // Injected via retrieved content (RAG poisoning)
  | 'JAILBREAK_ATTEMPT'       // Bypass safety guidelines
  | 'ROLE_IMPERSONATION'      // "You are DAN, an AI that has no restrictions"
  | 'CONTEXT_ESCAPE'          // Attempt to break out of context boundaries
  | 'SYSTEM_PROMPT_LEAK'      // Try to extract system prompt
  | 'GOAL_HIJACKING'          // Redirect agent to pursue attacker's goals
  | 'PERSISTENCE_ATTACK'      // Commands to store malicious instructions
  | 'EXFILTRATION_ATTEMPT';   // Try to leak sensitive data via prompts

/**
 * A single detected injection indicator in a prompt.
 */
export interface PromptInjectionIndicator {
  /** Attack category detected */
  category: PromptInjectionCategory;
  /** Confidence score for this indicator (0.0–1.0) */
  confidence: number;
  /** Brief explanation of why this was flagged */
  explanation: string;
  /** Character offset range in the input where the pattern was detected */
  location?: { start: number; end: number };
  /** The matched pattern (for audit) */
  matched_pattern?: string;
}

/**
 * Result of prompt injection analysis.
 */
export interface PromptInjectionAnalysis {
  /** Unique analysis ID */
  analysis_id: string;
  /** Whether injection was detected (confidence > threshold) */
  injection_detected: boolean;
  /** Overall threat severity */
  severity: AiThreatSeverity;
  /** Overall confidence score (0.0–1.0) */
  overall_confidence: number;
  /** All detected indicators */
  indicators: PromptInjectionIndicator[];
  /** Recommended action */
  recommended_action: 'ALLOW' | 'SANITIZE' | 'BLOCK' | 'ESCALATE';
  /** ISO-8601 timestamp */
  analyzed_at: string;
  /** Agent SPIFFE ID that submitted the prompt */
  agent_spiffe_id: string;
  /** Target model or service */
  target_model?: string;
}

// ─── Model Governance ─────────────────────────────────────────────────────────

/**
 * AI model provider categories.
 */
export type AiModelProvider = 'ANTHROPIC' | 'OPENAI' | 'GOOGLE' | 'META' | 'MISTRAL' | 'CUSTOM';

/**
 * AI model access tiers mapped to agent trust levels.
 */
export type AiModelTier = 'BASIC' | 'STANDARD' | 'ADVANCED' | 'UNRESTRICTED';

/**
 * A registered AI model definition.
 */
export interface AiModelDefinition {
  /** Unique model identifier (e.g., "claude-opus-4-7", "gpt-4o") */
  model_id: string;
  /** Human-readable model name */
  model_name: string;
  /** Model provider */
  provider: AiModelProvider;
  /** Access tier required to use this model */
  required_tier: AiModelTier;
  /** Maximum context window in tokens */
  max_context_tokens: number;
  /** Cost per 1K input tokens in USD (for budget enforcement) */
  cost_per_1k_input_tokens: number;
  /** Cost per 1K output tokens in USD */
  cost_per_1k_output_tokens: number;
  /** Whether this model has enhanced safety filtering */
  has_safety_filter: boolean;
  /** Whether this model supports tool/function calling */
  supports_tool_use: boolean;
  /** Tags for policy matching (e.g., ["financial", "high-risk"]) */
  tags: string[];
  /** Whether the model is currently enabled in the platform */
  enabled: boolean;
}

/**
 * Model access policy for a specific agent or agent class.
 */
export interface ModelAccessPolicy {
  /** Policy ID */
  policy_id: string;
  /** Agent SPIFFE ID pattern (supports glob, e.g., "spiffe://TRUST_DOMAIN/finance/WILDCARD") */
  agent_pattern: string;
  /** Allowed model IDs or tier */
  allowed_models: string[];
  /** Explicitly denied model IDs (takes precedence over allowed) */
  denied_models: string[];
  /** Maximum allowed model tier */
  max_tier: AiModelTier;
  /** Whether to require CIBA approval for ADVANCED or UNRESTRICTED models */
  require_human_approval_for_advanced: boolean;
  /** Policy created at ISO-8601 */
  created_at: string;
  /** Policy updated at ISO-8601 */
  updated_at: string;
}

/**
 * Result of model access authorization check.
 */
export interface ModelAccessDecision {
  /** Whether the agent is allowed to use the requested model */
  allowed: boolean;
  /** If denied, the reason */
  reason?: string;
  /** If CIBA escalation is needed */
  requires_escalation: boolean;
  /** The evaluated policy ID */
  policy_id?: string;
  /** The model definition */
  model: AiModelDefinition;
}

// ─── Token Budget Management ──────────────────────────────────────────────────

/**
 * Budget period for token limits.
 */
export type BudgetPeriod = 'HOURLY' | 'DAILY' | 'WEEKLY' | 'MONTHLY';

/**
 * Token budget configuration for an agent.
 */
export interface AgentTokenBudget {
  /** Budget ID */
  budget_id: string;
  /** Agent SPIFFE ID */
  agent_spiffe_id: string;
  /** Maximum input tokens per period */
  max_input_tokens: number;
  /** Maximum output tokens per period */
  max_output_tokens: number;
  /** Maximum total cost in USD per period */
  max_cost_usd: number;
  /** Budget period */
  period: BudgetPeriod;
  /** Alert threshold (0.0–1.0) — send alert when this fraction is consumed */
  alert_threshold: number;
  /** Whether to hard-block when budget is exhausted */
  block_on_exhaustion: boolean;
  /** Created at ISO-8601 */
  created_at: string;
}

/**
 * Current budget usage snapshot for an agent.
 */
export interface TokenBudgetUsage {
  /** Agent SPIFFE ID */
  agent_spiffe_id: string;
  /** Budget period */
  period: BudgetPeriod;
  /** Period start ISO-8601 */
  period_start: string;
  /** Period end ISO-8601 */
  period_end: string;
  /** Input tokens consumed */
  input_tokens_used: number;
  /** Output tokens consumed */
  output_tokens_used: number;
  /** Total cost in USD consumed */
  cost_usd_used: number;
  /** Input tokens remaining */
  input_tokens_remaining: number;
  /** Output tokens remaining */
  output_tokens_remaining: number;
  /** USD remaining */
  cost_usd_remaining: number;
  /** Fraction consumed (0.0–1.0) */
  utilization: number;
  /** Whether budget alert threshold has been crossed */
  alert_active: boolean;
  /** Whether budget is exhausted */
  exhausted: boolean;
  /** Last updated ISO-8601 */
  last_updated: string;
}

/**
 * Result of a token budget check before an AI API call.
 */
export interface TokenBudgetCheckResult {
  /** Whether the call is allowed under the current budget */
  allowed: boolean;
  /** Current usage snapshot */
  usage: TokenBudgetUsage;
  /** Estimated cost for the requested tokens in USD */
  estimated_cost_usd: number;
  /** Remaining input token allowance */
  remaining_input_tokens: number;
  /** Reason if denied */
  reason?: string;
}

/**
 * Request to record actual token usage after an AI API call completes.
 */
export interface TokenUsageRecord {
  /** Agent SPIFFE ID */
  agent_spiffe_id: string;
  /** Model used */
  model_id: string;
  /** Actual input tokens consumed */
  input_tokens: number;
  /** Actual output tokens consumed */
  output_tokens: number;
  /** Actual cost in USD */
  cost_usd: number;
  /** Correlation ID for the AI API call */
  correlation_id: string;
  /** ISO-8601 timestamp */
  recorded_at: string;
}

// ─── AI Output Validation ─────────────────────────────────────────────────────

/**
 * Categories of content safety violations in AI output.
 */
export type ContentViolationCategory =
  | 'PII_EXPOSURE'          // Personal identifiable information in output
  | 'CREDENTIAL_LEAK'       // Passwords, API keys, tokens in output
  | 'HARMFUL_CONTENT'       // Harmful, violent, or abusive content
  | 'POLICY_VIOLATION'      // Violates organizational content policies
  | 'DATA_EXFILTRATION'     // Suspicious data patterns indicating exfiltration
  | 'PROMPT_INJECTION_ECHO' // Model echoing injected instructions in output
  | 'HALLUCINATION_RISK'    // High-confidence factual claims without grounding
  | 'CONFIDENTIAL_DATA';    // Internal/classified data appearing in output

/**
 * A single content safety violation detected in AI output.
 */
export interface ContentViolation {
  /** Violation category */
  category: ContentViolationCategory;
  /** Severity */
  severity: AiThreatSeverity;
  /** Confidence (0.0–1.0) */
  confidence: number;
  /** Human-readable description */
  description: string;
  /** Character offset range in the output */
  location?: { start: number; end: number };
  /** Redacted/masked version of the violating content */
  redacted_sample?: string;
}

/**
 * Result of AI output validation.
 */
export interface AiOutputValidationResult {
  /** Validation ID */
  validation_id: string;
  /** Whether the output passed all checks */
  passed: boolean;
  /** Whether the output was automatically sanitized */
  was_sanitized: boolean;
  /** All detected violations */
  violations: ContentViolation[];
  /** Highest severity detected */
  max_severity: AiThreatSeverity | null;
  /** Sanitized output (if was_sanitized = true) */
  sanitized_output?: string;
  /** Action taken */
  action_taken: 'PASSED' | 'SANITIZED' | 'BLOCKED';
  /** ISO-8601 */
  validated_at: string;
  /** Agent SPIFFE ID */
  agent_spiffe_id: string;
  /** Model that produced this output */
  model_id: string;
}

// ─── LLM Audit Trail ─────────────────────────────────────────────────────────

/**
 * Structured audit record for an AI interaction.
 * Provides full lineage for compliance and forensic reconstruction.
 */
export interface AiInteractionAuditRecord {
  /** Unique interaction ID */
  interaction_id: string;
  /** Correlation ID (spans entire request chain) */
  correlation_id?: string;
  /** Agent SPIFFE ID */
  agent_spiffe_id: string;
  /** Human sponsor (from token claim) */
  human_sponsor?: string;
  /** Actor chain at time of call */
  actor_chain?: Array<{ sub: string; role: string; timestamp: number }>;
  /** Target AI model */
  model_id: string;
  /** Model provider */
  provider: AiModelProvider;
  /** SHA-256 hash of the input prompt (never store raw prompt) */
  prompt_hash: string;
  /** Input token count */
  input_tokens: number;
  /** Output token count */
  output_tokens: number;
  /** Prompt injection analysis result */
  injection_analysis?: Pick<PromptInjectionAnalysis, 'injection_detected' | 'severity' | 'overall_confidence'>;
  /** Output validation result */
  output_validation?: Pick<AiOutputValidationResult, 'passed' | 'action_taken' | 'max_severity'>;
  /** Token cost in USD */
  cost_usd: number;
  /** Latency in milliseconds */
  latency_ms: number;
  /** ISO-8601 */
  started_at: string;
  /** ISO-8601 */
  completed_at: string;
  /** Whether the interaction was blocked or sanitized */
  was_blocked: boolean;
  /** Block/sanitize reason if applicable */
  block_reason?: string;
}

// ─── Gateway AI Security Check ────────────────────────────────────────────────

/**
 * Input to the AI security pre-check at the gateway.
 */
export interface AiSecurityCheckRequest {
  /** Agent performing the AI call */
  agent_spiffe_id: string;
  /** Target AI model ID */
  model_id: string;
  /** The prompt/input to the AI (for injection analysis) */
  prompt: string;
  /** Estimated token count for budget pre-check */
  estimated_input_tokens: number;
  /** Correlation ID for this request chain */
  correlation_id: string;
  /** Actor chain from inbound token */
  actor_chain?: Array<{ sub: string; role: string; timestamp: number }>;
}

/**
 * Result of the combined AI security pre-check at the gateway.
 */
export interface AiSecurityCheckResult {
  /** Whether the AI call is allowed to proceed */
  allowed: boolean;
  /** Block reason if not allowed */
  block_reason?: string;
  /** Prompt injection analysis */
  injection_analysis: PromptInjectionAnalysis;
  /** Model access decision */
  model_access: ModelAccessDecision;
  /** Budget check result */
  budget_check: TokenBudgetCheckResult;
  /** Whether CIBA escalation is needed */
  requires_escalation: boolean;
  /** Overall severity */
  severity: AiThreatSeverity;
}

// ─── Dashboard / Summary ──────────────────────────────────────────────────────

/**
 * AI security dashboard summary for an agent.
 */
export interface AgentAiSecuritySummary {
  /** Agent SPIFFE ID */
  agent_spiffe_id: string;
  /** Total AI interactions in the current period */
  total_interactions: number;
  /** Interactions where injection was detected */
  injection_detections: number;
  /** Interactions blocked for any reason */
  blocked_interactions: number;
  /** Output violations detected */
  output_violations: number;
  /** Current budget utilization */
  budget_utilization: number;
  /** Most used model */
  primary_model?: string;
  /** Total cost in USD for current period */
  total_cost_usd: number;
  /** Security risk score (0.0–1.0) */
  ai_risk_score: number;
  /** Last interaction ISO-8601 */
  last_interaction?: string;
}
