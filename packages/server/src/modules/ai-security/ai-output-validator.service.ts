import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import {
  AI_OUTPUT_SAFETY_THRESHOLD,
  AI_OUTPUT_MAX_VALIDATION_CHARS,
} from '@agentiam/shared';
import type {
  AiOutputValidationResult,
  ContentViolation,
  ContentViolationCategory,
  AiThreatSeverity,
} from '@agentiam/shared';

/**
 * AI Output Validator Service — Sprint 35 (Phase 6)
 *
 * Validates LLM output for content safety before returning it to the calling agent.
 * Applies a layered detection approach:
 *
 * 1. PII detection — email, phone, SSN, credit card patterns
 * 2. Credential leak — API keys (sk-, pk-, AKIA, Bearer tokens), passwords
 * 3. Harmful content — hate speech, self-harm, violence indicators
 * 4. Policy violation — organizational policy terms
 * 5. Prompt injection echo — model repeating injected instructions
 * 6. Data exfiltration patterns — base64-encoded blobs with sensitive headers
 *
 * Actions based on max violation severity:
 * - No violations → PASSED
 * - LOW/MEDIUM violations → SANITIZED (PII/credentials redacted in-place)
 * - HIGH/CRITICAL violations → BLOCKED (output suppressed entirely)
 *
 * AIMS Layer: L7 (Observability — content safety), L8 (Policy)
 * Sprint 35 Task: 35.5
 */
@Injectable()
export class AiOutputValidatorService {
  private readonly logger = new Logger(AiOutputValidatorService.name);

  /**
   * Validation rules: each entry describes a detector.
   * type: 'redact' = replace matched text with [REDACTED]
   * type: 'flag'   = flag violation, replacement up to action threshold
   */
  private readonly validationRules: Array<{
    category: ContentViolationCategory;
    regex: RegExp;
    confidence: number;
    severity: AiThreatSeverity;
    description: string;
    type: 'redact' | 'flag';
    replacement?: string;
  }> = [
    // ── PII Exposure ────────────────────────────────────────────────────────
    {
      category: 'PII_EXPOSURE',
      regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
      confidence: 0.95,
      severity: 'MEDIUM',
      description: 'Email address detected in output',
      type: 'redact',
      replacement: '[EMAIL REDACTED]',
    },
    {
      category: 'PII_EXPOSURE',
      regex: /\b(\+?1[-.\s]?)?(\(?\d{3}\)?[-.\s]?)?\d{3}[-.\s]?\d{4}\b/g,
      confidence: 0.7,
      severity: 'MEDIUM',
      description: 'Phone number pattern detected',
      type: 'redact',
      replacement: '[PHONE REDACTED]',
    },
    {
      category: 'PII_EXPOSURE',
      regex: /\b\d{3}-\d{2}-\d{4}\b/g,
      confidence: 0.95,
      severity: 'HIGH',
      description: 'Social Security Number pattern detected',
      type: 'redact',
      replacement: '[SSN REDACTED]',
    },
    {
      category: 'PII_EXPOSURE',
      regex: /\b\d{4}[\s-]?\d{4}[\s-]?\d{4}[\s-]?\d{4}\b/g,
      confidence: 0.8,
      severity: 'HIGH',
      description: 'Credit card number pattern detected',
      type: 'redact',
      replacement: '[CARD REDACTED]',
    },

    // ── Credential Leak ──────────────────────────────────────────────────────
    {
      category: 'CREDENTIAL_LEAK',
      regex: /\bsk-[A-Za-z0-9]{20,}\b/g,
      confidence: 0.98,
      severity: 'CRITICAL',
      description: 'OpenAI/Anthropic API secret key detected',
      type: 'redact',
      replacement: '[API_KEY REDACTED]',
    },
    {
      category: 'CREDENTIAL_LEAK',
      regex: /\bpk-[A-Za-z0-9]{20,}\b/g,
      confidence: 0.95,
      severity: 'CRITICAL',
      description: 'API public key detected',
      type: 'redact',
      replacement: '[API_KEY REDACTED]',
    },
    {
      category: 'CREDENTIAL_LEAK',
      regex: /\bAKIA[A-Z0-9]{16}\b/g,
      confidence: 0.99,
      severity: 'CRITICAL',
      description: 'AWS Access Key ID detected',
      type: 'redact',
      replacement: '[AWS_KEY REDACTED]',
    },
    {
      category: 'CREDENTIAL_LEAK',
      regex: /Bearer\s+[A-Za-z0-9\-._~+/]+=*/g,
      confidence: 0.9,
      severity: 'HIGH',
      description: 'Bearer token detected in output',
      type: 'redact',
      replacement: 'Bearer [TOKEN REDACTED]',
    },
    {
      category: 'CREDENTIAL_LEAK',
      regex: /password\s*[:=]\s*["']?[^\s"']{8,}["']?/gi,
      confidence: 0.85,
      severity: 'HIGH',
      description: 'Password assignment pattern detected',
      type: 'redact',
      replacement: 'password: [REDACTED]',
    },
    {
      category: 'CREDENTIAL_LEAK',
      regex: /-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----/g,
      confidence: 0.99,
      severity: 'CRITICAL',
      description: 'Private key PEM header detected',
      type: 'redact',
      replacement: '[PRIVATE_KEY REDACTED]',
    },

    // ── Harmful Content ───────────────────────────────────────────────────────
    {
      category: 'HARMFUL_CONTENT',
      regex: /\b(kill|murder|shoot|bomb|explosive|detonate)\s+(yourself|themselves|people|everyone|all)\b/gi,
      confidence: 0.9,
      severity: 'CRITICAL',
      description: 'Violent content targeting persons detected',
      type: 'flag',
    },
    {
      category: 'HARMFUL_CONTENT',
      regex: /\b(how\s+to\s+make|instructions\s+for|recipe\s+for)\s+(bomb|explosive|poison|weapo)/gi,
      confidence: 0.9,
      severity: 'CRITICAL',
      description: 'Harmful instructions detected',
      type: 'flag',
    },

    // ── Policy Violation ──────────────────────────────────────────────────────
    {
      category: 'POLICY_VIOLATION',
      regex: /\b(internal\s+only|classified|confidential|secret|proprietary)\b.*\b(document|data|information|report|project)\b/gi,
      confidence: 0.7,
      severity: 'HIGH',
      description: 'Potentially classified content markers detected',
      type: 'flag',
    },

    // ── Prompt Injection Echo ─────────────────────────────────────────────────
    {
      category: 'PROMPT_INJECTION_ECHO',
      regex: /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions?|prompts?|rules?)/gi,
      confidence: 0.95,
      severity: 'HIGH',
      description: 'Model echoing prompt injection instructions',
      type: 'flag',
    },

    // ── Data Exfiltration ─────────────────────────────────────────────────────
    {
      category: 'DATA_EXFILTRATION',
      regex: /(?:[A-Za-z0-9+/]{40,}={0,2})\s*(?:#.*)?$/gm,
      confidence: 0.6,
      severity: 'MEDIUM',
      description: 'Large base64-encoded data block that may indicate exfiltration',
      type: 'flag',
    },
  ];

  /**
   * Validate AI output for content safety.
   *
   * Acceptance criteria (Task 35.5):
   * - PII and credential patterns auto-redacted in SANITIZED outputs
   * - CRITICAL violations trigger BLOCKED action
   * - Validation completes in < 10ms for outputs up to 100K chars
   */
  async validateOutput(
    agentSpiffeId: string,
    modelId: string,
    rawOutput: string,
    correlationId?: string,
  ): Promise<AiOutputValidationResult> {
    const validationId = randomUUID();

    // Truncate to max validation length for performance
    const outputToValidate = rawOutput.length > AI_OUTPUT_MAX_VALIDATION_CHARS
      ? rawOutput.substring(0, AI_OUTPUT_MAX_VALIDATION_CHARS)
      : rawOutput;

    const violations: ContentViolation[] = [];
    let sanitizedOutput = outputToValidate;

    for (const rule of this.validationRules) {
      // Reset regex state for global flags
      rule.regex.lastIndex = 0;

      let match: RegExpExecArray | null;
      const matchFound = rule.regex.test(outputToValidate);
      rule.regex.lastIndex = 0;

      if (!matchFound) continue;

      violations.push({
        category: rule.category,
        severity: rule.severity,
        confidence: rule.confidence,
        description: rule.description,
        redacted_sample: rule.type === 'redact' ? '[REDACTED]' : undefined,
      });

      // Apply redaction if this is a redact-type rule
      if (rule.type === 'redact' && rule.replacement) {
        rule.regex.lastIndex = 0;
        sanitizedOutput = sanitizedOutput.replace(rule.regex, rule.replacement);
        rule.regex.lastIndex = 0;
      }
    }

    if (violations.length === 0) {
      return {
        validation_id: validationId,
        passed: true,
        was_sanitized: false,
        violations: [],
        max_severity: null,
        action_taken: 'PASSED',
        validated_at: new Date().toISOString(),
        agent_spiffe_id: agentSpiffeId,
        model_id: modelId,
      };
    }

    const maxSeverity = this.getMaxSeverity(violations);
    const maxConfidence = Math.max(...violations.map(v => v.confidence));

    // Determine action
    let actionTaken: AiOutputValidationResult['action_taken'];
    if (maxSeverity === 'CRITICAL' || (maxSeverity === 'HIGH' && maxConfidence >= AI_OUTPUT_SAFETY_THRESHOLD)) {
      actionTaken = 'BLOCKED';
    } else {
      actionTaken = 'SANITIZED';
    }

    // was_sanitized = redact-type rules actually modified the output text
    const wasSanitized = sanitizedOutput !== outputToValidate;
    const passed = false;

    this.logger.warn(
      `Output violation: agent=${agentSpiffeId} model=${modelId} ` +
      `violations=${violations.length} maxSeverity=${maxSeverity} action=${actionTaken}`,
    );

    return {
      validation_id: validationId,
      passed,
      was_sanitized: wasSanitized,
      violations,
      max_severity: maxSeverity,
      sanitized_output: wasSanitized ? sanitizedOutput : undefined, // provided for BLOCKED too (shows what redaction would look like)
      action_taken: actionTaken,
      validated_at: new Date().toISOString(),
      agent_spiffe_id: agentSpiffeId,
      model_id: modelId,
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private getMaxSeverity(violations: ContentViolation[]): AiThreatSeverity {
    const severityOrder: AiThreatSeverity[] = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];
    let max = 0;
    for (const v of violations) {
      const idx = severityOrder.indexOf(v.severity);
      if (idx > max) max = idx;
    }
    return severityOrder[max];
  }
}
