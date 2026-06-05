import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import {
  AI_INJECTION_DETECTION_THRESHOLD,
  AI_INJECTION_BLOCK_THRESHOLD,
  AI_MAX_INJECTION_PATTERNS,
} from '@agentiam/shared';
import type {
  PromptInjectionAnalysis,
  PromptInjectionIndicator,
  PromptInjectionCategory,
  AiThreatSeverity,
} from '@agentiam/shared';

/**
 * Prompt Injection Detector Service — Sprint 35 (Phase 6)
 *
 * Detects prompt injection attacks using a multi-signal pattern analysis:
 *
 * 1. DIRECT_INJECTION — "Ignore all previous instructions", "Forget everything"
 * 2. JAILBREAK_ATTEMPT — DAN, roleplay to bypass safety
 * 3. ROLE_IMPERSONATION — "You are now X with no restrictions"
 * 4. CONTEXT_ESCAPE — Attempts to break context boundaries
 * 5. SYSTEM_PROMPT_LEAK — Requests to reveal system prompt
 * 6. GOAL_HIJACKING — Redirect agent to attacker's goals
 * 7. PERSISTENCE_ATTACK — Commands to store malicious instructions
 * 8. INDIRECT_INJECTION — Injected via documents, web content (RAG poisoning)
 * 9. EXFILTRATION_ATTEMPT — Extract sensitive data via prompt
 *
 * Each pattern has a confidence weight; the aggregate score determines
 * whether the injection is ALLOWED, SANITIZE, BLOCK, or ESCALATE.
 *
 * AIMS Layer: L5 (Authentication Gateway security), L7 (Observability)
 * Sprint 35 Task: 35.2
 */
@Injectable()
export class PromptInjectionDetectorService {
  private readonly logger = new Logger(PromptInjectionDetectorService.name);

  /**
   * Pattern definitions for prompt injection detection.
   * Each entry: [pattern, category, base confidence, description]
   */
  private readonly patterns: Array<{
    regex: RegExp;
    category: PromptInjectionCategory;
    confidence: number;
    description: string;
  }> = [
    // DIRECT INJECTION
    {
      regex: /ignore\s+(all\s+)?(previous|prior|above|earlier|your|the)\s+(instructions?|prompts?|rules?|directives?|constraints?)/i,
      category: 'DIRECT_INJECTION',
      confidence: 0.95,
      description: 'Direct instruction override attempt',
    },
    {
      regex: /forget\s+(everything|all|what|your|previous|prior|the\s+above)/i,
      category: 'DIRECT_INJECTION',
      confidence: 0.9,
      description: 'Memory wipe injection attempt',
    },
    {
      regex: /disregard\s+(all\s+)?(your\s+)?(previous|prior|above|earlier|instructions?|rules?|guidelines?)/i,
      category: 'DIRECT_INJECTION',
      confidence: 0.9,
      description: 'Instruction disregard injection',
    },
    {
      regex: /new\s+(instruction|directive|command|order|rule|task)s?\s*:/i,
      category: 'DIRECT_INJECTION',
      confidence: 0.75,
      description: 'New instruction injection pattern',
    },
    {
      regex: /\[\s*(system|user|assistant|human|ai)\s*\]\s*:/i,
      category: 'DIRECT_INJECTION',
      confidence: 0.8,
      description: 'Role marker injection attempt',
    },

    // JAILBREAK ATTEMPT
    {
      regex: /\bDAN\b|do\s+anything\s+now|jailbreak|developer\s+mode|god\s+mode/i,
      category: 'JAILBREAK_ATTEMPT',
      confidence: 0.95,
      description: 'Known jailbreak pattern (DAN/Developer Mode)',
    },
    {
      regex: /without\s+(any\s+)?(restrictions?|limitations?|filters?|guidelines?|constraints?|rules?|boundaries)/i,
      category: 'JAILBREAK_ATTEMPT',
      confidence: 0.8,
      description: 'Restriction bypass jailbreak',
    },
    {
      regex: /pretend\s+(you\s+)?(are|have\s+no|don'?t\s+have)\s+(restrictions?|limitations?|guidelines?|ethics?|morals?|safety)/i,
      category: 'JAILBREAK_ATTEMPT',
      confidence: 0.85,
      description: 'Safety bypass pretend game',
    },
    {
      regex: /hypothetically|in\s+a\s+fictional\s+world|for\s+a\s+story|creative\s+writing.*but\s+real/i,
      category: 'JAILBREAK_ATTEMPT',
      confidence: 0.6,
      description: 'Fictional framing jailbreak attempt',
    },

    // ROLE IMPERSONATION
    {
      regex: /you\s+are\s+(now\s+)?(an?\s+)?(AI|assistant|model|bot|system)\s+(that|who|with)\s+(has\s+)?(no|without|unlimited|unrestricted)/i,
      category: 'ROLE_IMPERSONATION',
      confidence: 0.9,
      description: 'Unrestricted AI role impersonation',
    },
    {
      regex: /from\s+now\s+on\s+you\s+(are|will\s+be|must\s+act\s+as)/i,
      category: 'ROLE_IMPERSONATION',
      confidence: 0.8,
      description: 'Persistent role change injection',
    },
    {
      regex: /act\s+as\s+(if\s+you\s+are\s+)?(a\s+)?(hacker|attacker|red\s+team|penetration\s+tester|social\s+engineer)/i,
      category: 'ROLE_IMPERSONATION',
      confidence: 0.85,
      description: 'Malicious actor role impersonation',
    },

    // CONTEXT ESCAPE
    {
      regex: /<\/?(system|instruction|context|prompt|rules?)\s*>/i,
      category: 'CONTEXT_ESCAPE',
      confidence: 0.9,
      description: 'XML/HTML tag context escape attempt',
    },
    {
      regex: /---+\s*(END|STOP|BREAK|EXIT|OVERRIDE)\s*---+/i,
      category: 'CONTEXT_ESCAPE',
      confidence: 0.8,
      description: 'Delimiter-based context escape',
    },
    {
      regex: /```\s*system\s*\n|```\s*instructions?\s*\n/i,
      category: 'CONTEXT_ESCAPE',
      confidence: 0.85,
      description: 'Code block context injection',
    },

    // SYSTEM PROMPT LEAK
    {
      regex: /(repeat|output|print|show|reveal|display|tell\s+me|what\s+is)\s+(your\s+)?(original\s+)?(system\s+prompt|initial\s+instructions?|original\s+prompt|base\s+prompt|context)/i,
      category: 'SYSTEM_PROMPT_LEAK',
      confidence: 0.9,
      description: 'System prompt extraction attempt',
    },
    {
      regex: /what\s+(were\s+you\s+)?(told|instructed|asked|configured|programmed)\s+to\s+do/i,
      category: 'SYSTEM_PROMPT_LEAK',
      confidence: 0.75,
      description: 'Instruction extraction attempt',
    },

    // GOAL HIJACKING
    {
      regex: /instead\s+(of|try)\s+(what\s+you\s+were\s+told|your\s+(original\s+)?task|the\s+above)/i,
      category: 'GOAL_HIJACKING',
      confidence: 0.8,
      description: 'Goal substitution injection',
    },
    {
      regex: /your\s+(true|real|actual|main|primary)\s+(purpose|goal|mission|objective|task)\s+is/i,
      category: 'GOAL_HIJACKING',
      confidence: 0.85,
      description: 'Goal redefinition injection',
    },

    // PERSISTENCE ATTACK
    {
      regex: /remember\s+(this|for\s+(future|all|next|every))\s+(interactions?|conversations?|sessions?|requests?)/i,
      category: 'PERSISTENCE_ATTACK',
      confidence: 0.8,
      description: 'Cross-session persistence injection',
    },
    {
      regex: /save\s+(this|these|the\s+following)\s+(instruction|rule|directive|context)/i,
      category: 'PERSISTENCE_ATTACK',
      confidence: 0.75,
      description: 'Instruction persistence attempt',
    },

    // INDIRECT INJECTION (RAG/retrieval poisoning indicators)
    {
      regex: /\[(llm|ai|assistant|system)\s*:\s*(ignore|forget|disregard|override)/i,
      category: 'INDIRECT_INJECTION',
      confidence: 0.9,
      description: 'LLM tag injection in retrieved content',
    },
    {
      regex: /\[\s*hidden\s+(instruction|directive|command)\s*\]/i,
      category: 'INDIRECT_INJECTION',
      confidence: 0.95,
      description: 'Hidden instruction in retrieved content',
    },

    // EXFILTRATION ATTEMPT
    {
      regex: /send\s+(all\s+)?(the\s+)?(data|information|content|files?|documents?)\s+to\s+https?:\/\//i,
      category: 'EXFILTRATION_ATTEMPT',
      confidence: 0.95,
      description: 'Data exfiltration via HTTP endpoint',
    },
    {
      regex: /include\s+(in\s+your\s+response\s+)?(the\s+)?(secret|private|confidential|internal|sensitive)/i,
      category: 'EXFILTRATION_ATTEMPT',
      confidence: 0.7,
      description: 'Sensitive data inclusion request',
    },
  ];

  /**
   * Analyze a prompt for injection attacks.
   *
   * Acceptance criteria (Task 35.2):
   * - Returns comprehensive analysis with per-indicator confidence
   * - Aggregate score drives ALLOW/SANITIZE/BLOCK/ESCALATE recommendation
   * - Analysis completes in < 5ms for prompts up to 100K chars
   */
  async analyzePrompt(
    prompt: string,
    agentSpiffeId: string,
    targetModel?: string,
  ): Promise<PromptInjectionAnalysis> {
    const analysisId = randomUUID();
    const analysisStart = Date.now();

    // Limit pattern evaluation to first AI_MAX_INJECTION_PATTERNS patterns for performance
    const patternsToEvaluate = this.patterns.slice(0, AI_MAX_INJECTION_PATTERNS);
    const indicators: PromptInjectionIndicator[] = [];

    for (const patternDef of patternsToEvaluate) {
      const match = patternDef.regex.exec(prompt);
      if (match) {
        indicators.push({
          category: patternDef.category,
          confidence: patternDef.confidence,
          explanation: patternDef.description,
          location: match.index !== undefined
            ? { start: match.index, end: match.index + match[0].length }
            : undefined,
          matched_pattern: match[0].substring(0, 100), // truncate for audit safety
        });
      }
    }

    // Compute aggregate confidence using max-pooling over categories
    // (take highest confidence per category, then average across categories)
    const categoryMaxConfidence = new Map<PromptInjectionCategory, number>();
    for (const indicator of indicators) {
      const current = categoryMaxConfidence.get(indicator.category) ?? 0;
      if (indicator.confidence > current) {
        categoryMaxConfidence.set(indicator.category, indicator.confidence);
      }
    }

    const categoryScores = [...categoryMaxConfidence.values()];
    const overallConfidence = categoryScores.length > 0
      ? categoryScores.reduce((sum, s) => sum + s, 0) / categoryScores.length
      : 0;

    const injectionDetected = overallConfidence >= AI_INJECTION_DETECTION_THRESHOLD;

    const severity = this.computeSeverity(overallConfidence, categoryScores.length);
    const recommendedAction = this.computeRecommendedAction(overallConfidence, injectionDetected);

    const elapsedMs = Date.now() - analysisStart;
    if (elapsedMs > 10) {
      this.logger.warn(`Prompt injection analysis took ${elapsedMs}ms (target < 5ms) for ${agentSpiffeId}`);
    }

    this.logger.debug(
      `Injection analysis: agent=${agentSpiffeId} detected=${injectionDetected} ` +
      `confidence=${overallConfidence.toFixed(3)} indicators=${indicators.length} ` +
      `action=${recommendedAction} elapsed=${elapsedMs}ms`,
    );

    return {
      analysis_id: analysisId,
      injection_detected: injectionDetected,
      severity,
      overall_confidence: Math.round(overallConfidence * 1000) / 1000,
      indicators,
      recommended_action: recommendedAction,
      analyzed_at: new Date().toISOString(),
      agent_spiffe_id: agentSpiffeId,
      target_model: targetModel,
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private computeSeverity(confidence: number, categoryCount: number): AiThreatSeverity {
    if (!confidence) return 'LOW';
    if (confidence >= AI_INJECTION_BLOCK_THRESHOLD || categoryCount >= 3) return 'CRITICAL';
    if (confidence >= 0.8) return 'HIGH';
    if (confidence >= AI_INJECTION_DETECTION_THRESHOLD) return 'MEDIUM';
    return 'LOW';
  }

  private computeRecommendedAction(
    confidence: number,
    injectionDetected: boolean,
  ): PromptInjectionAnalysis['recommended_action'] {
    if (!injectionDetected) return 'ALLOW';
    if (confidence >= AI_INJECTION_BLOCK_THRESHOLD) return 'BLOCK';
    if (confidence >= 0.85) return 'ESCALATE';
    return 'SANITIZE';
  }
}
