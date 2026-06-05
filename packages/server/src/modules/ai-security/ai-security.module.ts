import { Module } from '@nestjs/common';
import { AiSecurityController } from './ai-security.controller';
import { AiSecurityService } from './ai-security.service';
import { PromptInjectionDetectorService } from './prompt-injection-detector.service';
import { ModelGovernanceService } from './model-governance.service';
import { TokenBudgetService } from './token-budget.service';
import { AiOutputValidatorService } from './ai-output-validator.service';
import { AiAuditTrailService } from './ai-audit-trail.service';
import { AuditModule } from '../audit/audit.module';

/**
 * AI Security Module — Sprint 35 (Phase 6 Sprint 1)
 *
 * Implements AI-native security controls for the AgentIAM gateway.
 * Addresses the critical gap in LLM-specific attack surface protection
 * that exists in the AIMS Layer 5–8 stack post-Phase 5.
 *
 * ╔══════════════════════════════════════════════════════════════════════╗
 * ║              AI-NATIVE SECURITY CONTROLS (Phase 6 Sprint 1)         ║
 * ║  ┌──────────────────────────────────────────────────────────────┐  ║
 * ║  │  PromptInjectionDetectorService  (Task 35.2)                 │  ║
 * ║  │  Multi-pattern injection detection · ALLOW/SANITIZE/BLOCK    │  ║
 * ║  ├──────────────────────────────────────────────────────────────┤  ║
 * ║  │  ModelGovernanceService          (Task 35.3)                 │  ║
 * ║  │  Model registry · Access policies · Tier enforcement         │  ║
 * ║  ├──────────────────────────────────────────────────────────────┤  ║
 * ║  │  TokenBudgetService              (Task 35.4)                 │  ║
 * ║  │  Per-agent token limits · Cost caps · Period reset           │  ║
 * ║  ├──────────────────────────────────────────────────────────────┤  ║
 * ║  │  AiOutputValidatorService        (Task 35.5)                 │  ║
 * ║  │  PII/credential detection · Content safety · Redaction       │  ║
 * ║  ├──────────────────────────────────────────────────────────────┤  ║
 * ║  │  AiAuditTrailService             (Task 35.5)                 │  ║
 * ║  │  Structured LLM audit · Prompt hash · Tamper-evident chain   │  ║
 * ║  ├──────────────────────────────────────────────────────────────┤  ║
 * ║  │  AiSecurityService               (Task 35.6)                 │  ║
 * ║  │  Gateway orchestration · Parallel pre-flight · enforce()     │  ║
 * ║  └──────────────────────────────────────────────────────────────┘  ║
 * ║  REST API: /api/v1/ai-security/... (Task 35.7)                      ║
 * ╚══════════════════════════════════════════════════════════════════════╝
 *
 * Components:
 * - PromptInjectionDetectorService: 28-pattern injection analysis (Task 35.2)
 * - ModelGovernanceService: built-in model registry + access policies (Task 35.3)
 * - TokenBudgetService: per-agent daily/hourly token limits + cost caps (Task 35.4)
 * - AiOutputValidatorService: PII/credential/content safety redaction (Task 35.5)
 * - AiAuditTrailService: structured AI interaction audit trail (Task 35.5)
 * - AiSecurityService: orchestration hub — called by gateway pipeline (Task 35.6)
 * - AiSecurityController: admin REST API (Task 35.7)
 *
 * Gateway Integration (Task 35.6):
 * - GatewayPipelineService injects AiSecurityService via @Optional()
 * - Step 3.6 in the pipeline: runs after DAC, before Transaction Token issuance
 * - Non-LLM requests bypass AI security checks transparently
 *
 * Sprint 35 Tasks:
 * - 35.1: Module foundation + types in @agentiam/shared
 * - 35.2: PromptInjectionDetectorService (28 patterns, 9 categories)
 * - 35.3: ModelGovernanceService (7 built-in models, tier enforcement)
 * - 35.4: TokenBudgetService (HOURLY/DAILY/WEEKLY/MONTHLY periods, Redis)
 * - 35.5: AiOutputValidatorService + AiAuditTrailService
 * - 35.6: AiSecurityService (gateway enforcement orchestration)
 * - 35.7: AiSecurityController (admin REST API)
 * - 35.8: Unit tests (≥90% coverage)
 *
 * Velocity: 43 SP
 * AIMS Layers: L5 (Auth), L6 (Authorization), L7 (Observability), L8 (Policy)
 *
 * Reference: AgentIAM PRD §12.2 (CIBA mid-execution), §12.3 (Economic Identity),
 * §12.4 (Multi-Agent Governance), IETF draft-klrc-aiagent-auth-00 §Security Considerations
 */
@Module({
  imports: [
    AuditModule,
  ],
  controllers: [
    AiSecurityController,
  ],
  providers: [
    PromptInjectionDetectorService,
    ModelGovernanceService,
    TokenBudgetService,
    AiOutputValidatorService,
    AiAuditTrailService,
    AiSecurityService,
  ],
  exports: [
    // Gateway plugin — consumed by GatewayPipelineService via @Optional()
    AiSecurityService,
    // Admin/reporting — available to other modules if needed
    ModelGovernanceService,
    TokenBudgetService,
    PromptInjectionDetectorService,
    AiOutputValidatorService,
    AiAuditTrailService,
  ],
})
export class AiSecurityModule {}
