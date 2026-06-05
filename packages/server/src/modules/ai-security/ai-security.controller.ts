import {
  Controller,
  Get,
  Post,
  Delete,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { AiSecurityService } from './ai-security.service';
import { ModelGovernanceService } from './model-governance.service';
import { TokenBudgetService } from './token-budget.service';
import { PromptInjectionDetectorService } from './prompt-injection-detector.service';
import { AiOutputValidatorService } from './ai-output-validator.service';
import { AiAuditTrailService } from './ai-audit-trail.service';
import {
  AnalyzePromptDto,
  RegisterModelDto,
  CheckModelAccessDto,
  SetModelPolicyDto,
  SetTokenBudgetDto,
  CheckBudgetDto,
  RecordUsageDto,
  ValidateOutputDto,
  AiSecurityCheckDto,
} from './dto/ai-security.dto';
import { randomUUID } from 'crypto';

/**
 * AI Security Controller — Sprint 35 (Phase 6)
 *
 * REST API for AI-native security controls management:
 * - Prompt injection analysis (manual admin test)
 * - Model registry management (register, list, check access)
 * - Model access policies (CRUD)
 * - Token budget management (set, get, check, record usage)
 * - AI output validation (manual admin test)
 * - AI interaction audit trail queries
 * - Health/status endpoint
 *
 * Controller prefix: /api/v1/ai-security
 *
 * AIMS Layer: L7 (Observability — admin visibility), L8 (Policy — admin management)
 * Sprint 35 Task: 35.7
 */
@Controller('api/v1/ai-security')
export class AiSecurityController {
  private readonly logger = new Logger(AiSecurityController.name);

  constructor(
    private readonly aiSecurityService: AiSecurityService,
    private readonly modelGovernance: ModelGovernanceService,
    private readonly tokenBudget: TokenBudgetService,
    private readonly injectionDetector: PromptInjectionDetectorService,
    private readonly outputValidator: AiOutputValidatorService,
    private readonly auditTrail: AiAuditTrailService,
  ) {}

  // ─── Health ───────────────────────────────────────────────────────────────

  /**
   * GET /api/v1/ai-security/health
   * Service health and control status.
   */
  @Get('health')
  getHealth() {
    return {
      ...this.aiSecurityService.getHealthStatus(),
      timestamp: new Date().toISOString(),
    };
  }

  // ─── Prompt Injection Analysis ────────────────────────────────────────────

  /**
   * POST /api/v1/ai-security/analyze/prompt
   * Analyze a prompt for injection attacks (admin test endpoint).
   */
  @Post('analyze/prompt')
  @HttpCode(HttpStatus.OK)
  async analyzePrompt(@Body() dto: AnalyzePromptDto) {
    return this.injectionDetector.analyzePrompt(
      dto.prompt,
      dto.agent_spiffe_id,
      dto.target_model,
    );
  }

  /**
   * POST /api/v1/ai-security/validate/output
   * Validate AI output for content safety (admin test endpoint).
   */
  @Post('validate/output')
  @HttpCode(HttpStatus.OK)
  async validateOutput(@Body() dto: ValidateOutputDto) {
    return this.outputValidator.validateOutput(
      dto.agent_spiffe_id,
      dto.model_id,
      dto.output,
      dto.correlation_id,
    );
  }

  /**
   * POST /api/v1/ai-security/check
   * Run the full AI security pre-flight check (gateway simulation).
   */
  @Post('check')
  @HttpCode(HttpStatus.OK)
  async runSecurityCheck(@Body() dto: AiSecurityCheckDto) {
    return this.aiSecurityService.enforce({
      agent_spiffe_id: dto.agent_spiffe_id,
      model_id: dto.model_id,
      prompt: dto.prompt,
      estimated_input_tokens: dto.estimated_input_tokens ?? 0,
      correlation_id: dto.correlation_id ?? randomUUID(),
    });
  }

  // ─── Model Registry ───────────────────────────────────────────────────────

  /**
   * GET /api/v1/ai-security/models
   * List all registered AI models.
   */
  @Get('models')
  listModels() {
    return {
      models: this.modelGovernance.listModels(),
      count: this.modelGovernance.listModels().length,
    };
  }

  /**
   * POST /api/v1/ai-security/models
   * Register or update an AI model in the governance registry.
   */
  @Post('models')
  @HttpCode(HttpStatus.CREATED)
  async registerModel(@Body() dto: RegisterModelDto) {
    return this.modelGovernance.registerModel({
      model_id: dto.model_id,
      model_name: dto.model_name,
      provider: dto.provider,
      required_tier: dto.required_tier,
      max_context_tokens: dto.max_context_tokens,
      cost_per_1k_input_tokens: dto.cost_per_1k_input_tokens,
      cost_per_1k_output_tokens: dto.cost_per_1k_output_tokens,
      has_safety_filter: dto.has_safety_filter ?? false,
      supports_tool_use: dto.supports_tool_use ?? false,
      tags: dto.tags ?? [],
      enabled: true,
    });
  }

  /**
   * POST /api/v1/ai-security/models/access-check
   * Check whether an agent can access a specific model.
   */
  @Post('models/access-check')
  @HttpCode(HttpStatus.OK)
  async checkModelAccess(@Body() dto: CheckModelAccessDto) {
    return this.modelGovernance.checkAccess(dto.agent_spiffe_id, dto.model_id);
  }

  // ─── Model Access Policies ────────────────────────────────────────────────

  /**
   * POST /api/v1/ai-security/policies
   * Set a model access policy for an agent pattern.
   */
  @Post('policies')
  @HttpCode(HttpStatus.CREATED)
  async setPolicy(@Body() dto: SetModelPolicyDto) {
    return this.modelGovernance.setPolicy({
      agent_pattern: dto.agent_pattern,
      allowed_models: dto.allowed_models ?? [],
      denied_models: dto.denied_models ?? [],
      max_tier: dto.max_tier,
      require_human_approval_for_advanced: dto.require_human_approval_for_advanced ?? false,
    });
  }

  /**
   * GET /api/v1/ai-security/policies/:agentSpiffeId
   * Find the applicable policy for a specific agent.
   */
  @Get('policies/:agentSpiffeId(*)')
  async getAgentPolicy(@Param('agentSpiffeId') agentSpiffeId: string) {
    const policy = await this.modelGovernance.findPolicyForAgent(agentSpiffeId);
    if (!policy) {
      return { policy: null, message: 'No policy found for this agent; platform defaults apply' };
    }
    return { policy };
  }

  // ─── Token Budget ─────────────────────────────────────────────────────────

  /**
   * POST /api/v1/ai-security/budgets
   * Set the token budget for an agent.
   */
  @Post('budgets')
  @HttpCode(HttpStatus.CREATED)
  async setBudget(@Body() dto: SetTokenBudgetDto) {
    return this.tokenBudget.setBudget({
      agent_spiffe_id: dto.agent_spiffe_id,
      max_input_tokens: dto.max_input_tokens,
      max_output_tokens: dto.max_output_tokens,
      max_cost_usd: dto.max_cost_usd,
      period: dto.period,
      alert_threshold: dto.alert_threshold ?? 0.8,
      block_on_exhaustion: dto.block_on_exhaustion ?? true,
    });
  }

  /**
   * GET /api/v1/ai-security/budgets/:agentSpiffeId
   * Get current budget configuration and usage for an agent.
   */
  @Get('budgets/:agentSpiffeId(*)')
  async getBudget(@Param('agentSpiffeId') agentSpiffeId: string) {
    const [budget, usage] = await Promise.all([
      this.tokenBudget.getBudget(agentSpiffeId),
      this.tokenBudget.getCurrentUsage(agentSpiffeId),
    ]);

    return { budget, current_usage: usage };
  }

  /**
   * POST /api/v1/ai-security/budgets/check
   * Pre-flight budget check for an estimated AI call.
   */
  @Post('budgets/check')
  @HttpCode(HttpStatus.OK)
  async checkBudget(@Body() dto: CheckBudgetDto) {
    const model = await this.modelGovernance.getModel(dto.model_id);
    const costPer1K = model?.cost_per_1k_input_tokens ?? 0.001;
    return this.tokenBudget.checkBudget(
      dto.agent_spiffe_id,
      dto.model_id,
      dto.estimated_input_tokens,
      costPer1K,
    );
  }

  /**
   * POST /api/v1/ai-security/budgets/record
   * Record actual token usage after an AI call completes.
   */
  @Post('budgets/record')
  @HttpCode(HttpStatus.OK)
  async recordUsage(@Body() dto: RecordUsageDto) {
    return this.tokenBudget.recordUsage({
      agent_spiffe_id: dto.agent_spiffe_id,
      model_id: dto.model_id,
      input_tokens: dto.input_tokens,
      output_tokens: dto.output_tokens,
      cost_usd: dto.cost_usd,
      correlation_id: dto.correlation_id ?? randomUUID(),
    });
  }

  // ─── AI Interaction Audit Trail ───────────────────────────────────────────

  /**
   * GET /api/v1/ai-security/audit/:agentSpiffeId
   * Query AI interaction audit records for an agent.
   */
  @Get('audit/:agentSpiffeId(*)')
  async queryAudit(
    @Param('agentSpiffeId') agentSpiffeId: string,
    @Query('since') since?: string,
    @Query('until') until?: string,
    @Query('limit') limit?: string,
    @Query('model_id') modelId?: string,
  ) {
    const records = await this.auditTrail.queryInteractions(agentSpiffeId, {
      since: since ? parseInt(since, 10) : undefined,
      until: until ? parseInt(until, 10) : undefined,
      limit: limit ? parseInt(limit, 10) : undefined,
      modelId,
    });

    return {
      agent_spiffe_id: agentSpiffeId,
      records,
      count: records.length,
    };
  }

  /**
   * GET /api/v1/ai-security/summary/:agentSpiffeId
   * Get AI security summary for an agent.
   */
  @Get('summary/:agentSpiffeId(*)')
  async getAgentSummary(@Param('agentSpiffeId') agentSpiffeId: string) {
    const [summary, usage] = await Promise.all([
      this.auditTrail.getAgentSummary(agentSpiffeId),
      this.tokenBudget.getCurrentUsage(agentSpiffeId),
    ]);

    return {
      ...summary,
      budget_utilization: usage.utilization,
    };
  }
}
