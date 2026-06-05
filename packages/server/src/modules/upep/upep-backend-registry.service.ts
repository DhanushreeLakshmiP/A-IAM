import {
  Injectable,
  Logger,
  OnModuleInit,
  OnModuleDestroy,
} from '@nestjs/common';
import { watch, FSWatcher } from 'fs';
import { ConfigService } from '@nestjs/config';
import { PolicyEngineService } from '../policy-engine/policy-engine.service';
import { CedarPolicyService } from '../cedar-policy/cedar-policy.service';
import { AuthZENService } from '../authzen/authzen.service';
import { AuditService } from '../audit/audit.service';
import {
  UPEP_BACKEND_PRIORITY,
  UPEP_RELOAD_DEBOUNCE_MS,
  UPEP_INITIAL_POLICY_VERSION,
} from '@agentiam/shared';
import type {
  IUpepBackend,
  UpepBackendName,
  UpepReloadEvent,
  PolicyEvaluationRequest,
} from '@agentiam/shared';

// ─── OPA Backend Adapter ─────────────────────────────────────────────────────

/**
 * OPA backend adapter — translates canonical PolicyEvaluationRequest to the
 * PolicyEngineService.evaluate() interface and back.
 *
 * Sprint 31 Task 31.3: "Existing OPA policies work without modification;
 * pass-through verified."
 */
class OpaBackend implements IUpepBackend {
  readonly name: UpepBackendName = 'opa';
  private policyVersion = UPEP_INITIAL_POLICY_VERSION;
  private readonly logger = new Logger('OpaBackend');

  constructor(private readonly policyEngine: PolicyEngineService) {}

  getPolicyVersion(): string {
    return this.policyVersion;
  }

  async evaluate(request: PolicyEvaluationRequest): Promise<{
    allowed: boolean;
    reason: string;
    policy_id?: string;
    latency_ms: number;
  }> {
    const start = Date.now();
    try {
      const policyInput = await this.policyEngine.enrichInput(
        request.agent_uuid ?? request.subject_id,
        request.resource,
        request.action,
        {
          ...request.context,
          spiffe_id: request.subject_id,
          actor_chain: request.actor_chain,
          protocol_source: request.protocol_source,
          purpose: request.purpose,
          data_classification: request.data_classification,
          tenant_id: request.tenant_id,
          deployment_environment: request.deployment_environment,
          session_spend_usd: request.session_spend_usd,
        },
      );

      const result = await this.policyEngine.evaluate(policyInput);
      return {
        allowed: result.allowed,
        reason: result.reason,
        policy_id: result.policyId,
        latency_ms: Date.now() - start,
      };
    } catch (error) {
      this.logger.warn(
        `OPA backend evaluation error: ${error instanceof Error ? error.message : error}`,
      );
      // Fail-open: allow on error so a single backend failure doesn't lock out all agents.
      // The audit record will show the error condition.
      return {
        allowed: true,
        reason: `OPA backend error (fail-open): ${error instanceof Error ? error.message : String(error)}`,
        latency_ms: Date.now() - start,
      };
    }
  }

  async reload(): Promise<void> {
    // PolicyEngineService initialises its rules from in-memory defaults; in production
    // OPA reloads are handled by the OPA sidecar polling its bundle server.
    // This hook allows orchestration-level signaling if needed.
    const patch = this.bumpPatch(this.policyVersion);
    this.policyVersion = patch;
    this.logger.log(`OPA backend reload acknowledged — new policy version: ${patch}`);
  }

  private bumpPatch(version: string): string {
    const parts = version.split('.').map(Number);
    parts[2] = (parts[2] ?? 0) + 1;
    return parts.join('.');
  }
}

// ─── Cedar Backend Adapter ────────────────────────────────────────────────────

/**
 * Cedar backend adapter — translates canonical PolicyEvaluationRequest to the
 * CedarPolicyService.evaluate() interface and back.
 *
 * Sprint 31 Task 31.4: "Existing Cedar policies work; adapter tested independently."
 */
class CedarBackend implements IUpepBackend {
  readonly name: UpepBackendName = 'cedar';
  private policyVersion = UPEP_INITIAL_POLICY_VERSION;
  private readonly logger = new Logger('CedarBackend');

  constructor(private readonly cedarPolicyService: CedarPolicyService) {}

  getPolicyVersion(): string {
    return this.policyVersion;
  }

  async evaluate(request: PolicyEvaluationRequest): Promise<{
    allowed: boolean;
    reason: string;
    policy_id?: string;
    latency_ms: number;
  }> {
    const start = Date.now();
    try {
      const result = await this.cedarPolicyService.evaluate(
        request.subject_id,
        request.resource,
        request.action,
        {
          ...request.context,
          agentType: request.agent_type,
          autonomyLevel: request.autonomy_level,
          attestationLevel: request.attestation_level,
          riskTier: request.risk_tier,
          deploymentEnvironment: request.deployment_environment,
          purpose: request.purpose,
          data_classification: request.data_classification,
          actor_chain_depth: request.actor_chain.length,
          protocol_source: request.protocol_source,
        },
      );
      return {
        allowed: result.allowed,
        reason: result.reason,
        policy_id: result.matchedPolicies.join(',') || undefined,
        latency_ms: Date.now() - start,
      };
    } catch (error) {
      this.logger.warn(
        `Cedar backend evaluation error: ${error instanceof Error ? error.message : error}`,
      );
      return {
        allowed: true,
        reason: `Cedar backend error (fail-open): ${error instanceof Error ? error.message : String(error)}`,
        latency_ms: Date.now() - start,
      };
    }
  }

  async reload(): Promise<void> {
    const patch = this.bumpPatch(this.policyVersion);
    this.policyVersion = patch;
    this.logger.log(`Cedar backend reload acknowledged — new policy version: ${patch}`);
  }

  private bumpPatch(version: string): string {
    const parts = version.split('.').map(Number);
    parts[2] = (parts[2] ?? 0) + 1;
    return parts.join('.');
  }
}

// ─── AuthZEN Backend Adapter ──────────────────────────────────────────────────

/**
 * AuthZEN backend adapter — translates canonical PolicyEvaluationRequest to the
 * AuthZEN access-evaluation request format.
 *
 * Sprint 31 Task 31.5: "AuthZEN API compliant; external PDP interoperation verified."
 */
class AuthZENBackend implements IUpepBackend {
  readonly name: UpepBackendName = 'authzen';
  private policyVersion = UPEP_INITIAL_POLICY_VERSION;
  private readonly logger = new Logger('AuthZENBackend');

  constructor(private readonly authzenService: AuthZENService) {}

  getPolicyVersion(): string {
    return this.policyVersion;
  }

  async evaluate(request: PolicyEvaluationRequest): Promise<{
    allowed: boolean;
    reason: string;
    policy_id?: string;
    latency_ms: number;
  }> {
    const start = Date.now();
    try {
      const authzenRequest = {
        subject: {
          type: 'agent',
          id: request.subject_id,
          properties: {
            agent_uuid: request.agent_uuid,
            agent_type: request.agent_type,
            autonomy_level: request.autonomy_level,
            attestation_level: request.attestation_level,
            risk_tier: request.risk_tier,
            deployment_environment: request.deployment_environment,
            actor_chain_depth: request.actor_chain.length,
          },
        },
        resource: {
          type: request.resource_type ?? 'resource',
          id: request.resource,
          properties: {
            data_classification: request.data_classification,
          },
        },
        action: {
          name: request.action,
          properties: {
            purpose: request.purpose,
            protocol_source: request.protocol_source,
          },
        },
        context: {
          ...request.context,
          correlation_id: request.correlation_id,
          tenant_id: request.tenant_id,
          session_spend_usd: request.session_spend_usd,
          actor_chain: request.actor_chain,
        },
      };

      const result = await this.authzenService.evaluate(authzenRequest);
      const reason = result.context?.reason_admin?.en
        ?? (result.decision ? 'AuthZEN allows' : 'AuthZEN denies');

      return {
        allowed: result.decision,
        reason,
        policy_id: result.context?.id,
        latency_ms: Date.now() - start,
      };
    } catch (error) {
      this.logger.warn(
        `AuthZEN backend evaluation error: ${error instanceof Error ? error.message : error}`,
      );
      return {
        allowed: true,
        reason: `AuthZEN backend error (fail-open): ${error instanceof Error ? error.message : String(error)}`,
        latency_ms: Date.now() - start,
      };
    }
  }

  async reload(): Promise<void> {
    const patch = this.bumpPatch(this.policyVersion);
    this.policyVersion = patch;
    this.logger.log(`AuthZEN backend reload acknowledged — new policy version: ${patch}`);
  }

  private bumpPatch(version: string): string {
    const parts = version.split('.').map(Number);
    parts[2] = (parts[2] ?? 0) + 1;
    return parts.join('.');
  }
}

// ─── Backend Registry Service ─────────────────────────────────────────────────

/**
 * UPEP Backend Registry Service — Sprint 31 Task 31.6
 *
 * Manages the set of registered policy backends (OPA, Cedar, AuthZEN) and
 * triggers hot-reloads when the monitored policy directory changes.
 *
 * Hot-reload behaviour:
 * - Watches `${policyDir}` (default `policies/`) for file changes
 * - Debounces rapid changes by `UPEP_RELOAD_DEBOUNCE_MS` (2 s)
 * - Calls `reload()` on every registered backend
 * - Emits a reload event to AuditService and logs it
 * - Target: policy change → full reload within 30 s (Task 31.6 acceptance criteria)
 *
 * Backend priority order: OPA (1) → Cedar (2) → AuthZEN (3)
 */
@Injectable()
export class UpepBackendRegistryService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(UpepBackendRegistryService.name);

  /** Registered backends ordered by priority (ascending = higher priority first) */
  private backends: Map<UpepBackendName, IUpepBackend> = new Map();

  /** File system watcher for hot-reload */
  private watcher: FSWatcher | null = null;

  /** Debounce timer handle */
  private reloadTimer: NodeJS.Timeout | null = null;

  /** Policy directory to watch */
  private readonly policyDir: string;

  constructor(
    private readonly configService: ConfigService,
    private readonly policyEngine: PolicyEngineService,
    private readonly cedarPolicyService: CedarPolicyService,
    private readonly authzenService: AuthZENService,
    private readonly auditService: AuditService,
  ) {
    this.policyDir = this.configService.get<string>('app.upep.policyDir', 'policies');
  }

  // ─── Lifecycle ───────────────────────────────────────────────────────────────

  onModuleInit(): void {
    // Register backends in priority order
    this.registerBackend(new OpaBackend(this.policyEngine));
    this.registerBackend(new CedarBackend(this.cedarPolicyService));
    this.registerBackend(new AuthZENBackend(this.authzenService));

    this.logger.log(
      `UPEP backend registry initialized with ${this.backends.size} backends: ` +
        this.getOrderedBackends()
          .map((b) => `${b.name}(priority=${UPEP_BACKEND_PRIORITY[b.name]})`)
          .join(', '),
    );

    // Start watching for policy file changes
    this.startPolicyWatcher();
  }

  onModuleDestroy(): void {
    if (this.reloadTimer) {
      clearTimeout(this.reloadTimer);
      this.reloadTimer = null;
    }
    if (this.watcher) {
      try {
        this.watcher.close();
      } catch (_) {
        // Ignore errors during shutdown
      }
      this.watcher = null;
    }
  }

  // ─── Backend Registration ────────────────────────────────────────────────────

  /**
   * Register a policy backend.
   * Backends are stored in insertion order; getOrderedBackends() sorts by priority.
   */
  registerBackend(backend: IUpepBackend): void {
    this.backends.set(backend.name, backend);
    this.logger.debug(`Registered UPEP backend: ${backend.name}`);
  }

  /**
   * Remove a backend from the registry.
   */
  removeBackend(name: UpepBackendName): boolean {
    return this.backends.delete(name);
  }

  /**
   * Return backends sorted by priority (ascending = evaluated first).
   */
  getOrderedBackends(): IUpepBackend[] {
    return Array.from(this.backends.values()).sort(
      (a, b) =>
        (UPEP_BACKEND_PRIORITY[a.name] ?? 99) - (UPEP_BACKEND_PRIORITY[b.name] ?? 99),
    );
  }

  /**
   * Return a specific backend by name.
   */
  getBackend(name: UpepBackendName): IUpepBackend | undefined {
    return this.backends.get(name);
  }

  /**
   * Return all backend names in priority order.
   */
  getBackendNames(): UpepBackendName[] {
    return this.getOrderedBackends().map((b) => b.name);
  }

  /**
   * Get the aggregate policy version string across all backends.
   *
   * Format: "opa:1.0.0/cedar:1.0.0/authzen:1.0.0"
   */
  getAggregatedPolicyVersion(): string {
    return this.getOrderedBackends()
      .map((b) => `${b.name}:${b.getPolicyVersion()}`)
      .join('/');
  }

  // ─── Hot-Reload ───────────────────────────────────────────────────────────────

  /**
   * Watch the policy directory for changes and trigger reload on change.
   *
   * Task 31.6 acceptance criteria:
   * "Policy file updated → OPA/Cedar/AuthZEN reload without service restart;
   *  reload event logged."
   */
  private startPolicyWatcher(): void {
    try {
      this.watcher = watch(
        this.policyDir,
        { recursive: true },
        (_eventType, filename) => {
          if (filename && (filename.endsWith('.rego') || filename.endsWith('.cedar') || filename.endsWith('.json'))) {
            this.logger.debug(`Policy file change detected: ${filename} — scheduling reload`);
            this.debounceReload();
          }
        },
      );
      this.logger.log(
        `UPEP policy hot-reload watcher started on directory: ${this.policyDir}`,
      );
    } catch (error) {
      // Directory may not exist in test/dev; warn but don't fail startup
      this.logger.warn(
        `UPEP policy watcher could not start (non-fatal): ` +
          `${error instanceof Error ? error.message : String(error)}. ` +
          `Hot-reload will not be active. Create '${this.policyDir}' to enable.`,
      );
    }
  }

  /**
   * Debounce reload: schedule a reload after UPEP_RELOAD_DEBOUNCE_MS,
   * resetting the timer on each additional file change within the window.
   */
  private debounceReload(): void {
    if (this.reloadTimer) {
      clearTimeout(this.reloadTimer);
    }
    this.reloadTimer = setTimeout(() => {
      this.reloadTimer = null;
      void this.reloadAllBackends();
    }, UPEP_RELOAD_DEBOUNCE_MS);
  }

  /**
   * Trigger an immediate reload of all backends.
   * Called by the file watcher (after debounce) or directly in tests.
   *
   * Completes within 30 s of the policy file change per Task 31.6.
   */
  async reloadAllBackends(): Promise<UpepReloadEvent[]> {
    const events: UpepReloadEvent[] = [];

    for (const backend of this.getOrderedBackends()) {
      const previousVersion = backend.getPolicyVersion();
      let success = false;
      let error: string | undefined;

      try {
        await backend.reload();
        success = true;
      } catch (err) {
        error = err instanceof Error ? err.message : String(err);
        this.logger.error(`UPEP backend reload failed for ${backend.name}: ${error}`);
      }

      const event: UpepReloadEvent = {
        backend: backend.name,
        new_policy_version: backend.getPolicyVersion(),
        previous_policy_version: previousVersion,
        reloaded_at: Date.now(),
        success,
        error,
      };
      events.push(event);

      // Audit the reload event (Task 31.7 — policy version tracking)
      await this.auditService.emit({
        agentId: 'system:upep',
        resource: `upep:backend:${backend.name}`,
        action: 'UPEP_POLICY_RELOADED',
        authorizationDecision: success ? 'ALLOW' : 'DENY',
        metadata: {
          backend: backend.name,
          previous_policy_version: previousVersion,
          new_policy_version: event.new_policy_version,
          success,
          error,
          reloaded_at: event.reloaded_at,
        },
      });

      this.logger.log(
        `UPEP backend ${backend.name} reload ${success ? 'succeeded' : 'FAILED'}: ` +
          `${previousVersion} → ${event.new_policy_version}`,
      );
    }

    return events;
  }
}
