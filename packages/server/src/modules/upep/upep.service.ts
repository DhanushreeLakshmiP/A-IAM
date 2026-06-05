import { Injectable, Logger } from '@nestjs/common';
import { createHash, randomUUID } from 'crypto';
import { AuditService } from '../audit/audit.service';
import { UpepBackendRegistryService } from './upep-backend-registry.service';
import {
  UPEP_HISTORY_KEY_PREFIX,
  UPEP_HISTORY_MAX_ENTRIES,
  UPEP_HISTORY_RETENTION_MS,
} from '@agentiam/shared';
import type {
  PolicyEvaluationRequest,
  PolicyEvaluationResponse,
  UpepBackendDecision,
  UpepBackendName,
  UpepDecisionAuditRecord,
  UpepDecisionSummary,
} from '@agentiam/shared';

/**
 * UPEP Service — Unified Policy Enforcement Plane — Sprint 31 (Phase 5)
 *
 * The single PEP surface for all policy evaluation in AgentIAM. Implements the
 * Uber-pattern UPEP:
 *
 *   - Dispatches to registered backends in priority order (OPA→Cedar→AuthZEN)
 *   - First DENY wins; unanimous ALLOW required for access
 *   - Every decision logged with policy version, input hash, output, and latency
 *   - P99 < 20ms target across 3 backends at 500 RPS (Task 31.8)
 *
 * Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.6 (UPEP), Theme 5
 * Sprint 31 Tasks: 31.2, 31.7, 31.8
 * AIMS Layer: L8 (Policy)
 *
 * Sprint 32 will wire this service into gateway, A2A, and MCP entry points
 * via the protocol adapters (Tasks 32.1–32.4).
 */
@Injectable()
export class UpepService {
  private readonly logger = new Logger(UpepService.name);

  /** In-memory decision history per subject for dashboard (backed by Redis in production) */
  private readonly decisionHistory: Map<string, UpepDecisionSummary[]> = new Map();

  constructor(
    private readonly registry: UpepBackendRegistryService,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('UPEP Service initialized — Unified Policy Enforcement Plane active');
  }

  // ─── Core Enforcement ────────────────────────────────────────────────────────

  /**
   * Enforce a policy decision by evaluating the canonical request across all
   * registered backends in priority order.
   *
   * Decision algorithm (Task 31.2):
   * 1. Compute SHA-256 input hash for audit evidence
   * 2. Iterate backends in priority order (OPA=1, Cedar=2, AuthZEN=3)
   * 3. First DENY → immediately return DENY, mark remaining as skipped
   * 4. All ALLOW → return ALLOW
   * 5. Every decision logged with policy version, input hash, latency (Task 31.7)
   *
   * Acceptance criteria:
   * - Correct ordering: 1=OPA, 2=Cedar, 3=AuthZEN
   * - ALLOW requires ALL backends to allow
   * - P99 < 20ms at 500 RPS across 3 backends
   */
  async enforce(request: PolicyEvaluationRequest): Promise<PolicyEvaluationResponse> {
    const wallStart = Date.now();

    // Ensure evaluation_id is set
    if (!request.evaluation_id) {
      request = { ...request, evaluation_id: randomUUID() };
    }

    // 1. Compute input hash for audit evidence (Task 31.7)
    const inputHash = this.computeInputHash(request);

    // 2. Get current aggregate policy version
    const policyVersion = this.registry.getAggregatedPolicyVersion();

    // 3. Evaluate backends in priority order
    const orderedBackends = this.registry.getOrderedBackends();
    const backendDecisions: UpepBackendDecision[] = [];
    let allowed = true;
    let denyingBackend: UpepBackendName | undefined;
    let aggregateReason = '';

    for (const backend of orderedBackends) {
      // Short-circuit: once a DENY is found, skip remaining backends
      if (!allowed) {
        backendDecisions.push({
          backend: backend.name,
          allowed: true, // irrelevant (skipped)
          reason: 'Skipped (short-circuit after first DENY)',
          latency_ms: 0,
          skipped: true,
        });
        continue;
      }

      let backendDecision: {
        allowed: boolean;
        reason: string;
        policy_id?: string;
        latency_ms: number;
      };

      try {
        backendDecision = await backend.evaluate(request);
      } catch (error) {
        // Unexpected error from backend (adapter should have caught it, but be safe)
        this.logger.warn(
          `UPEP backend ${backend.name} threw unexpectedly: ` +
            `${error instanceof Error ? error.message : error} — fail-open`,
        );
        backendDecision = {
          allowed: true,
          reason: `Backend error (fail-open): ${error instanceof Error ? error.message : String(error)}`,
          latency_ms: 0,
        };
      }

      const decision: UpepBackendDecision = {
        backend: backend.name,
        allowed: backendDecision.allowed,
        reason: backendDecision.reason,
        policy_id: backendDecision.policy_id,
        latency_ms: backendDecision.latency_ms,
        skipped: false,
      };
      backendDecisions.push(decision);

      if (!backendDecision.allowed) {
        // First DENY wins — record denying backend and short-circuit
        allowed = false;
        denyingBackend = backend.name;
        aggregateReason = `DENY by ${backend.name}: ${backendDecision.reason}`;
        this.logger.debug(
          `UPEP short-circuit DENY from ${backend.name}: ${backendDecision.reason}`,
        );
      }
    }

    // If all allowed, compose aggregate reason
    if (allowed) {
      aggregateReason = `ALLOW (all ${backendDecisions.filter((d) => !d.skipped).length} backends agreed): ` +
        backendDecisions
          .filter((d) => !d.skipped)
          .map((d) => d.backend)
          .join(', ');
    }

    const totalLatencyMs = Date.now() - wallStart;

    const response: PolicyEvaluationResponse = {
      evaluation_id: request.evaluation_id,
      allowed,
      reason: aggregateReason,
      backend_decisions: backendDecisions,
      denying_backend: denyingBackend,
      policy_version: policyVersion,
      input_hash: inputHash,
      total_latency_ms: totalLatencyMs,
      evaluated_at: Date.now(),
    };

    // 4. Audit every decision (Task 31.7)
    await this.emitDecisionAudit(request, response);

    // 5. Store in history for dashboard
    this.recordHistory(request, response);

    // Performance warning if above target
    if (totalLatencyMs > 20) {
      this.logger.warn(
        `UPEP P99 target exceeded: ${totalLatencyMs}ms > 20ms for ` +
          `subject=${request.subject_id}, resource=${request.resource}, ` +
          `action=${request.action}`,
      );
    } else {
      this.logger.debug(
        `UPEP enforce: ${allowed ? 'ALLOW' : 'DENY'} | ` +
          `${totalLatencyMs}ms | subject=${request.subject_id} | ` +
          `resource=${request.resource} | action=${request.action}`,
      );
    }

    return response;
  }

  // ─── Convenience Methods ─────────────────────────────────────────────────────

  /**
   * Check if a request is allowed without full response detail.
   * Useful for inline enforcement checks where only the allow/deny matters.
   */
  async isAllowed(request: PolicyEvaluationRequest): Promise<boolean> {
    const response = await this.enforce(request);
    return response.allowed;
  }

  /**
   * Enforce and throw ForbiddenException if denied.
   * Intended for use in NestJS guards and interceptors.
   */
  async enforceOrThrow(request: PolicyEvaluationRequest): Promise<PolicyEvaluationResponse> {
    const response = await this.enforce(request);
    if (!response.allowed) {
      const { ForbiddenException } = await import('@nestjs/common');
      throw new ForbiddenException(
        `UPEP policy denied: ${response.reason} (evaluation_id=${response.evaluation_id})`,
      );
    }
    return response;
  }

  // ─── Decision History (Dashboard — Task 32.7) ────────────────────────────────

  /**
   * Get recent UPEP decisions for a subject (for the unified policy decision dashboard).
   *
   * Returns up to `limit` entries from newest to oldest.
   * In production this reads from the Redis sorted set; here it reads from the
   * in-memory map which is populated by recordHistory().
   */
  getDecisionHistory(
    subjectId: string,
    options: {
      limit?: number;
      since?: number;
      allowed?: boolean;
    } = {},
  ): UpepDecisionSummary[] {
    const { limit = 100, since, allowed } = options;

    const key = `${UPEP_HISTORY_KEY_PREFIX}${subjectId}`;
    const history = this.decisionHistory.get(key) ?? [];

    const now = Date.now();
    const retentionCutoff = now - UPEP_HISTORY_RETENTION_MS;

    return history
      .filter((entry) => {
        if (entry.evaluated_at < retentionCutoff) return false;
        if (since !== undefined && entry.evaluated_at < since) return false;
        if (allowed !== undefined && entry.allowed !== allowed) return false;
        return true;
      })
      .slice(0, limit);
  }

  /**
   * Clear decision history for a subject (used in tests).
   */
  clearHistory(subjectId?: string): void {
    if (subjectId) {
      this.decisionHistory.delete(`${UPEP_HISTORY_KEY_PREFIX}${subjectId}`);
    } else {
      this.decisionHistory.clear();
    }
  }

  // ─── Private Helpers ─────────────────────────────────────────────────────────

  /**
   * Compute a stable SHA-256 hex hash of the canonical request.
   *
   * Task 31.7: "SHA-256 hash of the serialized PolicyEvaluationRequest enables
   * compliance evidence — the exact inputs are known."
   *
   * The evaluation_id is excluded from the hash so that two evaluations of
   * identical policy inputs produce the same hash.
   */
  private computeInputHash(request: PolicyEvaluationRequest): string {
    const { evaluation_id: _omit, ...hashable } = request;
    const serialized = JSON.stringify(hashable, Object.keys(hashable).sort() as never[]);
    return createHash('sha256').update(serialized).digest('hex');
  }

  /**
   * Emit an audit record for each UPEP policy evaluation.
   *
   * Task 31.7: "Every UPEP decision logged with policy version, input hash,
   * output, latency, backend decisions."
   */
  private async emitDecisionAudit(
    request: PolicyEvaluationRequest,
    response: PolicyEvaluationResponse,
  ): Promise<void> {
    const auditRecord: UpepDecisionAuditRecord = {
      evaluation_id: response.evaluation_id,
      subject_id: request.subject_id,
      resource: request.resource,
      action: request.action,
      protocol_source: request.protocol_source,
      allowed: response.allowed,
      denying_backend: response.denying_backend,
      policy_version: response.policy_version,
      input_hash: response.input_hash,
      total_latency_ms: response.total_latency_ms,
      backend_decisions: response.backend_decisions,
      correlation_id: request.correlation_id,
      evaluated_at: response.evaluated_at,
    };

    try {
      await this.auditService.emit({
        agentId: request.agent_uuid ?? request.subject_id,
        resource: request.resource,
        action: 'UPEP_POLICY_EVALUATED',
        authorizationDecision: response.allowed ? 'ALLOW' : 'DENY',
        correlationId: request.correlation_id,
        metadata: {
          evaluation_id: auditRecord.evaluation_id,
          subject_id: auditRecord.subject_id,
          protocol_source: auditRecord.protocol_source,
          policy_version: auditRecord.policy_version,
          input_hash: auditRecord.input_hash,
          total_latency_ms: auditRecord.total_latency_ms,
          denying_backend: auditRecord.denying_backend,
          backend_decisions: auditRecord.backend_decisions.map((d) => ({
            backend: d.backend,
            allowed: d.allowed,
            reason: d.reason,
            policy_id: d.policy_id,
            latency_ms: d.latency_ms,
            skipped: d.skipped,
          })),
        },
      });
    } catch (error) {
      // Audit failure must never block policy enforcement
      this.logger.error(
        `UPEP audit emission failed (non-fatal): ` +
          `${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  /**
   * Store a summarised decision entry in the in-memory history map.
   *
   * Implements the same retention and size limits as the Redis-backed version
   * to ensure test-time parity (UPEP_HISTORY_MAX_ENTRIES, UPEP_HISTORY_RETENTION_MS).
   */
  private recordHistory(
    request: PolicyEvaluationRequest,
    response: PolicyEvaluationResponse,
  ): void {
    const key = `${UPEP_HISTORY_KEY_PREFIX}${request.subject_id}`;
    const history = this.decisionHistory.get(key) ?? [];

    const summary: UpepDecisionSummary = {
      evaluation_id: response.evaluation_id,
      subject_id: request.subject_id,
      resource: request.resource,
      action: request.action,
      protocol_source: request.protocol_source,
      allowed: response.allowed,
      denying_backend: response.denying_backend,
      policy_version: response.policy_version,
      input_hash: response.input_hash,
      total_latency_ms: response.total_latency_ms,
      evaluated_at: response.evaluated_at,
    };

    // Prepend newest entry
    history.unshift(summary);

    // Prune to max entries
    if (history.length > UPEP_HISTORY_MAX_ENTRIES) {
      history.splice(UPEP_HISTORY_MAX_ENTRIES);
    }

    this.decisionHistory.set(key, history);
  }
}
