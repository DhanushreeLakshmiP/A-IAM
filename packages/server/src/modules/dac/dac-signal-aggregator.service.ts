import { Injectable, Logger, Inject, OnModuleInit, OnModuleDestroy } from '@nestjs/common';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  DAC_SIGNAL_STATE_PREFIX,
  DAC_SIGNAL_STATE_TTL_SECONDS,
  DAC_INVALIDATION_CHANNEL,
  DAC_ANOMALY_CHANNEL,
} from '@agentiam/shared';
import type {
  DacAgentSignalState,
  DacAnomalySignal,
  DacCaepSignal,
  DacJitGrantSignal,
} from '@agentiam/shared';

/**
 * DAC Signal Aggregator Service — Sprint 29, Tasks 29.3 / 29.4 / 29.5
 *
 * Centralizes all live signal state for the DAC coordinator. Signals from
 * BehavioralAnomalyService, CAEP processor, and JIT access service are
 * normalized and stored here in Redis so that DacService.evaluate() can
 * make sub-10ms decisions without additional I/O.
 *
 * Design:
 * - Signal state stored as JSON in Redis with TTL (1 hour)
 * - CAEP invalidation events published on `dac:invalidation` channel
 *   so DacService can flush decision cache entries within 1s
 * - Anomaly signals published on `dac:anomaly` channel for real-time monitoring
 *
 * Acceptance criteria (Tasks 29.3–29.5):
 * - Anomaly score normalized to [0.0–1.0]; cached in Redis
 * - CAEP state updated within 1s of receiving SSF event
 * - JIT grants registered/deregistered by JitAccessService
 * - Expired JIT grants auto-removed on check interval
 */
@Injectable()
export class DacSignalAggregatorService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DacSignalAggregatorService.name);
  private jitExpiryTimer: ReturnType<typeof setInterval> | null = null;

  constructor(
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {}

  onModuleInit() {
    // Periodic JIT grant expiry sweep — Task 29.5
    this.jitExpiryTimer = setInterval(
      () => this.sweepExpiredJitGrants(),
      60_000, // every 60 seconds
    );
    this.logger.log('DAC Signal Aggregator initialized');
  }

  onModuleDestroy() {
    if (this.jitExpiryTimer) {
      clearInterval(this.jitExpiryTimer);
      this.jitExpiryTimer = null;
    }
  }

  // ─── State Retrieval ────────────────────────────────────────────────────────

  /**
   * Get the aggregated signal state for an agent.
   *
   * Returns null if no state exists yet (agent has never been seen).
   */
  async getSignalState(agentId: string): Promise<DacAgentSignalState | null> {
    const raw = await this.redis.get(`${DAC_SIGNAL_STATE_PREFIX}${agentId}`);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as DacAgentSignalState;
    } catch {
      this.logger.warn(`Corrupt DAC signal state for agent ${agentId} — resetting`);
      await this.redis.del(`${DAC_SIGNAL_STATE_PREFIX}${agentId}`);
      return null;
    }
  }

  // ─── Task 29.3: Anomaly Signal Adapter ─────────────────────────────────────

  /**
   * Publish a normalized anomaly score signal from BehavioralAnomalyService.
   *
   * Called by BehavioralAnomalyService after every score computation.
   * Score is normalized to [0.0–1.0] (already in this range from drift detector).
   *
   * Acceptance criteria:
   * - Score normalized to [0.0–1.0]; threshold for DENY configurable per risk tier
   * - Score cached in Redis
   */
  async publishAnomalySignal(signal: DacAnomalySignal): Promise<void> {
    // Normalize score to [0.0, 1.0] in case it's outside bounds
    const normalizedSignal: DacAnomalySignal = {
      ...signal,
      score: Math.max(0, Math.min(1, signal.score)),
    };

    await this.updateState(signal.agent_id, (state) => ({
      ...state,
      anomaly: normalizedSignal,
    }));

    // Publish to anomaly channel for monitoring
    await this.redis.publish(
      DAC_ANOMALY_CHANNEL,
      JSON.stringify(normalizedSignal),
    );

    this.logger.debug(
      `DAC anomaly signal: agent=${signal.agent_id}, score=${normalizedSignal.score.toFixed(3)}, level=${signal.response_level}`,
    );
  }

  // ─── Task 29.4: CAEP Signal Adapter ────────────────────────────────────────

  /**
   * Push a CAEP event state to the DAC.
   *
   * Called by CaepProcessorService after processing each SSF CAEP event.
   * Updates the DAC signal state for the subject agent and publishes an
   * invalidation event so the decision cache is cleared within 1s.
   *
   * Acceptance criteria:
   * - CAEP events arrive via SSF; DAC state updated within 1s
   * - DENY returned for revoked sessions
   */
  async publishCaepSignal(signal: DacCaepSignal): Promise<void> {
    // Resolve agentId from the subject_id (may be SPIFFE ID)
    const agentId = signal.subject_id;

    await this.updateState(agentId, (state) => ({
      ...state,
      caep: signal,
    }));

    // Publish invalidation event — DacService subscribes and clears cache
    await this.redis.publish(
      DAC_INVALIDATION_CHANNEL,
      JSON.stringify({ agent_id: agentId, reason: signal.event_type }),
    );

    this.logger.log(
      `DAC CAEP signal: subject=${agentId}, event=${signal.event_type}, revoked=${signal.is_revoked}`,
    );
  }

  // ─── Task 29.5: JIT Grant Signal Adapter ───────────────────────────────────

  /**
   * Register an active JIT grant with the DAC.
   *
   * Called by JitAccessService immediately after issuing a JIT credential.
   * The grant entitles the agent to access the specified resource.
   *
   * Acceptance criteria:
   * - DAC ALLOW includes JIT-granted permissions when grant is active
   * - Expired grant → DAC re-evaluates without granted permissions
   */
  async registerJitGrant(signal: DacJitGrantSignal): Promise<void> {
    await this.updateState(signal.agent_id, (state) => ({
      ...state,
      jit_grants: {
        ...state.jit_grants,
        [signal.credential_id]: signal,
      },
    }));

    this.logger.log(
      `DAC JIT grant registered: agent=${signal.agent_id}, resource=${signal.resource}, credId=${signal.credential_id}`,
    );
  }

  /**
   * Deregister a JIT grant from the DAC.
   *
   * Called by JitAccessService when a JIT credential is revoked or expires.
   * Triggers a decision cache invalidation for the affected agent.
   */
  async deregisterJitGrant(agentId: string, credentialId: string): Promise<void> {
    await this.updateState(agentId, (state) => {
      const grants = { ...state.jit_grants };
      delete grants[credentialId];
      return { ...state, jit_grants: grants };
    });

    // Invalidate decision cache entries for this agent
    await this.redis.publish(
      DAC_INVALIDATION_CHANNEL,
      JSON.stringify({ agent_id: agentId, reason: 'jit_grant_expired' }),
    );

    this.logger.log(`DAC JIT grant deregistered: agent=${agentId}, credId=${credentialId}`);
  }

  /**
   * Get all active JIT grants for an agent that cover the given resource.
   *
   * Used by DacService.evaluate() to check if a JIT grant entitles access.
   */
  async getActiveJitGrantsForResource(
    agentId: string,
    resource: string,
  ): Promise<DacJitGrantSignal[]> {
    const state = await this.getSignalState(agentId);
    if (!state?.jit_grants) return [];

    const now = Date.now();
    return Object.values(state.jit_grants).filter(
      (grant) =>
        grant.expires_at > now &&
        (grant.resource === resource || resource.startsWith(grant.resource)),
    );
  }

  // ─── JIT Expiry Sweep ───────────────────────────────────────────────────────

  /**
   * Sweep all agent signal states and remove expired JIT grants.
   *
   * Runs every 60 seconds. Expired grants trigger a decision cache
   * invalidation so the next evaluate() reflects the updated state.
   *
   * Task 29.5: "expiry auto-removes"
   */
  private async sweepExpiredJitGrants(): Promise<void> {
    try {
      const keys = await this.redis.keys(`${DAC_SIGNAL_STATE_PREFIX}*`);
      const now = Date.now();
      let totalExpired = 0;

      for (const key of keys) {
        const raw = await this.redis.get(key);
        if (!raw) continue;

        let state: DacAgentSignalState;
        try {
          state = JSON.parse(raw) as DacAgentSignalState;
        } catch {
          continue;
        }

        const expiredIds = Object.entries(state.jit_grants)
          .filter(([, grant]) => grant.expires_at <= now)
          .map(([id]) => id);

        if (expiredIds.length > 0) {
          for (const credId of expiredIds) {
            delete state.jit_grants[credId];
          }
          state.updated_at = now;

          await this.redis.setex(
            key,
            DAC_SIGNAL_STATE_TTL_SECONDS,
            JSON.stringify(state),
          );

          // Invalidate decision cache for this agent
          await this.redis.publish(
            DAC_INVALIDATION_CHANNEL,
            JSON.stringify({ agent_id: state.agent_id, reason: 'jit_grant_sweep_expired' }),
          );

          totalExpired += expiredIds.length;
        }
      }

      if (totalExpired > 0) {
        this.logger.debug(`DAC JIT expiry sweep removed ${totalExpired} expired grants`);
      }
    } catch (error) {
      this.logger.warn(
        `DAC JIT expiry sweep error: ${error instanceof Error ? error.message : error}`,
      );
    }
  }

  // ─── Internal State Management ──────────────────────────────────────────────

  /**
   * Read-modify-write the signal state for an agent atomically enough
   * for our consistency requirements (eventual consistency within 1s is acceptable).
   */
  private async updateState(
    agentId: string,
    updater: (current: DacAgentSignalState) => DacAgentSignalState,
  ): Promise<void> {
    const key = `${DAC_SIGNAL_STATE_PREFIX}${agentId}`;
    const raw = await this.redis.get(key);

    const current: DacAgentSignalState = raw
      ? (JSON.parse(raw) as DacAgentSignalState)
      : {
          agent_id: agentId,
          anomaly: null,
          caep: null,
          jit_grants: {},
          updated_at: Date.now(),
        };

    const updated = updater(current);
    updated.updated_at = Date.now();

    await this.redis.setex(key, DAC_SIGNAL_STATE_TTL_SECONDS, JSON.stringify(updated));
  }
}
