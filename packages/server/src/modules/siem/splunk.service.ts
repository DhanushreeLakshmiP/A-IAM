import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  SPLUNK_DEFAULT_SOURCETYPE,
  SPLUNK_DEFAULT_INDEX,
  SIEM_DEFAULT_MAX_RETRIES,
} from '@agentiam/shared';
import type {
  AgentIamSiemEvent,
  SplunkHecEvent,
  SplunkCimEvent,
  SiemForwardResult,
} from '@agentiam/shared';

/**
 * Splunk HTTP Event Collector (HEC) Integration Service — Sprint 16, Task 16.1
 *
 * Forwards AgentIAM audit events to Splunk via the HEC API in CIM-compliant format.
 *
 * CIM (Common Information Model) field mapping ensures Splunk app compatibility:
 * - Authentication CIM: user, src, action, app
 * - Change CIM: object, result, command
 * - Network CIM: src_ip, dest, protocol
 * - AgentIAM-specific fields prefixed with agent_*
 *
 * Acceptance criteria (Task 16.1):
 * - Events appear in Splunk; CIM fields mapped correctly
 * - Splunk dashboard template provided
 *
 * Per FR-11: "The platform SHALL implement SIEM integration (Splunk, Sentinel, Chronicle)."
 */
@Injectable()
export class SplunkService {
  private readonly logger = new Logger(SplunkService.name);

  private readonly hecUrl: string;
  private readonly token: string;
  private readonly index: string;
  private readonly sourcetype: string;
  private readonly tlsVerify: boolean;
  private readonly maxRetries: number;

  private totalEventsForwarded = 0;
  private totalEventsFailed = 0;
  private consecutiveFailures = 0;
  private lastSuccessAt?: Date;
  private lastFailureAt?: Date;
  private totalLatencyMs = 0;
  private forwardCount = 0;

  constructor(private readonly config: ConfigService) {
    this.hecUrl = this.config.get<string>('SPLUNK_HEC_URL', 'http://localhost:8088/services/collector');
    this.token = this.config.get<string>('SPLUNK_HEC_TOKEN', '');
    this.index = this.config.get<string>('SPLUNK_INDEX', SPLUNK_DEFAULT_INDEX);
    this.sourcetype = this.config.get<string>('SPLUNK_SOURCETYPE', SPLUNK_DEFAULT_SOURCETYPE);
    this.tlsVerify = this.config.get<boolean>('SPLUNK_TLS_VERIFY', true);
    this.maxRetries = this.config.get<number>('SPLUNK_MAX_RETRIES', SIEM_DEFAULT_MAX_RETRIES);

    if (!this.token) {
      this.logger.warn('SPLUNK_HEC_TOKEN not configured — Splunk forwarding will be disabled');
    }
  }

  /**
   * Forward a batch of AgentIAM events to Splunk via HEC.
   *
   * Events are serialized as newline-delimited JSON payloads — the most
   * efficient format for Splunk HEC batch ingestion.
   */
  async forwardEvents(events: AgentIamSiemEvent[]): Promise<SiemForwardResult> {
    const startTime = Date.now();

    if (!this.token) {
      return {
        platform: 'SPLUNK',
        status: 'SKIPPED',
        eventsForwarded: 0,
        eventsFailed: 0,
        latencyMs: 0,
        error: 'Splunk HEC token not configured',
      };
    }

    const hecEvents = events.map(e => this.toHecEvent(e));
    // Splunk HEC batch: newline-delimited JSON
    const body = hecEvents.map(e => JSON.stringify(e)).join('\n');

    let attempt = 0;
    let lastError: string | undefined;

    while (attempt <= this.maxRetries) {
      try {
        const response = await fetch(this.hecUrl, {
          method: 'POST',
          headers: {
            'Authorization': `Splunk ${this.token}`,
            'Content-Type': 'application/json',
          },
          body,
          signal: AbortSignal.timeout(10000),
        });

        if (!response.ok) {
          const errorText = await response.text();
          throw new Error(`HEC returned ${response.status}: ${errorText}`);
        }

        const latencyMs = Date.now() - startTime;
        this.totalEventsForwarded += events.length;
        this.consecutiveFailures = 0;
        this.lastSuccessAt = new Date();
        this.totalLatencyMs += latencyMs;
        this.forwardCount++;

        this.logger.log(
          `Splunk: forwarded ${events.length} events in ${latencyMs}ms (attempt ${attempt + 1})`,
        );

        return {
          platform: 'SPLUNK',
          status: 'SUCCESS',
          eventsForwarded: events.length,
          eventsFailed: 0,
          latencyMs,
        };
      } catch (error) {
        attempt++;
        lastError = error instanceof Error ? error.message : String(error);
        this.logger.warn(
          `Splunk HEC attempt ${attempt}/${this.maxRetries + 1} failed: ${lastError}`,
        );

        if (attempt <= this.maxRetries) {
          // Exponential backoff: 1s, 2s, 4s
          await this.sleep(Math.pow(2, attempt - 1) * 1000);
        }
      }
    }

    const latencyMs = Date.now() - startTime;
    this.totalEventsFailed += events.length;
    this.consecutiveFailures++;
    this.lastFailureAt = new Date();

    this.logger.error(`Splunk: failed to forward ${events.length} events after ${attempt} attempts: ${lastError}`);

    return {
      platform: 'SPLUNK',
      status: 'FAILED',
      eventsForwarded: 0,
      eventsFailed: events.length,
      latencyMs,
      error: lastError,
    };
  }

  /**
   * Test connectivity to Splunk HEC endpoint.
   */
  async testConnectivity(): Promise<{ healthy: boolean; latencyMs: number; error?: string }> {
    if (!this.token) {
      return { healthy: false, latencyMs: 0, error: 'HEC token not configured' };
    }

    const startTime = Date.now();
    try {
      // Send a single test event
      const testEvent = this.toHecEvent({
        eventId: 'connectivity-test',
        timestamp: new Date().toISOString(),
        source: 'agentiam',
        severity: 'INFO',
        category: 'system',
        action: 'CONNECTIVITY_TEST',
        agentSpiffeId: 'spiffe://agentiam.local/system/test',
        agentId: '00000000-0000-0000-0000-000000000000',
        correlationId: 'connectivity-test',
      });

      const response = await fetch(this.hecUrl, {
        method: 'POST',
        headers: {
          'Authorization': `Splunk ${this.token}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(testEvent),
        signal: AbortSignal.timeout(5000),
      });

      const latencyMs = Date.now() - startTime;
      if (!response.ok) {
        const text = await response.text();
        return { healthy: false, latencyMs, error: `HTTP ${response.status}: ${text}` };
      }

      return { healthy: true, latencyMs };
    } catch (error) {
      return {
        healthy: false,
        latencyMs: Date.now() - startTime,
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /**
   * Get health metrics for the Splunk connector.
   */
  getHealth() {
    return {
      platform: 'SPLUNK' as const,
      healthy: this.consecutiveFailures === 0 && !!this.token,
      lastSuccessAt: this.lastSuccessAt,
      lastFailureAt: this.lastFailureAt,
      consecutiveFailures: this.consecutiveFailures,
      totalEventsForwarded: this.totalEventsForwarded,
      totalEventsFailed: this.totalEventsFailed,
      averageLatencyMs: this.forwardCount > 0
        ? Math.round(this.totalLatencyMs / this.forwardCount)
        : 0,
    };
  }

  // ─── Private: CIM Mapping ──────────────────────────────────────────────────

  /**
   * Convert an AgentIAM normalized event to a Splunk HEC CIM-compliant event.
   *
   * CIM field mapping:
   * - authentication events → Authentication CIM data model
   * - authorization events → Change CIM data model
   * - anomaly events → Alert CIM data model
   */
  private toHecEvent(event: AgentIamSiemEvent): SplunkHecEvent {
    const unixTime = Math.floor(new Date(event.timestamp).getTime() / 1000);

    const cimEvent: SplunkCimEvent = {
      // CIM common fields
      _time: unixTime,
      source: event.source,
      sourcetype: this.sourcetype,
      severity: this.mapSeverityToCim(event.severity),

      // CIM Authentication fields (mapped from AgentIAM concepts)
      user: event.agentSpiffeId,
      src: event.agentSpiffeId,
      action: this.mapActionToCim(event.action),
      app: event.resource || 'agentiam',

      // AgentIAM-specific fields
      agent_spiffe_id: event.agentSpiffeId,
      agent_name: event.agentName,
      agent_sponsor: event.humanSponsor,
      category: event.category,
      event_action: event.action,
      resource: event.resource,
      auth_decision: event.authorizationDecision,
      correlation_id: event.correlationId,
      risk_state: event.riskState,
      aims_layer: this.resolveAimsLayer(event.category),
      metadata_json: event.metadata ? JSON.stringify(event.metadata) : undefined,
    };

    return {
      time: unixTime,
      source: 'agentiam',
      sourcetype: this.sourcetype,
      index: this.index,
      event: cimEvent,
    };
  }

  private mapSeverityToCim(severity: string): string {
    const map: Record<string, string> = {
      INFO: 'informational',
      LOW: 'low',
      MEDIUM: 'medium',
      HIGH: 'high',
      CRITICAL: 'critical',
    };
    return map[severity] || 'medium';
  }

  private mapActionToCim(action: string): string {
    if (action.includes('AUTH_SUCCESS') || action.includes('GRANTED')) return 'success';
    if (action.includes('AUTH_FAILURE') || action.includes('DENIED')) return 'failure';
    if (action.includes('REVOK') || action.includes('SUSPEND')) return 'blocked';
    return 'unknown';
  }

  private resolveAimsLayer(category: string): string {
    const categoryMap: Record<string, string> = {
      authentication: 'L5_AUTHENTICATION',
      authorization: 'L6_AUTHORIZATION',
      credential: 'L2_CREDENTIALS',
      attestation: 'L3_ATTESTATION',
      anomaly: 'L7_OBSERVABILITY',
      ssf: 'L7_OBSERVABILITY',
      audit: 'L7_OBSERVABILITY',
      agent: 'L1_IDENTIFIER',
    };
    return categoryMap[category.toLowerCase()] || 'L7_OBSERVABILITY';
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}
