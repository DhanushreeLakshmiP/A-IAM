/**
 * Guardian Agent SDK — TypeScript Client
 *
 * Sprint 16, Task 16.5: TypeScript library for building Guardian Agents that
 * monitor and control working AI agents.
 *
 * Features:
 * - Guardian agent registration and lifecycle management
 * - Real-time authorization queries (< 50ms target)
 * - Behavioral anomaly event stream (SSE)
 * - Emergency revocation invocation
 * - Forensic chain reconstruction
 *
 * Per FR-13 (AIMS Layer 7):
 * "The platform SHALL provide APIs for Guardian Agents to query authorization
 * engines in real-time, receive behavioral anomaly feeds, and invoke emergency
 * revocation procedures."
 *
 * Acceptance criteria (Task 16.5):
 * - SDK connects to Guardian API
 * - Receives anomaly events
 * - Can invoke revocation
 * - Quickstart example passes
 *
 * @example
 * ```typescript
 * import { GuardianAgentClient, GuardianEventHandler } from '@agentiam/sdk';
 *
 * const guardian = new GuardianAgentClient({
 *   baseUrl: 'https://agentiam.example.com',
 *   apiKey: 'guardian_your_api_key',
 * });
 *
 * // Subscribe to anomaly events
 * await guardian.streamAnomalies({
 *   onAnomaly: async (event) => {
 *     if (event.anomalyScore >= 0.9 && event.responseLevel === 'BLOCK') {
 *       await guardian.revokeAgent({
 *         agentIdentifier: event.agentSpiffeId,
 *         scope: 'ALL',
 *         reason: 'ANOMALY_DETECTED',
 *         justification: `High anomaly score: ${event.anomalyScore}`,
 *       });
 *     }
 *   },
 * });
 * ```
 */

import {
  GUARDIAN_API_KEY_HEADER,
} from '@agentiam/shared';
import type {
  GuardianAgent,
  GuardianAgentType,
  GuardianAuthorizationResult,
  GuardianAnomalyEvent,
  EmergencyRevocationResult,
  RevocationScope,
  RevocationReason,
  ForensicExecutionChain,
  SiemIntegrationStatus,
  RegisterGuardianAgentDto,
} from '@agentiam/shared';

// ─── Configuration ────────────────────────────────────────────────────────────

export interface GuardianClientConfig {
  /** AgentIAM platform base URL */
  baseUrl: string;
  /** Guardian Agent API key (received at registration) */
  apiKey: string;
  /** Request timeout in milliseconds (default: 10000) */
  timeout?: number;
  /** Whether to retry failed requests (default: true) */
  retry?: boolean;
  /** Maximum retry attempts (default: 3) */
  maxRetries?: number;
}

// ─── Event Handler Types ──────────────────────────────────────────────────────

export interface AnomalyStreamOptions {
  /** Called for each anomaly event received */
  onAnomaly: (event: GuardianAnomalyEvent) => Promise<void> | void;
  /** Called when the SSE connection is established */
  onConnect?: () => void;
  /** Called when the SSE connection is closed */
  onDisconnect?: (reason?: string) => void;
  /** Called on SSE connection errors */
  onError?: (error: Error) => void;
  /** Whether to auto-reconnect on disconnect (default: true) */
  autoReconnect?: boolean;
  /** Reconnect interval in milliseconds (default: 5000) */
  reconnectInterval?: number;
}

// ─── Request Types ────────────────────────────────────────────────────────────

export interface AuthorizationQueryRequest {
  agentSpiffeId: string;
  resource: string;
  action: string;
  context?: Record<string, unknown>;
}

export interface RevocationRequest {
  agentIdentifier: string;
  scope: RevocationScope;
  reason: RevocationReason;
  justification: string;
  suspendAgent?: boolean;
  correlationId?: string;
}

export interface AnomalyFeedRequest {
  agentSpiffeIds?: string[];
  minScore?: number;
  responseLevel?: 'ALERT' | 'SUSPEND' | 'BLOCK';
  startDate?: Date;
  endDate?: Date;
  page?: number;
  limit?: number;
}

// ─── Guardian Agent Client ────────────────────────────────────────────────────

/**
 * GuardianAgentClient — TypeScript SDK for building Guardian AI Agents
 *
 * A type-safe client for the AgentIAM Guardian Agent API that enables
 * supervisory AI systems to monitor, query, and control working agents.
 */
export class GuardianAgentClient {
  private readonly baseUrl: string;
  private readonly apiKey: string;
  private readonly timeout: number;
  private readonly maxRetries: number;
  private sseController?: AbortController;

  constructor(config: GuardianClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/$/, '') + '/api/v1';
    this.apiKey = config.apiKey;
    this.timeout = config.timeout ?? 10000;
    this.maxRetries = config.maxRetries ?? 3;
  }

  // ─── Guardian Registration ─────────────────────────────────────────────────

  /**
   * Register this guardian agent with the AgentIAM platform.
   *
   * Returns the registered guardian and an API key for subsequent requests.
   * Only needed when setting up a new guardian — store the returned API key securely.
   *
   * @example
   * ```typescript
   * // First-time registration (use returned apiKey for subsequent calls)
   * const { guardian, apiKey } = await GuardianAgentClient.register({
   *   baseUrl: 'https://agentiam.example.com',
   *   name: 'security-guardian-prod',
   *   spiffeId: 'spiffe://corp/guardians/security-guardian',
   *   guardianType: 'ENFORCER',
   *   description: 'Production security guardian agent',
   * });
   * ```
   */
  static async register(params: {
    baseUrl: string;
    name: string;
    spiffeId: string;
    guardianType: GuardianAgentType;
    description?: string;
    monitoredAgents?: string[];
    anomalyStreamEnabled?: boolean;
  }): Promise<{ guardian: GuardianAgent; apiKey: string }> {
    const url = `${params.baseUrl.replace(/\/$/, '')}/api/v1/guardian/agents`;
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name: params.name,
        spiffeId: params.spiffeId,
        guardianType: params.guardianType,
        description: params.description,
        monitoredAgents: params.monitoredAgents,
        anomalyStreamEnabled: params.anomalyStreamEnabled,
      } satisfies Partial<RegisterGuardianAgentDto>),
    });

    if (!response.ok) {
      const error = await response.text();
      throw new GuardianApiError(`Registration failed: ${response.status} ${error}`, response.status);
    }

    return response.json();
  }

  /**
   * Get details of this guardian agent registration.
   */
  async getRegistration(guardianId: string): Promise<GuardianAgent> {
    return this.request<GuardianAgent>('GET', `/guardian/agents/${guardianId}`);
  }

  /**
   * Update this guardian's monitored agents list.
   */
  async updateMonitoredAgents(guardianId: string, monitoredAgents: string[]): Promise<GuardianAgent> {
    return this.request<GuardianAgent>('PATCH', `/guardian/agents/${guardianId}`, {
      monitoredAgents,
    });
  }

  // ─── Authorization Queries ─────────────────────────────────────────────────

  /**
   * Query the authorization engine for a specific agent+resource+action.
   *
   * Returns the current authorization decision in < 50ms at P99.
   * Considers agent status, revocation state, anomaly score, and capability manifest.
   *
   * @example
   * ```typescript
   * const result = await guardian.queryAuthorization({
   *   agentSpiffeId: 'spiffe://corp/data-pipeline/agent/inst1',
   *   resource: 'database://production/customer-pii',
   *   action: 'write',
   * });
   *
   * if (result.decision === 'DENY') {
   *   console.log('Access denied:', result.reason);
   * }
   * ```
   */
  async queryAuthorization(query: AuthorizationQueryRequest): Promise<GuardianAuthorizationResult> {
    return this.request<GuardianAuthorizationResult>('POST', '/guardian/authorize', query);
  }

  /**
   * Batch authorization queries for multiple agents in parallel.
   */
  async batchQueryAuthorization(
    queries: AuthorizationQueryRequest[],
  ): Promise<GuardianAuthorizationResult[]> {
    return Promise.all(queries.map(q => this.queryAuthorization(q)));
  }

  // ─── Anomaly Feed ──────────────────────────────────────────────────────────

  /**
   * Subscribe to the real-time behavioral anomaly SSE stream.
   *
   * Establishes a Server-Sent Events connection to receive real-time anomaly
   * events. The connection remains open until `disconnectAnomalyStream()` is called
   * or the connection drops.
   *
   * @example
   * ```typescript
   * await guardian.streamAnomalies({
   *   onAnomaly: async (event) => {
   *     console.log(`Anomaly: agent=${event.agentSpiffeId} score=${event.anomalyScore}`);
   *     if (event.responseLevel === 'BLOCK') {
   *       await guardian.revokeAgent({
   *         agentIdentifier: event.agentSpiffeId,
   *         scope: 'ALL',
   *         reason: 'ANOMALY_DETECTED',
   *         justification: `Block-level anomaly: ${event.anomalyScore}`,
   *       });
   *     }
   *   },
   *   onConnect: () => console.log('Anomaly stream connected'),
   *   autoReconnect: true,
   * });
   * ```
   */
  async streamAnomalies(options: AnomalyStreamOptions): Promise<void> {
    const url = `${this.baseUrl}/guardian/anomalies/stream`;

    const connect = () => {
      this.sseController = new AbortController();

      fetch(url, {
        headers: {
          [GUARDIAN_API_KEY_HEADER]: this.apiKey,
          'Accept': 'text/event-stream',
          'Cache-Control': 'no-cache',
        },
        signal: this.sseController.signal,
      }).then(async (response) => {
        if (!response.ok) {
          throw new GuardianApiError(`SSE connection failed: ${response.status}`, response.status);
        }

        options.onConnect?.();

        const reader = response.body?.getReader();
        if (!reader) throw new Error('No response body');

        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
          const { done, value } = await reader.read();
          if (done) break;

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() ?? '';

          for (const line of lines) {
            if (line.startsWith('data: ')) {
              const data = line.slice(6).trim();
              if (!data || data === 'heartbeat') continue;

              try {
                const event = JSON.parse(data) as GuardianAnomalyEvent;
                // Convert string timestamps back to Date objects
                event.timestamp = new Date(event.timestamp);
                await options.onAnomaly(event);
              } catch (err) {
                // Skip malformed events
              }
            }
          }
        }
      }).catch(async (error) => {
        if (error instanceof Error && error.name === 'AbortError') {
          options.onDisconnect?.('disconnected by client');
          return;
        }

        options.onError?.(error instanceof Error ? error : new Error(String(error)));
        options.onDisconnect?.(error instanceof Error ? error.message : String(error));

        // Auto-reconnect
        if (options.autoReconnect !== false && this.sseController && !this.sseController.signal.aborted) {
          const interval = options.reconnectInterval ?? 5000;
          await this.sleep(interval);
          connect();
        }
      });
    };

    connect();
  }

  /**
   * Disconnect the anomaly SSE stream.
   */
  disconnectAnomalyStream(): void {
    this.sseController?.abort();
    this.sseController = undefined;
  }

  /**
   * Query historical anomaly events (without streaming).
   */
  async queryAnomalyHistory(request: AnomalyFeedRequest = {}) {
    const params = new URLSearchParams();
    if (request.agentSpiffeIds) {
      request.agentSpiffeIds.forEach(id => params.append('agentSpiffeIds', id));
    }
    if (request.minScore !== undefined) params.set('minScore', String(request.minScore));
    if (request.responseLevel) params.set('responseLevel', request.responseLevel);
    if (request.startDate) params.set('startDate', request.startDate.toISOString());
    if (request.endDate) params.set('endDate', request.endDate.toISOString());
    if (request.page) params.set('page', String(request.page));
    if (request.limit) params.set('limit', String(request.limit));

    const qs = params.toString() ? `?${params.toString()}` : '';
    return this.request('GET', `/guardian/anomalies${qs}`);
  }

  // ─── Emergency Revocation ──────────────────────────────────────────────────

  /**
   * Invoke emergency revocation for an agent.
   *
   * The instant kill-switch: revokes all credentials, terminates sessions,
   * propagates SSF signals, and optionally suspends the agent.
   * Guaranteed to complete within 30 seconds.
   *
   * @example
   * ```typescript
   * const result = await guardian.revokeAgent({
   *   agentIdentifier: 'spiffe://corp/data-pipeline/agent/compromised',
   *   scope: 'ALL',
   *   reason: 'SECURITY_INCIDENT',
   *   justification: 'Credential compromise detected via anomaly detection',
   * });
   *
   * console.log(`Revocation ${result.status}: ${result.credentialsRevoked} credentials revoked`);
   * console.log(`SSF signal propagated: ${result.ssfSignalPropagated}`);
   * ```
   */
  async revokeAgent(request: RevocationRequest): Promise<EmergencyRevocationResult> {
    return this.request<EmergencyRevocationResult>('POST', '/guardian/revoke', request);
  }

  /**
   * Get revocation history.
   */
  async getRevocationHistory(params: {
    agentSpiffeId?: string;
    status?: string;
    page?: number;
    limit?: number;
  } = {}) {
    const qs = new URLSearchParams();
    if (params.agentSpiffeId) qs.set('agentSpiffeId', params.agentSpiffeId);
    if (params.status) qs.set('status', params.status);
    if (params.page) qs.set('page', String(params.page));
    if (params.limit) qs.set('limit', String(params.limit));

    const query = qs.toString() ? `?${qs.toString()}` : '';
    return this.request('GET', `/guardian/revocations${query}`);
  }

  // ─── Forensic Investigation ────────────────────────────────────────────────

  /**
   * Reconstruct the complete execution chain for a correlation ID.
   *
   * @example
   * ```typescript
   * const chain = await guardian.investigateChain('correlation-id-from-alert');
   * console.log(`Chain has ${chain.totalSteps} steps`);
   * console.log(`Risk: ${chain.riskAssessment.overallRisk}`);
   * console.log(`Agents involved: ${chain.agentsInvolved.map(a => a.name).join(', ')}`);
   * ```
   */
  async investigateChain(correlationId: string): Promise<ForensicExecutionChain> {
    return this.request<ForensicExecutionChain>('GET', `/forensic/chains/${correlationId}`);
  }

  /**
   * Export a forensic chain as JSON or CSV.
   */
  async exportForensicChain(
    correlationId: string,
    format: 'JSON' | 'CSV' = 'JSON',
  ): Promise<string> {
    const url = `${this.baseUrl}/forensic/chains/${correlationId}/export?format=${format}`;
    const response = await fetch(url, {
      headers: this.authHeaders(),
      signal: AbortSignal.timeout(this.timeout),
    });

    if (!response.ok) {
      throw new GuardianApiError(`Export failed: ${response.status}`, response.status);
    }

    return response.text();
  }

  /**
   * List all correlation IDs for an agent's activities.
   */
  async listAgentChains(agentSpiffeId: string, params: {
    page?: number;
    limit?: number;
    startDate?: Date;
    endDate?: Date;
  } = {}) {
    const qs = new URLSearchParams();
    if (params.page) qs.set('page', String(params.page));
    if (params.limit) qs.set('limit', String(params.limit));
    if (params.startDate) qs.set('startDate', params.startDate.toISOString());
    if (params.endDate) qs.set('endDate', params.endDate.toISOString());

    const query = qs.toString() ? `?${qs.toString()}` : '';
    const encoded = encodeURIComponent(agentSpiffeId);
    return this.request('GET', `/forensic/agents/${encoded}/chains${query}`);
  }

  // ─── SIEM Status ───────────────────────────────────────────────────────────

  /**
   * Get SIEM integration status.
   */
  async getSiemStatus(): Promise<SiemIntegrationStatus> {
    return this.request<SiemIntegrationStatus>('GET', '/siem/status');
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private authHeaders(): Record<string, string> {
    return {
      'Content-Type': 'application/json',
      [GUARDIAN_API_KEY_HEADER]: this.apiKey,
    };
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const url = `${this.baseUrl}${path}`;
    let attempt = 0;
    let lastError: Error | undefined;

    while (attempt <= this.maxRetries) {
      try {
        const response = await fetch(url, {
          method,
          headers: this.authHeaders(),
          body: body ? JSON.stringify(body) : undefined,
          signal: AbortSignal.timeout(this.timeout),
        });

        if (!response.ok) {
          const errorText = await response.text();
          // Don't retry 4xx errors (except 429)
          if (response.status >= 400 && response.status < 500 && response.status !== 429) {
            throw new GuardianApiError(
              `Request failed: ${response.status} ${errorText}`,
              response.status,
            );
          }
          throw new GuardianApiError(
            `Request failed: ${response.status} ${errorText}`,
            response.status,
          );
        }

        return response.json() as Promise<T>;
      } catch (error) {
        attempt++;
        lastError = error instanceof Error ? error : new Error(String(error));

        // Don't retry client errors
        if (error instanceof GuardianApiError && error.statusCode >= 400 && error.statusCode < 500 && error.statusCode !== 429) {
          throw error;
        }

        if (attempt <= this.maxRetries) {
          await this.sleep(Math.pow(2, attempt - 1) * 500);
        }
      }
    }

    throw lastError ?? new Error('Request failed after max retries');
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}

// ─── Error Types ──────────────────────────────────────────────────────────────

export class GuardianApiError extends Error {
  constructor(
    message: string,
    public readonly statusCode: number,
  ) {
    super(message);
    this.name = 'GuardianApiError';
  }
}

// ─── Convenience Factory ──────────────────────────────────────────────────────

/**
 * Create a GuardianAgentClient with default configuration.
 *
 * @example
 * ```typescript
 * const guardian = createGuardianClient({
 *   baseUrl: process.env.AGENTIAM_URL,
 *   apiKey: process.env.GUARDIAN_API_KEY,
 * });
 * ```
 */
export function createGuardianClient(config: GuardianClientConfig): GuardianAgentClient {
  return new GuardianAgentClient(config);
}
