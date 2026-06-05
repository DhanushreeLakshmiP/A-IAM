import type {
  CreateAgentRequest,
  UpdateAgentRequest,
  AgentListQuery,
  AgentIdentity,
  PaginatedResponse,
  WptValidationResult,
} from '@agentiam/shared';
import { WPT_HEADER } from '@agentiam/shared';
import { WptClient } from './wpt-client';
import type { WptClientConfig } from './wpt-client';

export interface AgentIAMClientConfig {
  baseUrl: string;
  apiKey?: string;
  accessToken?: string;
  /** WPT configuration for automatic proof token injection (Sprint 5, Task 5.4) */
  wpt?: WptClientConfig;
}

/**
 * AgentIAM TypeScript SDK Client.
 *
 * Provides programmatic access to the AgentIAM platform for:
 * - Agent identity registration and lifecycle management (AIMS Layer 1)
 * - Credential status queries (AIMS Layer 2)
 * - Authentication with WPT auto-injection (AIMS Layer 5) — Sprint 5
 * - Audit trail access (AIMS Layer 7)
 */
export class AgentIAMClient {
  private readonly baseUrl: string;
  private readonly headers: Record<string, string>;
  private readonly wptClient?: WptClient;

  constructor(config: AgentIAMClientConfig) {
    this.baseUrl = config.baseUrl.replace(/\/$/, '') + '/api/v1';
    this.headers = {
      'Content-Type': 'application/json',
    };
    if (config.accessToken) {
      this.headers['Authorization'] = `Bearer ${config.accessToken}`;
    }
    // Sprint 5, Task 5.4: Initialize WPT client for auto-injection
    if (config.wpt) {
      this.wptClient = new WptClient(config.wpt);
    }
  }

  // ─── Agent Registry (AIMS Layer 1) ────────────────────────────────────────

  async registerAgent(request: CreateAgentRequest): Promise<AgentIdentity> {
    return this.post('/agents', request);
  }

  async getAgent(id: string): Promise<AgentIdentity> {
    return this.get(`/agents/${id}`);
  }

  async listAgents(query?: AgentListQuery): Promise<PaginatedResponse<AgentIdentity>> {
    const params = query ? '?' + new URLSearchParams(query as Record<string, string>).toString() : '';
    return this.get(`/agents${params}`);
  }

  async updateAgent(id: string, request: UpdateAgentRequest): Promise<AgentIdentity> {
    return this.patch(`/agents/${id}`, request);
  }

  async deprovisionAgent(id: string, hard = false): Promise<{ message: string }> {
    const params = hard ? '?hard=true' : '';
    return this.delete(`/agents/${id}${params}`);
  }

  async suspendAgent(id: string): Promise<AgentIdentity> {
    return this.post(`/agents/${id}/suspend`, {});
  }

  async reactivateAgent(id: string): Promise<AgentIdentity> {
    return this.post(`/agents/${id}/reactivate`, {});
  }

  // ─── Authentication (AIMS Layer 5) — Sprint 5 ─────────────────────────────

  /**
   * Validate a WPT token against the platform's validation endpoint.
   */
  async validateWpt(
    token: string,
    expectedAudience: string,
    expectedMethod: string,
    expectedUri: string,
  ): Promise<WptValidationResult> {
    return this.post('/auth/wpt/validate', {
      token,
      expectedAudience,
      expectedMethod,
      expectedUri,
    });
  }

  /**
   * Get the platform's WPT signing public key.
   */
  async getWptPublicKey(): Promise<{ publicKey: string; kid: string; alg: string }> {
    return this.get('/auth/wpt/public-key');
  }

  // ─── Credentials (AIMS Layer 2) — Sprint 6, Task 6.4 ────────────────────

  /**
   * Request an X.509-SVID for an agent workload.
   */
  async requestX509Svid(agentId: string, params: {
    namespace?: string;
    serviceAccountName?: string;
    imageDigest?: string;
  } = {}): Promise<any> {
    return this.post(`/agents/${agentId}/credentials/x509-svid`, params);
  }

  /**
   * Request a JWT-SVID for an agent workload.
   */
  async requestJwtSvid(agentId: string, audience: string[]): Promise<any> {
    return this.post(`/agents/${agentId}/credentials/jwt-svid`, { audience });
  }

  /**
   * Get active credentials for an agent with remaining TTL.
   */
  async getCredentials(agentId: string): Promise<any> {
    return this.get(`/agents/${agentId}/credentials`);
  }

  /**
   * Exchange a JWT-SVID for an OAuth 2.0 access token.
   */
  async exchangeCredential(agentId: string, jwtSvid: string, scopes?: string[], audience?: string): Promise<any> {
    return this.post(`/agents/${agentId}/credentials/exchange`, { jwtSvid, scopes, audience });
  }

  /**
   * Revoke a specific credential.
   */
  async revokeCredential(agentId: string, credentialId: string): Promise<void> {
    return this.delete(`/agents/${agentId}/credentials/${credentialId}`);
  }

  // ─── Audit (AIMS Layer 7) — Sprint 6, Task 6.4 ─────────────────────────

  async getAgentAuditTrail(agentId: string, page = 1, limit = 50) {
    return this.get(`/audit/agents/${agentId}?page=${page}&limit=${limit}`);
  }

  async getAuditByCorrelationId(correlationId: string) {
    return this.get(`/audit/correlation/${correlationId}`);
  }

  async verifyAuditChainIntegrity(agentId: string): Promise<{ valid: boolean; brokenAt?: string; eventsChecked: number }> {
    return this.get(`/audit/agents/${agentId}/verify`);
  }

  /**
   * Query audit events with advanced filters.
   */
  async queryAuditEvents(params: {
    agentId?: string;
    action?: string;
    resource?: string;
    authorizationDecision?: string;
    startDate?: string;
    endDate?: string;
    page?: number;
    limit?: number;
  } = {}): Promise<any> {
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(params)) {
      if (value !== undefined) query.set(key, String(value));
    }
    return this.get(`/audit/query?${query.toString()}`);
  }

  /**
   * Get audit statistics.
   */
  async getAuditStats(agentId?: string): Promise<any> {
    const query = agentId ? `?agentId=${agentId}` : '';
    return this.get(`/audit/stats${query}`);
  }

  /**
   * Export audit events for compliance reporting.
   */
  async exportAuditEvents(agentId?: string, startDate?: string, endDate?: string): Promise<any> {
    const params = new URLSearchParams();
    if (agentId) params.set('agentId', agentId);
    if (startDate) params.set('startDate', startDate);
    if (endDate) params.set('endDate', endDate);
    return this.get(`/audit/export?${params.toString()}`);
  }

  /**
   * Submit an audit event from the SDK (client-side event reporting).
   */
  async submitAuditEvent(params: {
    agentId: string;
    resource: string;
    action: string;
    authorizationDecision?: string;
    metadata?: Record<string, unknown>;
  }): Promise<any> {
    return this.post('/audit/submit', params);
  }

  // ─── Transaction Tokens (AIMS Layer 6) — Sprint 8 ────────────────────

  /**
   * Task 8.5: Exchange an access token for a Transaction Token.
   *
   * Per draft-ietf-oauth-transaction-tokens-07: Transaction Tokens replace
   * forwarded access tokens within agent tool chains and multi-agent invocations.
   * Transaction Tokens are downscoped, bound to a specific transaction, and short-lived.
   */
  async exchangeForTransactionToken(params: {
    accessToken: string;
    audience: string;
    requestedScopes?: string[];
    callerContext: {
      agentSpiffeId: string;
      agentId: string;
      ipAddress?: string;
      humanSponsor?: string;
      attestationLevel?: string;
      authMethod?: string;
    };
    transactionContext: {
      operationType: string;
      resourcePath?: string;
      httpMethod?: string;
      parameters?: Record<string, unknown>;
    };
  }): Promise<{
    transactionToken: string;
    tokenType: string;
    expiresIn: number;
    transactionId: string;
    scope: string;
    issuedAt: string;
    expiresAt: string;
  }> {
    return this.post('/transaction-tokens/issue', params);
  }

  /**
   * Validate a Transaction Token.
   */
  async validateTransactionToken(
    transactionToken: string,
    expectedAudience: string,
  ): Promise<{
    valid: boolean;
    claims?: Record<string, unknown>;
    agentSpiffeId?: string;
    transactionId?: string;
    error?: string;
    failureReason?: string;
  }> {
    return this.post('/transaction-tokens/validate', {
      transactionToken,
      expectedAudience,
    });
  }

  /**
   * Gateway-mediated Transaction Token exchange for tool calls.
   */
  async gatewayExchangeTransactionToken(params: {
    accessToken: string;
    targetAudience: string;
    resourcePath: string;
    httpMethod?: string;
    operationType?: string;
  }): Promise<{
    transactionToken: string;
    tokenType: string;
    expiresIn: number;
    transactionId: string;
    scope: string;
  }> {
    return this.post('/transaction-tokens/gateway-exchange', params);
  }

  /**
   * Get the current anti-pattern enforcement mode.
   */
  async getAntiPatternEnforcementMode(): Promise<{ enforcementMode: string }> {
    return this.get('/transaction-tokens/enforcement-mode');
  }

  /**
   * Set the anti-pattern enforcement mode.
   */
  async setAntiPatternEnforcementMode(
    mode: 'BLOCK' | 'WARN' | 'DISABLED',
  ): Promise<{ enforcementMode: string; message: string }> {
    return this.post('/transaction-tokens/enforcement-mode', { mode });
  }

  // ─── Policy (AIMS Layer 8) — Sprint 6, Task 6.7 ────────────────────────

  /**
   * Evaluate an authorization policy for an agent action.
   */
  async evaluatePolicy(params: {
    agentId: string;
    resource: string;
    action: string;
    context?: Record<string, unknown>;
  }): Promise<{ allowed: boolean; reason?: string }> {
    return this.post('/policy/evaluate', params);
  }

  // ─── HTTP helpers ─────────────────────────────────────────────────────────

  /**
   * Build request headers with optional WPT auto-injection (Sprint 5, Task 5.4).
   */
  private buildHeaders(method: string, path: string): Record<string, string> {
    const headers = { ...this.headers };

    if (this.wptClient) {
      const wptHeaders = this.wptClient.getAuthHeaders(method, path);
      Object.assign(headers, wptHeaders);
    }

    return headers;
  }

  private async get<T>(path: string): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      method: 'GET',
      headers: this.buildHeaders('GET', path),
    });
    return this.handleResponse(response);
  }

  private async post<T>(path: string, body: unknown): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      method: 'POST',
      headers: this.buildHeaders('POST', path),
      body: JSON.stringify(body),
    });
    return this.handleResponse(response);
  }

  private async patch<T>(path: string, body: unknown): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      method: 'PATCH',
      headers: this.buildHeaders('PATCH', path),
      body: JSON.stringify(body),
    });
    return this.handleResponse(response);
  }

  private async delete<T>(path: string): Promise<T> {
    const response = await fetch(`${this.baseUrl}${path}`, {
      method: 'DELETE',
      headers: this.buildHeaders('DELETE', path),
    });
    return this.handleResponse(response);
  }

  private async handleResponse<T>(response: Response): Promise<T> {
    if (!response.ok) {
      const error: any = await response.json().catch(() => ({ message: response.statusText }));
      throw new Error(`AgentIAM API error (${response.status}): ${error.message || JSON.stringify(error)}`);
    }
    return response.json() as Promise<T>;
  }
}
