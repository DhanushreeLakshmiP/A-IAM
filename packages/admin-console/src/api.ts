/**
 * AgentIAM Admin Console — API Client
 * Sprint 6 Task 6.5
 */

const BASE_URL = '/api/v1';

/**
 * Read the XSRF-TOKEN cookie value set by the server.
 *
 * The server sets this cookie (httpOnly=false) on every response so the
 * browser-side code can read it and reflect it back as the X-XSRF-TOKEN
 * request header. The server then verifies the header matches the cookie
 * (double-submit cookie pattern — OWASP CSRF prevention cheat-sheet).
 */
function getCsrfToken(): string {
  const match = document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]*)/);
  return match ? decodeURIComponent(match[1]) : '';
}

/** Methods that mutate state and therefore require a valid CSRF token. */
const CSRF_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 30_000);

  const headers: Record<string, string> = { 'Content-Type': 'application/json' };

  // Attach CSRF token on all state-changing requests (OWASP A07).
  if (CSRF_METHODS.has(method.toUpperCase())) {
    const csrfToken = getCsrfToken();
    if (csrfToken) {
      headers['X-XSRF-TOKEN'] = csrfToken;
    }
  }

  try {
    const response = await fetch(`${BASE_URL}${path}`, {
      method,
      headers,
      credentials: 'same-origin', // required for XSRF-TOKEN cookie to be sent
      signal: controller.signal,
      ...(body ? { body: JSON.stringify(body) } : {}),
    });

    if (!response.ok) {
      const error = await response.json().catch(() => ({ message: response.statusText }));
      throw new Error(error.message || `API error: ${response.status}`);
    }

    return response.json();
  } finally {
    clearTimeout(timeout);
  }
}

export const api = {
  // Agent Registry
  listAgents: (params?: Record<string, string>) => {
    const query = params ? '?' + new URLSearchParams(params).toString() : '';
    return request<any>('GET', `/agents${query}`);
  },
  getAgent: (id: string) => request<any>('GET', `/agents/${id}`),
  getAgentStats: () => request<any>('GET', '/agents/stats'),

  // Audit
  getAgentAudit: (agentId: string, page = 1, limit = 20) =>
    request<any>('GET', `/audit/agents/${agentId}?page=${page}&limit=${limit}`),
  getAuditStats: (agentId?: string) =>
    request<any>('GET', `/audit/stats${agentId ? `?agentId=${agentId}` : ''}`),
  verifyAuditChain: (agentId: string) =>
    request<any>('GET', `/audit/agents/${agentId}/verify`),

  // Policy
  evaluatePolicy: (agentId: string, resource: string, action: string) =>
    request<any>('POST', '/policy/evaluate', { agentId, resource, action }),
  listPolicies: () => request<any>('GET', '/policy/rules'),

  // Shadow Agent Discovery — Sprint 15
  getDiscoveryDashboard: () =>
    request<any>('GET', '/discovery/dashboard'),
  listShadowAgents: (params?: Record<string, string>) => {
    const query = params ? '?' + new URLSearchParams(params).toString() : '';
    return request<any>('GET', `/discovery/agents${query}`);
  },
  getShadowAgent: (id: string) =>
    request<any>('GET', `/discovery/agents/${id}`),
  quarantineShadowAgent: (id: string, reason: string) =>
    request<any>('POST', `/discovery/agents/${id}/quarantine`, { reason }),
  blockShadowAgent: (id: string, reason: string) =>
    request<any>('POST', `/discovery/agents/${id}/block`, { reason }),
  dismissShadowAgent: (id: string, reason: string) =>
    request<any>('POST', `/discovery/agents/${id}/dismiss`, { reason }),
  registerShadowAgent: (id: string, registeredAgentId: string) =>
    request<any>('POST', `/discovery/agents/${id}/register`, { registeredAgentId }),
  triggerDiscoveryScan: (sources: string[], config?: Record<string, unknown>) =>
    request<any>('POST', '/discovery/scans', { sources, scanConfig: config }),
  listDiscoveryRuns: (page = 1, limit = 20) =>
    request<any>('GET', `/discovery/scans?page=${page}&limit=${limit}`),
  getDiscoveryDeltaReport: (runId: string) =>
    request<any>('GET', `/discovery/scans/${runId}/delta`),
  listScheduledScans: () =>
    request<any>('GET', '/discovery/scheduled-scans'),
  createScheduledScan: (payload: Record<string, unknown>) =>
    request<any>('POST', '/discovery/scheduled-scans', payload),

  // ─── Compliance — Sprint 17 ─────────────────────────────────────────────

  // Dashboard (Task 17.6)
  getComplianceDashboard: () =>
    request<any>('GET', '/compliance/dashboard'),
  getFrameworkFindings: (framework: string, params: Record<string, string | undefined>) => {
    const query = Object.entries(params).filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${encodeURIComponent(v!)}`).join('&');
    return request<any>('GET', `/compliance/dashboard/frameworks/${framework}/findings${query ? '?' + query : ''}`);
  },
  exportCompliance: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/export', dto),
  getNistAiRmf: (category?: string) =>
    request<any>('GET', `/compliance/nist-ai-rmf${category ? `?category=${category}` : ''}`),

  // SOX (Task 17.1)
  getSodRules: () => request<any>('GET', '/compliance/sox/rules'),
  checkSod: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/sox/check', dto),
  listSodViolations: (params: Record<string, string | undefined>) => {
    const query = Object.entries(params).filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${encodeURIComponent(v!)}`).join('&');
    return request<any>('GET', `/compliance/sox/violations${query ? '?' + query : ''}`);
  },
  generateSoxEvidence: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/sox/evidence', dto),
  getAgentSoxStatus: (spiffeId: string) =>
    request<any>('GET', `/compliance/sox/agents/${encodeURIComponent(spiffeId)}/status`),

  // HIPAA (Task 17.2)
  getPhiCategories: () => request<any>('GET', '/compliance/hipaa/phi-categories'),
  logPhiAccess: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/hipaa/phi-access', dto),
  listPhiAccess: (params: Record<string, string | undefined>) => {
    const query = Object.entries(params).filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${encodeURIComponent(v!)}`).join('&');
    return request<any>('GET', `/compliance/hipaa/phi-access${query ? '?' + query : ''}`);
  },
  createHipaaBreachNotification: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/hipaa/breaches', dto),
  getAgentHipaaStatus: (spiffeId: string) =>
    request<any>('GET', `/compliance/hipaa/agents/${encodeURIComponent(spiffeId)}/status`),

  // GDPR/DPDPA (Task 17.3)
  recordConsent: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/gdpr/consents', dto),
  listConsents: (params: Record<string, string | undefined>) => {
    const query = Object.entries(params).filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${encodeURIComponent(v!)}`).join('&');
    return request<any>('GET', `/compliance/gdpr/consents${query ? '?' + query : ''}`);
  },
  revokeConsent: (consentId: string, dto: Record<string, unknown>) =>
    request<any>('DELETE', `/compliance/gdpr/consents/${consentId}`, dto),
  checkDataResidency: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/gdpr/data-residency/check', dto),
  submitDsar: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/gdpr/dsars', dto),
  getAgentGdprStatus: (spiffeId: string) =>
    request<any>('GET', `/compliance/gdpr/agents/${encodeURIComponent(spiffeId)}/status`),

  // EU AI Act (Task 17.4)
  classifyAgent: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/eu-ai-act/classify', dto),
  listEuAiActClassifications: (params: Record<string, string | undefined>) => {
    const query = Object.entries(params).filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${encodeURIComponent(v!)}`).join('&');
    return request<any>('GET', `/compliance/eu-ai-act/classifications${query ? '?' + query : ''}`);
  },
  getEuAiActClassification: (spiffeId: string) =>
    request<any>('GET', `/compliance/eu-ai-act/classifications/${encodeURIComponent(spiffeId)}`),
  getEuAiActDocumentation: (spiffeId: string) =>
    request<any>('GET', `/compliance/eu-ai-act/documentation/${encodeURIComponent(spiffeId)}`),
  getEuAiActStats: () => request<any>('GET', '/compliance/eu-ai-act/stats'),

  // Privacy Controls (Task 17.5)
  minimizeClaims: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/privacy/minimize-claims', dto),
  issueOpaqueToken: (dto: Record<string, unknown>) =>
    request<any>('POST', '/compliance/privacy/opaque-tokens', dto),
  introspectToken: (token: string) =>
    request<any>('POST', '/compliance/privacy/tokens/introspect', { token }),
  getPrivacyAudit: (params: Record<string, string | undefined>) => {
    const query = Object.entries(params).filter(([, v]) => v !== undefined)
      .map(([k, v]) => `${k}=${encodeURIComponent(v!)}`).join('&');
    return request<any>('GET', `/compliance/privacy/audit${query ? '?' + query : ''}`);
  },

  // Generic HTTP methods (Sprint 18+)
  get: <T = any>(path: string) => request<T>('GET', path),
  post: <T = any>(path: string, body?: unknown) => request<T>('POST', path, body),
  patch: <T = any>(path: string, body?: unknown) => request<T>('PATCH', path, body),
  delete: <T = any>(path: string, body?: unknown) => request<T>('DELETE', path, body),
};
