export { AgentIAMClient } from './client';
export type { AgentIAMClientConfig } from './client';
export { WptClient } from './wpt-client';
export type { WptClientConfig } from './wpt-client';
export { GuardianAgentClient, GuardianApiError, createGuardianClient } from './guardian-client';
export type { GuardianAgentClientConfig, AnomalyStreamOptions } from './guardian-client';

// ─── Sprint 27: Standardized A2A Client SDK ────────────────────────────────────
export {
  A2AClient,
  A2AAxiosInterceptor,
  A2AFetchMiddleware,
  StsExchangeError,
} from './a2a-client';
export type {
  A2AContext,
  A2AClientConfig,
  A2AFetchMiddlewareOptions,
} from './a2a-client';

export * from '@agentiam/shared';
