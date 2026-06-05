/**
 * Agent identity types aligned with IETF AIMS Layer 1 (Identifier)
 * and WIMSE identifier format (draft-ietf-wimse-identifier-01).
 *
 * SPIFFE ID format: spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>
 */

export enum AgentStatus {
  PENDING_ATTESTATION = 'PENDING_ATTESTATION',
  ACTIVE = 'ACTIVE',
  SUSPENDED = 'SUSPENDED',
  DEPROVISIONED = 'DEPROVISIONED',
  QUARANTINED = 'QUARANTINED',
}

export enum AgentType {
  AUTONOMOUS = 'AUTONOMOUS',
  DELEGATED = 'DELEGATED',
  SUPERVISED = 'SUPERVISED',
  GUARDIAN = 'GUARDIAN',
}

export enum AutonomyLevel {
  OBSERVATION_ONLY = 'OBSERVATION_ONLY',
  HUMAN_APPROVED = 'HUMAN_APPROVED',
  SEMI_AUTONOMOUS = 'SEMI_AUTONOMOUS',
  FULLY_AUTONOMOUS = 'FULLY_AUTONOMOUS',
}

export enum DeploymentEnvironment {
  DEVELOPMENT = 'DEVELOPMENT',
  STAGING = 'STAGING',
  PRODUCTION = 'PRODUCTION',
}

export interface AgentIdentity {
  id: string;
  spiffeId: string;
  name: string;
  description: string;
  agentType: AgentType;
  status: AgentStatus;
  autonomyLevel: AutonomyLevel;
  deploymentEnvironment: DeploymentEnvironment;
  humanSponsorId: string;
  trustDomain: string;
  organization: string;
  team: string;
  instanceId: string;
  sourceRepository?: string | null;
  attestationLevel?: string | null;
  version: number;
  expiresAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface HumanSponsor {
  id: string;
  externalId: string;
  email: string;
  displayName: string;
  department: string;
  idpSource: string;
  isActive: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export interface CapabilityManifest {
  id: string;
  agentId: string;
  capabilities: string[];
  allowedTools: string[];
  allowedResources: string[];
  maxDelegationDepth: number;
  riskTier: RiskTier;
  createdAt: Date;
  updatedAt: Date;
}

export enum RiskTier {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export interface CreateAgentRequest {
  name: string;
  description: string;
  agentType: AgentType;
  autonomyLevel: AutonomyLevel;
  deploymentEnvironment: DeploymentEnvironment;
  humanSponsorId: string;
  trustDomain: string;
  organization: string;
  team: string;
  expiresAt?: string;
  capabilities?: string[];
  allowedTools?: string[];
  allowedResources?: string[];
  maxDelegationDepth?: number;
  riskTier?: RiskTier;
}

export interface UpdateAgentRequest {
  name?: string;
  description?: string;
  agentType?: AgentType;
  autonomyLevel?: AutonomyLevel;
  deploymentEnvironment?: DeploymentEnvironment;
  humanSponsorId?: string;
  expiresAt?: string | null;
  capabilities?: string[];
  allowedTools?: string[];
  allowedResources?: string[];
  maxDelegationDepth?: number;
  riskTier?: RiskTier;
}

export interface AgentListQuery {
  page?: number;
  limit?: number;
  status?: AgentStatus;
  agentType?: AgentType;
  humanSponsorId?: string;
  team?: string;
  organization?: string;
  trustDomain?: string;
  search?: string;
}

export interface PaginatedResponse<T> {
  data: T[];
  meta: {
    total: number;
    page: number;
    limit: number;
    totalPages: number;
  };
}
