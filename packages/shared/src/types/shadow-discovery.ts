/**
 * Shadow Agent Discovery Types — Sprint 15 (AIMS Layer 7: Observability)
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered
 * AI agents through network traffic analysis, API gateway log inspection,
 * cloud provider scanning, and MCP server enumeration. Discovered agents SHALL
 * be quarantined until formally registered."
 */

// ─── Enums ───────────────────────────────────────────────────────────────────

export type ShadowAgentStatus =
  | 'DISCOVERED'
  | 'QUARANTINED'
  | 'REGISTERED'
  | 'BLOCKED'
  | 'DISMISSED';

export type DiscoveryRunStatus = 'RUNNING' | 'COMPLETED' | 'FAILED' | 'CANCELLED';

export type ScanFrequency = 'HOURLY' | 'DAILY' | 'WEEKLY' | 'MANUAL';

export type DiscoverySource =
  | 'NETWORK_TRAFFIC'
  | 'CLOUD_AWS'
  | 'CLOUD_AZURE'
  | 'CLOUD_GCP'
  | 'MCP_ENUMERATION';

export type CloudProvider = 'AWS' | 'AZURE' | 'GCP';

export type RecommendedAction = 'REGISTER' | 'BLOCK' | 'INVESTIGATE' | 'DISMISS';

// ─── Shadow Agent ─────────────────────────────────────────────────────────────

export interface ShadowAgent {
  id: string;
  fingerprint: string;
  displayName: string;
  sources: DiscoverySource[];
  cloudProvider?: CloudProvider;
  cloudResourceId?: string;
  cloudRegion?: string;
  estimatedTrustDomain?: string;
  observedEndpoint?: string;
  mcpServerUrl?: string;
  trafficPattern?: string;
  riskScore: number;
  estimatedAgentType?: string;
  estimatedSponsor?: string;
  status: ShadowAgentStatus;
  discoveryRunId?: string;
  quarantineReason?: string;
  quarantinedAt?: Date;
  notificationSentAt?: Date;
  registeredAgentId?: string;
  cmdbCorrelationId?: string;
  firstSeenAt: Date;
  lastSeenAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

/** Shadow agent with recommended action for the discovery dashboard */
export interface ShadowAgentWithRecommendation extends ShadowAgent {
  recommendedAction: RecommendedAction;
  riskLabel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

// ─── Discovery Run ────────────────────────────────────────────────────────────

export interface DiscoveryRun {
  id: string;
  name: string;
  sources: DiscoverySource[];
  status: DiscoveryRunStatus;
  shadowAgentsFound: number;
  newAgentsFound: number;
  agentsRemoved: number;
  registeredAgentsConfirmed: number;
  triggeredBy: 'SCHEDULED' | 'MANUAL';
  scanConfig: DiscoveryScanConfig;
  errorDetails?: string;
  correlationId: string;
  startedAt: Date;
  completedAt?: Date;
  durationMs?: number;
  scheduledScanId?: string;
}

/** Delta report comparing two discovery runs */
export interface DiscoveryDeltaReport {
  runId: string;
  previousRunId?: string;
  newAgents: ShadowAgent[];
  removedAgentFingerprints: string[];
  persistingAgents: ShadowAgent[];
  totalCurrentCount: number;
  generatedAt: Date;
}

// ─── Scheduled Scan ──────────────────────────────────────────────────────────

export interface ScheduledScan {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  cronExpression: string;
  frequency: ScanFrequency;
  sources: DiscoverySource[];
  scanConfig: DiscoveryScanConfig;
  cmdbEnabled: boolean;
  cmdbUrl?: string;
  lastRunAt?: Date;
  nextRunAt?: Date;
  runCount: number;
  createdAt: Date;
  updatedAt: Date;
}

// ─── Scan Configuration ───────────────────────────────────────────────────────

export interface DiscoveryScanConfig {
  /** Gateway log look-back window in hours (for network traffic scan) */
  trafficLookbackHours?: number;
  /** Cloud regions to scan (empty = all regions) */
  cloudRegions?: string[];
  /** Cloud provider namespaces/accounts to scan */
  cloudAccountIds?: string[];
  /** MCP server CIDR ranges to enumerate */
  mcpCidrRanges?: string[];
  /** MCP server ports to probe */
  mcpPorts?: number[];
  /** LLM API endpoint patterns to detect in gateway logs */
  llmApiPatterns?: string[];
  /** A2A endpoint patterns to detect */
  a2aPatterns?: string[];
  /** Risk score threshold for immediate quarantine (0.0 - 1.0) */
  autoQuarantineThreshold?: number;
  /** Whether to send notifications automatically on discovery */
  autoNotify?: boolean;
  /** Security team email(s) for quarantine notifications */
  securityTeamEmails?: string[];
}

// ─── Network Traffic Findings (Task 15.1) ────────────────────────────────────

export interface NetworkTrafficFinding {
  sourceIp: string;
  destinationEndpoint: string;
  requestCount: number;
  trafficPatterns: string[];
  detectedAt: Date;
  firstObservedAt: Date;
  lastObservedAt: Date;
  estimatedAgentType?: string;
  llmApiCallsDetected: boolean;
  mcpCallsDetected: boolean;
  a2aCallsDetected: boolean;
  registryMatch: boolean;
  matchedSpiffeId?: string;
}

// ─── Cloud Provider Findings (Task 15.2) ─────────────────────────────────────

export interface CloudProviderFinding {
  cloudProvider: CloudProvider;
  resourceId: string;
  resourceType: string;
  resourceName: string;
  region: string;
  accountId?: string;
  hasAgentIndicators: boolean;
  indicatorDetails: string[];
  hasWimseIdentity: boolean;
  matchedSpiffeId?: string;
  estimatedSponsor?: string;
  tags: Record<string, string>;
  discoveredAt: Date;
}

// ─── MCP Enumeration Findings (Task 15.3) ────────────────────────────────────

export interface McpServerFinding {
  serverUrl: string;
  serverName?: string;
  protocolVersion?: string;
  connectedAgents: McpConnectedAgent[];
  discoveredAt: Date;
}

export interface McpConnectedAgent {
  clientId?: string;
  clientIp: string;
  firstConnectedAt: Date;
  lastConnectedAt: Date;
  toolsInvoked: string[];
  registryMatch: boolean;
  matchedSpiffeId?: string;
}

// ─── Discovery Dashboard (Task 15.5) ─────────────────────────────────────────

export interface DiscoveryDashboardOverview {
  totalDiscoveredAgents: number;
  shadowAgentsActive: number;
  quarantinedAgents: number;
  registeredFromDiscovery: number;
  blockedAgents: number;
  newAgentsLast24h: number;
  highRiskAgents: number;
  lastScanAt?: Date;
  nextScheduledScanAt?: Date;
  bySource: Record<DiscoverySource, number>;
  byCloudProvider: Record<string, number>;
  byStatus: Record<ShadowAgentStatus, number>;
}

export interface DiscoveryDashboardAgent extends ShadowAgentWithRecommendation {
  daysSinceFirstSeen: number;
  scanCount: number;
}

// ─── CMDB Integration (Task 15.6) ────────────────────────────────────────────

export interface CmdbAsset {
  cmdbId: string;
  name: string;
  category: string;
  owner?: string;
  managedBy?: string;
  installStatus: string;
  operationalStatus: string;
  attributes: Record<string, string>;
}

export interface CmdbSyncResult {
  runId: string;
  assetsCorrelated: number;
  assetsUpdated: number;
  unmatchedShadowAgents: number;
  syncedAt: Date;
}
