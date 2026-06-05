/**
 * SIEM Integration Types — Sprint 16
 *
 * Types for Splunk, Microsoft Sentinel, and Google Chronicle integrations.
 *
 * Per FR-11 (AIMS Layer 7: Observability):
 * "The platform SHALL implement SIEM integration connectors (Splunk, Sentinel, Chronicle)."
 *
 * Tasks:
 * - Task 16.1: Splunk integration via HTTP Event Collector (HEC) in CIM-compliant format
 * - Task 16.2: Microsoft Sentinel via Azure Monitor Data Collector API
 * - Task 16.3: Google Chronicle via Chronicle Ingestion API in UDM format
 */

// ─── SIEM Platform Enumeration ───────────────────────────────────────────────

/** Supported SIEM platforms */
export type SiemPlatform = 'SPLUNK' | 'SENTINEL' | 'CHRONICLE';

/** Status of a SIEM forwarding operation */
export type SiemForwardStatus = 'SUCCESS' | 'FAILED' | 'PARTIAL' | 'SKIPPED';

// ─── Common SIEM Event Structure ─────────────────────────────────────────────

/** Normalized AgentIAM event ready for SIEM forwarding */
export interface AgentIamSiemEvent {
  /** Unique event identifier */
  eventId: string;
  /** ISO 8601 timestamp */
  timestamp: string;
  /** Source platform identifier */
  source: 'agentiam';
  /** Event severity (matches CIM/UDM conventions) */
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'INFO';
  /** Event category (authentication, authorization, anomaly, etc.) */
  category: string;
  /** Specific event action type */
  action: string;
  /** Authenticated agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent UUID */
  agentId: string;
  /** Agent display name */
  agentName?: string;
  /** Human sponsor (owner) of the agent */
  humanSponsor?: string;
  /** Resource being accessed */
  resource?: string;
  /** Authorization decision */
  authorizationDecision?: 'ALLOW' | 'DENY' | 'ESCALATE';
  /** Correlation ID for cross-system trace linking */
  correlationId: string;
  /** Attestation state at time of event */
  attestationState?: string;
  /** Risk state at time of event */
  riskState?: string;
  /** Remediation event description */
  remediationEvent?: string;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
}

// ─── Splunk HEC Types (Task 16.1) ────────────────────────────────────────────

/**
 * Splunk HTTP Event Collector (HEC) event payload.
 * Implements Splunk's CIM (Common Information Model) field mapping.
 */
export interface SplunkHecEvent {
  /** Unix timestamp (seconds) */
  time: number;
  /** Source identifier */
  source: string;
  /** Sourcetype for Splunk indexing */
  sourcetype: string;
  /** Splunk index to write to */
  index: string;
  /** CIM-compliant event fields */
  event: SplunkCimEvent;
}

/**
 * CIM-compliant event fields for AgentIAM events.
 * Maps to Splunk's Common Information Model field conventions.
 */
export interface SplunkCimEvent {
  // ─── CIM Common Fields ───
  /** Unix timestamp */
  _time: number;
  /** Source system */
  source: string;
  /** Source type */
  sourcetype: string;
  /** Event severity */
  severity: string;

  // ─── CIM Authentication Fields ───
  /** User or agent subject */
  user?: string;
  /** Source IP / SPIFFE ID for agent actions */
  src?: string;
  /** Authentication action (success, failure) */
  action?: string;
  /** Application or resource */
  app?: string;

  // ─── AgentIAM-Specific Fields ───
  /** SPIFFE ID of the agent */
  agent_spiffe_id: string;
  /** Agent display name */
  agent_name?: string;
  /** Human sponsor / owner */
  agent_sponsor?: string;
  /** Event category */
  category: string;
  /** Action performed */
  event_action: string;
  /** Resource accessed */
  resource?: string;
  /** Authorization decision */
  auth_decision?: string;
  /** Correlation ID */
  correlation_id: string;
  /** Risk state */
  risk_state?: string;
  /** AIMS layer */
  aims_layer: string;
  /** Raw event metadata as JSON string */
  metadata_json?: string;
}

/** Splunk HEC batch payload */
export interface SplunkHecBatch {
  events: SplunkHecEvent[];
}

/** Splunk HEC response */
export interface SplunkHecResponse {
  text: string;
  code: number;
  /** Indicates which events in the batch succeeded (if partial) */
  ackId?: number;
}

/** Splunk integration configuration */
export interface SplunkConfig {
  /** Splunk HEC endpoint URL */
  hecUrl: string;
  /** HEC token for authentication */
  token: string;
  /** Target Splunk index */
  index: string;
  /** Sourcetype for AgentIAM events */
  sourcetype: string;
  /** Whether TLS verification is enabled */
  tlsVerify: boolean;
  /** Batch size for bulk event forwarding */
  batchSize: number;
  /** Maximum retry attempts on failure */
  maxRetries: number;
}

// ─── Microsoft Sentinel Types (Task 16.2) ────────────────────────────────────

/**
 * Microsoft Sentinel / Azure Monitor Data Collector API event.
 * Maps AgentIAM events to Log Analytics workspace custom log format.
 */
export interface SentinelLogEvent {
  // ─── Standard Fields ───
  /** ISO 8601 timestamp */
  TimeGenerated: string;
  /** Source system */
  SourceSystem: string;
  /** Computer/host */
  Computer: string;

  // ─── AgentIAM Fields ───
  /** Agent SPIFFE ID */
  AgentSpiffeId: string;
  /** Agent display name */
  AgentName: string;
  /** Human sponsor */
  AgentSponsor: string;
  /** Event category */
  Category: string;
  /** Event action */
  EventAction: string;
  /** Severity */
  Severity: string;
  /** Resource accessed */
  Resource: string;
  /** Authorization decision */
  AuthorizationDecision: string;
  /** Correlation ID */
  CorrelationId: string;
  /** Risk state */
  RiskState: string;
  /** Attestation state */
  AttestationState: string;
  /** AIMS layer */
  AimsLayer: string;
  /** JSON-serialized metadata */
  MetadataJson: string;
}

/** Sentinel integration configuration */
export interface SentinelConfig {
  /** Azure Log Analytics Workspace ID */
  workspaceId: string;
  /** Shared key for HMAC-SHA256 authentication */
  sharedKey: string;
  /** Custom log type name (without _CL suffix) */
  logType: string;
  /** Time stamp field name */
  timeStampField: string;
  /** Batch size for bulk event forwarding */
  batchSize: number;
  /** Maximum retry attempts */
  maxRetries: number;
}

// ─── Google Chronicle Types (Task 16.3) ──────────────────────────────────────

/**
 * Google Chronicle UDM (Unified Data Model) event.
 * Per Chronicle's UDM schema for security event normalization.
 */
export interface ChronicleUdmEvent {
  /** Event metadata */
  metadata: ChronicleUdmMetadata;
  /** Principal (agent/user performing the action) */
  principal?: ChronicleUdmPrincipal;
  /** Target resource */
  target?: ChronicleUdmTarget;
  /** Security result */
  security_result?: ChronicleUdmSecurityResult[];
  /** Network details (if applicable) */
  network?: ChronicleUdmNetwork;
  /** Additional fields */
  additional?: Record<string, string>;
}

export interface ChronicleUdmMetadata {
  /** ISO 8601 event timestamp */
  event_timestamp: string;
  /** UDM event type */
  event_type: ChronicleUdmEventType;
  /** Source product */
  product_name: string;
  /** Source vendor */
  vendor_name: string;
  /** Unique event ID */
  id?: string;
  /** Description */
  description?: string;
  /** Correlation ID for linked events */
  correlation_id?: string;
}

/** UDM event types for AgentIAM actions */
export type ChronicleUdmEventType =
  | 'USER_LOGIN'
  | 'USER_RESOURCE_ACCESS'
  | 'USER_RESOURCE_UPDATE_DENY'
  | 'RESOURCE_CREATION'
  | 'RESOURCE_DELETION'
  | 'RESOURCE_READ'
  | 'RESOURCE_WRITTEN'
  | 'STATUS_UPDATE'
  | 'GENERIC_EVENT';

export interface ChronicleUdmPrincipal {
  /** Agent user/identity */
  user?: {
    userid: string;
    user_display_name?: string;
    email_addresses?: string[];
  };
  /** SPIFFE-based hostname */
  hostname?: string;
  /** Labels for AgentIAM-specific fields */
  labels?: Array<{ key: string; value: string }>;
}

export interface ChronicleUdmTarget {
  /** Target resource URL */
  url?: string;
  /** Application name */
  application?: string;
  /** Resource type */
  resource?: {
    name?: string;
    resource_type?: string;
  };
}

export interface ChronicleUdmSecurityResult {
  /** Action taken */
  action?: ('ALLOW' | 'BLOCK' | 'UNKNOWN_ACTION')[];
  /** Result category */
  category?: string;
  /** Result description */
  description?: string;
  /** Severity */
  severity?: 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'NONE';
  /** Risk score (0-100) */
  risk_score?: number;
}

export interface ChronicleUdmNetwork {
  /** Protocol */
  ip_protocol?: string;
  /** Source IP */
  sent_bytes?: number;
}

/** Chronicle batch ingestion payload */
export interface ChronicleIngestionPayload {
  events: ChronicleUdmEvent[];
}

/** Chronicle API response */
export interface ChronicleIngestionResponse {
  success: boolean;
  eventsIngested?: number;
  error?: string;
}

/** Chronicle integration configuration */
export interface ChronicleConfig {
  /** Chronicle customer ID */
  customerId: string;
  /** Service account JSON key for authentication */
  serviceAccountKey: string;
  /** Chronicle ingestion API endpoint */
  apiEndpoint: string;
  /** Batch size */
  batchSize: number;
  /** Maximum retry attempts */
  maxRetries: number;
}

// ─── SIEM Forwarding Types ───────────────────────────────────────────────────

/** Result of forwarding events to a SIEM */
export interface SiemForwardResult {
  platform: SiemPlatform;
  status: SiemForwardStatus;
  eventsForwarded: number;
  eventsFailed: number;
  latencyMs: number;
  error?: string;
}

/** SIEM connector health status */
export interface SiemConnectorHealth {
  platform: SiemPlatform;
  healthy: boolean;
  lastSuccessAt?: Date;
  lastFailureAt?: Date;
  consecutiveFailures: number;
  totalEventsForwarded: number;
  totalEventsFailed: number;
  averageLatencyMs: number;
}

/** SIEM integration status overview */
export interface SiemIntegrationStatus {
  connectors: SiemConnectorHealth[];
  totalEventsQueued: number;
  totalEventsForwarded: number;
  lastForwardAt?: Date;
}

/** Query parameters for SIEM forwarding history */
export interface SiemForwardQuery {
  platform?: SiemPlatform;
  status?: SiemForwardStatus;
  startDate?: Date;
  endDate?: Date;
  page?: number;
  limit?: number;
}

// ─── DTO Types (used in controllers) ─────────────────────────────────────────

/** Request to forward specific audit events to SIEM */
export interface ForwardAuditEventsDto {
  /** Target SIEM platform(s) — if omitted, forwards to all configured platforms */
  platforms?: SiemPlatform[];
  /** Optional: specific correlation ID to forward */
  correlationId?: string;
  /** Optional: agent ID to filter events */
  agentId?: string;
  /** Optional: start date for event range */
  startDate?: Date;
  /** Optional: end date for event range */
  endDate?: Date;
  /** Maximum events to forward (default: 100) */
  limit?: number;
}

/** Test connectivity to a SIEM platform */
export interface TestSiemConnectivityDto {
  platform: SiemPlatform;
}
