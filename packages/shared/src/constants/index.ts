/**
 * Platform-wide constants for AgentIAM.
 */

/** Default trust domain for SPIFFE IDs */
export const DEFAULT_TRUST_DOMAIN = 'agentiam.local';

/** SPIFFE ID format: spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance> */
export const SPIFFE_ID_PREFIX = 'spiffe://';

/** Maximum credential TTL in seconds (1 hour) */
export const MAX_CREDENTIAL_TTL_SECONDS = 3600;

/** Default credential TTL in seconds (15 minutes) */
export const DEFAULT_CREDENTIAL_TTL_SECONDS = 900;

/** Maximum delegation chain depth */
export const MAX_DELEGATION_DEPTH = 5;

/** Default pagination limit */
export const DEFAULT_PAGE_LIMIT = 20;

/** Maximum pagination limit */
export const MAX_PAGE_LIMIT = 100;

/** WIMSE Proof Token header name */
export const WPT_HEADER = 'Workload-Proof-Token';

/** Agent identity context headers */
export const AGENT_IDENTITY_HEADER = 'X-Agent-Identity';
export const ATTESTATION_LEVEL_HEADER = 'X-Attestation-Level';
export const HUMAN_SPONSOR_HEADER = 'X-Human-Sponsor';

/** Transaction Token header name (Sprint 8) */
export const TRANSACTION_TOKEN_HEADER = 'X-Transaction-Token';

/** Transaction Token type URN per draft-ietf-oauth-transaction-tokens-07 */
export const TRANSACTION_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:txn-token';

/** Transaction Token default TTL in seconds (30 seconds — short-lived per IETF) */
export const TRANSACTION_TOKEN_DEFAULT_TTL_SECONDS = 30;

/** Transaction Token maximum TTL in seconds (5 minutes) */
export const TRANSACTION_TOKEN_MAX_TTL_SECONDS = 300;

/** Redis key prefix for Transaction Token replay prevention */
export const TXN_TOKEN_REPLAY_PREFIX = 'txn_token_replay:';

/** Redis key prefix for Transaction ID tracking */
export const TXN_ID_PREFIX = 'txn_id:';

/** OBO Token Exchange grant type per RFC 8693 */
export const OBO_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:token-exchange';

/** OBO subject token type */
export const OBO_SUBJECT_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

/** OBO issued token type */
export const OBO_ISSUED_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';

/** Default OBO token TTL in seconds (15 minutes) */
export const OBO_TOKEN_DEFAULT_TTL_SECONDS = 900;

/** Default max delegation depth */
export const DEFAULT_MAX_DELEGATION_DEPTH = 3;

/** JIT credential default TTL in seconds (30 minutes) */
export const JIT_CREDENTIAL_DEFAULT_TTL_SECONDS = 1800;

/** JIT credential maximum TTL in seconds (4 hours) */
export const JIT_CREDENTIAL_MAX_TTL_SECONDS = 14400;

/** AIMS Layer names for audit and observability */
export const AIMS_LAYERS = {
  L1_IDENTIFIER: 'Identifier',
  L2_CREDENTIALS: 'Credentials',
  L3_ATTESTATION: 'Attestation',
  L4_PROVISIONING: 'Provisioning',
  L5_AUTHENTICATION: 'Authentication',
  L6_AUTHORIZATION: 'Authorization',
  L7_OBSERVABILITY: 'Observability',
  L8_POLICY: 'Policy',
  L9_COMPLIANCE: 'Compliance',
} as const;

// ─── Sprint 10: CIBA & Cross-Domain Chaining ──────────────────────────────

/** CIBA default approval timeout in seconds (120s per FR-9) */
export const CIBA_DEFAULT_TIMEOUT_SECONDS = 120;

/** CIBA maximum approval timeout in seconds (10 minutes) */
export const CIBA_MAX_TIMEOUT_SECONDS = 600;

/** CIBA default polling interval in seconds */
export const CIBA_DEFAULT_POLL_INTERVAL_SECONDS = 5;

/** CIBA maximum retry attempts */
export const CIBA_MAX_RETRIES = 3;

/** Cross-domain token exchange grant type */
export const CROSS_DOMAIN_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

// ─── Sprint 25 (Phase 5): Security Token Service (STS) ───────────────────────

/** STS per-hop JWT TTL in seconds (5 minutes per Uber pattern §2.2) */
export const STS_TOKEN_TTL_SECONDS = 300;

/** STS token type identifier */
export const STS_TOKEN_TYPE = 'sts-per-hop-jwt';

/** Redis key prefix for STS Agent Registry cross-check cache */
export const STS_REGISTRY_CACHE_PREFIX = 'sts:registry:';

/** Redis TTL for Agent Registry cross-check cache (5 minutes) */
export const STS_REGISTRY_CACHE_TTL_SECONDS = 300;

/** Redis key prefix for STS per-hop JWT replay prevention */
export const STS_REPLAY_PREFIX = 'sts:replay:';

/** STS header sent from gateway to downstream services */
export const STS_TOKEN_HEADER = 'X-STS-Token';

/** Header carrying the actor chain (serialised JSON) between hops */
export const STS_ACTOR_CHAIN_HEADER = 'X-Actor-Chain';

/** Maximum actor chain depth (enforced by STS; full validation in Sprint 26) */
export const STS_MAX_ACTOR_CHAIN_DEPTH = 10;

/** Cross-domain token default TTL in seconds (15 minutes) */
export const CROSS_DOMAIN_TOKEN_DEFAULT_TTL_SECONDS = 900;

/** Cross-domain audit header for correlation */
export const CROSS_DOMAIN_CORRELATION_HEADER = 'X-Cross-Domain-Correlation-Id';

/** Cross-domain source domain header */
export const CROSS_DOMAIN_SOURCE_HEADER = 'X-Source-Domain';

// ─── Sprint 11: Agent Identity Gateway & MCP Integration ────────────────────

/** Gateway request ID header */
export const GATEWAY_REQUEST_ID_HEADER = 'X-Gateway-Request-Id';

/** MCP tool scope prefix */
export const MCP_TOOL_SCOPE_PREFIX = 'mcp:tool:';

/** MCP server scope prefix */
export const MCP_SERVER_SCOPE_PREFIX = 'mcp:server:';

/** OAuth 2.0 Authorization Server Metadata well-known path (RFC 8414) */
export const OAUTH_AS_METADATA_PATH = '/.well-known/oauth-authorization-server';

/** Protected Resource Metadata well-known path (RFC 9728) */
export const PROTECTED_RESOURCE_METADATA_PATH = '/.well-known/oauth-protected-resource';

/** Client ID Metadata Document path */
export const CLIENT_ID_METADATA_PATH = '/.well-known/oauth-client';

/** Dynamic Client Registration endpoint path (RFC 7591) */
export const DYNAMIC_CLIENT_REGISTRATION_PATH = '/oauth/register';

/** Default rate limit for agents (requests per minute) */
export const DEFAULT_RATE_LIMIT_RPM = 60;

/** Rate limit header names */
export const RATE_LIMIT_LIMIT_HEADER = 'X-RateLimit-Limit';
export const RATE_LIMIT_REMAINING_HEADER = 'X-RateLimit-Remaining';
export const RATE_LIMIT_RESET_HEADER = 'X-RateLimit-Reset';

/** Rate limits by risk tier (requests per minute) */
export const RATE_LIMITS_BY_RISK_TIER: Record<string, number> = {
  LOW: 120,
  MEDIUM: 60,
  HIGH: 30,
  CRITICAL: 10,
};

/** Gateway metrics prefix */
export const GATEWAY_METRICS_PREFIX = 'agentiam_gateway';

// ─── Sprint 13: OpenID SSF — Shared Signals Framework ───────────────────────

/** SSF event distribution target latency (< 5s per acceptance criteria) */
export const SSF_DISTRIBUTION_TARGET_MS = 5000;

/** SSF remediation target latency (< 30s per FR-11 / acceptance criteria) */
export const SSF_REMEDIATION_TARGET_MS = 30000;

/** SSF subscriber default max consecutive failures before pausing */
export const SSF_SUBSCRIBER_MAX_FAILURES = 5;

/** SSF subscriber health check interval in seconds */
export const SSF_HEALTH_CHECK_INTERVAL_SECONDS = 30;

/** Redis key prefix for SSF event distribution tracking */
export const SSF_EVENT_PREFIX = 'ssf_event:';

/** Redis key prefix for SSF subscriber state */
export const SSF_SUBSCRIBER_PREFIX = 'ssf_subscriber:';

/** Redis key prefix for cached authorization decisions (must invalidate on revocation) */
export const SSF_CACHED_AUTHZ_PREFIX = 'cached_authz:';

/** Redis channel for real-time SSF event pub/sub */
export const SSF_PUBSUB_CHANNEL = 'ssf:events';

/** CAEP signal types */
export const CAEP_SIGNAL_TYPES = [
  'session-revoked',
  'token-revoked',
  'credential-change',
  'risk-level-change',
] as const;

/** RISC signal types */
export const RISC_SIGNAL_TYPES = [
  'account-disabled',
  'credential-compromise',
  'suspicious-activity',
] as const;

/** All SSF signal types */
export const SSF_SIGNAL_TYPES = [...CAEP_SIGNAL_TYPES, ...RISC_SIGNAL_TYPES] as const;

// ─── Sprint 14: Behavioral Anomaly Detection ─────────────────────────────────

/** Minimum samples required before baseline is considered ACTIVE */
export const ANOMALY_BASELINE_MIN_SAMPLES = 100;

/** Baseline learning period in days */
export const ANOMALY_BASELINE_LEARNING_PERIOD_DAYS = 7;

/** Redis key prefix for agent behavioral baselines */
export const ANOMALY_BASELINE_PREFIX = 'anomaly_baseline:';

/** Redis key prefix for real-time anomaly scores */
export const ANOMALY_SCORE_PREFIX = 'anomaly_score:';

/** Redis key prefix for agent activity logs (ring buffer) */
export const ANOMALY_ACTIVITY_PREFIX = 'anomaly_activity:';

/** Redis channel for real-time anomaly score pub/sub */
export const ANOMALY_PUBSUB_CHANNEL = 'anomaly:scores';

/** Default anomaly alert threshold (0.0 - 1.0) */
export const ANOMALY_ALERT_THRESHOLD = 0.6;

/** Default anomaly suspend threshold */
export const ANOMALY_SUSPEND_THRESHOLD = 0.8;

/** Default anomaly block threshold */
export const ANOMALY_BLOCK_THRESHOLD = 0.95;

/** Default CIBA escalation threshold for anomaly (Task 14.5) */
export const ANOMALY_CIBA_ESCALATION_THRESHOLD = 0.75;

/** Maximum false positive rate target (5%) */
export const ANOMALY_MAX_FALSE_POSITIVE_RATE = 0.05;

/** Anomaly score TTL in Redis (1 hour) */
export const ANOMALY_SCORE_TTL_SECONDS = 3600;

/** Activity log retention window in Redis (24 hours worth) */
export const ANOMALY_ACTIVITY_RETENTION_SECONDS = 86400;

/** Threat pattern types for detection (Task 14.3) */
export const THREAT_PATTERN_TYPES = [
  'access_outside_capability',
  'operation_outside_time_window',
  'unusual_data_volume',
  'privilege_escalation_attempt',
  'unexpected_external_communication',
] as const;

// ─── Sprint 15: Shadow Agent Discovery ───────────────────────────────────────

/** Redis key prefix for shadow agent discovery state */
export const SHADOW_AGENT_PREFIX = 'shadow_agent:';

/** Redis key prefix for active discovery runs */
export const DISCOVERY_RUN_PREFIX = 'discovery_run:';

/** Redis channel for real-time discovery event pub/sub */
export const DISCOVERY_PUBSUB_CHANNEL = 'discovery:events';

/** Default risk score threshold for auto-quarantine (0.0 - 1.0) */
export const SHADOW_AUTO_QUARANTINE_THRESHOLD = 0.7;

/** Risk score boundaries for label classification */
export const SHADOW_RISK_THRESHOLDS = {
  LOW: 0.25,
  MEDIUM: 0.5,
  HIGH: 0.75,
  CRITICAL: 1.0,
} as const;

/** Default gateway log look-back window in hours for network traffic scan */
export const SHADOW_TRAFFIC_LOOKBACK_HOURS = 24;

/** Default MCP ports to probe during enumeration */
export const SHADOW_DEFAULT_MCP_PORTS = [3000, 8080, 8443, 9000] as const;

/** LLM API endpoint patterns to detect in gateway logs */
export const SHADOW_LLM_API_PATTERNS = [
  '/v1/completions',
  '/v1/chat/completions',
  '/v1/messages',
  '/v1/generate',
  '/generate',
  '/invoke',
  '/predict',
] as const;

/** A2A protocol endpoint patterns */
export const SHADOW_A2A_PATTERNS = [
  '/a2a/tasks',
  '/a2a/send',
  '/.well-known/agent.json',
  '/agent/tasks',
  '/jsonrpc',
] as const;

/** MCP tool invocation path patterns */
export const SHADOW_MCP_PATTERNS = [
  '/mcp/',
  '/tools/call',
  '/tools/list',
] as const;

/** Discovery sources list */
export const DISCOVERY_SOURCES = [
  'NETWORK_TRAFFIC',
  'CLOUD_AWS',
  'CLOUD_AZURE',
  'CLOUD_GCP',
  'MCP_ENUMERATION',
] as const;

/** AWS agent indicator tag names */
export const AWS_AGENT_INDICATOR_TAGS = [
  'ai-agent',
  'agent-type',
  'llm-service',
  'bedrock-agent',
  'langchain',
  'langgraph',
  'openai',
  'anthropic',
  'agentiam',
] as const;

/** Azure agent indicator tag names */
export const AZURE_AGENT_INDICATOR_TAGS = [
  'ai-agent',
  'agent-type',
  'azure-openai',
  'semantic-kernel',
  'copilot',
  'agentiam',
] as const;

/** GCP agent indicator label names */
export const GCP_AGENT_INDICATOR_LABELS = [
  'ai-agent',
  'agent-type',
  'vertexai',
  'gemini',
  'agentiam',
] as const;

/** Default scheduled scan cron expressions */
export const SCAN_CRON_EXPRESSIONS = {
  HOURLY: '0 * * * *',
  DAILY: '0 2 * * *',
  WEEKLY: '0 2 * * 0',
} as const;

// ─── Sprint 16: SIEM Integration & Guardian Agent API ─────────────────────────

// ── SIEM Constants ───────────────────────────────────────────────────────────

/** Default Splunk sourcetype for AgentIAM events */
export const SPLUNK_DEFAULT_SOURCETYPE = 'agentiam:audit';

/** Default Splunk index for AgentIAM events */
export const SPLUNK_DEFAULT_INDEX = 'agentiam';

/** Sentinel log type for AgentIAM audit events */
export const SENTINEL_LOG_TYPE = 'AgentIAMAudit';

/** Chronicle product name for UDM events */
export const CHRONICLE_PRODUCT_NAME = 'AgentIAM';

/** Chronicle vendor name */
export const CHRONICLE_VENDOR_NAME = 'AgentIAM';

/** Default SIEM batch size for event forwarding */
export const SIEM_DEFAULT_BATCH_SIZE = 100;

/** Maximum SIEM batch size */
export const SIEM_MAX_BATCH_SIZE = 500;

/** SIEM forwarding default retry attempts */
export const SIEM_DEFAULT_MAX_RETRIES = 3;

/** Redis key prefix for SIEM forwarding metrics */
export const SIEM_METRICS_PREFIX = 'siem_metrics:';

/** Redis key prefix for SIEM event queue */
export const SIEM_QUEUE_PREFIX = 'siem_queue:';

// ── Guardian Agent API Constants ─────────────────────────────────────────────

/** Guardian API authentication header */
export const GUARDIAN_API_KEY_HEADER = 'X-Guardian-Api-Key';

/** Guardian agent SPIFFE ID header for authenticated requests */
export const GUARDIAN_SPIFFE_HEADER = 'X-Guardian-Spiffe-Id';

/** Redis key prefix for guardian agent registration */
export const GUARDIAN_AGENT_PREFIX = 'guardian_agent:';

/** Redis channel for real-time anomaly event pub/sub to guardian agents */
export const GUARDIAN_ANOMALY_PUBSUB_CHANNEL = 'guardian:anomaly_events';

/** SSE heartbeat interval in milliseconds */
export const GUARDIAN_SSE_HEARTBEAT_MS = 15000;

/** Guardian API authorization query target latency */
export const GUARDIAN_AUTHZ_QUERY_TARGET_MS = 50;

/** Maximum guardian agents per deployment */
export const GUARDIAN_MAX_AGENTS = 100;

// ── Emergency Revocation Constants ───────────────────────────────────────────

/** Target revocation latency per acceptance criteria (30 seconds) */
export const REVOCATION_TARGET_LATENCY_MS = 30000;

/** Redis key prefix for active revocation operations */
export const REVOCATION_PREFIX = 'revocation:';

/** Redis channel for real-time revocation signals */
export const REVOCATION_PUBSUB_CHANNEL = 'revocation:emergency';

/** Emergency revocation event type for SSF */
export const REVOCATION_SSF_SIGNAL_TYPE = 'credential-compromise';

// ── Forensic Investigation Constants ─────────────────────────────────────────

/** Redis key prefix for forensic chain cache */
export const FORENSIC_CHAIN_PREFIX = 'forensic_chain:';

/** Forensic chain cache TTL in seconds (1 hour) */
export const FORENSIC_CHAIN_CACHE_TTL_SECONDS = 3600;

/** Maximum events to include in a single forensic chain reconstruction */
export const FORENSIC_MAX_CHAIN_EVENTS = 10000;

// ─── Sprint 17: Compliance Automation & Privacy Controls ─────────────────────

/** SOX SoD rules Redis key prefix */
export const SOX_SOD_RULE_PREFIX = 'sox_sod_rule:';

/** SOX SoD violation Redis key prefix */
export const SOX_VIOLATION_PREFIX = 'sox_violation:';

/** HIPAA PHI scope prefixes for minimum-necessary enforcement */
export const HIPAA_PHI_SCOPE_PREFIX = 'phi:';

/** HIPAA PHI access Redis key prefix */
export const HIPAA_PHI_ACCESS_PREFIX = 'hipaa_phi:';

/** HIPAA breach notification channel */
export const HIPAA_BREACH_PUBSUB_CHANNEL = 'hipaa:breaches';

/** GDPR consent Redis key prefix */
export const GDPR_CONSENT_PREFIX = 'gdpr_consent:';

/** GDPR DSAR response SLA in days (GDPR Art. 12 — 30 days) */
export const GDPR_DSAR_SLA_DAYS = 30;

/** DPDPA DSAR response SLA in days (DPDPA Section 12 — 30 days) */
export const DPDPA_DSAR_SLA_DAYS = 30;

/** EU AI Act high-risk tier identifier */
export const EU_AI_ACT_HIGH_RISK_TIER = 'HIGH';

/** EU AI Act classification Redis key prefix */
export const EU_AI_ACT_CLASSIFICATION_PREFIX = 'eu_ai_act:';

/** Privacy controls opaque token Redis key prefix */
export const PRIVACY_OPAQUE_TOKEN_PREFIX = 'opaque_token:';

/** Privacy opaque token default TTL in seconds (1 hour) */
export const PRIVACY_OPAQUE_TOKEN_TTL_SECONDS = 3600;

/** PII claim field names to strip in cross-domain exchanges (IETF draft §10.8) */
export const PII_CLAIM_FIELDS = [
  'email',
  'phone_number',
  'address',
  'name',
  'given_name',
  'family_name',
  'middle_name',
  'nickname',
  'profile',
  'picture',
  'website',
  'gender',
  'birthdate',
  'zoneinfo',
  'locale',
  'phone_number_verified',
  'email_verified',
  'updated_at',
] as const;

/** Compliance dashboard Redis key */
export const COMPLIANCE_DASHBOARD_CACHE_KEY = 'compliance:dashboard';

/** Compliance dashboard cache TTL in seconds (5 minutes) */
export const COMPLIANCE_DASHBOARD_CACHE_TTL_SECONDS = 300;

/** Compliance evidence export Redis key prefix */
export const COMPLIANCE_EXPORT_PREFIX = 'compliance_export:';

/** NIST AI RMF categories */
export const NIST_AI_RMF_CATEGORIES = [
  'GOVERN',
  'MAP',
  'MEASURE',
  'MANAGE',
] as const;

// ─── Sprint 19: A2A Protocol Support ─────────────────────────────────────────

/** A2A Agent Card well-known endpoint path */
export const A2A_AGENT_CARD_PATH = '/.well-known/agent.json';

/** A2A protocol version supported by AgentIAM */
export const A2A_PROTOCOL_VERSION = '0.3';

/** A2A task-scoped token type */
export const A2A_TASK_TOKEN_TYPE = 'a2a-task-token';

/** A2A task-scoped token default TTL in seconds (1 hour) */
export const A2A_TASK_TOKEN_DEFAULT_TTL_SECONDS = 3600;

/** A2A task-scoped token maximum TTL in seconds (4 hours for long-running tasks) */
export const A2A_TASK_TOKEN_MAX_TTL_SECONDS = 14400;

/** Redis key prefix for A2A task state */
export const A2A_TASK_PREFIX = 'a2a_task:';

/** Redis key prefix for A2A task token replay prevention */
export const A2A_TOKEN_REPLAY_PREFIX = 'a2a_token_replay:';

/** Redis key prefix for validated A2A Agent Card cache */
export const A2A_AGENT_CARD_PREFIX = 'a2a_agent_card:';

/** Agent Card cache TTL in seconds (5 minutes — cards may be rotated) */
export const A2A_AGENT_CARD_CACHE_TTL_SECONDS = 300;

/** Redis channel for real-time A2A task event pub/sub */
export const A2A_TASK_PUBSUB_CHANNEL = 'a2a:tasks';

/** Redis key prefix for A2A delegation hop tracking */
export const A2A_DELEGATION_HOP_PREFIX = 'a2a_delegation:';

/** A2A gateway request ID header */
export const A2A_GATEWAY_REQUEST_ID_HEADER = 'X-A2A-Request-Id';

/** A2A task ID header */
export const A2A_TASK_ID_HEADER = 'X-A2A-Task-Id';

/** A2A task token header name */
export const A2A_TASK_TOKEN_HEADER = 'X-A2A-Task-Token';

/** A2A chain ID header for delegation tracking */
export const A2A_CHAIN_ID_HEADER = 'X-A2A-Chain-Id';

/** A2A JSON-RPC 2.0 error codes */
export const A2A_JSON_RPC_ERROR_CODES = {
  PARSE_ERROR: -32700,
  INVALID_REQUEST: -32600,
  METHOD_NOT_FOUND: -32601,
  INVALID_PARAMS: -32602,
  INTERNAL_ERROR: -32603,
  UNAUTHORIZED: -32000,
  FORBIDDEN: -32001,
  TASK_NOT_FOUND: -32002,
  INVALID_TASK_STATE: -32003,
  AGENT_NOT_FOUND: -32004,
  CAPABILITY_NOT_SUPPORTED: -32005,
} as const;

/** A2A supported task methods (JSON-RPC method names) */
export const A2A_METHODS = {
  TASK_SUBMIT: 'tasks/submit',
  TASK_GET: 'tasks/get',
  TASK_CANCEL: 'tasks/cancel',
  TASK_STATUS: 'tasks/status',
  CAPABILITIES_LIST: 'capabilities/list',
  AGENT_DISCOVER: 'agent/discover',
} as const;

/** A2A gateway maximum task delegation depth */
export const A2A_MAX_DELEGATION_DEPTH = 3;

/** A2A signed card algorithm (ES256 with SPIFFE-issued key) */
export const A2A_SIGNING_ALGORITHM = 'ES256';

/** A2A well-known capability URIs */
export const A2A_CAPABILITY_DATA_ANALYSIS = 'urn:agentiam:capability:data-analysis';
export const A2A_CAPABILITY_REPORT_GENERATION = 'urn:agentiam:capability:report-generation';
export const A2A_CAPABILITY_CODE_EXECUTION = 'urn:agentiam:capability:code-execution';

// ─── Sprint 22: Security Hardening & Certification Prep ─────────────────────

/** SOC 2 Type II evidence package Redis key prefix */
export const SOC2_EVIDENCE_PACKAGE_PREFIX = 'soc2_evidence:';

/** SOC 2 control monitor cache TTL in seconds (5 minutes) */
export const SOC2_MONITOR_CACHE_TTL_SECONDS = 300;

/** ISO 27001 Statement of Applicability Redis key prefix */
export const ISO27001_SOA_PREFIX = 'iso27001_soa:';

/** Vulnerability scan SLA policy (hours per severity) */
export const VULN_SLA_HOURS = {
  CRITICAL: 24,
  HIGH: 168,   // 7 days
  MEDIUM: 720, // 30 days
  LOW: 2160,   // 90 days
} as const;

/** Chaos scenario recovery SLA in seconds (max allowable for failover) */
export const CHAOS_RECOVERY_SLA_SECONDS = 60;

/** PQC migration target year */
export const PQC_MIGRATION_TARGET_YEAR = 2027;

/** NIST PQC FIPS standards in effect */
export const NIST_PQC_STANDARDS = {
  KEY_ENCAPSULATION: 'FIPS 203 (ML-KEM / CRYSTALS-Kyber)',
  DIGITAL_SIGNATURE_LATTICE: 'FIPS 204 (ML-DSA / CRYSTALS-Dilithium)',
  DIGITAL_SIGNATURE_HASH: 'FIPS 205 (SLH-DSA / SPHINCS+)',
} as const;

/** Encryption standards required by NFR */
export const ENCRYPTION_STANDARDS = {
  IN_TRANSIT: 'TLS 1.3',
  AT_REST: 'AES-256-GCM',
  KEY_MANAGEMENT: 'KMS',
} as const;

// ─── Sprint 29 (Phase 5 — Uber-pattern): Dynamic Access Control (DAC) ────────

/** Redis key prefix for DAC decision cache entries (Format: dac_decision:<agentId>:<resource>:<action>) */
export const DAC_DECISION_CACHE_PREFIX = 'dac_decision:';

/** Redis key prefix for DAC agent signal state (Format: dac_signal_state:<agentId>) */
export const DAC_SIGNAL_STATE_PREFIX = 'dac_signal_state:';

/** Redis channel for DAC cache invalidation broadcasts from CAEP signals */
export const DAC_INVALIDATION_CHANNEL = 'dac:invalidation';

/** Redis channel for DAC anomaly signal publication from BehavioralAnomalyService */
export const DAC_ANOMALY_CHANNEL = 'dac:anomaly';

/** DAC decision cache TTL for ALLOW decisions (seconds) — Task 29.6 */
export const DAC_DEFAULT_ALLOW_TTL_SECONDS = 30;

/** DAC decision cache TTL for DENY decisions caused by anomaly (seconds) */
export const DAC_DENY_ANOMALY_TTL_SECONDS = 30;

/** DAC decision cache TTL for DENY decisions caused by CAEP revocation — zero = do not cache */
export const DAC_DENY_CAEP_TTL_SECONDS = 0;

/** Anomaly score threshold above which DAC returns DENY (default — configurable per risk tier) */
export const DAC_ANOMALY_DENY_THRESHOLD = 0.8;

/** Anomaly score threshold above which DAC returns ESCALATE (CIBA required) */
export const DAC_ANOMALY_ESCALATE_THRESHOLD = 0.75;

/** DAC signal state Redis TTL (seconds) — 1 hour */
export const DAC_SIGNAL_STATE_TTL_SECONDS = 3600;

/** DAC JIT grant expiry check interval (ms) — 60 seconds */
export const DAC_JIT_EXPIRY_CHECK_INTERVAL_MS = 60_000;

/** DAC target P99 latency for evaluate() (ms) — Task 29.8 acceptance criteria */
export const DAC_TARGET_P99_LATENCY_MS = 10;

// ─── Sprint 30: DAC Override & History Constants ─────────────────────────────

/** Redis key prefix for DAC admin overrides (Format: dac_override:<agentId>) */
export const DAC_OVERRIDE_KEY_PREFIX = 'dac_override:';

/** Redis sorted set key for listing all active overrides (score = expires_at ms) */
export const DAC_OVERRIDE_INDEX_KEY = 'dac_override_index';

/** Redis sorted set prefix for per-agent decision history (Format: dac_history:<agentId>) */
export const DAC_HISTORY_KEY_PREFIX = 'dac_history:';

/** Maximum history entries to keep per agent in Redis */
export const DAC_HISTORY_MAX_ENTRIES = 1000;

/** 30-day retention period for history entries (ms) */
export const DAC_HISTORY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

// ─── Sprint 31 (Phase 5 — Uber-pattern): Unified Policy Enforcement Plane ────

/** UPEP backend priority order (lower = higher priority; first DENY wins) */
export const UPEP_BACKEND_PRIORITY: Record<string, number> = {
  opa: 1,
  cedar: 2,
  authzen: 3,
} as const;

/** UPEP target P99 latency across all 3 backends (ms) — Task 31.8 acceptance criteria */
export const UPEP_TARGET_P99_LATENCY_MS = 20;

/** UPEP policy hot-reload target (seconds) — Task 31.6 acceptance criteria */
export const UPEP_HOT_RELOAD_TARGET_SECONDS = 30;

/** UPEP policy file watch debounce delay (ms) — prevents rapid successive reloads */
export const UPEP_RELOAD_DEBOUNCE_MS = 2_000;

/** Redis key prefix for UPEP decision history (Format: upep_history:<subjectId>) */
export const UPEP_HISTORY_KEY_PREFIX = 'upep_history:';

/** Redis sorted set key for UPEP decisions (for dashboard queries) */
export const UPEP_DECISION_INDEX_KEY = 'upep_decision_index';

/** Maximum UPEP history entries to keep per subject in Redis */
export const UPEP_HISTORY_MAX_ENTRIES = 1000;

/** UPEP 30-day retention window (ms) */
export const UPEP_HISTORY_RETENTION_MS = 30 * 24 * 60 * 60 * 1000;

/** UPEP policy version seed (incremented on each hot-reload) */
export const UPEP_INITIAL_POLICY_VERSION = '1.0.0';

/** UPEP evaluation_id header for downstream tracing */
export const UPEP_EVALUATION_ID_HEADER = 'X-UPEP-Evaluation-Id';

/** UPEP policy version header for observability */
export const UPEP_POLICY_VERSION_HEADER = 'X-UPEP-Policy-Version';

// ─── Sprint 33 (Phase 5 — Uber-pattern): Agent Mesh Management ───────────────

/** Redis key prefix for mesh edge events time-series (Format: mesh_edges:<from>:<to>) */
export const MESH_EDGE_KEY_PREFIX = 'mesh_edges:';

/** Redis key prefix for per-node last-seen timestamps (Format: mesh_node_seen:<agentId>) */
export const MESH_NODE_SEEN_PREFIX = 'mesh_node_seen:';

/** Redis key for current topology snapshot (JSON blob) */
export const MESH_TOPOLOGY_KEY = 'mesh:topology';

/** Redis key for the current refresh cycle counter */
export const MESH_REFRESH_CYCLE_KEY = 'mesh:refresh_cycle';

/** Redis key prefix for active circular delegation alerts (Format: mesh_cycle_alert:<alertId>) */
export const MESH_CYCLE_ALERT_PREFIX = 'mesh_cycle_alert:';

/** Redis sorted set key for cycle alert index (score = detected_at) */
export const MESH_CYCLE_ALERT_INDEX_KEY = 'mesh_cycle_alert_index';

/** Redis key prefix for baseline call-rate per edge (for anomaly detection) */
export const MESH_BASELINE_KEY_PREFIX = 'mesh_baseline:';

/** Sliding window for mesh topology (5 minutes in ms) — Task 33.2 */
export const MESH_WINDOW_MS = 5 * 60 * 1000;

/** Graph refresh interval (30 seconds in ms) — Task 33.2 */
export const MESH_REFRESH_INTERVAL_MS = 30_000;

/** Inactivity threshold for orphan detection (same as MESH_WINDOW_MS) — Task 33.7 */
export const MESH_ORPHAN_IDLE_THRESHOLD_MS = MESH_WINDOW_MS;

/** Call rate multiplier threshold for edge anomaly detection (3×) — Task 33.6 */
export const MESH_ANOMALY_CALL_RATE_MULTIPLIER = 3;

/** P99 latency threshold (ms) for edge anomaly detection — Task 33.6 */
export const MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS = 500;

/** Maximum number of cycle alerts to retain in Redis */
export const MESH_CYCLE_ALERT_MAX_ENTRIES = 100;

/** Retention window for cycle alerts (24 hours in ms) */
export const MESH_CYCLE_ALERT_RETENTION_MS = 24 * 60 * 60 * 1000;

/** SSF signal type for circular delegation alerts — Task 33.4 */
export const MESH_CIRCULAR_DELEGATION_SIGNAL_TYPE = 'circular-delegation-detected';

/** Prometheus metric name: total edge calls */
export const MESH_PROMETHEUS_EDGE_CALLS_TOTAL = 'agentiam_mesh_edge_calls_total';

/** Prometheus metric name: edge call latency histogram */
export const MESH_PROMETHEUS_EDGE_LATENCY_SECONDS = 'agentiam_mesh_edge_latency_seconds';

// ─── Sprint 34 (Phase 5 Gate): STS Performance Hardening ────────────────────

/**
 * SPIRE trust bundle connection pool size (Sprint 34 Task 34.2).
 * Multiple connections allow concurrent SVID verification without contention.
 */
export const STS_SPIRE_CONNECTION_POOL_SIZE = 5;

/**
 * SVID validation cache TTL in seconds (5-min per Sprint 34 Task 34.2).
 * Caches successful SVID→AgentID binding results to avoid repeated SPIRE calls.
 * Separate from the registry cache (STS_REGISTRY_CACHE_TTL_SECONDS = 300).
 */
export const STS_SVID_CACHE_TTL_SECONDS = 300;

/** Redis key prefix for per-SVID validation cache (Sprint 34 Task 34.2) */
export const STS_SVID_CACHE_PREFIX = 'sts:svid:';

/**
 * STS horizontal scale target: minimum 3 replicas for production availability
 * (Sprint 34 Task 34.2 — 3-replica horizontal scale).
 */
export const STS_MIN_REPLICAS_PRODUCTION = 3;

/**
 * STS performance target: P99 < 10ms at 5000 RPS on 3 replicas
 * (Sprint 34 Task 34.2 acceptance criteria).
 */
export const STS_PERF_TARGET_P99_MS = 10;

/** STS performance RPS target for 3-replica deployment */
export const STS_PERF_TARGET_RPS = 5000;

/** Cache hit rate target for SVID validation cache (Sprint 34 Task 34.2) */
export const STS_CACHE_HIT_RATE_TARGET = 0.95; // 95%

// ─── Sprint 35 (Phase 6): AI-Native Security Controls ────────────────────────

/** Prompt injection detection threshold (confidence above this = injection detected) */
export const AI_INJECTION_DETECTION_THRESHOLD = 0.7;

/** Prompt injection BLOCK threshold (immediate block without sanitization attempt) */
export const AI_INJECTION_BLOCK_THRESHOLD = 0.9;

/** Redis key prefix for AI interaction audit records */
export const AI_AUDIT_PREFIX = 'ai_audit:';

/** Redis key prefix for token budget usage per agent per period */
export const AI_BUDGET_USAGE_PREFIX = 'ai_budget:';

/** Redis key prefix for model access policy cache */
export const AI_MODEL_POLICY_CACHE_PREFIX = 'ai_model_policy:';

/** Redis key prefix for AI security event counts (per agent, rolling window) */
export const AI_SECURITY_EVENT_PREFIX = 'ai_sec_event:';

/** Token budget alert Redis pub/sub channel */
export const AI_BUDGET_ALERT_CHANNEL = 'ai:budget:alerts';

/** AI security blocked event pub/sub channel */
export const AI_SECURITY_BLOCK_CHANNEL = 'ai:security:blocks';

/** AI interaction audit record TTL in Redis (7 days) */
export const AI_AUDIT_TTL_SECONDS = 7 * 24 * 60 * 60;

/** AI token budget default period reset check interval (seconds) */
export const AI_BUDGET_RESET_CHECK_INTERVAL_SECONDS = 60;

/** Default daily input token budget per agent (1M tokens) */
export const AI_DEFAULT_DAILY_INPUT_TOKENS = 1_000_000;

/** Default daily output token budget per agent (200K tokens) */
export const AI_DEFAULT_DAILY_OUTPUT_TOKENS = 200_000;

/** Default daily cost budget per agent in USD ($10) */
export const AI_DEFAULT_DAILY_COST_USD = 10.0;

/** Default alert threshold for budget (80%) */
export const AI_DEFAULT_BUDGET_ALERT_THRESHOLD = 0.8;

/** Maximum number of prompt injection patterns to evaluate (performance guard) */
export const AI_MAX_INJECTION_PATTERNS = 50;

/** Gateway AI security check header — signals whether a request passed AI security checks */
export const AI_SECURITY_PASS_HEADER = 'X-AI-Security-Pass';

/** Gateway AI security injection score header */
export const AI_SECURITY_INJECTION_SCORE_HEADER = 'X-AI-Injection-Score';

/** AI model access tier hierarchy (higher index = higher privilege) */
export const AI_MODEL_TIER_HIERARCHY: Record<string, number> = {
  BASIC: 0,
  STANDARD: 1,
  ADVANCED: 2,
  UNRESTRICTED: 3,
} as const;

/** Built-in model registry (canonical platform-supported models) */
export const AI_BUILT_IN_MODELS = [
  'claude-opus-4-7',
  'claude-sonnet-4-6',
  'claude-haiku-4-5-20251001',
  'gpt-4o',
  'gpt-4o-mini',
  'gemini-2.0-flash',
  'gemini-2.5-pro',
  'mistral-large-latest',
] as const;

/** Model access Redis key prefix for governance policies */
export const AI_MODEL_GOVERNANCE_PREFIX = 'ai_model_gov:';

/** AI output validation content safety threshold */
export const AI_OUTPUT_SAFETY_THRESHOLD = 0.8;

/** Maximum output length to validate (truncate for performance) */
export const AI_OUTPUT_MAX_VALIDATION_CHARS = 100_000;
