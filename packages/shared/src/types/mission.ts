/**
 * AAuth Mission Contract types aligned with draft-hardt-aauth-protocol-01.
 *
 * Missions are natural-language, agent-proposed, Person-Server-approved
 * authorization contexts that span multiple resources. They implement FR-10
 * (purpose-bound authorization, Sprint 12.2) using the AAuth protocol's
 * governance model.
 *
 * Per draft-hardt-aauth-protocol-01:
 * - Agent proposes mission with description + requested tools
 * - Person Server (PS) reviews with user and approves/denies
 * - Approved blob is immutable; s256 = base64url(SHA-256(rawBlobBytes))
 * - AAuth-Mission header binds mission context to resource requests
 */

/**
 * A tool the agent requests permission to use within a mission.
 */
export interface MissionTool {
  /** Tool name (e.g., "WebSearch", "BookFlight") */
  name: string;
  /** Human-readable description of what the tool does */
  description: string;
}

/**
 * Mission reference included in AAuth-Mission header and resource tokens.
 * Format: approver="<url>"; s256="<hash>"
 */
export interface MissionRef {
  /** HTTPS URL of the Person Server that approved this mission */
  approver: string;
  /** base64url-encoded SHA-256 hash of the raw approved mission blob bytes */
  s256: string;
}

/**
 * The immutable approved mission blob returned by the PS on approval.
 * Must be stored exactly as received — no re-serialization.
 */
export interface MissionBlob {
  /** HTTPS URL of the approving Person Server */
  approver: string;
  /** Agent identifier (AAuth URI or SPIFFE ID) */
  agent: string;
  /** ISO 8601 timestamp of approval */
  approved_at: string;
  /** Markdown description of the mission scope */
  description: string;
  /** Tools pre-approved for use without per-call permission */
  approved_tools?: MissionTool[];
  /** Capability strings granted (e.g., "interaction", "payment") */
  capabilities?: string[];
}

/**
 * Request body for proposing a new mission.
 */
export interface MissionProposalRequest {
  /** Markdown description of what the agent intends to accomplish */
  description: string;
  /** Tools the agent requests permission to use */
  tools: MissionTool[];
}

/**
 * Response to a mission proposal (before PS approval).
 */
export interface MissionProposalResponse {
  /** Mission database ID */
  id: string;
  /** Current lifecycle status */
  status: MissionStatus;
}

/**
 * Request body for a PS to approve a pending mission.
 */
export interface MissionApprovalRequest {
  /** Subset of proposed tools the PS approves (may differ from proposal) */
  approvedTools: MissionTool[];
  /** Capability strings granted */
  capabilities?: string[];
}

/**
 * Full mission detail returned by GET /v1/missions/:id.
 */
export interface MissionDetail {
  /** Mission database ID */
  id: string;
  /** Agent ID that proposed this mission */
  agentId: string;
  /** HTTPS URL of the Person Server */
  approver: string;
  /** s256 hash of the blob (null until approved) */
  s256?: string;
  /** Mission description in Markdown */
  description: string;
  /** ISO 8601 timestamp of approval */
  approvedAt?: string;
  /** Current lifecycle status */
  status: MissionStatus;
  /** All proposed tools (with approved flag per tool) */
  tools: Array<MissionTool & { approved: boolean }>;
  /** Capabilities granted */
  capabilities: string[];
  createdAt: Date;
  updatedAt: Date;
}

/**
 * Request for per-action permission for a non-pre-approved tool.
 */
export interface MissionPermissionRequest {
  /** Action / tool name being requested */
  action: string;
  /** Human-readable description of the specific invocation */
  description: string;
  /** Call parameters (presented to user for consent) */
  parameters?: Record<string, unknown>;
  /** Mission reference binding this request */
  mission: MissionRef;
}

/**
 * Response to a per-action permission request.
 */
export interface MissionPermissionResponse {
  /** Whether permission was granted or denied */
  decision: MissionPermissionDecision;
  /** Optional reason (required when denied) */
  reason?: string;
}

/**
 * Request to log a completed action within a mission.
 */
export interface MissionAuditRequest {
  /** Mission reference */
  mission: MissionRef;
  /** Tool / action that was executed */
  action: string;
  /** Description of what was done */
  description: string;
  /** Parameters that were passed to the tool */
  parameters?: Record<string, unknown>;
  /** Outcome of the action */
  result: {
    status: string;
    summary: string;
  };
}

/**
 * Request to communicate with the user through the Person Server.
 * Covers interaction, payment, question, and completion interaction types.
 */
export interface MissionInteractionRequest {
  /** Type of interaction */
  type: MissionInteractionType;
  /** Human-readable description (required for interaction/payment/question) */
  description?: string;
  /** URL to redirect user for interactive confirmation */
  url?: string;
  /** Short code for out-of-band confirmation (e.g., payment reference) */
  code?: string;
  /** Completion summary in Markdown (required for type=completion) */
  summary?: string;
}

/**
 * A single entry in the ordered mission log.
 */
export interface MissionLogEntry {
  /** Log entry ID */
  id: string;
  /** Type of interaction recorded */
  entryType: MissionLogEntryType;
  /** Full payload of the interaction */
  payload: Record<string, unknown>;
  /** Timestamp the entry was recorded */
  createdAt: Date;
}

// ─── Enums ───────────────────────────────────────────────────────────────────

/**
 * Mission lifecycle states per draft-hardt-aauth-protocol-01.
 */
export enum MissionStatus {
  /** Proposed by agent; awaiting PS/user approval */
  PENDING = 'PENDING',
  /** Approved and in progress */
  ACTIVE = 'ACTIVE',
  /** Permanently ended (completed, denied, or revoked) */
  TERMINATED = 'TERMINATED',
}

/**
 * Types of entries in the ordered mission log.
 */
export enum MissionLogEntryType {
  TOKEN_REQUEST = 'TOKEN_REQUEST',
  PERMISSION_REQUEST = 'PERMISSION_REQUEST',
  AUDIT_RECORD = 'AUDIT_RECORD',
  INTERACTION_REQUEST = 'INTERACTION_REQUEST',
  COMPLETION = 'COMPLETION',
}

/**
 * Decision on a per-action permission request.
 */
export enum MissionPermissionDecision {
  GRANTED = 'granted',
  DENIED = 'denied',
}

/**
 * Interaction types used when an agent reaches the user via the PS.
 */
export enum MissionInteractionType {
  /** General interaction requiring user attention at a URL */
  INTERACTION = 'interaction',
  /** Payment confirmation */
  PAYMENT = 'payment',
  /** Question requiring user answer */
  QUESTION = 'question',
  /** Mission completion summary */
  COMPLETION = 'completion',
}

/**
 * Well-known capability strings from draft-hardt-aauth-protocol-01.
 */
export enum MissionCapability {
  INTERACTION = 'interaction',
  PAYMENT = 'payment',
}
