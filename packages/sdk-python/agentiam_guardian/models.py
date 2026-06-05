"""
Data models for the AgentIAM Guardian Agent Python SDK.

These are lightweight dataclasses mirroring the TypeScript types in
packages/shared/src/types/guardian.ts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Literal, Optional


# ─── Guardian Agent ──────────────────────────────────────────────────────────

GuardianAgentType = Literal["MONITOR", "ENFORCER", "AUDITOR", "ORCHESTRATOR"]


@dataclass
class GuardianAgentConfig:
    """Configuration for creating or connecting to a Guardian Agent."""

    base_url: str
    """Base URL of the AgentIAM server (e.g. https://agentiam.example.com)."""

    api_key: str
    """Guardian API key returned by register() or provided directly."""

    timeout_seconds: float = 30.0
    """HTTP request timeout in seconds."""

    max_retries: int = 3
    """Maximum number of retry attempts for transient failures."""

    verify_ssl: bool = True
    """Whether to verify TLS certificates."""


# ─── Authorization ────────────────────────────────────────────────────────────

AuthorizationDecision = Literal["ALLOW", "DENY", "ESCALATE"]


@dataclass
class GuardianAuthorizationResult:
    """Result of a real-time authorization query to the Guardian API."""

    decision: AuthorizationDecision
    subject_spiffe_id: str
    action: str
    resource: str
    reason: str
    anomaly_score: Optional[float]
    is_revoked: bool
    evaluated_at: str
    latency_ms: int
    correlation_id: str


# ─── Anomaly Events ───────────────────────────────────────────────────────────

AnomalyEventType = Literal[
    "UNUSUAL_ACCESS_PATTERN",
    "PRIVILEGE_ESCALATION_ATTEMPT",
    "EXCESSIVE_RESOURCE_ACCESS",
    "OFF_HOURS_ACTIVITY",
    "RAPID_SEQUENTIAL_CALLS",
    "CROSS_DOMAIN_ANOMALY",
    "CREDENTIAL_MISUSE",
    "POLICY_VIOLATION",
    "SHADOW_AGENT_DETECTED",
]

AnomalyAction = Literal["ALERT", "SUSPEND", "BLOCK", "REVOKE", "MONITOR"]


@dataclass
class GuardianAnomalyEvent:
    """Real-time anomaly event streamed from the Guardian API."""

    id: str
    agent_id: str
    agent_spiffe_id: Optional[str]
    anomaly_type: AnomalyEventType
    score: float
    action_taken: AnomalyAction
    description: str
    metadata: Dict[str, Any]
    detected_at: str
    correlation_id: Optional[str]


# ─── Emergency Revocation ─────────────────────────────────────────────────────

RevocationScope = Literal["ALL", "CREDENTIALS", "SESSIONS", "DELEGATIONS"]
RevocationReason = Literal[
    "SECURITY_INCIDENT",
    "ANOMALY_DETECTED",
    "POLICY_VIOLATION",
    "MANUAL_OVERRIDE",
    "AUDIT_FINDING",
]
RevocationStatus = Literal["PENDING", "IN_PROGRESS", "COMPLETED", "FAILED", "PARTIAL"]


@dataclass
class RevocationAction:
    """Individual action taken during emergency revocation."""

    action: str
    status: Literal["SUCCESS", "FAILED", "SKIPPED"]
    affected_count: int
    error: Optional[str] = None


@dataclass
class EmergencyRevocationResult:
    """Result of an emergency revocation (kill-switch) operation."""

    revocation_id: str
    agent_spiffe_id: str
    agent_id: str
    scope: RevocationScope
    reason: RevocationReason
    status: RevocationStatus
    actions_taken: List[RevocationAction]
    initiated_by: str
    initiated_at: str
    completed_at: Optional[str]
    duration_ms: int
    within_target: bool


# ─── Forensic Chain ───────────────────────────────────────────────────────────

ForensicStepType = Literal[
    "AUDIT_EVENT",
    "DELEGATION_HOP",
    "SSF_SIGNAL",
    "REVOCATION",
    "CROSS_DOMAIN",
    "CIBA_REQUEST",
]

RiskLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


@dataclass
class ForensicChainStep:
    """A single step/event in a forensic execution chain."""

    step_index: int
    step_type: ForensicStepType
    timestamp: str
    actor_id: Optional[str]
    actor_spiffe_id: Optional[str]
    action: str
    resource: Optional[str]
    outcome: Optional[str]
    metadata: Dict[str, Any]
    source_table: str
    source_id: str


@dataclass
class ForensicDelegationHop:
    """A hop in a delegation chain within a forensic investigation."""

    hop_index: int
    delegator_id: str
    delegatee_id: str
    scope: List[str]
    constraints: Dict[str, Any]
    created_at: str
    expires_at: Optional[str]


@dataclass
class ForensicExecutionChain:
    """Complete execution chain reconstructed for forensic investigation."""

    correlation_id: str
    agent_spiffe_id: Optional[str]
    start_time: str
    end_time: str
    total_events: int
    timeline: List[ForensicChainStep]
    delegation_hops: List[ForensicDelegationHop]
    overall_risk: RiskLevel
    anomaly_detected: bool
    policy_violations_found: bool
    chain_complete: bool
    integrity_verified: bool
    reconstructed_at: str
