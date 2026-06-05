"""
Unit tests for the AgentIAM Guardian Agent Python SDK.

Sprint 16, Task 16.5 — Acceptance criteria:
  - SDK connects to Guardian API
  - Receives anomaly events
  - Can invoke emergency revocation
  - Quickstart example passes
"""

from __future__ import annotations

import json
import pytest
from unittest.mock import AsyncMock, MagicMock, patch
from aioresponses import aioresponses

from agentiam_guardian import GuardianAgentClient, GuardianApiError, create_guardian_client
from agentiam_guardian.models import (
    GuardianAuthorizationResult,
    GuardianAnomalyEvent,
    EmergencyRevocationResult,
    ForensicExecutionChain,
)

BASE_URL = "https://agentiam.test"
API_KEY = "guardian_test_api_key_abc123"
GUARDIAN_ID = "guardian-uuid-001"


# ─── Fixtures ─────────────────────────────────────────────────────────────────


@pytest.fixture
def client() -> GuardianAgentClient:
    return create_guardian_client(
        base_url=BASE_URL,
        api_key=API_KEY,
        guardian_id=GUARDIAN_ID,
    )


# ─── Factory & Initialization ─────────────────────────────────────────────────


def test_create_guardian_client_sets_config() -> None:
    c = create_guardian_client(BASE_URL, API_KEY, guardian_id=GUARDIAN_ID)
    assert c.api_key == API_KEY
    assert c.guardian_id == GUARDIAN_ID


def test_client_from_api_key() -> None:
    c = GuardianAgentClient.from_api_key(BASE_URL, API_KEY)
    assert c.api_key == API_KEY
    assert c.guardian_id is None


# ─── Registration ─────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_register_returns_client_with_api_key() -> None:
    response_payload = {
        "id": GUARDIAN_ID,
        "name": "test-guardian",
        "spiffeId": "spiffe://test/guardian/test",
        "apiKey": API_KEY,
        "agentType": "MONITOR",
        "monitoredAgents": ["spiffe://test/agent/worker-1"],
        "status": "ACTIVE",
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/agents", payload=response_payload, status=201)
        client = await GuardianAgentClient.register(
            base_url=BASE_URL,
            name="test-guardian",
            spiffe_id="spiffe://test/guardian/test",
            monitored_agents=["spiffe://test/agent/worker-1"],
        )

    assert client.api_key == API_KEY
    assert client.guardian_id == GUARDIAN_ID


@pytest.mark.asyncio
async def test_register_raises_on_conflict() -> None:
    with aioresponses() as m:
        m.post(
            f"{BASE_URL}/guardian/agents",
            payload={"message": "Guardian agent name already exists"},
            status=409,
        )
        with pytest.raises(GuardianApiError) as exc_info:
            await GuardianAgentClient.register(
                base_url=BASE_URL,
                name="existing-guardian",
                spiffe_id="spiffe://test/guardian/existing",
                monitored_agents=[],
            )

    assert exc_info.value.status_code == 409


# ─── Authorization ────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_query_authorization_allow(client: GuardianAgentClient) -> None:
    response_payload = {
        "decision": "ALLOW",
        "subjectSpiffeId": "spiffe://test/agent/worker-1",
        "action": "read",
        "resource": "database/orders",
        "reason": "Agent is active with no anomalies",
        "anomalyScore": 0.12,
        "isRevoked": False,
        "evaluatedAt": "2026-03-06T10:00:00Z",
        "latencyMs": 8,
        "correlationId": "corr-123",
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/authorize", payload=response_payload, status=200)
        result = await client.query_authorization(
            subject_spiffe_id="spiffe://test/agent/worker-1",
            action="read",
            resource="database/orders",
        )

    assert isinstance(result, GuardianAuthorizationResult)
    assert result.decision == "ALLOW"
    assert result.anomaly_score == 0.12
    assert result.is_revoked is False
    assert result.latency_ms == 8


@pytest.mark.asyncio
async def test_query_authorization_deny_revoked(client: GuardianAgentClient) -> None:
    response_payload = {
        "decision": "DENY",
        "subjectSpiffeId": "spiffe://test/agent/revoked-1",
        "action": "write",
        "resource": "database/users",
        "reason": "Agent has active revocation",
        "anomalyScore": None,
        "isRevoked": True,
        "evaluatedAt": "2026-03-06T10:00:00Z",
        "latencyMs": 3,
        "correlationId": "corr-456",
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/authorize", payload=response_payload, status=200)
        result = await client.query_authorization(
            subject_spiffe_id="spiffe://test/agent/revoked-1",
            action="write",
            resource="database/users",
        )

    assert result.decision == "DENY"
    assert result.is_revoked is True


@pytest.mark.asyncio
async def test_query_authorization_escalate_anomaly(client: GuardianAgentClient) -> None:
    response_payload = {
        "decision": "ESCALATE",
        "subjectSpiffeId": "spiffe://test/agent/suspicious-1",
        "action": "admin",
        "resource": "system/config",
        "reason": "Anomaly score exceeds ALERT threshold",
        "anomalyScore": 0.82,
        "isRevoked": False,
        "evaluatedAt": "2026-03-06T10:00:00Z",
        "latencyMs": 12,
        "correlationId": "corr-789",
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/authorize", payload=response_payload, status=200)
        result = await client.query_authorization(
            subject_spiffe_id="spiffe://test/agent/suspicious-1",
            action="admin",
            resource="system/config",
        )

    assert result.decision == "ESCALATE"
    assert result.anomaly_score == 0.82


@pytest.mark.asyncio
async def test_batch_query_authorization(client: GuardianAgentClient) -> None:
    allow_response = {
        "decision": "ALLOW",
        "subjectSpiffeId": "spiffe://test/agent/worker-1",
        "action": "read",
        "resource": "api/data",
        "reason": "Authorized",
        "anomalyScore": 0.1,
        "isRevoked": False,
        "evaluatedAt": "2026-03-06T10:00:00Z",
        "latencyMs": 5,
        "correlationId": "c1",
    }
    deny_response = {
        "decision": "DENY",
        "subjectSpiffeId": "spiffe://test/agent/worker-2",
        "action": "write",
        "resource": "api/admin",
        "reason": "Insufficient permissions",
        "anomalyScore": 0.2,
        "isRevoked": False,
        "evaluatedAt": "2026-03-06T10:00:00Z",
        "latencyMs": 4,
        "correlationId": "c2",
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/authorize", payload=allow_response, status=200)
        m.post(f"{BASE_URL}/guardian/authorize", payload=deny_response, status=200)
        results = await client.batch_query_authorization(
            [
                {"subjectSpiffeId": "spiffe://test/agent/worker-1", "action": "read", "resource": "api/data"},
                {"subjectSpiffeId": "spiffe://test/agent/worker-2", "action": "write", "resource": "api/admin"},
            ]
        )

    assert len(results) == 2
    decisions = {r.subject_spiffe_id: r.decision for r in results}
    assert decisions["spiffe://test/agent/worker-1"] == "ALLOW"
    assert decisions["spiffe://test/agent/worker-2"] == "DENY"


# ─── Emergency Revocation ─────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_revoke_agent_all_scope(client: GuardianAgentClient) -> None:
    response_payload = {
        "revocationId": "rev-uuid-001",
        "agentSpiffeId": "spiffe://test/agent/compromised-1",
        "agentId": "agent-uuid-001",
        "scope": "ALL",
        "reason": "SECURITY_INCIDENT",
        "status": "COMPLETED",
        "actionsTaken": [
            {"action": "REVOKE_CREDENTIALS", "status": "SUCCESS", "affectedCount": 3},
            {"action": "TERMINATE_SESSIONS", "status": "SUCCESS", "affectedCount": 12},
            {"action": "REVOKE_JIT_CREDENTIALS", "status": "SUCCESS", "affectedCount": 2},
            {"action": "TERMINATE_DELEGATION_CHAINS", "status": "SUCCESS", "affectedCount": 1},
            {"action": "PROPAGATE_SSF_SIGNAL", "status": "SUCCESS", "affectedCount": 1},
            {"action": "SUSPEND_AGENT", "status": "SUCCESS", "affectedCount": 1},
        ],
        "initiatedBy": "guardian-sdk-test",
        "initiatedAt": "2026-03-06T10:00:00Z",
        "completedAt": "2026-03-06T10:00:05Z",
        "durationMs": 5200,
        "withinTarget": True,
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/revoke", payload=response_payload, status=201)
        result = await client.revoke_agent(
            agent_spiffe_id="spiffe://test/agent/compromised-1",
            reason="SECURITY_INCIDENT",
            scope="ALL",
            initiated_by="guardian-sdk-test",
        )

    assert isinstance(result, EmergencyRevocationResult)
    assert result.status == "COMPLETED"
    assert result.within_target is True
    assert result.duration_ms == 5200
    assert len(result.actions_taken) == 6
    assert all(a.status == "SUCCESS" for a in result.actions_taken)


@pytest.mark.asyncio
async def test_revoke_agent_credentials_scope_only(client: GuardianAgentClient) -> None:
    response_payload = {
        "revocationId": "rev-uuid-002",
        "agentSpiffeId": "spiffe://test/agent/worker-3",
        "agentId": "agent-uuid-003",
        "scope": "CREDENTIALS",
        "reason": "ANOMALY_DETECTED",
        "status": "COMPLETED",
        "actionsTaken": [
            {"action": "REVOKE_CREDENTIALS", "status": "SUCCESS", "affectedCount": 2},
        ],
        "initiatedBy": "guardian-sdk-test",
        "initiatedAt": "2026-03-06T10:05:00Z",
        "completedAt": "2026-03-06T10:05:01Z",
        "durationMs": 800,
        "withinTarget": True,
    }

    with aioresponses() as m:
        m.post(f"{BASE_URL}/guardian/revoke", payload=response_payload, status=201)
        result = await client.revoke_agent(
            agent_spiffe_id="spiffe://test/agent/worker-3",
            reason="ANOMALY_DETECTED",
            scope="CREDENTIALS",
        )

    assert result.scope == "CREDENTIALS"
    assert result.status == "COMPLETED"
    assert len(result.actions_taken) == 1


@pytest.mark.asyncio
async def test_revoke_agent_not_found_raises(client: GuardianAgentClient) -> None:
    with aioresponses() as m:
        m.post(
            f"{BASE_URL}/guardian/revoke",
            payload={"message": "Agent not found: spiffe://test/agent/nonexistent"},
            status=404,
        )
        with pytest.raises(GuardianApiError) as exc_info:
            await client.revoke_agent(
                agent_spiffe_id="spiffe://test/agent/nonexistent",
                reason="MANUAL_OVERRIDE",
            )

    assert exc_info.value.status_code == 404


# ─── Forensic Chain ───────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_investigate_chain_returns_timeline(client: GuardianAgentClient) -> None:
    response_payload = {
        "correlationId": "corr-forensic-001",
        "agentSpiffeId": "spiffe://test/agent/worker-1",
        "startTime": "2026-03-06T08:00:00Z",
        "endTime": "2026-03-06T08:05:30Z",
        "totalEvents": 3,
        "timeline": [
            {
                "stepIndex": 0,
                "stepType": "AUDIT_EVENT",
                "timestamp": "2026-03-06T08:00:00Z",
                "actorId": "agent-uuid-001",
                "actorSpiffeId": "spiffe://test/agent/worker-1",
                "action": "READ",
                "resource": "database/orders",
                "outcome": "SUCCESS",
                "metadata": {},
                "sourceTable": "AuditEvent",
                "sourceId": "audit-uuid-001",
            },
            {
                "stepIndex": 1,
                "stepType": "DELEGATION_HOP",
                "timestamp": "2026-03-06T08:02:00Z",
                "actorId": "agent-uuid-001",
                "actorSpiffeId": "spiffe://test/agent/worker-1",
                "action": "DELEGATE",
                "resource": None,
                "outcome": "SUCCESS",
                "metadata": {"delegateeId": "agent-uuid-002"},
                "sourceTable": "DelegationChain",
                "sourceId": "del-uuid-001",
            },
            {
                "stepIndex": 2,
                "stepType": "SSF_SIGNAL",
                "timestamp": "2026-03-06T08:05:30Z",
                "actorId": None,
                "actorSpiffeId": "spiffe://test/agent/worker-1",
                "action": "SSF_SIGNAL_session-revoked",
                "resource": None,
                "outcome": "HIGH",
                "metadata": {},
                "sourceTable": "SsfEvent",
                "sourceId": "ssf-uuid-001",
            },
        ],
        "delegationHops": [
            {
                "hopIndex": 0,
                "delegatorId": "agent-uuid-001",
                "delegateeId": "agent-uuid-002",
                "scope": ["read:orders"],
                "constraints": {},
                "createdAt": "2026-03-06T08:02:00Z",
                "expiresAt": "2026-03-06T09:02:00Z",
            }
        ],
        "overallRisk": "HIGH",
        "anomalyDetected": True,
        "policyViolationsFound": False,
        "chainComplete": True,
        "integrityVerified": True,
        "reconstructedAt": "2026-03-06T10:00:00Z",
    }

    with aioresponses() as m:
        m.get(f"{BASE_URL}/forensic/chains/corr-forensic-001", payload=response_payload, status=200)
        chain = await client.investigate_chain("corr-forensic-001")

    assert isinstance(chain, ForensicExecutionChain)
    assert chain.overall_risk == "HIGH"
    assert chain.total_events == 3
    assert len(chain.timeline) == 3
    assert len(chain.delegation_hops) == 1
    assert chain.anomaly_detected is True
    assert chain.integrity_verified is True


# ─── Error Handling ───────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_request_raises_guardian_api_error_on_4xx(client: GuardianAgentClient) -> None:
    with aioresponses() as m:
        m.post(
            f"{BASE_URL}/guardian/authorize",
            payload={"message": "Unauthorized — invalid API key"},
            status=401,
        )
        with pytest.raises(GuardianApiError) as exc_info:
            await client.query_authorization(
                subject_spiffe_id="spiffe://test/agent/x",
                action="read",
                resource="api/data",
            )

    assert exc_info.value.status_code == 401
    assert "Unauthorized" in str(exc_info.value)


@pytest.mark.asyncio
async def test_guardian_api_error_repr() -> None:
    err = GuardianApiError("Test error", status_code=403)
    assert "403" in repr(err)
    assert "Test error" in repr(err)


# ─── SIEM Status ──────────────────────────────────────────────────────────────


@pytest.mark.asyncio
async def test_get_siem_status(client: GuardianAgentClient) -> None:
    response_payload = {
        "platforms": [
            {"platform": "SPLUNK", "healthy": True, "eventsForwardedLast24h": 1200},
            {"platform": "SENTINEL", "healthy": True, "eventsForwardedLast24h": 1200},
            {"platform": "CHRONICLE", "healthy": False, "eventsForwardedLast24h": 0, "lastError": "Auth token expired"},
        ],
        "totalEventsForwarded": 2400,
        "lastForwardAt": "2026-03-06T09:55:00Z",
    }

    with aioresponses() as m:
        m.get(f"{BASE_URL}/siem/status", payload=response_payload, status=200)
        status = await client.get_siem_status()

    assert status["totalEventsForwarded"] == 2400
    assert len(status["platforms"]) == 3
