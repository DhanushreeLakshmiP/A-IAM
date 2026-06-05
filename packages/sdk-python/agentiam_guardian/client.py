"""
GuardianAgentClient — Python implementation of the AgentIAM Guardian Agent SDK.

Sprint 16, Task 16.5 (Python)

Acceptance criteria:
  - SDK connects to Guardian API
  - Receives anomaly events (SSE stream with auto-reconnect)
  - Can invoke emergency revocation
  - Quickstart example passes

Requires:
  - Python 3.9+
  - aiohttp >= 3.8 (async HTTP + SSE streaming)
  - No other third-party dependencies

Usage::

    import asyncio
    from agentiam_guardian import GuardianAgentClient

    async def main():
        client = await GuardianAgentClient.register(
            base_url="https://agentiam.example.com",
            name="guardian-prod-1",
            spiffe_id="spiffe://prod.example.com/guardian/prod-1",
            monitored_agents=["spiffe://prod.example.com/agent/worker-*"],
            agent_type="MONITOR",
        )
        print(f"Registered! API key: {client.api_key}")

        # Query authorization
        result = await client.query_authorization(
            subject_spiffe_id="spiffe://prod.example.com/agent/worker-1",
            action="write",
            resource="database/users",
        )
        print(f"Decision: {result.decision} — {result.reason}")

        # Stream anomalies
        async for event in client.stream_anomalies(max_events=5):
            print(f"[{event.anomaly_type}] agent={event.agent_spiffe_id} score={event.score:.2f}")

    asyncio.run(main())
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import asdict
from typing import (
    Any,
    AsyncIterator,
    Dict,
    List,
    Literal,
    Optional,
)

try:
    import aiohttp
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "aiohttp is required for GuardianAgentClient. "
        "Install it with: pip install aiohttp"
    ) from exc

from .models import (
    EmergencyRevocationResult,
    ForensicExecutionChain,
    ForensicChainStep,
    ForensicDelegationHop,
    GuardianAnomalyEvent,
    GuardianAuthorizationResult,
    GuardianAgentConfig,
    RevocationAction,
    RevocationReason,
    RevocationScope,
)

logger = logging.getLogger(__name__)

# ─── Constants (mirrors packages/shared/src/constants) ───────────────────────

GUARDIAN_API_KEY_HEADER = "X-Guardian-Api-Key"
GUARDIAN_SPIFFE_HEADER = "X-Guardian-Spiffe-Id"
GUARDIAN_SSE_HEARTBEAT_MS = 15_000
GUARDIAN_AUTHZ_QUERY_TARGET_MS = 50
REVOCATION_TARGET_LATENCY_MS = 30_000


# ─── Error ────────────────────────────────────────────────────────────────────


class GuardianApiError(Exception):
    """Raised when the Guardian API returns a non-2xx response."""

    def __init__(self, message: str, status_code: int, body: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.status_code = status_code
        self.body = body or {}

    def __repr__(self) -> str:
        return f"GuardianApiError(status_code={self.status_code}, message={self!s})"


# ─── Client ───────────────────────────────────────────────────────────────────


class GuardianAgentClient:
    """
    Guardian Agent client for the AgentIAM platform.

    Provides:
    - Guardian Agent registration and management
    - Real-time authorization queries (< 50 ms P99)
    - SSE-based anomaly event streaming with auto-reconnect
    - Emergency revocation (kill-switch, < 30 s)
    - Forensic chain reconstruction
    - SIEM integration status
    """

    def __init__(self, config: GuardianAgentConfig, guardian_id: Optional[str] = None):
        self._config = config
        self._guardian_id = guardian_id
        self._session: Optional[aiohttp.ClientSession] = None
        self._sse_task: Optional[asyncio.Task[None]] = None
        self._closed = False

    # ── Properties ────────────────────────────────────────────────────────────

    @property
    def api_key(self) -> str:
        return self._config.api_key

    @property
    def guardian_id(self) -> Optional[str]:
        return self._guardian_id

    # ── Session Management ────────────────────────────────────────────────────

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            connector = aiohttp.TCPConnector(ssl=self._config.verify_ssl)
            timeout = aiohttp.ClientTimeout(total=self._config.timeout_seconds)
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=timeout,
                headers={
                    GUARDIAN_API_KEY_HEADER: self._config.api_key,
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
        return self._session

    async def close(self) -> None:
        """Close the client and release all resources."""
        self._closed = True
        if self._sse_task and not self._sse_task.done():
            self._sse_task.cancel()
            try:
                await self._sse_task
            except asyncio.CancelledError:
                pass
        if self._session and not self._session.closed:
            await self._session.close()

    async def __aenter__(self) -> "GuardianAgentClient":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    # ── HTTP Helpers ──────────────────────────────────────────────────────────

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        params: Optional[Dict[str, Any]] = None,
        retry: bool = True,
    ) -> Any:
        """
        Execute an HTTP request with exponential-backoff retry.

        Retry on 5xx and network errors; never retry on 4xx (except 429).
        Delays: 0.5 s, 1 s, 2 s.
        """
        url = self._config.base_url.rstrip("/") + path
        session = await self._get_session()
        last_error: Optional[Exception] = None
        delays = [0.5, 1.0, 2.0]
        attempts = min(self._config.max_retries, len(delays)) + 1

        for attempt in range(attempts):
            try:
                async with session.request(
                    method,
                    url,
                    json=json_body,
                    params={k: str(v) for k, v in (params or {}).items() if v is not None},
                ) as resp:
                    if resp.status == 204:
                        return None

                    body: Any = None
                    try:
                        body = await resp.json()
                    except Exception:
                        body = await resp.text()

                    if resp.status >= 400:
                        if resp.status < 500 and resp.status != 429:
                            raise GuardianApiError(
                                str(body.get("message", body)) if isinstance(body, dict) else str(body),
                                status_code=resp.status,
                                body=body if isinstance(body, dict) else {},
                            )
                        last_error = GuardianApiError(
                            str(body.get("message", body)) if isinstance(body, dict) else str(body),
                            status_code=resp.status,
                            body=body if isinstance(body, dict) else {},
                        )
                    else:
                        return body

            except GuardianApiError:
                raise
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = exc
                logger.warning("Guardian API request failed (attempt %d/%d): %s", attempt + 1, attempts, exc)

            if attempt < attempts - 1 and retry:
                await asyncio.sleep(delays[attempt])

        raise last_error or GuardianApiError("Request failed after retries", status_code=0)

    # ── Registration ──────────────────────────────────────────────────────────

    @classmethod
    async def register(
        cls,
        base_url: str,
        name: str,
        spiffe_id: str,
        monitored_agents: List[str],
        agent_type: Literal["MONITOR", "ENFORCER", "AUDITOR", "ORCHESTRATOR"] = "MONITOR",
        description: Optional[str] = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 3,
        verify_ssl: bool = True,
    ) -> "GuardianAgentClient":
        """
        Register a new Guardian Agent and return an authenticated client.

        The returned client is pre-configured with the API key issued by the server.
        Store ``client.api_key`` securely; it is only returned in full on registration.
        """
        # Bootstrap session without auth header for registration
        connector = aiohttp.TCPConnector(ssl=verify_ssl)
        timeout = aiohttp.ClientTimeout(total=timeout_seconds)
        async with aiohttp.ClientSession(
            connector=connector,
            timeout=timeout,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        ) as session:
            url = base_url.rstrip("/") + "/guardian/agents"
            payload = {
                "name": name,
                "spiffeId": spiffe_id,
                "agentType": agent_type,
                "monitoredAgents": monitored_agents,
                **({"description": description} if description else {}),
            }
            async with session.post(url, json=payload) as resp:
                body = await resp.json()
                if resp.status not in (200, 201):
                    raise GuardianApiError(
                        str(body.get("message", body)),
                        status_code=resp.status,
                        body=body,
                    )

        config = GuardianAgentConfig(
            base_url=base_url,
            api_key=body["apiKey"],
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            verify_ssl=verify_ssl,
        )
        return cls(config, guardian_id=body.get("id"))

    @classmethod
    def from_api_key(
        cls,
        base_url: str,
        api_key: str,
        guardian_id: Optional[str] = None,
        timeout_seconds: float = 30.0,
        max_retries: int = 3,
        verify_ssl: bool = True,
    ) -> "GuardianAgentClient":
        """Create a client from an existing API key (e.g. from environment variables)."""
        config = GuardianAgentConfig(
            base_url=base_url,
            api_key=api_key,
            timeout_seconds=timeout_seconds,
            max_retries=max_retries,
            verify_ssl=verify_ssl,
        )
        return cls(config, guardian_id=guardian_id)

    async def get_registration(self) -> Dict[str, Any]:
        """Fetch the current guardian agent registration details."""
        if not self._guardian_id:
            raise ValueError("guardian_id is required; use register() or set guardian_id")
        return await self._request("GET", f"/guardian/agents/{self._guardian_id}")

    async def update_monitored_agents(self, monitored_agents: List[str]) -> Dict[str, Any]:
        """Update the list of agent SPIFFE IDs this guardian monitors."""
        if not self._guardian_id:
            raise ValueError("guardian_id is required; use register() or set guardian_id")
        return await self._request(
            "PATCH",
            f"/guardian/agents/{self._guardian_id}",
            json_body={"monitoredAgents": monitored_agents},
        )

    async def deregister(self) -> None:
        """Deregister this Guardian Agent from the platform."""
        if not self._guardian_id:
            raise ValueError("guardian_id is required")
        await self._request("DELETE", f"/guardian/agents/{self._guardian_id}")
        self._guardian_id = None

    # ── Authorization ─────────────────────────────────────────────────────────

    async def query_authorization(
        self,
        subject_spiffe_id: str,
        action: str,
        resource: str,
        context: Optional[Dict[str, Any]] = None,
    ) -> GuardianAuthorizationResult:
        """
        Query real-time authorization for an agent action.

        Target latency: < 50 ms at P99.

        Returns ALLOW, DENY, or ESCALATE with the reason and anomaly context.
        """
        payload: Dict[str, Any] = {
            "subjectSpiffeId": subject_spiffe_id,
            "action": action,
            "resource": resource,
        }
        if context:
            payload["context"] = context

        data = await self._request("POST", "/guardian/authorize", json_body=payload)

        return GuardianAuthorizationResult(
            decision=data["decision"],
            subject_spiffe_id=data["subjectSpiffeId"],
            action=data["action"],
            resource=data["resource"],
            reason=data["reason"],
            anomaly_score=data.get("anomalyScore"),
            is_revoked=data.get("isRevoked", False),
            evaluated_at=data["evaluatedAt"],
            latency_ms=data.get("latencyMs", 0),
            correlation_id=data.get("correlationId", ""),
        )

    async def batch_query_authorization(
        self,
        queries: List[Dict[str, Any]],
        *,
        concurrency: int = 5,
    ) -> List[GuardianAuthorizationResult]:
        """
        Execute multiple authorization queries concurrently.

        Each item in ``queries`` should be a dict with keys:
        ``subjectSpiffeId``, ``action``, ``resource``, and optionally ``context``.
        """
        semaphore = asyncio.Semaphore(concurrency)

        async def run_one(q: Dict[str, Any]) -> GuardianAuthorizationResult:
            async with semaphore:
                return await self.query_authorization(
                    subject_spiffe_id=q["subjectSpiffeId"],
                    action=q["action"],
                    resource=q["resource"],
                    context=q.get("context"),
                )

        return list(await asyncio.gather(*[run_one(q) for q in queries]))

    # ── Anomaly Stream ────────────────────────────────────────────────────────

    async def stream_anomalies(
        self,
        *,
        agent_filter: Optional[str] = None,
        severity_filter: Optional[str] = None,
        reconnect: bool = True,
        reconnect_delay_seconds: float = 5.0,
        max_events: Optional[int] = None,
    ) -> AsyncIterator[GuardianAnomalyEvent]:
        """
        Yield real-time anomaly events from the Guardian SSE stream.

        Automatically reconnects on disconnection when ``reconnect=True``.

        Args:
            agent_filter: Optional SPIFFE ID prefix to filter events.
            severity_filter: Optional severity level to filter (LOW, MEDIUM, HIGH, CRITICAL).
            reconnect: Whether to reconnect on stream disconnection.
            reconnect_delay_seconds: Delay between reconnect attempts.
            max_events: Stop after yielding this many events (None = unlimited).

        Yields:
            GuardianAnomalyEvent for each anomaly detected.
        """
        params: Dict[str, str] = {}
        if agent_filter:
            params["agentFilter"] = agent_filter
        if severity_filter:
            params["severityFilter"] = severity_filter

        events_yielded = 0

        while not self._closed:
            try:
                async for event in self._consume_sse("/guardian/anomalies/stream", params=params):
                    if event.get("type") == "anomaly":
                        payload = event.get("data", {})
                        anomaly = GuardianAnomalyEvent(
                            id=payload.get("id", ""),
                            agent_id=payload.get("agentId", ""),
                            agent_spiffe_id=payload.get("agentSpiffeId"),
                            anomaly_type=payload.get("anomalyType", "POLICY_VIOLATION"),
                            score=float(payload.get("score", 0.0)),
                            action_taken=payload.get("actionTaken", "ALERT"),
                            description=payload.get("description", ""),
                            metadata=payload.get("metadata", {}),
                            detected_at=payload.get("detectedAt", ""),
                            correlation_id=payload.get("correlationId"),
                        )
                        yield anomaly
                        events_yielded += 1
                        if max_events is not None and events_yielded >= max_events:
                            return

                if not reconnect:
                    break

                logger.info(
                    "Guardian anomaly stream ended, reconnecting in %.1f s…",
                    reconnect_delay_seconds,
                )
                await asyncio.sleep(reconnect_delay_seconds)

            except asyncio.CancelledError:
                break
            except Exception as exc:
                if not reconnect:
                    raise
                logger.warning("Guardian anomaly stream error: %s — reconnecting in %.1f s", exc, reconnect_delay_seconds)
                await asyncio.sleep(reconnect_delay_seconds)

    async def _consume_sse(
        self,
        path: str,
        params: Optional[Dict[str, str]] = None,
    ) -> AsyncIterator[Dict[str, Any]]:
        """
        Internal SSE consumer that yields parsed event dicts.

        SSE events have the format::

            event: <type>
            data: <json>

            event: <type>
            data: <json>
        """
        url = self._config.base_url.rstrip("/") + path
        session = await self._get_session()

        async with session.get(
            url,
            params=params or {},
            headers={"Accept": "text/event-stream"},
            timeout=aiohttp.ClientTimeout(total=None, sock_read=GUARDIAN_SSE_HEARTBEAT_MS / 1000 * 4),
        ) as resp:
            if resp.status != 200:
                body = await resp.text()
                raise GuardianApiError(
                    f"SSE stream failed: {body}",
                    status_code=resp.status,
                )

            current_event: Dict[str, Any] = {}

            async for raw_line in resp.content:
                if self._closed:
                    break

                line = raw_line.decode("utf-8").rstrip("\r\n")

                if not line:
                    # Empty line signals end of event — yield if complete
                    if current_event:
                        yield current_event
                        current_event = {}
                    continue

                if line.startswith(":"):
                    # SSE comment / heartbeat — ignore
                    continue

                if ":" in line:
                    field, _, value = line.partition(":")
                    value = value.lstrip(" ")

                    if field == "event":
                        current_event["type"] = value
                    elif field == "data":
                        try:
                            current_event["data"] = json.loads(value)
                        except json.JSONDecodeError:
                            current_event["data"] = value
                    elif field == "id":
                        current_event["id"] = value

    async def query_anomaly_history(
        self,
        *,
        agent_spiffe_id: Optional[str] = None,
        anomaly_type: Optional[str] = None,
        min_score: Optional[float] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Query historical anomaly events for agents this guardian monitors."""
        return await self._request(
            "GET",
            "/guardian/anomalies",
            params={
                "agentSpiffeId": agent_spiffe_id,
                "anomalyType": anomaly_type,
                "minScore": min_score,
                "startDate": start_date,
                "endDate": end_date,
                "page": page,
                "limit": limit,
            },
        )

    # ── Emergency Revocation ──────────────────────────────────────────────────

    async def revoke_agent(
        self,
        agent_spiffe_id: str,
        reason: RevocationReason,
        *,
        scope: RevocationScope = "ALL",
        initiated_by: str = "guardian-sdk",
        evidence: Optional[Dict[str, Any]] = None,
    ) -> EmergencyRevocationResult:
        """
        Emergency revocation — instant kill-switch for any agent identity.

        Revokes all credentials, terminates sessions, invalidates JIT credentials,
        terminates delegation chains, propagates SSF CREDENTIAL_COMPROMISE signal,
        and suspends the agent. Target: < 30 seconds end-to-end.

        Args:
            agent_spiffe_id: SPIFFE ID of the agent to revoke (e.g. spiffe://…/agent/xyz).
            reason: Reason for revocation (SECURITY_INCIDENT, ANOMALY_DETECTED, etc.).
            scope: Revocation scope — ALL (default), CREDENTIALS, SESSIONS, or DELEGATIONS.
            initiated_by: Identifier of the entity initiating the revocation.
            evidence: Optional supporting evidence (anomaly IDs, audit events, etc.).

        Returns:
            EmergencyRevocationResult with status and action log.

        Raises:
            GuardianApiError: If the API returns an error response.
        """
        payload: Dict[str, Any] = {
            "agentSpiffeId": agent_spiffe_id,
            "reason": reason,
            "scope": scope,
            "initiatedBy": initiated_by,
        }
        if evidence:
            payload["evidence"] = evidence

        data = await self._request("POST", "/guardian/revoke", json_body=payload)

        actions_taken = [
            RevocationAction(
                action=a["action"],
                status=a["status"],
                affected_count=a.get("affectedCount", 0),
                error=a.get("error"),
            )
            for a in data.get("actionsTaken", [])
        ]

        return EmergencyRevocationResult(
            revocation_id=data["revocationId"],
            agent_spiffe_id=data["agentSpiffeId"],
            agent_id=data["agentId"],
            scope=data["scope"],
            reason=data["reason"],
            status=data["status"],
            actions_taken=actions_taken,
            initiated_by=data["initiatedBy"],
            initiated_at=data["initiatedAt"],
            completed_at=data.get("completedAt"),
            duration_ms=data.get("durationMs", 0),
            within_target=data.get("withinTarget", False),
        )

    async def get_revocation_history(
        self,
        *,
        agent_spiffe_id: Optional[str] = None,
        status: Optional[str] = None,
        page: int = 1,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """Query revocation history (all guardian-initiated revocations)."""
        return await self._request(
            "GET",
            "/guardian/revocations",
            params={
                "agentSpiffeId": agent_spiffe_id,
                "status": status,
                "page": page,
                "limit": limit,
            },
        )

    # ── Forensic Investigation ────────────────────────────────────────────────

    async def investigate_chain(self, correlation_id: str) -> ForensicExecutionChain:
        """
        Reconstruct a complete execution chain for forensic investigation.

        Queries all data sources (audit events, delegation chains, SSF signals,
        revocation events, cross-domain exchanges, CIBA requests) correlated by
        ``correlation_id`` and returns a chronologically sorted timeline.

        Args:
            correlation_id: The correlation ID to reconstruct the chain for.

        Returns:
            ForensicExecutionChain with the full timeline and risk assessment.
        """
        data = await self._request("GET", f"/forensic/chains/{correlation_id}")
        return self._parse_forensic_chain(data)

    async def export_forensic_chain(
        self,
        correlation_id: str,
        fmt: Literal["JSON", "CSV"] = "JSON",
    ) -> str:
        """
        Export a forensic chain as JSON or CSV string.

        Args:
            correlation_id: The correlation ID to export.
            fmt: Export format — JSON (default) or CSV.

        Returns:
            The exported content as a string.
        """
        url = self._config.base_url.rstrip("/") + f"/forensic/chains/{correlation_id}/export"
        session = await self._get_session()

        async with session.get(url, params={"format": fmt}) as resp:
            if resp.status >= 400:
                body = await resp.text()
                raise GuardianApiError(
                    f"Export failed: {body}",
                    status_code=resp.status,
                )
            return await resp.text()

    async def list_agent_chains(
        self,
        agent_spiffe_id: str,
        *,
        page: int = 1,
        limit: int = 20,
    ) -> Dict[str, Any]:
        """
        List all forensic chains for a specific agent.

        Args:
            agent_spiffe_id: SPIFFE ID of the agent (will be URL-encoded).
            page: Page number.
            limit: Items per page.
        """
        import urllib.parse
        encoded = urllib.parse.quote(agent_spiffe_id, safe="")
        return await self._request(
            "GET",
            f"/forensic/agents/{encoded}/chains",
            params={"page": page, "limit": limit},
        )

    def _parse_forensic_chain(self, data: Dict[str, Any]) -> ForensicExecutionChain:
        """Parse raw API response into a ForensicExecutionChain dataclass."""
        timeline = [
            ForensicChainStep(
                step_index=s.get("stepIndex", i),
                step_type=s.get("stepType", "AUDIT_EVENT"),
                timestamp=s.get("timestamp", ""),
                actor_id=s.get("actorId"),
                actor_spiffe_id=s.get("actorSpiffeId"),
                action=s.get("action", ""),
                resource=s.get("resource"),
                outcome=s.get("outcome"),
                metadata=s.get("metadata", {}),
                source_table=s.get("sourceTable", ""),
                source_id=s.get("sourceId", ""),
            )
            for i, s in enumerate(data.get("timeline", []))
        ]

        delegation_hops = [
            ForensicDelegationHop(
                hop_index=h.get("hopIndex", i),
                delegator_id=h.get("delegatorId", ""),
                delegatee_id=h.get("delegateeId", ""),
                scope=h.get("scope", []),
                constraints=h.get("constraints", {}),
                created_at=h.get("createdAt", ""),
                expires_at=h.get("expiresAt"),
            )
            for i, h in enumerate(data.get("delegationHops", []))
        ]

        return ForensicExecutionChain(
            correlation_id=data["correlationId"],
            agent_spiffe_id=data.get("agentSpiffeId"),
            start_time=data.get("startTime", ""),
            end_time=data.get("endTime", ""),
            total_events=data.get("totalEvents", len(timeline)),
            timeline=timeline,
            delegation_hops=delegation_hops,
            overall_risk=data.get("overallRisk", "LOW"),
            anomaly_detected=data.get("anomalyDetected", False),
            policy_violations_found=data.get("policyViolationsFound", False),
            chain_complete=data.get("chainComplete", False),
            integrity_verified=data.get("integrityVerified", False),
            reconstructed_at=data.get("reconstructedAt", ""),
        )

    # ── SIEM ──────────────────────────────────────────────────────────────────

    async def get_siem_status(self) -> Dict[str, Any]:
        """Get SIEM integration health/status overview."""
        return await self._request("GET", "/siem/status")


# ─── Factory ──────────────────────────────────────────────────────────────────


def create_guardian_client(
    base_url: str,
    api_key: str,
    guardian_id: Optional[str] = None,
    *,
    timeout_seconds: float = 30.0,
    max_retries: int = 3,
    verify_ssl: bool = True,
) -> GuardianAgentClient:
    """
    Create a GuardianAgentClient from an existing API key.

    Prefer ``GuardianAgentClient.register()`` for first-time setup.
    Use this factory when the API key is already stored (e.g. in env vars).

    Example::

        import os
        from agentiam_guardian import create_guardian_client

        client = create_guardian_client(
            base_url=os.environ["AGENTIAM_URL"],
            api_key=os.environ["GUARDIAN_API_KEY"],
            guardian_id=os.environ.get("GUARDIAN_ID"),
        )
    """
    return GuardianAgentClient.from_api_key(
        base_url=base_url,
        api_key=api_key,
        guardian_id=guardian_id,
        timeout_seconds=timeout_seconds,
        max_retries=max_retries,
        verify_ssl=verify_ssl,
    )
