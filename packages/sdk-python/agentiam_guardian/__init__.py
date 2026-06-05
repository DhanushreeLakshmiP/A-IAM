"""
AgentIAM Guardian Agent SDK — Python Library

Sprint 16, Task 16.5 (Python)

Provides the GuardianAgentClient for building supervisory AI systems
(Guardian Agents) that monitor and control working agents in the AgentIAM
platform.

Per FR-13: Guardian Agents authenticate via SPIFFE + API key, receive
real-time anomaly events, and can invoke emergency revocation.

Usage::

    from agentiam_guardian import GuardianAgentClient

    client = await GuardianAgentClient.register(
        base_url="https://agentiam.example.com",
        name="my-guardian",
        spiffe_id="spiffe://example.com/guardian/my-guardian",
        monitored_agents=["spiffe://example.com/agent/worker-1"],
    )

    # Query authorization in real-time
    result = await client.query_authorization(
        subject_spiffe_id="spiffe://example.com/agent/worker-1",
        action="read",
        resource="database/orders",
    )

    # Stream anomaly events
    async for event in client.stream_anomalies():
        print(f"Anomaly: {event['anomalyType']} — score {event['score']}")
"""

from .client import GuardianAgentClient, GuardianApiError, create_guardian_client
from .models import (
    GuardianAgentConfig,
    GuardianAuthorizationResult,
    GuardianAnomalyEvent,
    EmergencyRevocationResult,
    ForensicExecutionChain,
)

__all__ = [
    "GuardianAgentClient",
    "GuardianApiError",
    "create_guardian_client",
    "GuardianAgentConfig",
    "GuardianAuthorizationResult",
    "GuardianAnomalyEvent",
    "EmergencyRevocationResult",
    "ForensicExecutionChain",
]

__version__ = "0.1.0"
