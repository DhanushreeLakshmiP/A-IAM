"""
AgentIAM A2A Client SDK — Python Library

Sprint 28 (Phase 5 — Uber-pattern Enhancement): Standardized A2A Client for Python.

Provides the auto-propagating A2AClient for agent-to-agent communication
with actor chain propagation via contextvars.ContextVar.

Usage::

    from agentiam import A2AClient, A2AHttpxTransport, A2AAiohttpMiddleware

    client = A2AClient(
        sts_base_url="https://agentiam.example.com",
        agent_id="my-agent-uuid",
        get_svid=lambda: "eyJhbGciOiJSUzI1NiJ9...",
    )

    # Direct call:
    async with A2AClient.run({"actor_chain": [], "human_initiator": "alice@example.com"}):
        response = await client.call(
            destination_spiffe_id="spiffe://example.com/eng/analyzer/prod-07",
            url="https://analyzer.internal/api/v1/analyze",
            method="POST",
            body={"input": payload},
        )
"""

from .a2a_client import (
    A2AClient,
    A2AHttpxTransport,
    A2AAiohttpMiddleware,
    A2AContext,
    A2AClientConfig,
    StsExchangeError,
)

__all__ = [
    "A2AClient",
    "A2AHttpxTransport",
    "A2AAiohttpMiddleware",
    "A2AContext",
    "A2AClientConfig",
    "StsExchangeError",
]

__version__ = "2.0.0"
