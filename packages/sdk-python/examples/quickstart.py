"""
AgentIAM Guardian Agent SDK — Python Quickstart

Sprint 16, Task 16.5 — Acceptance criteria: "quickstart example passes"

This example demonstrates all core Guardian Agent SDK capabilities:
  1. Register a Guardian Agent
  2. Query authorization for a working agent's action
  3. Receive a bounded number of anomaly events from the SSE stream
  4. Invoke emergency revocation (kill-switch)
  5. Investigate a forensic execution chain
  6. Check SIEM integration status
  7. Disconnect / clean up

Run with:
    AGENTIAM_URL=https://agentiam.example.com python examples/quickstart.py
"""

from __future__ import annotations

import asyncio
import os
import sys
import logging

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s — %(message)s")

# Allow running from the package directory without installation
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentiam_guardian import GuardianAgentClient, GuardianApiError


BASE_URL = os.environ.get("AGENTIAM_URL", "http://localhost:3000")
GUARDIAN_SPIFFE = "spiffe://example.com/guardian/quickstart"
WORKER_SPIFFE = "spiffe://example.com/agent/worker-demo"


async def main() -> None:
    print("\n=== AgentIAM Guardian Agent SDK — Python Quickstart ===\n")

    # ── 1. Register ───────────────────────────────────────────────────────────
    print("Step 1: Registering Guardian Agent …")
    try:
        client = await GuardianAgentClient.register(
            base_url=BASE_URL,
            name="quickstart-guardian",
            spiffe_id=GUARDIAN_SPIFFE,
            monitored_agents=[WORKER_SPIFFE],
            agent_type="MONITOR",
            description="Quickstart example guardian",
        )
        # SECURITY: Never log or print API keys, even partially.
        # Store the returned api_key in a secrets manager or environment variable.
        print(f"  ✓ Registered — ID={client.guardian_id}. Store the returned API key securely.")
    except GuardianApiError as exc:
        if exc.status_code == 409:
            print("  ⚠ Guardian already registered, proceeding with env-configured key.")
            api_key = os.environ.get("GUARDIAN_API_KEY", "")
            if not api_key:
                print("  ERROR: Set GUARDIAN_API_KEY env var to continue after conflict.")
                return
            client = GuardianAgentClient.from_api_key(BASE_URL, api_key)
        else:
            raise

    async with client:
        # ── 2. Authorization query ─────────────────────────────────────────────
        print("\nStep 2: Querying authorization for worker agent action …")
        try:
            result = await client.query_authorization(
                subject_spiffe_id=WORKER_SPIFFE,
                action="read",
                resource="database/orders",
            )
            print(
                f"  ✓ Decision: {result.decision} — {result.reason}\n"
                f"    anomaly_score={result.anomaly_score}, latency={result.latency_ms}ms"
            )
        except GuardianApiError as exc:
            print(f"  ⚠ Authorization query failed ({exc.status_code}): {exc}")

        # ── 3. Anomaly stream (bounded to 3 events) ───────────────────────────
        print("\nStep 3: Subscribing to anomaly event stream (3 events max) …")
        events_received = 0
        try:
            async for event in client.stream_anomalies(
                agent_filter=WORKER_SPIFFE,
                reconnect=False,
                max_events=3,
            ):
                events_received += 1
                print(
                    f"  ✓ Anomaly #{events_received}: type={event.anomaly_type}, "
                    f"score={event.score:.2f}, action={event.action_taken}"
                )
        except GuardianApiError as exc:
            print(f"  ⚠ Anomaly stream unavailable ({exc.status_code}): {exc}")
        if events_received == 0:
            print("  (no anomaly events currently in stream)")

        # ── 4. Emergency revocation ───────────────────────────────────────────
        print("\nStep 4: Demonstrating emergency revocation (dry-run agent) …")
        demo_spiffe = "spiffe://example.com/agent/demo-revocation-target"
        try:
            rev_result = await client.revoke_agent(
                agent_spiffe_id=demo_spiffe,
                reason="MANUAL_OVERRIDE",
                scope="CREDENTIALS",
                initiated_by="quickstart-example",
            )
            print(
                f"  ✓ Revocation: status={rev_result.status}, "
                f"duration={rev_result.duration_ms}ms, within_target={rev_result.within_target}\n"
                f"    actions={[a.action for a in rev_result.actions_taken]}"
            )
        except GuardianApiError as exc:
            if exc.status_code == 404:
                print("  (demo revocation target does not exist — expected in dry-run)")
            else:
                print(f"  ⚠ Revocation failed ({exc.status_code}): {exc}")

        # ── 5. Forensic chain ─────────────────────────────────────────────────
        print("\nStep 5: Forensic chain reconstruction …")
        demo_corr_id = "quickstart-demo-correlation-001"
        try:
            chain = await client.investigate_chain(demo_corr_id)
            print(
                f"  ✓ Chain: events={chain.total_events}, risk={chain.overall_risk}, "
                f"complete={chain.chain_complete}, integrity={chain.integrity_verified}"
            )
        except GuardianApiError as exc:
            if exc.status_code == 404:
                print("  (demo correlation ID not found — expected in dry-run)")
            else:
                print(f"  ⚠ Forensic query failed ({exc.status_code}): {exc}")

        # ── 6. SIEM status ────────────────────────────────────────────────────
        print("\nStep 6: Checking SIEM integration status …")
        try:
            siem = await client.get_siem_status()
            platforms = siem.get("platforms", [])
            healthy_count = sum(1 for p in platforms if p.get("healthy"))
            print(f"  ✓ SIEM platforms: {len(platforms)} configured, {healthy_count} healthy")
            for p in platforms:
                icon = "✓" if p.get("healthy") else "✗"
                print(f"    {icon} {p.get('platform')}: {p.get('eventsForwardedLast24h', 0)} events/24h")
        except GuardianApiError as exc:
            print(f"  ⚠ SIEM status unavailable ({exc.status_code}): {exc}")

    print("\n=== Quickstart complete ===\n")


if __name__ == "__main__":
    asyncio.run(main())
