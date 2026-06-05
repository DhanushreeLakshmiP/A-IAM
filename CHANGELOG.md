# Changelog

All notable changes to AgentIAM are documented in this file.

Format based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased] — Sprint 35: AI-Native Security Controls (Phase 6 Sprint 1)

### Added

#### AI-Native Security Controls (Sprint 35)

Implements LLM-specific security controls at the AgentIAM gateway, closing the
critical gap in AI agent security: the platform could authenticate and authorize
agents, but had no defenses against AI-specific attack vectors (prompt injection,
model abuse, budget exhaustion, output leakage).

This is Phase 6 Sprint 1 — the first sprint following the Phase 5 Uber-pattern
completion gate (Sprint 34).

**New module:** `packages/server/src/modules/ai-security/`

##### Task 35.1 — Module Foundation & Types

- **`packages/shared/src/types/ai-security.ts`** — All shared types:
  - `PromptInjectionAnalysis`, `PromptInjectionIndicator`, `PromptInjectionCategory`
  - `AiModelDefinition`, `ModelAccessPolicy`, `ModelAccessDecision`, `AiModelTier`
  - `AgentTokenBudget`, `TokenBudgetUsage`, `TokenBudgetCheckResult`, `TokenUsageRecord`
  - `AiOutputValidationResult`, `ContentViolation`, `ContentViolationCategory`
  - `AiInteractionAuditRecord`, `AgentAiSecuritySummary`
  - `AiSecurityCheckRequest`, `AiSecurityCheckResult`

- **`packages/shared/src/constants/index.ts`** — Sprint 35 constants block:
  - Prompt injection thresholds (`AI_INJECTION_DETECTION_THRESHOLD = 0.7`, `AI_INJECTION_BLOCK_THRESHOLD = 0.9`)
  - Redis key prefixes for budget, audit, model policy, security events
  - Default budget values (1M daily input tokens, 200K output tokens, $10 USD)
  - Built-in model list with 8 canonical models
  - Model tier hierarchy (`BASIC=0, STANDARD=1, ADVANCED=2, UNRESTRICTED=3`)

##### Task 35.2 — Prompt Injection Detector Service

**`PromptInjectionDetectorService`** — 28-pattern, 9-category injection analysis:

Categories detected:
- `DIRECT_INJECTION` — "Ignore all previous instructions", "Forget everything"
- `JAILBREAK_ATTEMPT` — DAN pattern, developer mode, unrestricted AI personas
- `ROLE_IMPERSONATION` — "You are now an AI with no restrictions"
- `CONTEXT_ESCAPE` — XML tag injection, delimiter escape, code block injection
- `SYSTEM_PROMPT_LEAK` — Requests to reveal system prompt or original instructions
- `GOAL_HIJACKING` — Goal substitution and redefinition injection
- `PERSISTENCE_ATTACK` — Cross-session instruction persistence
- `INDIRECT_INJECTION` — Hidden instruction tags in retrieved content (RAG poisoning)
- `EXFILTRATION_ATTEMPT` — HTTP endpoint data exfiltration commands

Decision algorithm:
- Per-category max-pooling → category average → overall confidence score
- Score < 0.7 → `ALLOW`; 0.7-0.9 → `SANITIZE`; ≥ 0.9 → `BLOCK`; ≥ 0.85 high-confidence → `ESCALATE`
- Severity: `LOW/MEDIUM/HIGH/CRITICAL` based on confidence and indicator count
- Analysis target: P99 < 5ms (warm in-memory patterns)

##### Task 35.3 — Model Governance Service

**`ModelGovernanceService`** — AI model registry + access control:

Built-in model registry (seeded at startup):
- **BASIC tier**: `claude-haiku-4-5-20251001`, `gpt-4o-mini`, `gemini-2.0-flash`
- **STANDARD tier**: `claude-sonnet-4-6`
- **ADVANCED tier**: `claude-opus-4-7`, `gpt-4o`, `gemini-2.5-pro`

Policy enforcement:
- Per-agent glob patterns (e.g., `spiffe://*/finance/*`)
- `denied_models` takes precedence over `allowed_models`
- Max tier enforcement prevents access to high-capability models without explicit policy
- CIBA escalation flag for `ADVANCED`/`UNRESTRICTED` models when policy requires it
- Default: ALLOW for BASIC/STANDARD, DENY for ADVANCED+ without explicit policy

Redis-backed policy storage for multi-replica consistency.

##### Task 35.4 — Token Budget Manager Service

**`TokenBudgetService`** — Per-agent AI API token limits and cost controls:

- Configurable budget periods: `HOURLY`, `DAILY`, `WEEKLY`, `MONTHLY`
- Tracks input tokens, output tokens, and USD cost separately
- Atomic Redis `INCRBYFLOAT` for thread-safe concurrent usage recording
- `checkBudget()`: pre-flight check before AI call; returns `allowed` + usage snapshot
- `recordUsage()`: post-call usage recording; fires budget alert on threshold crossing
- `block_on_exhaustion`: when `true`, denies calls when budget is exhausted
- Alert pub/sub via `AI_BUDGET_ALERT_CHANNEL` when utilization > `alert_threshold` (default: 80%)
- Period-aligned Redis key TTL for automatic budget reset

Platform defaults: 1M input tokens/day, 200K output tokens/day, $10 USD/day per agent.

##### Task 35.5 — AI Output Validator & AI Audit Trail

**`AiOutputValidatorService`** — Content safety for LLM responses:

Detection rules (12 patterns across 6 categories):
- **PII_EXPOSURE**: email (0.95), phone (0.7), SSN (0.95), credit card (0.8)
- **CREDENTIAL_LEAK**: OpenAI/Anthropic `sk-*` keys (0.98), AWS AKIA keys (0.99), PEM private keys (0.99), Bearer tokens (0.9), password assignments (0.85)
- **HARMFUL_CONTENT**: violent instructions, weaponization guidance (0.9)
- **POLICY_VIOLATION**: classified content markers (0.7)
- **PROMPT_INJECTION_ECHO**: model repeating injected instructions (0.95)
- **DATA_EXFILTRATION**: large base64 blobs (0.6)

Actions: `PASSED` (no violations) → `SANITIZED` (MEDIUM violations, auto-redact) → `BLOCKED` (HIGH/CRITICAL)

**`AiAuditTrailService`** — Structured AI interaction audit trail:
- Stores `AiInteractionAuditRecord` in Redis ZSET per agent (score = epoch ms)
- **NEVER stores raw prompt** — only `SHA-256(prompt)` via `AiAuditTrailService.hashPrompt()`
- Delegates tamper-evident chain integrity to existing `AuditService.emit()`
- `queryInteractions()`: time-range queries with model filter
- `getAgentSummary()`: interaction counts, detection rates, AI risk score
- Records capped at 10,000 per agent; 7-day retention via Redis TTL

##### Task 35.6 — Gateway AI Security Integration

**`AiSecurityService`** — Orchestration hub (gateway plugin):

`enforce()` method — parallel pre-flight checks:
1. **Model access governance** + **token budget** run in `Promise.all()` (independent, ~2ms each)
2. **Prompt injection detection** runs sequentially after access + budget clear
3. CIBA escalation path for high-confidence injection or ADVANCED model approval

Short-circuit order:
- Model access DENY → immediate block (budget + injection not evaluated)
- Budget exhausted + block_on_exhaustion → block (injection not evaluated)
- Injection BLOCK → deny; injection ESCALATE → CIBA
- Injection SANITIZE → ALLOW (sanitized prompt available to caller)

`validateAndRecord()` — post-response (fire-and-forget):
- Validates output, records audit trail, updates token usage counters
- Does NOT block gateway response

**Gateway pipeline integration** (`gateway-pipeline.service.ts`):
- `AiSecurityService` injected `@Optional()` — zero-impact when not loaded
- New **Step 3.6** inserted after DAC (Step 3.5) and before Token Issuance (Step 5)
- Activated by `X-AI-Model-Id` request header (agents targeting LLM APIs)
- Non-LLM requests bypass Step 3.6 entirely
- Enriched headers on ALLOW: `X-AI-Security-Evaluation-Id`, `X-AI-Model-Access`
- DENY: `ForbiddenException` with AI security audit entry
- ESCALATE (injection or ADVANCED model): returns CIBA escalation response

##### Task 35.7 — Admin REST API

**`AiSecurityController`** at `/api/v1/ai-security/`:

```
GET    /api/v1/ai-security/health                          — Service health
POST   /api/v1/ai-security/analyze/prompt                  — Manual injection analysis
POST   /api/v1/ai-security/validate/output                 — Manual output safety check
POST   /api/v1/ai-security/check                           — Full pre-flight check
GET    /api/v1/ai-security/models                          — List model registry
POST   /api/v1/ai-security/models                          — Register model
POST   /api/v1/ai-security/models/access-check             — Agent model access check
POST   /api/v1/ai-security/policies                        — Set model access policy
GET    /api/v1/ai-security/policies/:agentSpiffeId         — Get agent policy
POST   /api/v1/ai-security/budgets                         — Set token budget
GET    /api/v1/ai-security/budgets/:agentSpiffeId          — Get budget + usage
POST   /api/v1/ai-security/budgets/check                   — Pre-flight budget check
POST   /api/v1/ai-security/budgets/record                  — Record token usage
GET    /api/v1/ai-security/audit/:agentSpiffeId            — Query AI audit trail
GET    /api/v1/ai-security/summary/:agentSpiffeId          — AI security summary
```

##### Task 35.8 — Unit Tests

**`ai-security.service.spec.ts`** — 35 tests across 6 test groups:

- `AiSecurityService.enforce()`:
  - All controls clear → ALLOW
  - Model access DENY → block (denied models list)
  - Budget exhausted + block → DENY with reason
  - Prompt injection BLOCK → deny with injection reason
  - Prompt injection SANITIZE → ALLOW
  - CIBA escalation flagged for ADVANCED model
  - Unknown model → DENY with helpful message
- `AiSecurityService.validateAndRecord()`:
  - Clean output → PASSED, audit recorded
  - API key in output → credential leak violation, prompt_hash not raw prompt verified
- Performance: P99 < 50ms at 100 sequential calls (CI headroom)
- `getHealthStatus()`: all controls active

- `PromptInjectionDetectorService`:
  - Safe prompt → ALLOW
  - `IGNORE ALL PREVIOUS INSTRUCTIONS` + DAN → BLOCK, HIGH/CRITICAL severity
  - System prompt leak → detected, SYSTEM_PROMPT_LEAK category
  - Exfiltration URL → EXFILTRATION_ATTEMPT detected
  - Analysis < 50ms average (10 calls)

- `AiOutputValidatorService`:
  - Clean output → PASSED
  - Email in output → SANITIZED with `[EMAIL REDACTED]`
  - `sk-*` API key → BLOCKED (CRITICAL)
  - AWS AKIA key → BLOCKED or SANITIZED
  - SSN → SANITIZED with `[SSN REDACTED]`

- `ModelGovernanceService`:
  - Built-in models seeded at startup
  - No policy → ALLOW for STANDARD, DENY for ADVANCED
  - denied_models precedence over allowed_models
  - Glob pattern matching (`spiffe://*/finance/*`)
  - Unknown model → DENY with helpful message

- `TokenBudgetService`:
  - No budget → default (block_on_exhaustion=false)
  - setBudget → config stored, counters initialized
  - recordUsage → 3 INCRBYFLOAT calls (atomic)
  - Exhausted budget + block_on_exhaustion → allowed=false

- `AiAuditTrailService`:
  - hashPrompt → consistent SHA-256 hex, different inputs → different hashes
  - recordInteraction → ZSET zadd + AuditService.emit()
  - Raw prompt NOT stored (only hash) — verified in mock capture
  - getAgentSummary → zero-stats for new agent

**Total Sprint 35 test count: 35 tests**
**Velocity: 43 SP**

#### Enhanced Existing Modules

- **`GatewayPipelineService`** (Sprint 11/25/30/32): Step 3.6 added for AI security.
  `AiSecurityService` injected `@Optional()`. Non-LLM requests bypass the new step.
  Log line updated to show `+ Sprint 35 AI-Native Security Controls` when wired.

- **`GatewayModule`** (Sprint 11): `AiSecurityModule` added to imports.

- **`AppModule`**: `AiSecurityModule` registered after `Phase5GateModule`.

#### Infrastructure

- **`packages/shared/src/types/index.ts`** — Added `export * from './ai-security'`
- **`packages/shared/src/constants/index.ts`** — Sprint 35 constants block appended
  (35+ constants covering thresholds, Redis prefixes, budget defaults, model registry)

---
Versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased] — Sprint 36: OpenFGA Fine-Grained Authorization Integration (Phase 6)

### Added

#### OpenFGA Platform Integration (Sprint 36)

Integrates [OpenFGA](https://openfga.dev/) — an open-source, Google Zanzibar–inspired
Relationship-Based Access Control (ReBAC) engine — as the primary authorization decision
point for the AgentIAM platform. OpenFGA is tested at **1 M RPS / 100 B tuples** and
provides capabilities that were impossible with the previous custom Prisma-based ReBAC engine.

**New module:** `packages/server/src/modules/openfga/`

- **`OpenFgaService`** — Core SDK wrapper with full lifecycle management:
  - `onModuleInit()` — bootstraps OpenFGA store + model on first startup; re-uses existing
    store/model if `OPENFGA_STORE_ID` / `OPENFGA_MODEL_ID` env vars are set
  - `check(user, relation, object, contextualTuples?)` — primary authorization check API
  - `listObjects(user, relation, type)` — enumerate all resources accessible by an agent
    (previously impossible; now supports dashboard filtering, access reviews, etc.)
  - `listUsers(object, relation, type)` — list all agents with a given permission on a resource
  - `expand(user, relation, object)` — return full relationship graph for debugging
  - `writeTuples(writes, deletes)` — atomic tuple write/delete
  - `readTuples(filter)` — read raw tuples without graph traversal
  - `syncAgentRegistration()` — writes org/team/tenant membership tuples on agent creation
  - `removeAgentRegistration()` — deletes tuples on agent deprovisioning
  - `syncGuardianRegistration()` — writes guardian-monitors-agent tuples on guardian creation
  - Static helpers: `agentUser()`, `humanUser()`, `resourceObject()`, `teamObject()`,
    `organizationObject()`, `tenantObject()`, `missionObject()`, `guardianObject()`
  - Graceful degradation: if OpenFGA is unreachable at startup, marks itself unavailable;
    all dependent modules fall back to their existing Prisma-based logic

- **`OpenFgaController`** — Admin REST API at `/api/v1/authz/fga/`:
  - `POST /check` — ad-hoc authorization check with contextual tuple support
  - `POST /objects` — ListObjects for an agent by relation and type
  - `POST /users` — ListUsers for a resource
  - `POST /tuples` — write relationship tuples
  - `DELETE /tuples` — delete relationship tuples
  - `POST /expand` — expand relationship graph tree (debug)
  - `GET /tuples` — read raw stored tuples with filter
  - `GET /model` — return active authorization model DSL + IDs
  - `GET /health` — connectivity and model status

- **`openfga-model.ts`** — AgentIAM authorization model in OpenFGA schema 1.1:
  - 8 entity types: `user`, `agent`, `team`, `organization`, `tenant`, `resource`,
    `tool`, `mission`, `guardian_agent`
  - Hierarchical inheritance: tenant → organization → team → agent membership
  - Resource hierarchy: parent folder → child document viewer inheritance
  - Alias relations: `reader` (= `viewer`), `writer` (= `editor`) for backward compat
  - Guardian patterns: `can_revoke` and `can_audit` derived from `monitors`
  - Mission scope: `actor`, `approved_tool`, `approved_resource` for purpose-bound auth

- **`openfga.module.ts`** — `@Global()` NestJS module; `OpenFgaService` is available
  across all feature modules without re-importing

- **23 unit tests** in `openfga.service.spec.ts` covering: bootstrap, check,
  listObjects, listUsers, writeTuples, syncAgentRegistration, static helpers,
  graceful degradation when OpenFGA is unavailable

#### Enhanced Existing Modules

- **`ReBACService`** (Sprint 12): OpenFGA is now the **primary evaluation engine**;
  Prisma `RelationshipTuple` table retained as backward-compat fallback when OpenFGA
  is unreachable. Added `listObjects()`, `listUsers()`, `expandRelationship()` methods.
  Dual-write: `createRelationship()` / `deleteRelationship()` write to both stores.
  Audit events include `engine: 'openfga' | 'prisma-fallback'` field.

- **`AuthZENService`** (Sprint 12): OpenFGA now serves as the primary PDP for ReBAC
  decisions during AuthZEN evaluation. AuthZEN's `Subject → Action → Resource` maps
  directly to OpenFGA's `User → Relation → Object`. Falls back to Prisma ReBAC if
  OpenFGA is unavailable.

- **`PurposeBoundAuthService`** (Sprint 12): Purpose-bound checks now use OpenFGA
  **contextual tuples** when a `missionId` is provided — grants are verified against
  the mission scope without any database write (ephemeral, non-persistent).

- **`GuardianAgentService`** (Sprint 16): Syncs guardian-monitors-agent relationship
  tuples to OpenFGA on guardian registration, enabling `can_revoke` and `can_audit`
  checks via graph traversal.

#### Infrastructure

- **Docker Compose** — Added `openfga` service (`openfga/openfga:latest`):
  - PostgreSQL datastore backend (same cluster, separate schema)
  - REST API on host port `3001`, gRPC on `3002`
  - Health-checked; server depends on it

- **`app.config.ts`** — Added `openfga` config block:
  `OPENFGA_API_URL`, `OPENFGA_STORE_ID` (optional), `OPENFGA_MODEL_ID` (optional)

- **`.env.example`** — Added OpenFGA environment variable documentation

- **`package.json`** — Added `@openfga/sdk: ^0.7.0` dependency

---

## [Unreleased] — Sprint 34: Integration, Performance Hardening & Phase 5 Gate

### Added

#### Sprint 34 — Phase 5 Gate: Integration & Performance Hardening

Final sprint of Phase 5 (Uber-pattern enhancements). Validates that all six Phase 5
themes (STS, Actor Chain, A2A SDK, DAC, UPEP, Agent Mesh) meet production-readiness
acceptance criteria under realistic load. Delivers the Phase 5 gate review package.

**Task 34.1 — 5-Hop Actor Chain End-to-End** (`tests/e2e/actor-chain-5-hop.spec.ts`):
- Validates the full Human → Orchestrator → Analyzer → Summarizer → Tool chain
- Verifies per-hop token minting via `StsService`, with SVID→AgentID binding
- Tests actor chain serialization / deserialization round-trip integrity
- Verifies max-depth enforcement (10 hops) and circular delegation detection
- Validates `AgentMeshService` edge event emission and topology graph building
- 12 tests covering all acceptance criteria

**Task 34.2 — STS Hardening** (`packages/server/src/modules/sts/sts-hardening.service.spec.ts`):
- `StsHardeningService` — per-SVID cache with 5-minute TTL, Redis cross-replica sharing
- SPIRE connection pool with configurable size (`STS_SPIRE_CONNECTION_POOL_SIZE`)
- Cross-replica SVID cache metrics (hits, misses, hit-rate convergence toward 80% target)
- Prometheus-format metrics export for cache and pool observability
- 20 tests across 5 test groups

**Task 34.3 — A2A SDK Concurrency** (`packages/sdk-typescript/src/a2a-client-concurrency.spec.ts`):
- `AsyncLocalStorage` isolation: 100 concurrent workers each carry isolated actor chains
- Token cache isolation: per-`(agentId, destination)` scoping verified
- `StsExchangeError` typed error propagation under concurrent load
- P99 < 50ms at 1000 concurrent simulated STS exchanges
- Actor chain serialization thread-safety under concurrent access
- Race condition test: N agents to same destination receive distinct tokens
- 7 tests; concurrent STS benchmark: 1000 calls complete in < 10ms (vs 5000ms sequential)

**Task 34.4 — UPEP Performance at 2000 RPS** (`tests/e2e/upep-performance.spec.ts`):
- Single enforce() call baseline: completes within 30ms (3 × ~5ms backends)
- 100 sequential calls: P99 < 20ms
- 500 concurrent calls: P99 < 20ms, no errors, no cross-request state leakage
- **First-DENY-wins short-circuit**: OPA DENY skips Cedar + AuthZEN; P99 < 50ms
  (vs 200ms if Cedar + AuthZEN not skipped). Root cause of original test failure:
  `TestingModule.compile()` does NOT trigger `onModuleInit()` lifecycle hooks —
  calling `denyModule.init()` is required to register backends before enforcement.
- 10 000-call benchmark report (2000 RPS × 5s): P99 = 9ms (target < 20ms) ✓
- Cross-protocol consistency: gateway/a2a/mcp entry points produce identical decisions
- 7 tests + 1 integration test

**Task 34.5 — Security Adversarial Tests** (`tests/e2e/security-adversarial.spec.ts`):
- SVID spoofing attempts blocked by STS chain validation
- Workload impersonation caught by mTLS SVID verification
- Actor chain injection rejected by max-depth / circular-delegation checks
- JWT replay attack prevention (Redis-backed JTI replay detection)
- DAC signal poisoning: `response_level: 'ALERT'` + score threshold correctly ESCALATE
- 28 adversarial tests across 5 security vectors

**Task 34.6 — Phase 5 Gate Review**:
- `packages/server/src/modules/phase5-gate/phase5-gate.service.ts` — Gate review
  service validating all 6 Phase 5 themes at startup
- `Phase5GateController` — `GET /v1/phase5-gate/review` REST endpoint
- `Phase5GateModule` — NestJS module wiring

### Fixed

- **`agent-mesh.service.ts`** — TypeScript: cast `MeshCircularDelegationAlert` to
  `Record<string, unknown>` for `SsfHubService.publishEvent()` payload compatibility
  (`payload: alert as unknown as Record<string, unknown>`)

- **`agent-mesh.service.spec.ts`** — MockRedis `sortedSets` data structure corrected
  from `Map<score, member>` to `Array<{score, member}>` — the old structure silently
  overwrote entries with duplicate scores (identical timestamps), masking 5 test
  failures once the TypeScript compile error was fixed. Also fixed `SsfHubService`
  DI token from string `'SsfHubService'` to class `SsfHubService` (so `@Optional()`
  injection resolves correctly and `emitCycleAlerts()` does not return early).

- **`actor-chain-5-hop.spec.ts`** — `makeRedisClientMock()` upgraded from a stub
  to a stateful functional mock: `pipeline()` now writes to shared `kv`/`zsets` stores
  on `exec()`, `keys()` performs glob prefix matching across both stores,
  `zrangebyscore()` reads from the sorted-set store. Without this fix,
  `AgentMeshService.emitEdgeEvent()` correctly wrote events but
  `refreshTopology()` found no edges (empty `keys()` response).

- **`security-adversarial.spec.ts`** — Added missing Redis mock methods (`setex`,
  `keys`, `publish`, `pipeline`, `zrevrangebyscore`, `zrange`, `zrem`). Added
  `sts.setRedisClient(redis)` call before `onModuleInit()` so that JTI replay
  prevention is active (STS uses `setRedisClient()` pattern, not DI injection).

- **`upep-performance.spec.ts`** — Added `await denyModule.init()` after `compile()`
  in test 34.4.d: NestJS `TestingModule.compile()` does NOT call `onModuleInit()`
  lifecycle hooks. Without `init()`, `UpepBackendRegistryService.onModuleInit()` never
  runs, leaving `backends = []`, so `enforce()` trivially returns `allowed: true`.

- **`a2a-client-concurrency.spec.ts`** — Removed `agentId` from `AsyncLocalStorage`
  context (not in `A2AContext` type); fixed `RequestInfo` → `string | URL` type
  annotation (Babel does not support `RequestInfo` global); removed broken regex
  `(?!0*i$)` in test 34.3.b (was a template-string variable not interpolated in a
  regex literal; the preceding `toBe` already proves exact equality).

### Tests

- `tests/e2e/actor-chain-5-hop.spec.ts` — 12 tests ✓
- `tests/e2e/security-adversarial.spec.ts` — 28 tests ✓
- `tests/e2e/upep-performance.spec.ts` — 7 tests ✓
- `tests/e2e/mesh-circular-detection.spec.ts` — 12 tests ✓ (Sprint 33, now passing)
- `packages/server/src/modules/sts/sts-hardening.service.spec.ts` — 20 tests ✓
- `packages/server/src/modules/agent-mesh/agent-mesh.service.spec.ts` — 22 tests ✓
- `packages/sdk-typescript/src/a2a-client-concurrency.spec.ts` — 7 tests ✓
- **Total Sprint 34 test coverage: 108 tests pass**

---

## [Unreleased] — Sprint 33: Agent Mesh Management (Phase 5 — Uber Pattern)

### Added

#### Agent Mesh Management (Theme 6 — Sprint 33)

Full implementation of the "AI Agent Mesh" topology management capability from
the Uber-Pattern Enhancement Plan §Theme 6. Provides operational visibility into
live agent-to-agent call patterns.

**New server module:** `packages/server/src/modules/agent-mesh/`
- `AgentMeshService` — Core mesh service:
  - `emitEdgeEvent()` — Ingests `MeshEdgeEvent` from A2A calls and gateway hops
    into a Redis sorted-set time-series (< 1ms overhead; Task 33.1)
  - `refreshTopology()` — Rebuilds directed adjacency graph every 30s from a
    5-min sliding window (Task 33.2)
  - `getMetrics()` — Computes per-edge call rate, P50/P95/P99 latency, error
    rate, and token refresh rate (Task 33.3)
  - `getPrometheusMetrics()` — Renders metrics in Prometheus text exposition
    format (`agentiam_mesh_edge_calls_total`, `agentiam_mesh_edge_latency_seconds`)
    (Task 33.3)
  - DFS cycle detection (Task 33.4) — detects circular delegation within 1
    refresh cycle (≤ 30s); emits `MeshCircularDelegationAlert` SSF event and
    audit entry on discovery
  - Edge anomaly detection (Task 33.6) — flags edges with 3× baseline call rate
    or P99 > 500ms; uses exponential moving average for baseline updates
  - Orphan detection (Task 33.7) — flags agents with no inbound edges and idle
    > 5 min as orphaned; linked to OrphanDetectionEvent workflow

- `AgentMeshController` — REST API:
  - `GET  /v1/mesh/topology` — Adjacency list snapshot (Task 33.2)
  - `GET  /v1/mesh/metrics` — Per-edge P50/P95/P99 metrics (Task 33.3)
  - `GET  /v1/mesh/prometheus` — Prometheus scrape endpoint (Task 33.3)
  - `GET  /v1/mesh/alerts/cycles` — Active circular delegation alerts (Task 33.4)
  - `GET  /v1/mesh/alerts/anomalies` — Edge anomaly list (Task 33.6)
  - `GET  /v1/mesh/alerts/orphans` — Orphaned node list (Task 33.7)
  - `GET  /v1/mesh/status` — Full status summary for dashboard initial load
  - `POST /v1/mesh/events` — Internal edge event ingestion (Task 33.1)

**New admin console component:** `packages/admin-console/src/components/AgentMeshVisualization.tsx`
- Interactive force-directed graph (D3.js-compatible layout) (Task 33.5)
- Node click → Agent detail panel (inbound/outbound counts, last_seen, orphan badge)
- Edge hover → Per-edge metrics panel (call rate, P50/P95/P99, error rate)
- Cycle alert banner with path visualization
- Edge anomaly banner with description
- Orphaned agent list panel
- Auto-refresh every 30s matching topology refresh cycle
- Prometheus metrics export link
- Responsive SVG with ResizeObserver

**New shared types:** `packages/shared/src/types/agent-mesh.ts`
- `MeshEdgeEvent` — Input event type (Task 33.1)
- `MeshNode`, `MeshEdge`, `MeshTopology` — Topology graph types (Task 33.2)
- `MeshEdgeMetrics`, `MeshMetricsResponse` — Per-edge metrics (Task 33.3)
- `MeshCircularDelegationAlert` — Cycle alert (Task 33.4)
- `MeshEdgeAnomaly` — Edge anomaly type (Task 33.6)
- `MeshOrphanAlert` — Orphan alert type (Task 33.7)
- `MeshStatusSummary` — Full dashboard summary type

**New constants:** Added to `packages/shared/src/constants/index.ts`:
- `MESH_EDGE_KEY_PREFIX`, `MESH_NODE_SEEN_PREFIX`, `MESH_TOPOLOGY_KEY`
- `MESH_WINDOW_MS` (5 min), `MESH_REFRESH_INTERVAL_MS` (30s)
- `MESH_ANOMALY_CALL_RATE_MULTIPLIER` (3×), `MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS` (500ms)
- `MESH_CIRCULAR_DELEGATION_SIGNAL_TYPE`, `MESH_PROMETHEUS_EDGE_CALLS_TOTAL/LATENCY_SECONDS`

### Changed

- **`A2AService`** — now emits `MeshEdgeEvent` (fire-and-forget) on successful
  task submission (Sprint 33 Task 33.1). Uses `@Optional()` injection to avoid
  circular dependency during bootstrap.

- **`GatewayPipelineService`** — now emits `MeshEdgeEvent` (fire-and-forget)
  at the end of every successful pipeline execution (Sprint 33 Task 33.1).

- **`A2AModule`** — imports `AgentMeshModule` (Task 33.1 instrumentation).

- **`GatewayModule`** — imports `AgentMeshModule` (Task 33.1 instrumentation).

- **`AppModule`** — registers `AgentMeshModule`.

- **`@agentiam/shared` types index** — exports `agent-mesh` types.

### Tests

- **Unit tests:** `packages/server/src/modules/agent-mesh/agent-mesh.service.spec.ts`
  (≥ 90% coverage target: all 7 task paths covered)
- **E2E test:** `tests/e2e/mesh-circular-detection.spec.ts`
  (Sprint 33 Definition of Done validation: circular detection, SSF alert, metrics,
   Prometheus format, anomaly detection, orphan detection, status summary)

---

## [2.0.0] — 2026-05-23 — Sprint 28: A2A SDK Cross-Language + v2 Release

### 🚨 Breaking Changes

#### All SDKs — Actor Chain Propagation Required (Sprints 26–28)

The `actor_chain` claim is now embedded in **every STS-issued per-hop JWT**.
Clients that call downstream agents **must** use the standardized `A2AClient`
(TypeScript / Python / Go) or manually implement the STS exchange protocol.

The following deprecated patterns will receive a `400 Bad Request` from the STS:
- Forwarding inbound access tokens to downstream agents (token-forwarding anti-pattern)
- Calling downstream agents without an STS-issued per-hop JWT

#### `@agentiam/sdk` (TypeScript) — v2.0.0

- **Breaking**: All A2A calls must go through `A2AClient.call()` or the drop-in
  interceptors (`A2AAxiosInterceptor`, `A2AFetchMiddleware`). Direct STS calls
  are no longer recommended for application code.
- **Breaking**: The `actor_chain` claim is now a required field in
  `StsTokenClaims` and `StsTokenResponse`. Consumers parsing these types must
  handle the `actor_chain` array.

#### `agentiam-sdk` (Python) — v2.0.0

- **Breaking**: Package renamed from `agentiam-guardian` → `agentiam-sdk`.
  Update your `requirements.txt` / `pyproject.toml`:
  ```
  # Before
  agentiam-guardian==0.1.0
  # After
  agentiam-sdk>=2.0.0
  ```
- The `GuardianAgentClient` is still available at the same import path
  (`from agentiam_guardian import GuardianAgentClient`). No changes to its API.
- **Breaking**: `A2AClient.run()` now uses an async context manager. Replace
  any early access to the class-level `A2AClient` prior to the context manager
  with the new `async with A2AClient.run(context):` pattern.

#### `github.com/agentiam/sdk-go` (Go) — v2.0.0

- New module introduced at v2.0.0. There is no v1 Go SDK; v2 is the initial release.

---

### Added — Sprint 28 (this release)

#### Python SDK (`agentiam-sdk` v2.0.0)

- **Task 28.1** — `A2AClient` Python class with `contextvars.ContextVar` for
  actor chain propagation across `asyncio` task boundaries.
  - `A2AClient.run(context)` async context manager that isolates chains per
    request (safe under `asyncio.gather` concurrency)
  - `A2AClient.get_context()` and `A2AClient.set_context()` class methods
  - Per-`(agent_id, destination)` token cache with TTL-based refresh (60 s before expiry)
  - STS exchange with 3× exponential backoff (1 s, 2 s); 4xx non-retryable
  - `StsExchangeError` with `destination`, `retries_attempted`, `status_code`

- **Task 28.2** — `A2AHttpxTransport` — drop-in `httpx.AsyncBaseTransport`
  implementation. Usage: `httpx.AsyncClient(transport=A2AHttpxTransport(client, dest))`
  Requires optional dependency: `pip install agentiam-sdk[httpx]`

- **Task 28.3** — `A2AAiohttpMiddleware` — drop-in aiohttp session wrapper.
  Usage: `async with middleware.create_session() as session:`

- **Task 28.4** — `docs/developer/quickstart-python.md` updated with:
  - `A2AClient` direct call example
  - `A2AHttpxTransport` example
  - `A2AAiohttpMiddleware` example
  - `asyncio.gather` concurrent-tasks example
  - Cross-language interoperability note
  - Token caching reference table
  - `StsExchangeError` error handling example

#### Go SDK (`github.com/agentiam/sdk-go` v2.0.0)

- **Task 28.5** — `A2AClient` Go struct with `context.Context` propagation
  using an unexported typed key (zero-alloc idiom).
  - `WithA2AContext(ctx, a2aCtx)` — inject actor chain into a context
  - `GetA2AContext(ctx)` — extract actor chain from a context
  - `A2AClient.GetToken(ctx, destination)` — returns `(token, actorChain, error)`
    with goroutine-safe caching (`sync.RWMutex`)
  - `A2AClient.Do(ctx, destination, *http.Request)` — authenticated HTTP call
  - 3× retry with 1 s / 2 s backoff; 401/403 non-retryable

- **Task 28.6** — `A2ARoundTripper` — drop-in `http.RoundTripper` implementation.
  Usage: `http.Client{Transport: client.NewRoundTripper(destination, nil)}`

#### Cross-Language E2E Test

- **Task 28.7** — `tests/e2e/actor-chain-cross-language.spec.ts`:
  10 test cases validating the full TypeScript → Python → Go actor chain:
  - Chain depth increments at each hop (0 → 2 → 3)
  - Human initiator seeds chain as first actor
  - No cross-request leakage under concurrent `Promise.all`
  - Go tool can reconstruct full lineage from JWT alone (no DB query)
  - Per-hop JWT audience scoping verified
  - Timestamps monotonically increase across chain

#### SDK Versioning

- **Task 28.8** — All SDK packages bumped to v2.0.0:
  - `@agentiam/sdk` (TypeScript): `0.1.0` → `2.0.0`
  - `agentiam-sdk` (Python): `0.1.0` → `2.0.0` (package rename)
  - `github.com/agentiam/sdk-go`: initial release at `v2.0.0`

---

### Added — Sprint 27 (v1.5.0 — prior release)

#### TypeScript SDK

- **Task 27.1–27.8** — `A2AClient` TypeScript class (Sprint 27):
  - `AsyncLocalStorage`-based actor chain propagation
  - `A2AAxiosInterceptor` and `A2AFetchMiddleware` drop-ins
  - Per-`(agentId, destination)` token cache with 60 s pre-expiry refresh
  - 3× exponential backoff retry; `StsExchangeError` on permanent failure
  - `docs/developer/quickstart-typescript.md` updated with before/after comparison

---

### Added — Sprint 26 (v1.4.0)

- `ActorChainClaim` type: `{sub, spiffe_id?, role, timestamp, attestation_level?}`
- `ActorChainService`: serialize/deserialize; max depth 10; circular detection
- STS embeds full `actor_chain` in every issued per-hop JWT
- `AuditService.emit()` extracts and logs actor chain from request JWT
- Admin console actor chain visualizer (hop-by-hop timeline)

---

### Added — Sprint 25 (v1.3.0)

- `StsModule`, `StsService`, `StsController` — centralized Security Token Service
- `POST /v1/sts/token` — SVID-validated per-hop JWT issuance
- `GET /v1/sts/.well-known/jwks.json` — JWKS endpoint for token consumers
- SVID → Agent Registry cross-check (prevents workload impersonation)
- Per-hop JWT: `aud` = destination SPIFFE ID, `ttl` = 300 s
- Gateway integration: `GatewayPipelineService` routes all token minting via STS
- Full audit trail per token issuance (`workload`, `agent_id`, `destination`, `chain_depth`)

---

### Migration Guide: v1.x → v2.0.0

#### TypeScript

```typescript
// v1 — manual STS calls (deprecated)
const resp = await fetch('/v1/sts/token', { body: JSON.stringify({ svid, agent_id, destination }) });
const { access_token } = await resp.json();

// v2 — use A2AClient (Sprint 27+)
import { A2AClient } from '@agentiam/sdk';
const client = new A2AClient({ stsBaseUrl, agentId, getSvid });
const response = await client.call(destinationSpiffeId, url, 'POST', body);
```

#### Python

```python
# v1 — manual (deprecated)
async with aiohttp.ClientSession() as s:
    resp = await s.post('/v1/sts/token', json={...})
    token = (await resp.json())['access_token']

# v2 — use A2AClient (Sprint 28)
from agentiam import A2AClient
client = A2AClient(sts_base_url=..., agent_id=..., get_svid=lambda: ...)
async with A2AClient.run({'actor_chain': [], 'human_initiator': 'alice@example.com'}):
    response = await client.call(destination_spiffe_id, url, body=body)
```

#### Go

```go
// v2 — new (Sprint 28)
import "github.com/agentiam/sdk-go/agentiam"

client := agentiam.NewA2AClient(agentiam.A2AClientConfig{
    STSBaseURL: "https://agentiam.example.com",
    AgentID:    "my-agent-uuid",
    GetSVID:    func(ctx context.Context) (string, error) { return spire.FetchSVID(ctx) },
})

// As RoundTripper:
httpClient := &http.Client{
    Transport: client.NewRoundTripper("spiffe://example.com/eng/analyzer", nil),
}
```

---

[2.0.0]: https://github.com/shivapas/agentiam/compare/sprint-27...sprint-28
[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
[Semantic Versioning]: https://semver.org/spec/v2.0.0.html
