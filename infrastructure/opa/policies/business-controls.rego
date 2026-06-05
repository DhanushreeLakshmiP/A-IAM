# AgentIAM Business-Level Controls Policy — Sprint 32, Task 32.5
#
# Implements Uber-pattern business-level control policies for the Unified Policy
# Enforcement Plane (UPEP). These policies express cross-cutting business rules
# that apply uniformly across gateway, A2A, and MCP protocol entry points.
#
# Policy categories (Task 32.5 acceptance criteria):
#   1. Purpose-binding enforcement  — purpose mismatch → DENY
#   2. Data classification limits   — PHI access by non-healthcare agent → DENY
#   3. Session financial caps       — session spend > threshold → DENY
#
# This file is evaluated by the UPEP OPA backend adapter (OpaBackend in
# upep-backend-registry.service.ts). It participates in the priority-ordered
# evaluation: OPA (1) → Cedar (2) → AuthZEN (3). A DENY here short-circuits
# the remaining backends.
#
# Hot-reload: UpepBackendRegistryService watches the policies/ directory and
# triggers OpaBackend.reload() on file change (≤ 30s, Task 31.6).
#
# Input schema (PolicyEvaluationRequest flattened by OpaBackend adapter):
#   input.agentId          string   — agent UUID or SPIFFE ID
#   input.resource         string   — target resource identifier
#   input.action           string   — semantic action (read/write/execute/delete)
#   input.agent            object   — agent attributes from registry
#   input.context          object   — additional context (purpose, data_classification,
#                                     session_spend_usd, protocol_source, actor_chain, etc.)
#
# Deploy as OPA sidecar: opa run --server --addr :8181 policies/

package agentiam.business_controls

import rego.v1

default allow := false
default reason := "Business controls: no matching allow rule (default deny)"

# ─── Purpose-Binding Enforcement (Task 32.5) ─────────────────────────────────
#
# Uber pattern: operations must declare a purpose that matches the resource's
# allowed purposes. This prevents agent scope creep and enforces data minimization.
#
# Rule: If the resource has declared allowed purposes and the request purpose
#       is not in that list — DENY.
#
# Configuration: resource_allowed_purposes maps resource prefixes to permitted purposes.

resource_allowed_purposes := {
    "gateway:/v1/phi":    {"healthcare-diagnosis", "patient-care", "clinical-research"},
    "gateway:/v1/pci":    {"payment-processing", "fraud-detection", "financial-audit"},
    "gateway:/v1/data":   {"analytics", "reporting", "compliance-audit", "engineering"},
    "a2a:agent:":         {"orchestration", "task-delegation", "tool-invocation", "monitoring"},
    "mcp:tool:":          {"tool-invocation", "code-analysis", "data-access", "monitoring"},
}

# Determine the declared purpose (from request context)
declared_purpose := input.context.purpose if {
    is_string(input.context.purpose)
    count(input.context.purpose) > 0
} else := ""

# Find the allowed purposes for the requested resource
applicable_purpose_set contains purposes if {
    some prefix, purposes in resource_allowed_purposes
    startswith(input.resource, prefix)
}

# DENY: Resource has purpose restrictions but request has no declared purpose
deny_purpose_missing contains msg if {
    count(applicable_purpose_set) > 0
    count(declared_purpose) == 0
    restrictions := {p | some p in resource_allowed_purposes[_]}
    msg := sprintf(
        "Purpose-binding: resource '%v' requires a declared purpose. No purpose declared.",
        [input.resource],
    )
}

# DENY: Declared purpose does not match any allowed purpose for this resource
deny_purpose_mismatch contains msg if {
    count(applicable_purpose_set) > 0
    count(declared_purpose) > 0
    some allowed_set in applicable_purpose_set
    not declared_purpose in allowed_set
    allowed_list := concat(", ", allowed_set)
    msg := sprintf(
        "Purpose-binding: purpose '%v' not permitted for resource '%v'. Allowed: [%v]",
        [declared_purpose, input.resource, allowed_list],
    )
}

# ─── Data Classification Limits (Task 32.5) ──────────────────────────────────
#
# Uber pattern: PHI (Protected Health Information) and PCI (Payment Card Industry)
# data may only be accessed by agents that have been explicitly classified for
# healthcare or financial domains respectively.
#
# The data_classification is supplied by the UPEP adapter from the resource
# metadata. Agent classification is derived from the agent type + allowed_resources.

# DENY: PHI resource accessed by non-healthcare-classified agent
deny_phi_access contains msg if {
    input.context.data_classification == "PHI"
    not agent_is_healthcare_classified
    msg := "Data classification: PHI access requires a healthcare-classified agent"
}

# DENY: PCI resource accessed by non-financial-classified agent
deny_pci_access contains msg if {
    input.context.data_classification == "PCI"
    not agent_is_financial_classified
    msg := "Data classification: PCI data access requires a financial-classified agent"
}

# DENY: CONFIDENTIAL data cannot be written by OBSERVATION_ONLY agents
deny_confidential_write contains msg if {
    input.context.data_classification in {"CONFIDENTIAL", "PHI", "PCI"}
    input.action in {"write", "delete", "update", "create"}
    input.agent.autonomy_level == "OBSERVATION_ONLY"
    msg := sprintf(
        "Data classification: OBSERVATION_ONLY agents cannot write %v data",
        [input.context.data_classification],
    )
}

# Helper: agent is healthcare-classified if its type or allowed_resources
# indicate healthcare domain access
agent_is_healthcare_classified if {
    some resource in input.agent.allowed_resources
    contains(resource, "phi")
}

agent_is_healthcare_classified if {
    contains(input.agent.agent_type, "healthcare")
}

agent_is_healthcare_classified if {
    contains(input.agent.agent_type, "clinical")
}

agent_is_financial_classified if {
    some resource in input.agent.allowed_resources
    contains(resource, "pci")
}

agent_is_financial_classified if {
    some resource in input.agent.allowed_resources
    contains(resource, "payment")
}

agent_is_financial_classified if {
    contains(input.agent.agent_type, "financial")
}

# ─── Session Financial Caps (Task 32.5) ──────────────────────────────────────
#
# Uber pattern: Agents accumulate a session_spend_usd value through LLM API calls
# and tool invocations. The UPEP evaluates this against per-risk-tier thresholds
# to prevent runaway cost from compromised or misbehaving agents.
#
# Thresholds (configurable; hard-coded here for sprint delivery):
#   CRITICAL:  $5.00/session
#   HIGH:      $10.00/session
#   MEDIUM:    $25.00/session
#   LOW:       $50.00/session
#   (default): $100.00/session

session_spend_thresholds := {
    "CRITICAL": 5.00,
    "HIGH":     10.00,
    "MEDIUM":   25.00,
    "LOW":      50.00,
}

default_session_threshold := 100.00

# Current session spend from context
current_session_spend := input.context.session_spend_usd if {
    is_number(input.context.session_spend_usd)
} else := 0

# Applicable threshold for this agent's risk tier
applicable_threshold := session_spend_thresholds[input.agent.risk_tier] if {
    input.agent.risk_tier in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
} else := default_session_threshold

# DENY: Session spend exceeds threshold for this risk tier
deny_session_cap contains msg if {
    current_session_spend > applicable_threshold
    msg := sprintf(
        "Session financial cap: spend $%.2f exceeds $%.2f limit for %v-risk agent",
        [current_session_spend, applicable_threshold, input.agent.risk_tier],
    )
}

# ─── Actor Chain Depth Limit (Task 32.5 — bonus business control) ───────────
#
# Prevent excessively deep delegation chains that could indicate circular
# delegation or runaway orchestration.

max_actor_chain_depth := 10

deny_chain_too_deep contains msg if {
    count(input.context.actor_chain) > max_actor_chain_depth
    msg := sprintf(
        "Actor chain depth %v exceeds maximum allowed depth %v",
        [count(input.context.actor_chain), max_actor_chain_depth],
    )
}

# ─── Aggregate Deny Set ───────────────────────────────────────────────────────

deny := deny_purpose_missing | deny_purpose_mismatch |
        deny_phi_access | deny_pci_access | deny_confidential_write |
        deny_session_cap | deny_chain_too_deep

# ─── Allow Rule ───────────────────────────────────────────────────────────────

allow if {
    count(deny) == 0
}

reason := concat("; ", deny) if {
    count(deny) > 0
}

reason := "Business controls: all checks passed" if {
    count(deny) == 0
    allow
}
