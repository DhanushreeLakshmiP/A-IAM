# AgentIAM Authorization Policy — Sprint 6 Task 6.7
#
# OPA/Rego ABAC policy for AI agent access control.
# Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 8):
# Policies SHALL be versioned, reviewable, and consistently evaluated.
#
# Deploy as OPA sidecar: opa run --server --addr :8181 policies/

package agentiam.authz

import rego.v1

default allow := false
default reason := "No matching policy (default deny)"

# ─── Deny Rules (evaluated first) ────────────────────────────────────────────

# Deny deprovisioned/quarantined agents
deny contains msg if {
    input.agent.status in {"DEPROVISIONED", "QUARANTINED"}
    msg := sprintf("Agent status %v is not authorized", [input.agent.status])
}

# Production agents require at least STANDARD attestation
deny contains msg if {
    input.agent.deployment_environment == "PRODUCTION"
    input.agent.attestation_level == "BASIC"
    msg := "Production agents require at least STANDARD attestation level"
}

# CRITICAL risk agents require HIGH attestation
deny contains msg if {
    input.agent.risk_tier == "CRITICAL"
    input.agent.attestation_level != "HIGH"
    msg := "CRITICAL risk agents require HIGH attestation level"
}

# Observation-only agents cannot perform write operations
deny contains msg if {
    input.agent.autonomy_level == "OBSERVATION_ONLY"
    input.action in {"write", "delete", "update", "create", "execute"}
    msg := "OBSERVATION_ONLY agents can only perform read operations"
}

# Agents cannot access tools outside their capability manifest
deny contains msg if {
    count(input.agent.allowed_tools) > 0
    not resource_in_allowed(input.resource, input.agent.allowed_tools)
    startswith(input.resource, "tool:")
    msg := sprintf("Agent not authorized for tool: %v", [input.resource])
}

# Agents cannot access resources outside their capability manifest
deny contains msg if {
    count(input.agent.allowed_resources) > 0
    not resource_in_allowed(input.resource, input.agent.allowed_resources)
    not startswith(input.resource, "tool:")
    msg := sprintf("Agent not authorized for resource: %v", [input.resource])
}

# ─── Allow Rules ──────────────────────────────────────────────────────────────

# Allow if no deny rules matched and agent has valid attestation
allow if {
    count(deny) == 0
    input.agent.attestation_level in {"BASIC", "STANDARD", "HIGH"}
}

reason := concat("; ", deny) if {
    count(deny) > 0
}

reason := "Allowed by ABAC policy" if {
    count(deny) == 0
    allow
}

# ─── Helper Rules ────────────────────────────────────────────────────────────

resource_in_allowed(resource, allowed) if {
    some tool in allowed
    resource == tool
}

resource_in_allowed(resource, allowed) if {
    some pattern in allowed
    endswith(pattern, "/*")
    prefix := trim_suffix(pattern, "/*")
    startswith(resource, prefix)
}
