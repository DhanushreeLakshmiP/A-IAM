# AgentIAM Go SDK Quickstart

*Sprint 24 Task 24.3 — SDK Quickstarts*

This guide shows how to register an AI agent, obtain a short-lived credential,
and make an authenticated API call using the AgentIAM Go SDK.

## Prerequisites

- Go 1.22+
- A running AgentIAM instance (see [Deployment Guide](deployment-guide.md))

## Installation

```bash
go get github.com/agentiam/sdk-go
```

## 1. Initialize the Client

```go
package main

import (
    "context"
    "log"

    agentiam "github.com/agentiam/sdk-go"
)

func main() {
    // In production, SPIRE injects mTLS certificates via the Workload API.
    // SPIFFE_CERT_PATH, SPIFFE_KEY_PATH, and SPIFFE_CA_PATH are set
    // automatically by the SPIRE agent sidecar injector in Kubernetes.
    client, err := agentiam.NewClient(agentiam.Config{
        BaseURL: "https://agentiam.example.com",
        TLSCert: os.Getenv("SPIFFE_CERT_PATH"),
        TLSKey:  os.Getenv("SPIFFE_KEY_PATH"),
        TLSCA:   os.Getenv("SPIFFE_CA_PATH"),
    })
    if err != nil {
        log.Fatal(err)
    }
    defer client.Close()
    // ...
}
```

## 2. Register an Agent

```go
ctx := context.Background()

agent, err := client.Agents.Register(ctx, &agentiam.RegisterAgentRequest{
    Name:            "order-fulfillment-agent",
    Purpose:         "Processes and fulfills e-commerce orders",
    HumanSponsorID:  "user-789",
    Team:            "commerce",
    AgentType:       "order-fulfillment",
    Capabilities: []agentiam.Capability{
        {Action: "read", Resource: "orders", Scope: "commerce:orders:read"},
        {Action: "write", Resource: "shipments", Scope: "commerce:shipments:write"},
    },
    DeploymentEnvironment: "production",
    ExpirationPolicy: &agentiam.ExpirationPolicy{MaxTTLHours: 720},
})
if err != nil {
    log.Fatal(err)
}

log.Printf("Agent registered: %s", agent.SpiffeID)
// Output: spiffe://agentiam.example.com/commerce/order-fulfillment/order-fulfillment-agent
```

## 3. Obtain a Short-Lived Credential

```go
// SPIRE injects credentials automatically in Kubernetes via workload API.
// For local development:
cred, err := client.Credentials.Exchange(ctx, &agentiam.CredentialExchangeRequest{
    AgentID:    agent.ID,
    Audience:   "https://api.example.com",
    TTLSeconds: 3600,
})
if err != nil {
    log.Fatal(err)
}

log.Printf("Token type: %s, expires: %s", cred.TokenType, cred.ExpiresAt)
```

## 4. Make an Authenticated API Call via the Gateway

```go
gateway, err := agentiam.NewGatewayClient(agentiam.GatewayConfig{
    GatewayURL: "https://gateway.agentiam.example.com",
    Credential: cred,
})
if err != nil {
    log.Fatal(err)
}

resp, err := gateway.Invoke(ctx, &agentiam.GatewayRequest{
    TargetURL: "https://api.example.com/v1/orders",
    Method:    "GET",
    TransactionContext: &agentiam.TransactionContext{
        Purpose:          "order-fulfillment-batch",
        RequestedScopes:  []string{"commerce:orders:read"},
    },
})
if err != nil {
    var cibaErr *agentiam.CIBARequiredError
    if errors.As(err, &cibaErr) {
        log.Printf("Human approval required. Auth request ID: %s", cibaErr.AuthReqID)
        // Handle CIBA approval flow...
    }
    log.Fatal(err)
}

log.Printf("Response status: %d", resp.StatusCode)
```

## 5. List Agents with Filtering

```go
page, err := client.Agents.List(ctx, &agentiam.ListAgentsRequest{
    Team:   "commerce",
    Status: agentiam.AgentStatusActive,
    Limit:  50,
    Cursor: "",
})
if err != nil {
    log.Fatal(err)
}

for _, a := range page.Items {
    log.Printf("%s — %s", a.SpiffeID, a.Purpose)
}
```

## 6. Deprovision an Agent

```go
err = client.Agents.Deprovision(ctx, &agentiam.DeprovisionRequest{
    AgentID: agent.ID,
    Mode:    agentiam.DeprovisionSoft,
    Reason:  "Project completed",
})
if err != nil {
    log.Fatal(err)
}
```

## Reference

- Full Go API reference: `packages/sdk-go/README.md`
- [Architecture Guide](architecture-guide.md)
- [Deployment Guide](deployment-guide.md)
- [TypeScript Quickstart](quickstart-typescript.md)
- [Python Quickstart](quickstart-python.md)
