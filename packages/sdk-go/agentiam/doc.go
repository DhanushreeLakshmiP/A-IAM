// Package agentiam provides the AgentIAM SDK for Go.
//
// Sprint 28 (Phase 5): Standardized A2A Client with automatic actor chain
// propagation via context.Context.
//
// Quick start:
//
//	client := agentiam.NewA2AClient(agentiam.A2AClientConfig{
//	    STSBaseURL: "https://agentiam.example.com",
//	    AgentID:    "my-agent-uuid",
//	    GetSVID: func(ctx context.Context) (string, error) {
//	        return spireClient.FetchJWTSVID(ctx), nil
//	    },
//	})
//
//	// Use as RoundTripper:
//	httpClient := &http.Client{
//	    Transport: client.NewRoundTripper(
//	        "spiffe://example.com/eng/analyzer",
//	        nil,
//	    ),
//	}
package agentiam
