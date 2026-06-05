// This file exposes internal helpers for use by external test packages.
// It is compiled only during `go test` because of the _test.go suffix.
// Package declaration uses the main package name (not agentiam_test) so that
// unexported fields remain accessible.
package agentiam

import "net/http"

// NewA2AClientForTest creates an A2AClient with the given config and an
// explicit HTTP client used for all STS calls.
// This is the test-only entry point that bypasses the unexported httpClient field.
func NewA2AClientForTest(config A2AClientConfig, httpCl *http.Client) *A2AClient {
	config.httpClient = httpCl
	return NewA2AClient(config)
}
