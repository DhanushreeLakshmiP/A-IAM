// Package agentiam_test contains comprehensive tests for the AgentIAM A2A Client SDK.
//
// Sprint 28 (Phase 5 — Uber-pattern Enhancement): Tests for the standardized
// A2A Client covering context propagation, token caching, retry logic, header
// injection, goroutine-safety, and token eviction.
package agentiam_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/agentiam/sdk-go/agentiam"
)

// ─── Helpers ──────────────────────────────────────────────────────────────────

// staticSVID returns a GetSVID function that always returns the given string.
func staticSVID(svid string) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		return svid, nil
	}
}

// errorSVID returns a GetSVID function that always returns an error.
func errorSVID(msg string) func(ctx context.Context) (string, error) {
	return func(ctx context.Context) (string, error) {
		return "", fmt.Errorf(msg)
	}
}

// buildStsResponse builds a valid StsTokenResponse JSON body.
// expiresIn is seconds from now.
func buildStsResponse(token string, expiresIn int, chain []agentiam.ActorChainEntry) []byte {
	resp := agentiam.StsTokenResponse{
		AccessToken: token,
		TokenType:   "Bearer",
		ExpiresIn:   expiresIn,
		ActorChain:  chain,
		JTI:         "test-jti-" + token,
		IssuedAt:    time.Now().Unix(),
	}
	b, _ := json.Marshal(resp)
	return b
}

// newTestClient creates an A2AClient pointed at the given test server URL.
// The optional httpClient is used for STS calls; pass nil to use defaults.
func newTestClient(stsURL string, getSVID func(context.Context) (string, error), httpCl *http.Client) *agentiam.A2AClient {
	return agentiam.NewA2AClientForTest(agentiam.A2AClientConfig{
		STSBaseURL:                      stsURL,
		AgentID:                         "test-agent-uuid",
		GetSVID:                         getSVID,
		MaxRetries:                      3,
		TokenRefreshBeforeExpirySeconds: 60,
	}, httpCl)
}

// ─── Context Helper Tests ─────────────────────────────────────────────────────

// TestWithAndGetA2AContext verifies that WithA2AContext stores and GetA2AContext
// retrieves the A2AContext without modification.
func TestWithAndGetA2AContext(t *testing.T) {
	chain := []agentiam.ActorChainEntry{
		{Sub: "user-001", Role: "human", Timestamp: 1000},
		{Sub: "agent-001", SpiffeID: "spiffe://example.com/a", Role: "agent", Timestamp: 1001},
	}
	original := agentiam.A2AContext{
		ActorChain:     chain,
		HumanInitiator: "user-001",
	}

	ctx := context.Background()
	ctx = agentiam.WithA2AContext(ctx, original)

	got, ok := agentiam.GetA2AContext(ctx)
	if !ok {
		t.Fatal("GetA2AContext: expected ok=true, got false")
	}
	if got.HumanInitiator != original.HumanInitiator {
		t.Errorf("HumanInitiator: got %q, want %q", got.HumanInitiator, original.HumanInitiator)
	}
	if len(got.ActorChain) != len(original.ActorChain) {
		t.Fatalf("ActorChain length: got %d, want %d", len(got.ActorChain), len(original.ActorChain))
	}
	for i, entry := range got.ActorChain {
		if entry.Sub != original.ActorChain[i].Sub {
			t.Errorf("ActorChain[%d].Sub: got %q, want %q", i, entry.Sub, original.ActorChain[i].Sub)
		}
		if entry.Role != original.ActorChain[i].Role {
			t.Errorf("ActorChain[%d].Role: got %q, want %q", i, entry.Role, original.ActorChain[i].Role)
		}
	}
}

// TestGetA2AContext_Missing verifies that GetA2AContext returns false when
// no A2AContext has been stored in the context.
func TestGetA2AContext_Missing(t *testing.T) {
	ctx := context.Background()
	got, ok := agentiam.GetA2AContext(ctx)
	if ok {
		t.Error("GetA2AContext: expected ok=false on plain context, got true")
	}
	if got.HumanInitiator != "" || len(got.ActorChain) != 0 {
		t.Error("GetA2AContext: expected zero A2AContext, got non-zero")
	}
}

// TestWithA2AContext_Overwrites verifies that a second WithA2AContext call
// shadows the first (innermost value wins in context chain).
func TestWithA2AContext_Overwrites(t *testing.T) {
	first := agentiam.A2AContext{HumanInitiator: "first"}
	second := agentiam.A2AContext{HumanInitiator: "second"}

	ctx := context.Background()
	ctx = agentiam.WithA2AContext(ctx, first)
	ctx = agentiam.WithA2AContext(ctx, second)

	got, ok := agentiam.GetA2AContext(ctx)
	if !ok {
		t.Fatal("GetA2AContext: expected ok=true")
	}
	if got.HumanInitiator != "second" {
		t.Errorf("expected HumanInitiator=%q, got %q", "second", got.HumanInitiator)
	}
}

// ─── Token Caching Tests ──────────────────────────────────────────────────────

// TestTokenCaching_NoRedundantSTSCalls verifies that a second GetToken call for
// the same destination within the TTL does NOT hit the STS server again.
func TestTokenCaching_NoRedundantSTSCalls(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("token-abc", 3600, nil))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid-test"), srv.Client())
	ctx := context.Background()
	dest := "spiffe://example.com/analyzer"

	tok1, _, err := client.GetToken(ctx, dest)
	if err != nil {
		t.Fatalf("GetToken (call 1): %v", err)
	}
	tok2, _, err := client.GetToken(ctx, dest)
	if err != nil {
		t.Fatalf("GetToken (call 2): %v", err)
	}

	if tok1 != tok2 {
		t.Errorf("expected same token on second call; got %q vs %q", tok1, tok2)
	}
	if callCount.Load() != 1 {
		t.Errorf("STS called %d times, want 1", callCount.Load())
	}
}

// TestTokenCaching_IsCached verifies IsCached returns true after a successful
// GetToken and false before any call.
func TestTokenCaching_IsCached(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("cached-token", 3600, nil))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid-test"), srv.Client())
	dest := "spiffe://example.com/target"

	if client.IsCached(dest) {
		t.Error("IsCached: expected false before any GetToken call")
	}

	_, _, err := client.GetToken(context.Background(), dest)
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}

	if !client.IsCached(dest) {
		t.Error("IsCached: expected true after successful GetToken")
	}
}

// TestTokenRefresh_NearExpiry verifies that a token near expiry triggers a fresh
// STS exchange even though the token has not yet expired.
func TestTokenRefresh_NearExpiry(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		// First call: short TTL (30 s) — within the 60 s refresh window.
		// Second call: long TTL.
		if n == 1 {
			w.Write(buildStsResponse("short-lived-token", 30, nil))
		} else {
			w.Write(buildStsResponse("refreshed-token", 3600, nil))
		}
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid-test"), srv.Client())
	ctx := context.Background()
	dest := "spiffe://example.com/short"

	tok1, _, err := client.GetToken(ctx, dest)
	if err != nil {
		t.Fatalf("GetToken (call 1): %v", err)
	}
	if tok1 != "short-lived-token" {
		t.Errorf("expected short-lived-token, got %q", tok1)
	}

	// Second call should detect near-expiry and refresh.
	tok2, _, err := client.GetToken(ctx, dest)
	if err != nil {
		t.Fatalf("GetToken (call 2): %v", err)
	}
	if tok2 != "refreshed-token" {
		t.Errorf("expected refreshed-token after near-expiry refresh, got %q", tok2)
	}
	if callCount.Load() != 2 {
		t.Errorf("STS called %d times, want 2", callCount.Load())
	}
}

// ─── Token Eviction Tests ─────────────────────────────────────────────────────

// TestEvictToken verifies that EvictToken removes the cache entry and forces a
// fresh STS exchange on the next call.
func TestEvictToken(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse(fmt.Sprintf("token-%d", n), 3600, nil))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid-test"), srv.Client())
	ctx := context.Background()
	dest := "spiffe://example.com/evict-target"

	tok1, _, _ := client.GetToken(ctx, dest)
	if tok1 != "token-1" {
		t.Fatalf("expected token-1, got %q", tok1)
	}
	if client.CacheSize() != 1 {
		t.Errorf("CacheSize after first GetToken: got %d, want 1", client.CacheSize())
	}

	client.EvictToken(dest)

	if client.IsCached(dest) {
		t.Error("IsCached after EvictToken: expected false")
	}
	if client.CacheSize() != 0 {
		t.Errorf("CacheSize after EvictToken: got %d, want 0", client.CacheSize())
	}

	tok2, _, _ := client.GetToken(ctx, dest)
	if tok2 != "token-2" {
		t.Fatalf("expected token-2 after eviction, got %q", tok2)
	}
	if callCount.Load() != 2 {
		t.Errorf("STS called %d times, want 2", callCount.Load())
	}
}

// ─── Retry & Error Tests ──────────────────────────────────────────────────────

// TestRetry_ExponentialBackoff_On5xx verifies that the client retries on 5xx
// errors and eventually returns StsExchangeError after MaxRetries.
func TestRetry_ExponentialBackoff_On5xx(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte(`{"error":"internal server error"}`))
	}))
	defer srv.Close()

	// Use MaxRetries=3 and tiny backoff by overriding the http client (server is
	// already fast; the backoff durations are 0s, 1s, 2s but we keep MaxRetries=3
	// and accept the test taking ~3s; for speed we use MaxRetries=2 below).
	client := agentiam.NewA2AClientForTest(agentiam.A2AClientConfig{
		STSBaseURL:                      srv.URL,
		AgentID:                         "test-agent",
		GetSVID:                         staticSVID("svid"),
		MaxRetries:                      2,
		TokenRefreshBeforeExpirySeconds: 60,
	}, srv.Client())

	start := time.Now()
	_, _, err := client.GetToken(context.Background(), "spiffe://example.com/target")
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("expected error, got nil")
	}
	stsErr, ok := err.(*agentiam.StsExchangeError)
	if !ok {
		t.Fatalf("expected *StsExchangeError, got %T: %v", err, err)
	}
	if stsErr.StatusCode != http.StatusInternalServerError {
		t.Errorf("StatusCode: got %d, want %d", stsErr.StatusCode, http.StatusInternalServerError)
	}
	if stsErr.RetriesAttempted != 2 {
		t.Errorf("RetriesAttempted: got %d, want 2", stsErr.RetriesAttempted)
	}
	if callCount.Load() != 2 {
		t.Errorf("STS call count: got %d, want 2", callCount.Load())
	}
	// Backoff for 2 retries: attempt 0 immediate, attempt 1 after 1s → total ≥ 1s.
	if elapsed < 900*time.Millisecond {
		t.Errorf("elapsed %v; expected at least ~1s for exponential backoff", elapsed)
	}
}

// TestNoRetry_On401 verifies that the client does NOT retry on a 401 response
// and returns StsExchangeError immediately.
func TestNoRetry_On401(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"message":"invalid svid"}`))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("bad-svid"), srv.Client())

	_, _, err := client.GetToken(context.Background(), "spiffe://example.com/secured")

	if err == nil {
		t.Fatal("expected error on 401, got nil")
	}
	stsErr, ok := err.(*agentiam.StsExchangeError)
	if !ok {
		t.Fatalf("expected *StsExchangeError, got %T: %v", err, err)
	}
	if stsErr.StatusCode != http.StatusUnauthorized {
		t.Errorf("StatusCode: got %d, want 401", stsErr.StatusCode)
	}
	if callCount.Load() != 1 {
		t.Errorf("STS should be called exactly once on 401, got %d calls", callCount.Load())
	}
}

// TestNoRetry_On403 verifies that the client does NOT retry on a 403 response.
func TestNoRetry_On403(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callCount.Add(1)
		w.WriteHeader(http.StatusForbidden)
		w.Write([]byte(`{"message":"forbidden"}`))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid"), srv.Client())

	_, _, err := client.GetToken(context.Background(), "spiffe://example.com/forbidden")

	if err == nil {
		t.Fatal("expected error on 403, got nil")
	}
	stsErr, ok := err.(*agentiam.StsExchangeError)
	if !ok {
		t.Fatalf("expected *StsExchangeError, got %T", err)
	}
	if stsErr.StatusCode != http.StatusForbidden {
		t.Errorf("StatusCode: got %d, want 403", stsErr.StatusCode)
	}
	if callCount.Load() != 1 {
		t.Errorf("STS should be called exactly once on 403, got %d calls", callCount.Load())
	}
}

// TestStsExchangeError_ErrorString verifies the StsExchangeError.Error() method
// produces informative output with and without an HTTP status code.
func TestStsExchangeError_ErrorString(t *testing.T) {
	t.Run("with_status_code", func(t *testing.T) {
		err := &agentiam.StsExchangeError{
			Destination:      "spiffe://example.com/target",
			RetriesAttempted: 3,
			Cause:            "HTTP 503: service unavailable",
			StatusCode:       503,
		}
		got := err.Error()
		for _, want := range []string{"spiffe://example.com/target", "3", "503"} {
			if !containsStr(got, want) {
				t.Errorf("Error() = %q; missing %q", got, want)
			}
		}
	})

	t.Run("network_error", func(t *testing.T) {
		err := &agentiam.StsExchangeError{
			Destination:      "spiffe://example.com/target",
			RetriesAttempted: 3,
			Cause:            "connection refused",
			StatusCode:       0,
		}
		got := err.Error()
		for _, want := range []string{"spiffe://example.com/target", "3", "connection refused"} {
			if !containsStr(got, want) {
				t.Errorf("Error() = %q; missing %q", got, want)
			}
		}
	})
}

// ─── Header Injection Tests ───────────────────────────────────────────────────

// TestDo_InjectsAuthorizationAndActorChainHeaders verifies that A2AClient.Do
// sets the Authorization and X-Actor-Chain headers on the outbound request.
func TestDo_InjectsAuthorizationAndActorChainHeaders(t *testing.T) {
	chain := []agentiam.ActorChainEntry{
		{Sub: "agent-a", Role: "orchestrator", Timestamp: 9999},
	}

	// STS mock server.
	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("injected-token", 3600, chain))
	}))
	defer stsSrv.Close()

	// Target service mock — records received headers.
	var (
		receivedAuth  string
		receivedChain string
	)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedAuth = r.Header.Get("Authorization")
		receivedChain = r.Header.Get("X-Actor-Chain")
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	client := newTestClient(stsSrv.URL, staticSVID("svid"), stsSrv.Client())

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, targetSrv.URL, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}

	// Use a plain http.Client for the actual outbound call so it reaches targetSrv.
	resp, err := client.Do(context.Background(), "spiffe://example.com/target", req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()

	if receivedAuth != "Bearer injected-token" {
		t.Errorf("Authorization header: got %q, want %q", receivedAuth, "Bearer injected-token")
	}

	var gotChain []agentiam.ActorChainEntry
	if err := json.Unmarshal([]byte(receivedChain), &gotChain); err != nil {
		t.Fatalf("parse X-Actor-Chain: %v (raw: %q)", err, receivedChain)
	}
	if len(gotChain) != 1 || gotChain[0].Sub != "agent-a" {
		t.Errorf("X-Actor-Chain: got %+v, want [{Sub:agent-a ...}]", gotChain)
	}
}

// TestA2ARoundTripper_InjectsHeaders verifies that A2ARoundTripper injects
// the Authorization and X-Actor-Chain headers into every request.
func TestA2ARoundTripper_InjectsHeaders(t *testing.T) {
	chain := []agentiam.ActorChainEntry{
		{Sub: "orch-001", Role: "orchestrator", Timestamp: 12345},
		{Sub: "agent-002", SpiffeID: "spiffe://x.com/agent", Role: "agent", Timestamp: 12346},
	}

	stsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("rt-token", 3600, chain))
	}))
	defer stsSrv.Close()

	var (
		mu            sync.Mutex
		receivedAuth  string
		receivedChain string
	)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		receivedAuth = r.Header.Get("Authorization")
		receivedChain = r.Header.Get("X-Actor-Chain")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer targetSrv.Close()

	stsClient := newTestClient(stsSrv.URL, staticSVID("svid"), stsSrv.Client())

	httpCl := &http.Client{
		Transport: stsClient.NewRoundTripper("spiffe://example.com/rt-dest", http.DefaultTransport),
	}

	resp, err := httpCl.Get(targetSrv.URL)
	if err != nil {
		t.Fatalf("GET via RoundTripper: %v", err)
	}
	defer resp.Body.Close()

	mu.Lock()
	auth := receivedAuth
	chainHdr := receivedChain
	mu.Unlock()

	if auth != "Bearer rt-token" {
		t.Errorf("Authorization: got %q, want \"Bearer rt-token\"", auth)
	}
	var gotChain []agentiam.ActorChainEntry
	if err := json.Unmarshal([]byte(chainHdr), &gotChain); err != nil {
		t.Fatalf("parse X-Actor-Chain: %v (raw: %q)", err, chainHdr)
	}
	if len(gotChain) != 2 {
		t.Errorf("chain length: got %d, want 2", len(gotChain))
	}
}

// ─── Concurrency Tests ────────────────────────────────────────────────────────

// TestConcurrency_100Goroutines verifies that 100 concurrent goroutines can
// all call GetToken without race conditions or cache corruption.
func TestConcurrency_100Goroutines(t *testing.T) {
	var stsCallCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stsCallCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("concurrent-token", 3600, nil))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid"), srv.Client())
	ctx := context.Background()
	dest := "spiffe://example.com/concurrent"
	const numGoroutines = 100

	var wg sync.WaitGroup
	errors := make([]error, numGoroutines)
	tokens := make([]string, numGoroutines)

	wg.Add(numGoroutines)
	for i := range numGoroutines {
		go func(idx int) {
			defer wg.Done()
			tok, _, err := client.GetToken(ctx, dest)
			errors[idx] = err
			tokens[idx] = tok
		}(i)
	}
	wg.Wait()

	for i, err := range errors {
		if err != nil {
			t.Errorf("goroutine %d: unexpected error: %v", i, err)
		}
	}
	for i, tok := range tokens {
		if tok != "concurrent-token" {
			t.Errorf("goroutine %d: unexpected token %q", i, tok)
		}
	}
	// STS should only be called once (or at most a small number of times due to
	// racing before the cache is populated — but never 100 times).
	calls := stsCallCount.Load()
	if calls > 10 {
		t.Errorf("STS called %d times under 100 concurrent goroutines; expected ≤10 (race window)", calls)
	}
}

// TestConcurrency_MultipleDestinations verifies goroutine safety when multiple
// destinations are fetched concurrently.
func TestConcurrency_MultipleDestinations(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Decode request to read destination.
		var req agentiam.StsTokenRequest
		json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("tok-"+req.Destination, 3600, nil))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid"), srv.Client())
	ctx := context.Background()

	destinations := []string{
		"spiffe://example.com/dest-a",
		"spiffe://example.com/dest-b",
		"spiffe://example.com/dest-c",
	}

	const goroutinesPerDest = 20
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var errs []error

	for _, dest := range destinations {
		for range goroutinesPerDest {
			wg.Add(1)
			go func(d string) {
				defer wg.Done()
				_, _, err := client.GetToken(ctx, d)
				if err != nil {
					errMu.Lock()
					errs = append(errs, fmt.Errorf("dest %s: %w", d, err))
					errMu.Unlock()
				}
			}(dest)
		}
	}
	wg.Wait()

	for _, err := range errs {
		t.Error(err)
	}

	// Each destination should be cached independently.
	for _, dest := range destinations {
		if !client.IsCached(dest) {
			t.Errorf("IsCached(%q) = false after concurrent GetToken calls", dest)
		}
	}
	if client.CacheSize() != len(destinations) {
		t.Errorf("CacheSize: got %d, want %d", client.CacheSize(), len(destinations))
	}
}

// ─── STS Request Payload Tests ────────────────────────────────────────────────

// TestGetToken_ForwardsActorChainFromContext verifies that the actor chain stored
// in the context is forwarded in the STS request body.
func TestGetToken_ForwardsActorChainFromContext(t *testing.T) {
	var receivedReq agentiam.StsTokenRequest

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&receivedReq)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("chain-token", 3600, receivedReq.ActorChain))
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, staticSVID("svid"), srv.Client())

	inboundChain := []agentiam.ActorChainEntry{
		{Sub: "human-123", Role: "human", Timestamp: 5000},
		{Sub: "orchestrator-abc", SpiffeID: "spiffe://x/orch", Role: "orchestrator", Timestamp: 5001},
	}
	ctx := agentiam.WithA2AContext(context.Background(), agentiam.A2AContext{
		ActorChain:     inboundChain,
		HumanInitiator: "human-123",
	})

	_, _, err := client.GetToken(ctx, "spiffe://example.com/target")
	if err != nil {
		t.Fatalf("GetToken: %v", err)
	}

	if receivedReq.HumanInitiator != "human-123" {
		t.Errorf("STS request HumanInitiator: got %q, want %q", receivedReq.HumanInitiator, "human-123")
	}
	if len(receivedReq.ActorChain) != 2 {
		t.Errorf("STS request ActorChain length: got %d, want 2", len(receivedReq.ActorChain))
	}
	if receivedReq.ActorChain[0].Sub != "human-123" {
		t.Errorf("ActorChain[0].Sub: got %q, want %q", receivedReq.ActorChain[0].Sub, "human-123")
	}
	if receivedReq.AgentID != "test-agent-uuid" {
		t.Errorf("AgentID: got %q, want %q", receivedReq.AgentID, "test-agent-uuid")
	}
}

// TestGetToken_SVIDError verifies that GetToken propagates errors from GetSVID.
func TestGetToken_SVIDError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := newTestClient(srv.URL, errorSVID("spire workload api unavailable"), srv.Client())

	_, _, err := client.GetToken(context.Background(), "spiffe://example.com/target")
	if err == nil {
		t.Fatal("expected error from GetSVID failure, got nil")
	}
	if !containsStr(err.Error(), "GetSVID") {
		t.Errorf("error should mention GetSVID; got: %v", err)
	}
}

// TestSuccessfulExchange_5xxThenSuccess verifies that the client successfully
// exchanges on a retry after initial 5xx failures.
func TestSuccessfulExchange_5xxThenSuccess(t *testing.T) {
	var callCount atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := callCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n < 3 {
			// First two calls fail with 503.
			w.WriteHeader(http.StatusServiceUnavailable)
			w.Write([]byte(`{"error":"service unavailable"}`))
			return
		}
		// Third call succeeds.
		w.WriteHeader(http.StatusOK)
		w.Write(buildStsResponse("recovery-token", 3600, nil))
	}))
	defer srv.Close()

	client := agentiam.NewA2AClientForTest(agentiam.A2AClientConfig{
		STSBaseURL:                      srv.URL,
		AgentID:                         "agent-retry",
		GetSVID:                         staticSVID("svid"),
		MaxRetries:                      3,
		TokenRefreshBeforeExpirySeconds: 60,
	}, srv.Client())

	tok, _, err := client.GetToken(context.Background(), "spiffe://example.com/recovery")
	if err != nil {
		t.Fatalf("GetToken: unexpected error: %v", err)
	}
	if tok != "recovery-token" {
		t.Errorf("expected recovery-token, got %q", tok)
	}
	if callCount.Load() != 3 {
		t.Errorf("STS call count: got %d, want 3", callCount.Load())
	}
}

// ─── Utility ─────────────────────────────────────────────────────────────────

// containsStr reports whether s contains substr.
func containsStr(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		func() bool {
			for i := 0; i <= len(s)-len(substr); i++ {
				if s[i:i+len(substr)] == substr {
					return true
				}
			}
			return false
		}())
}
