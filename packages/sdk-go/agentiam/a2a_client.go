// Package agentiam provides the AgentIAM A2A Client SDK for Go.
//
// Sprint 28 (Phase 5 — Uber-pattern Enhancement): Standardized A2A Client for Go.
// Implements auto-propagating agent-to-agent communication with actor chain
// propagation via context.Context.
//
// AIMS Layer: L5 (Authentication), L6 (Authorization/Delegation)
package agentiam

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// ─── Internal Constants ────────────────────────────────────────────────────────

const (
	// defaultRefreshBeforeExpirySeconds is the number of seconds before token
	// expiry at which the client proactively refreshes from STS.
	defaultRefreshBeforeExpirySeconds = 60

	// defaultMaxRetries is the default number of STS exchange attempts.
	defaultMaxRetries = 3

	// stsTokenPath is the STS mint endpoint path.
	stsTokenPath = "/v1/sts/token"

	// headerAuthorization is the Authorization header name.
	headerAuthorization = "Authorization"

	// headerActorChain is the X-Actor-Chain header name used for actor chain propagation.
	headerActorChain = "X-Actor-Chain"
)

// ─── Actor Chain & Context Types ──────────────────────────────────────────────

// ActorChainEntry represents a single hop in the actor chain.
// Each entry captures who performed an action and in what role.
type ActorChainEntry struct {
	// Sub is the subject identifier (e.g. SPIFFE ID or Keycloak sub claim).
	Sub string `json:"sub"`

	// SpiffeID is the SPIFFE ID of this actor, when available.
	SpiffeID string `json:"spiffe_id,omitempty"`

	// Role describes this actor's role in the chain.
	// One of: "human", "orchestrator", "agent", "tool".
	Role string `json:"role"`

	// Timestamp is the Unix epoch second when this hop was added.
	Timestamp int64 `json:"timestamp"`

	// AttestationLevel is the SPIRE attestation level for this workload, when available.
	AttestationLevel string `json:"attestation_level,omitempty"`
}

// A2AContext holds actor chain context propagated via context.Context.
// It is stored in the context under the unexported contextKey type to prevent
// collisions with other packages.
type A2AContext struct {
	// ActorChain is the full sequence of hops performed so far in this request.
	// Empty slice for the first (human-initiated) hop.
	ActorChain []ActorChainEntry

	// HumanInitiator is the Keycloak sub claim of the human who started the chain.
	// Empty string when there is no human initiator (pure agent-to-agent calls).
	HumanInitiator string
}

// contextKey is the unexported key type for A2AContext stored in context.Context.
// Using a struct type prevents collisions with other packages that may use
// a plain string key.
type contextKey struct{}

// WithA2AContext returns a new context carrying the given A2AContext.
// Downstream handlers and outbound A2AClient calls will automatically
// read and extend this chain.
//
//	ctx = agentiam.WithA2AContext(ctx, agentiam.A2AContext{
//	    ActorChain:     inboundChain,
//	    HumanInitiator: humanSub,
//	})
func WithA2AContext(ctx context.Context, a2aCtx A2AContext) context.Context {
	return context.WithValue(ctx, contextKey{}, a2aCtx)
}

// GetA2AContext retrieves the A2AContext from ctx.
// Returns the zero A2AContext and false if no A2AContext has been stored.
func GetA2AContext(ctx context.Context) (A2AContext, bool) {
	v := ctx.Value(contextKey{})
	if v == nil {
		return A2AContext{}, false
	}
	a2aCtx, ok := v.(A2AContext)
	return a2aCtx, ok
}

// ─── STS Request / Response ────────────────────────────────────────────────────

// StsTokenRequest is the JSON body sent to POST /v1/sts/token.
type StsTokenRequest struct {
	// SVID is the SPIRE-issued JWT-SVID for the calling workload.
	SVID string `json:"svid"`

	// AgentID is the AgentIAM registry UUID of the calling agent.
	AgentID string `json:"agent_id"`

	// Destination is the SPIFFE ID of the target agent or service.
	Destination string `json:"destination"`

	// ActorChain is the actor chain up to this point (may be nil/empty on first hop).
	ActorChain []ActorChainEntry `json:"actor_chain,omitempty"`

	// HumanInitiator is the Keycloak sub of the originating human (first hop only).
	HumanInitiator string `json:"human_initiator,omitempty"`
}

// StsTokenResponse is the JSON body returned by the STS token endpoint.
type StsTokenResponse struct {
	// AccessToken is the issued per-hop JWT.
	AccessToken string `json:"access_token"`

	// TokenType is typically "Bearer".
	TokenType string `json:"token_type"`

	// ExpiresIn is the token lifetime in seconds from issuance.
	ExpiresIn int `json:"expires_in"`

	// ActorChain is the extended actor chain embedded in the issued JWT.
	// Callers should forward this chain in the X-Actor-Chain header.
	ActorChain []ActorChainEntry `json:"actor_chain"`

	// JTI is the unique JWT ID of the issued token.
	JTI string `json:"jti"`

	// IssuedAt is the Unix epoch second at which the token was issued.
	IssuedAt int64 `json:"issued_at"`
}

// ─── StsExchangeError ──────────────────────────────────────────────────────────

// StsExchangeError is returned when the STS token exchange fails after all retries.
//
// Sprint 28 Task 28.6: "STS failure → retry 3× exponential backoff →
// StsExchangeError (never silent omission)".
//
// Outbound A2A calls are never made without a valid STS token. Callers that
// receive StsExchangeError should propagate it as HTTP 403 to their own callers.
type StsExchangeError struct {
	// Destination is the SPIFFE ID of the target for which the exchange failed.
	Destination string

	// RetriesAttempted is the total number of STS exchange attempts made.
	RetriesAttempted int

	// Cause is a human-readable description of the last error.
	Cause string

	// StatusCode is the HTTP status from the last STS response.
	// 0 indicates a network-level error (no HTTP response was received).
	StatusCode int
}

// Error implements the error interface.
func (e *StsExchangeError) Error() string {
	if e.StatusCode != 0 {
		return fmt.Sprintf(
			"STS exchange failed for %q after %d attempt(s): %s (HTTP %d)",
			e.Destination, e.RetriesAttempted, e.Cause, e.StatusCode,
		)
	}
	return fmt.Sprintf(
		"STS exchange failed for %q after %d attempt(s): %s",
		e.Destination, e.RetriesAttempted, e.Cause,
	)
}

// ─── Client Configuration ─────────────────────────────────────────────────────

// A2AClientConfig configures an A2AClient.
type A2AClientConfig struct {
	// STSBaseURL is the base URL of the AgentIAM server hosting the STS.
	// Example: "https://agentiam.example.com"
	// The STS endpoint is derived as STSBaseURL + "/v1/sts/token".
	STSBaseURL string

	// AgentID is the AgentIAM registry UUID of this workload.
	// Cross-checked by STS against the SVID to prevent workload impersonation.
	AgentID string

	// GetSVID is a factory function that returns the current SPIRE-issued JWT-SVID.
	// It is called on every cache miss or near-expiry refresh. In production,
	// this should query the SPIRE Workload API so that SVID rotations are picked
	// up automatically. In tests, a static string may be returned.
	//
	// Example (production):
	//   GetSVID: func(ctx context.Context) (string, error) {
	//       return spireWorkloadClient.FetchJWTSVID(ctx, audience)
	//   },
	GetSVID func(ctx context.Context) (string, error)

	// MaxRetries is the number of STS exchange attempts before returning
	// StsExchangeError. Retry backoff: attempt 2 after 1 s, attempt 3 after 2 s.
	// Default: 3.
	MaxRetries int

	// TokenRefreshBeforeExpirySeconds is the number of seconds before token
	// expiry at which a proactive refresh is triggered.
	// Default: 60.
	TokenRefreshBeforeExpirySeconds int

	// httpClient is the HTTP client used for STS calls.
	// Nil uses http.DefaultClient. Exposed for testing only; not part of the
	// public API (use the unexported field to avoid accidental misuse).
	httpClient *http.Client
}

// ─── Token Cache ───────────────────────────────────────────────────────────────

// tokenCacheEntry stores a cached STS token with its associated actor chain
// and expiry time.
type tokenCacheEntry struct {
	token      string
	actorChain []ActorChainEntry
	expiresAt  int64 // Unix seconds
}

// inflightEntry is a single-flight gate for concurrent STS exchanges targeting
// the same destination. Goroutines that arrive while an exchange is in-flight
// wait on the done channel and share the single result.
type inflightEntry struct {
	done  chan struct{}
	token string
	chain []ActorChainEntry
	err   error
}

// ─── A2AClient ────────────────────────────────────────────────────────────────

// A2AClient is the standardized A2A client with automatic actor chain propagation.
//
// What it does automatically:
//  1. Reads the actor chain from the context.Context passed to each call.
//  2. Exchanges the SPIRE SVID for a fresh per-hop STS JWT scoped to the destination.
//  3. Attaches Authorization: Bearer <token> and X-Actor-Chain: <chain> to outbound calls.
//  4. Caches tokens per (AgentID, destination) with proactive refresh before expiry.
//  5. Retries STS failures up to MaxRetries times with exponential backoff.
//     Returns StsExchangeError on permanent failure — never silently omits auth.
//
// Secure by default:
//   - Never makes outbound A2A calls without a valid STS token.
//   - Never forwards the inbound access token (token-forwarding anti-pattern eliminated).
//   - Actor chain propagation is automatic — no call-site changes required.
//
// A2AClient is safe for concurrent use by multiple goroutines.
type A2AClient struct {
	config   A2AClientConfig
	cache    map[string]*tokenCacheEntry
	inflight map[string]*inflightEntry
	mu       sync.Mutex
}

// NewA2AClient creates a new A2AClient with the given configuration.
// If config.MaxRetries is 0 or negative, defaultMaxRetries (3) is used.
// If config.TokenRefreshBeforeExpirySeconds is 0 or negative,
// defaultRefreshBeforeExpirySeconds (60) is used.
//
//	client := agentiam.NewA2AClient(agentiam.A2AClientConfig{
//	    STSBaseURL: "https://agentiam.example.com",
//	    AgentID:    "my-agent-uuid",
//	    GetSVID:    mySVIDFactory,
//	})
func NewA2AClient(config A2AClientConfig) *A2AClient {
	if config.MaxRetries <= 0 {
		config.MaxRetries = defaultMaxRetries
	}
	if config.TokenRefreshBeforeExpirySeconds <= 0 {
		config.TokenRefreshBeforeExpirySeconds = defaultRefreshBeforeExpirySeconds
	}
	return &A2AClient{
		config:   config,
		cache:    make(map[string]*tokenCacheEntry),
		inflight: make(map[string]*inflightEntry),
	}
}

// httpClient returns the HTTP client to use for STS calls, falling back to
// http.DefaultClient when none is configured.
func (c *A2AClient) httpClient() *http.Client {
	if c.config.httpClient != nil {
		return c.config.httpClient
	}
	return http.DefaultClient
}

// cacheKey returns the cache key for the given destination.
func (c *A2AClient) cacheKey(destination string) string {
	return c.config.AgentID + ":" + destination
}

// ─── Public API ────────────────────────────────────────────────────────────────

// GetToken returns a cached or freshly-exchanged STS JWT for the destination.
//
// The actor chain stored in ctx (via WithA2AContext) is automatically forwarded
// to the STS so the issued token embeds the full propagated chain.
//
// Returns the token string, the extended actor chain embedded in the issued JWT,
// and any error. Only StsExchangeError is returned on STS failure.
//
//	token, chain, err := client.GetToken(ctx, "spiffe://example.com/eng/analyzer")
func (c *A2AClient) GetToken(ctx context.Context, destination string) (string, []ActorChainEntry, error) {
	key := c.cacheKey(destination)

	// ── Phase 1: check cache and set up singleflight gate under the mutex ──────
	c.mu.Lock()
	now := time.Now().Unix()
	refreshThreshold := now + int64(c.config.TokenRefreshBeforeExpirySeconds)

	if entry := c.cache[key]; entry != nil && entry.expiresAt > refreshThreshold {
		// Valid cached token — return immediately.
		c.mu.Unlock()
		return entry.token, entry.actorChain, nil
	}

	// Is there already an in-flight STS exchange for this destination?
	if inf, ok := c.inflight[key]; ok {
		// Another goroutine is already fetching — wait for it.
		c.mu.Unlock()
		select {
		case <-inf.done:
			return inf.token, inf.chain, inf.err
		case <-ctx.Done():
			return "", nil, fmt.Errorf("agentiam: context cancelled waiting for in-flight STS exchange: %w", ctx.Err())
		}
	}

	// No valid cache entry and no in-flight exchange — we are the leader goroutine.
	// Register the in-flight gate so other goroutines wait on us.
	inf := &inflightEntry{done: make(chan struct{})}
	c.inflight[key] = inf
	c.mu.Unlock()

	// ── Phase 2: perform STS exchange (outside the mutex) ─────────────────────
	var (
		newToken string
		newChain []ActorChainEntry
		exchErr  error
	)

	a2aCtx, _ := GetA2AContext(ctx)

	svid, err := c.config.GetSVID(ctx)
	if err != nil {
		exchErr = fmt.Errorf("agentiam: GetSVID: %w", err)
	} else {
		resp, err := c.exchangeWithSTS(ctx, svid, destination, a2aCtx)
		if err != nil {
			exchErr = err
		} else {
			newToken = resp.AccessToken
			newChain = resp.ActorChain

			// ── Phase 3: store result in cache ────────────────────────────────
			newEntry := &tokenCacheEntry{
				token:      newToken,
				actorChain: newChain,
				expiresAt:  time.Now().Unix() + int64(resp.ExpiresIn),
			}
			c.mu.Lock()
			c.cache[key] = newEntry
			c.mu.Unlock()
		}
	}

	// ── Phase 4: unblock waiting goroutines and clean up in-flight gate ───────
	inf.token = newToken
	inf.chain = newChain
	inf.err = exchErr
	close(inf.done)

	c.mu.Lock()
	delete(c.inflight, key)
	c.mu.Unlock()

	return newToken, newChain, exchErr
}

// EvictToken removes the cached token for the given destination, forcing the
// next GetToken call to perform a fresh STS exchange.
//
// Eviction happens automatically on STS 401/403 responses. This method may be
// called manually when an SVID rotation is detected or for testing purposes.
func (c *A2AClient) EvictToken(destination string) {
	key := c.cacheKey(destination)
	c.mu.Lock()
	delete(c.cache, key)
	c.mu.Unlock()
}

// CacheSize returns the number of token cache entries currently held.
// Useful for health-check endpoints and unit tests.
func (c *A2AClient) CacheSize() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.cache)
}

// IsCached returns true if a valid (not within the near-expiry window) token
// exists for the given destination.
func (c *A2AClient) IsCached(destination string) bool {
	key := c.cacheKey(destination)
	now := time.Now().Unix()
	refreshThreshold := now + int64(c.config.TokenRefreshBeforeExpirySeconds)

	c.mu.Lock()
	entry := c.cache[key]
	c.mu.Unlock()

	return entry != nil && entry.expiresAt > refreshThreshold
}

// Do makes an authenticated A2A HTTP request.
//
// The method automatically:
//   - Acquires or refreshes a per-hop STS JWT for destinationSpiffeID
//   - Injects "Authorization: Bearer <token>" into req.Header
//   - Injects "X-Actor-Chain: <json-array>" into req.Header
//
// The caller is responsible for reading and closing the response body.
// req must not be nil and must have its URL set before calling Do.
//
//	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, body)
//	resp, err := client.Do(ctx, "spiffe://example.com/eng/analyzer", req)
func (c *A2AClient) Do(ctx context.Context, destinationSpiffeID string, req *http.Request) (*http.Response, error) {
	token, actorChain, err := c.GetToken(ctx, destinationSpiffeID)
	if err != nil {
		return nil, err
	}

	chainJSON, err := json.Marshal(actorChain)
	if err != nil {
		return nil, fmt.Errorf("agentiam: marshal actor chain: %w", err)
	}

	if req.Header == nil {
		req.Header = make(http.Header)
	}
	req.Header.Set(headerAuthorization, "Bearer "+token)
	req.Header.Set(headerActorChain, string(chainJSON))

	return c.httpClient().Do(req)
}

// NewRoundTripper creates an A2ARoundTripper that wraps base (or
// http.DefaultTransport when base is nil). The round tripper automatically
// injects the STS token and actor chain headers for every request.
//
//	httpClient := &http.Client{
//	    Transport: a2aClient.NewRoundTripper(
//	        "spiffe://example.com/eng/analyzer",
//	        nil,
//	    ),
//	}
func (c *A2AClient) NewRoundTripper(destination string, base http.RoundTripper) *A2ARoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &A2ARoundTripper{
		client:      c,
		destination: destination,
		base:        base,
	}
}

// ─── STS Exchange (with retry) ────────────────────────────────────────────────

// exchangeWithSTS performs the STS token exchange with exponential-backoff retries.
//
// Retry schedule:
//
//	Attempt 1: immediate
//	Attempt 2: 1 s delay
//	Attempt 3: 2 s delay
//	After MaxRetries attempts: returns StsExchangeError
//
// 401 / 403 responses are not retried (auth failures, not transient errors).
// Network errors and 5xx responses are retried.
func (c *A2AClient) exchangeWithSTS(
	ctx context.Context,
	svid string,
	destination string,
	a2aCtx A2AContext,
) (*StsTokenResponse, error) {
	var lastErr error
	var lastStatus int

	baseURL := c.config.STSBaseURL
	// Strip trailing slash to avoid double slashes.
	if len(baseURL) > 0 && baseURL[len(baseURL)-1] == '/' {
		baseURL = baseURL[:len(baseURL)-1]
	}
	url := baseURL + stsTokenPath

	for attempt := 0; attempt < c.config.MaxRetries; attempt++ {
		// Exponential backoff: attempt 0 → immediate, 1 → 1s, 2 → 2s.
		if attempt > 0 {
			backoff := time.Duration(attempt) * time.Second
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return nil, fmt.Errorf("agentiam: context cancelled during STS backoff: %w", ctx.Err())
			}
		}

		reqBody := StsTokenRequest{
			SVID:           svid,
			AgentID:        c.config.AgentID,
			Destination:    destination,
			ActorChain:     a2aCtx.ActorChain,
			HumanInitiator: a2aCtx.HumanInitiator,
		}

		bodyBytes, err := json.Marshal(reqBody)
		if err != nil {
			return nil, fmt.Errorf("agentiam: marshal STS request: %w", err)
		}

		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(bodyBytes))
		if err != nil {
			return nil, fmt.Errorf("agentiam: build STS request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")

		resp, err := c.httpClient().Do(httpReq)
		if err != nil {
			// Network-level error: retryable.
			lastErr = err
			lastStatus = 0
			continue
		}

		respBodyBytes, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()

		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			lastStatus = resp.StatusCode
			cause := fmt.Sprintf("HTTP %d", resp.StatusCode)
			if readErr == nil && len(respBodyBytes) > 0 {
				// Attempt to extract a message field from the error body.
				var errBody struct {
					Message string `json:"message"`
					Error   string `json:"error"`
				}
				if jsonErr := json.Unmarshal(respBodyBytes, &errBody); jsonErr == nil {
					if errBody.Message != "" {
						cause = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, errBody.Message)
					} else if errBody.Error != "" {
						cause = fmt.Sprintf("HTTP %d: %s", resp.StatusCode, errBody.Error)
					}
				}
			}
			lastErr = fmt.Errorf("%s", cause)

			// 401 / 403: auth failure — evict any stale cache entry and stop retrying.
			if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
				c.EvictToken(destination)
				break
			}

			// Other 4xx: client-side error, non-retryable.
			if resp.StatusCode >= 400 && resp.StatusCode < 500 {
				break
			}

			// 5xx: transient server error, retryable.
			continue
		}

		if readErr != nil {
			lastErr = fmt.Errorf("read STS response body: %w", readErr)
			lastStatus = resp.StatusCode
			continue
		}

		var stsResp StsTokenResponse
		if err := json.Unmarshal(respBodyBytes, &stsResp); err != nil {
			lastErr = fmt.Errorf("decode STS response: %w", err)
			lastStatus = resp.StatusCode
			continue
		}

		return &stsResp, nil
	}

	cause := "unknown error"
	if lastErr != nil {
		cause = lastErr.Error()
	}
	return nil, &StsExchangeError{
		Destination:      destination,
		RetriesAttempted: c.config.MaxRetries,
		Cause:            cause,
		StatusCode:       lastStatus,
	}
}

// ─── A2ARoundTripper ──────────────────────────────────────────────────────────

// A2ARoundTripper is a drop-in http.RoundTripper that automatically injects
// STS tokens and actor chain headers into every request.
//
// It is created via A2AClient.NewRoundTripper and is safe for concurrent use.
//
// Usage:
//
//	httpClient := &http.Client{
//	    Transport: a2aClient.NewRoundTripper("spiffe://example.com/eng/analyzer", nil),
//	}
type A2ARoundTripper struct {
	client      *A2AClient
	destination string
	base        http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
//
// It acquires (or refreshes) a per-hop STS JWT for the configured destination,
// clones the request to avoid mutating the caller's headers, injects the
// Authorization and X-Actor-Chain headers, then delegates to the base transport.
func (rt *A2ARoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()

	token, actorChain, err := rt.client.GetToken(ctx, rt.destination)
	if err != nil {
		return nil, err
	}

	chainJSON, err := json.Marshal(actorChain)
	if err != nil {
		return nil, fmt.Errorf("agentiam: marshal actor chain: %w", err)
	}

	// Clone the request so we do not mutate the caller's original.
	cloned := req.Clone(ctx)
	if cloned.Header == nil {
		cloned.Header = make(http.Header)
	}
	cloned.Header.Set(headerAuthorization, "Bearer "+token)
	cloned.Header.Set(headerActorChain, string(chainJSON))

	return rt.base.RoundTrip(cloned)
}
