/**
 * Standardized A2A Client SDK — Sprint 27 (Phase 5, Uber-pattern Enhancement)
 *
 * Implements the auto-propagating Agent-to-Agent client described in §2.4 of the
 * AgentIAM-Uber-Pattern-Enhancement-Plan.md and ADR-006.
 *
 * Core components:
 *   - `A2AClient`           — Primary client; STS exchange, token cache, direct call API
 *   - `A2AAxiosInterceptor` — Drop-in interceptor for axios (Task 27.4)
 *   - `A2AFetchMiddleware`  — Drop-in wrapper for native fetch (Task 27.5)
 *   - `StsExchangeError`    — Thrown on permanent STS failure (Task 27.6)
 *
 * Design decisions documented in ADR-006.
 *
 * AIMS Layers: L5 (Authentication), L6 (Authorization/Delegation)
 */

import { AsyncLocalStorage } from 'async_hooks';
import type { ActorChainClaim, StsTokenRequest, StsTokenResponse } from '@agentiam/shared';
import { STS_ACTOR_CHAIN_HEADER } from '@agentiam/shared';

// ─── Internal Constants ────────────────────────────────────────────────────────

/** Seconds before token expiry to proactively refresh from STS (Task 27.3) */
const DEFAULT_REFRESH_BEFORE_EXPIRY_SECONDS = 60;

/** Default maximum STS exchange attempts (Task 27.6) */
const DEFAULT_MAX_RETRIES = 3;

/** Base backoff delay in ms for retry logic (doubles on each retry) */
const BASE_BACKOFF_MS = 1_000;

/** STS mint endpoint path */
const STS_TOKEN_PATH = '/v1/sts/token';

// ─── StsExchangeError ─────────────────────────────────────────────────────────

/**
 * Error thrown when the STS token exchange fails after all retries.
 *
 * Sprint 27 Task 27.6:
 * "STS failure → retry 3× exponential backoff → StsExchangeError (never silent omission)"
 *
 * `fetch` and axios calls using this client are **never sent** without a valid STS token.
 * Callers that catch `StsExchangeError` should propagate it as HTTP 403.
 */
export class StsExchangeError extends Error {
  /** SPIFFE ID of the destination the exchange failed for */
  public readonly destination: string;
  /** Total STS exchange attempts made before giving up */
  public readonly retriesAttempted: number;
  /** HTTP status code from the last STS response (undefined for network errors) */
  public readonly statusCode: number | undefined;

  constructor(
    destination: string,
    retriesAttempted: number,
    cause: string,
    statusCode?: number,
  ) {
    super(
      `STS exchange failed for "${destination}" after ${retriesAttempted} attempt(s): ${cause}`,
    );
    this.name = 'StsExchangeError';
    this.destination = destination;
    this.retriesAttempted = retriesAttempted;
    this.statusCode = statusCode;

    // Maintain proper stack trace in V8
    if (Error.captureStackTrace) {
      Error.captureStackTrace(this, StsExchangeError);
    }
  }
}

// ─── A2A Context (AsyncLocalStorage payload) ──────────────────────────────────

/**
 * A2A request context propagated via `AsyncLocalStorage`.
 *
 * Holds the actor chain extracted from the inbound STS per-hop JWT so that
 * all outbound A2A calls within the same async request automatically extend it.
 */
export interface A2AContext {
  /**
   * Actor chain from the inbound per-hop JWT at this request boundary.
   * Empty array for the first hop (human-initiated requests).
   */
  actorChain: ActorChainClaim[];

  /**
   * Keycloak `sub` claim of the human who initiated the chain.
   * Only present on the first hop (cold-start seeding per Sprint 26 Task 26.4).
   */
  humanInitiator?: string;
}

// ─── A2AClientConfig ──────────────────────────────────────────────────────────

/**
 * Configuration for `A2AClient`.
 */
export interface A2AClientConfig {
  /**
   * Base URL of the AgentIAM server hosting the STS.
   * Example: `'https://agentiam.example.com'`
   * The STS mint endpoint is resolved as `stsBaseUrl + '/v1/sts/token'`.
   */
  stsBaseUrl: string;

  /**
   * Agent UUID from the AgentIAM registry.
   * Cross-checked by the STS against the SVID to prevent workload impersonation.
   */
  agentId: string;

  /**
   * Factory that returns the current SPIRE-issued JWT-SVID for this workload.
   *
   * Called on each token exchange (or cache miss). SVIDs rotate automatically
   * via the SPIRE Workload API, so this should return the *current* SVID rather
   * than a static string (except in test environments).
   *
   * @example
   * ```typescript
   * // Production (SPIRE Workload SDK)
   * getSvid: () => spireClient.fetchJwtSvid(['spiffe://agentiam.local/service/target']),
   *
   * // Testing
   * getSvid: () => 'eyJhbGciOiJSUzI1NiJ9...',
   * ```
   */
  getSvid: () => string | Promise<string>;

  /**
   * Number of STS exchange attempts before throwing `StsExchangeError`.
   * Backoff schedule: attempt 1 (immediate), attempt 2 (1s), attempt 3 (2s).
   * Default: `3`.
   */
  maxRetries?: number;

  /**
   * Seconds before token expiry at which to proactively refresh from STS.
   * A 300s token with a 60s buffer refreshes after 240s.
   * Default: `60`.
   */
  tokenRefreshBeforeExpirySeconds?: number;

  /**
   * Override the backoff delay function.
   *
   * **For testing only.** Inject `() => Promise.resolve()` to make retries
   * instant without needing fake timers.
   *
   * @internal
   */
  _delayFn?: (ms: number) => Promise<void>;
}

// ─── Internal cache entry ──────────────────────────────────────────────────────

interface TokenCacheEntry {
  token: string;
  actorChain: ActorChainClaim[];
  expiresAt: number; // Unix seconds
}

// ─── A2AClient ────────────────────────────────────────────────────────────────

/**
 * Standardized A2A Client — Sprint 27
 *
 * Auto-propagating agent-to-agent HTTP client implementing the Uber-pattern
 * standardized A2A Client described in §2.4 of the Uber Enhancement Plan.
 *
 * **What it does automatically:**
 * 1. Reads the actor chain from the current `AsyncLocalStorage` context
 * 2. Exchanges the SPIRE SVID for a fresh per-hop STS JWT scoped to the destination
 * 3. Attaches `Authorization: Bearer <token>` and `X-Actor-Chain: <chain>` to outbound calls
 * 4. Caches tokens per `(agentId, destination)` with 60s pre-expiry refresh
 * 5. Retries STS failures 3× with exponential backoff; throws `StsExchangeError` on failure
 *
 * **Secure by default:**
 * - Never makes outbound A2A calls without a valid STS token
 * - Never forwards the inbound access token (token-forwarding anti-pattern eliminated)
 * - Actor chain propagation is automatic — no developer call-site changes required
 *
 * **Usage — direct call:**
 * ```typescript
 * const client = new A2AClient({
 *   stsBaseUrl: 'https://agentiam.example.com',
 *   agentId: 'my-agent-uuid',
 *   getSvid: () => spireApi.fetchJwtSvid(),
 * });
 *
 * // In a request handler (after A2AClient.run() wraps the context):
 * const response = await client.call(
 *   'spiffe://agentiam.local/eng/analyzer/prod-07',
 *   'https://analyzer.internal/api/v1/analyze',
 *   'POST',
 *   { input: payload },
 * );
 * ```
 *
 * **Usage — axios drop-in:**
 * ```typescript
 * A2AAxiosInterceptor.use(axiosInstance, client, 'spiffe://agentiam.local/eng/analyzer/prod-07');
 * const result = await axiosInstance.post('/api/v1/analyze', { input: payload });
 * ```
 *
 * **Usage — fetch drop-in:**
 * ```typescript
 * const securedFetch = A2AFetchMiddleware.create(client, {
 *   destinationSpiffeId: 'spiffe://agentiam.local/eng/analyzer/prod-07',
 * });
 * const response = await securedFetch('https://analyzer.internal/api/v1/analyze', {
 *   method: 'POST',
 *   body: JSON.stringify(payload),
 * });
 * ```
 */
export class A2AClient {
  /**
   * AsyncLocalStorage for actor chain propagation across `async`/`await` boundaries.
   *
   * Static so that all `A2AClient` instances share the same storage, enabling
   * context passing between the interceptor, the middleware, and `client.call()`.
   * Isolated per async execution tree — no cross-request leakage.
   *
   * Task 27.2: "isolated per request (no cross-request leakage)"
   */
  private static readonly _storage = new AsyncLocalStorage<A2AContext>();

  private readonly stsBaseUrl: string;
  private readonly agentId: string;
  private readonly getSvid: () => string | Promise<string>;
  private readonly maxRetries: number;
  private readonly refreshBeforeExpiry: number;
  private readonly _delay: (ms: number) => Promise<void>;

  /**
   * Token cache: key = `"${agentId}:${destination}"` → entry with token + chain + expiry.
   *
   * Task 27.3: "No redundant STS calls for same destination within window;
   *             cache miss triggers STS call; eviction logged."
   */
  private readonly _cache = new Map<string, TokenCacheEntry>();

  constructor(config: A2AClientConfig) {
    this.stsBaseUrl = config.stsBaseUrl.replace(/\/$/, '');
    this.agentId = config.agentId;
    this.getSvid = config.getSvid;
    this.maxRetries = config.maxRetries ?? DEFAULT_MAX_RETRIES;
    this.refreshBeforeExpiry = config.tokenRefreshBeforeExpirySeconds ?? DEFAULT_REFRESH_BEFORE_EXPIRY_SECONDS;
    this._delay = config._delayFn ?? delay;
  }

  // ─── Context Management ───────────────────────────────────────────────────

  /**
   * Run `fn` within an A2A request context.
   *
   * Typically called by server-side middleware after extracting the actor chain
   * from the inbound STS per-hop JWT. The chain propagates automatically across
   * all `await` boundaries inside `fn`, with no cross-request leakage.
   *
   * Task 27.2: "Chain propagates across `await` boundaries; isolated per request."
   *
   * @example
   * ```typescript
   * // In a NestJS interceptor or Express middleware:
   * const inboundChain = actorChainService.extractFromRawToken(
   *   req.headers['authorization']?.replace('Bearer ', '') ?? '',
   * );
   * return A2AClient.run({ actorChain: inboundChain }, () => next.handle());
   * ```
   */
  static run<T>(context: A2AContext, fn: () => T | Promise<T>): Promise<T> {
    return A2AClient._storage.run(context, fn as () => Promise<T>);
  }

  /**
   * Get the current A2A context from `AsyncLocalStorage`.
   * Returns `undefined` if called outside an `A2AClient.run()` scope.
   */
  static getContext(): A2AContext | undefined {
    return A2AClient._storage.getStore();
  }

  /**
   * Merge updates into the current `AsyncLocalStorage` context.
   *
   * Called internally after each STS exchange to advance the chain so subsequent
   * calls within the same request scope see the most recent actor chain.
   * No-op if called outside an `A2AClient.run()` scope.
   */
  static setContext(patch: Partial<A2AContext>): void {
    const store = A2AClient._storage.getStore();
    if (!store) return;
    if (patch.actorChain !== undefined) store.actorChain = patch.actorChain;
    if (patch.humanInitiator !== undefined) store.humanInitiator = patch.humanInitiator;
  }

  // ─── Token Acquisition (with caching) ────────────────────────────────────

  /**
   * Get a per-hop STS JWT for the given destination SPIFFE ID.
   *
   * Returns a cached token if it won't expire within `tokenRefreshBeforeExpirySeconds`.
   * Otherwise performs an STS exchange (with retry). The returned `actorChain` is the
   * extended chain embedded in the issued JWT — use it for `X-Actor-Chain` headers.
   *
   * Task 27.3: "No redundant STS calls for same destination within window."
   *
   * @throws {StsExchangeError} If STS exchange fails after all retries
   */
  async getToken(
    destination: string,
  ): Promise<{ token: string; actorChain: ActorChainClaim[] }> {
    const cacheKey = `${this.agentId}:${destination}`;
    const now = Math.floor(Date.now() / 1000);
    const refreshThreshold = now + this.refreshBeforeExpiry;

    // ── Cache hit ──
    const cached = this._cache.get(cacheKey);
    if (cached && cached.expiresAt > refreshThreshold) {
      return { token: cached.token, actorChain: cached.actorChain };
    }

    // ── Cache miss or near-expiry: exchange with STS ──
    const context = A2AClient.getContext();
    const svid = await this.getSvid();

    const response = await this._exchangeWithSts(svid, destination, {
      actorChain: context?.actorChain ?? [],
      humanInitiator: context?.humanInitiator,
    });

    const entry: TokenCacheEntry = {
      token: response.access_token,
      actorChain: response.actor_chain,
      expiresAt: now + response.expires_in,
    };
    this._cache.set(cacheKey, entry);

    return { token: entry.token, actorChain: entry.actorChain };
  }

  /**
   * Evict the cached token for the given destination.
   *
   * Called automatically on STS 401/403. May also be called manually to force
   * a fresh STS exchange (e.g., after an agent SVID rotation is detected).
   */
  evictToken(destination: string): void {
    const cacheKey = `${this.agentId}:${destination}`;
    this._cache.delete(cacheKey);
  }

  // ─── Primary Call Method ──────────────────────────────────────────────────

  /**
   * Make an authenticated A2A call to `url`, scoped to `destinationSpiffeId`.
   *
   * Automatically:
   * - Acquires/refreshes a per-hop STS JWT for `destinationSpiffeId`
   * - Injects `Authorization: Bearer <token>` and `X-Actor-Chain: <chain>`
   * - Updates the `AsyncLocalStorage` context so subsequent calls extend the chain
   *
   * @param destinationSpiffeId SPIFFE ID of the destination agent/service.
   *   Used as the STS `aud` claim — must match the agent registered in the registry.
   * @param url HTTP URL to call (resolved endpoint of the destination agent)
   * @param method HTTP method (default: `'POST'`)
   * @param body Optional request body (JSON-serialized automatically)
   * @param extraHeaders Additional headers to merge into the request
   *
   * @throws {StsExchangeError} If STS exchange fails after all retries
   */
  async call(
    destinationSpiffeId: string,
    url: string,
    method = 'POST',
    body?: unknown,
    extraHeaders?: Record<string, string>,
  ): Promise<Response> {
    const { token, actorChain } = await this.getToken(destinationSpiffeId);

    // Advance context with the returned chain for subsequent hops
    A2AClient.setContext({ actorChain });

    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${token}`,
      [STS_ACTOR_CHAIN_HEADER]: JSON.stringify(actorChain),
      ...(extraHeaders ?? {}),
    };

    return fetch(url, {
      method: method.toUpperCase(),
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  // ─── STS Exchange (with retry) ────────────────────────────────────────────

  /**
   * Exchange a JWT-SVID for a per-hop STS JWT, with exponential-backoff retries.
   *
   * Retry schedule (Task 27.6):
   *   Attempt 1: immediate
   *   Attempt 2: 1 000 ms delay
   *   Attempt 3: 2 000 ms delay
   *   Permanent failure → `StsExchangeError`
   *
   * 401 / 403 from STS are NOT retried (auth failures, not transient).
   * Network errors ARE retried.
   *
   * The outbound call (in `call()`, `A2AAxiosInterceptor`, or `A2AFetchMiddleware`)
   * is **never made** without a valid STS token.
   */
  private async _exchangeWithSts(
    svid: string,
    destination: string,
    context: { actorChain: ActorChainClaim[]; humanInitiator?: string },
  ): Promise<StsTokenResponse> {
    let lastError: Error | null = null;
    let lastStatus: number | undefined;

    for (let attempt = 0; attempt < this.maxRetries; attempt++) {
      if (attempt > 0) {
        // Exponential backoff: 1s, 2s, 4s, …
        await this._delay(BASE_BACKOFF_MS * Math.pow(2, attempt - 1));
      }

      try {
        const requestBody: StsTokenRequest = {
          svid,
          agent_id: this.agentId,
          destination,
          ...(context.actorChain.length > 0 && { actor_chain: context.actorChain }),
          ...(context.humanInitiator ? { human_initiator: context.humanInitiator } : {}),
        };

        const response = await fetch(`${this.stsBaseUrl}${STS_TOKEN_PATH}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(requestBody),
        });

        if (!response.ok) {
          lastStatus = response.status;
          const errorBody = await response
            .json()
            .catch(() => ({ message: response.statusText }));
          const msg = (errorBody as { message?: string }).message ?? response.statusText;
          lastError = new Error(`HTTP ${response.status}: ${msg}`);

          // 401/403 → auth failure, not a transient error — evict cache and stop retrying
          if (response.status === 401 || response.status === 403) {
            this.evictToken(destination);
            break;
          }

          // 4xx client errors (other than auth) are also non-retryable
          if (response.status >= 400 && response.status < 500) {
            break;
          }

          // 5xx server errors → retryable
          continue;
        }

        return response.json() as Promise<StsTokenResponse>;
      } catch (err: unknown) {
        // Network / fetch errors are retryable
        lastError = err instanceof Error ? err : new Error(String(err));
      }
    }

    throw new StsExchangeError(
      destination,
      this.maxRetries,
      lastError?.message ?? 'Unknown error',
      lastStatus,
    );
  }

  // ─── Observability helpers (for testing and health checks) ────────────────

  /**
   * Number of tokens currently in the cache.
   * Useful for health-check endpoints and unit tests.
   */
  getCacheSize(): number {
    return this._cache.size;
  }

  /**
   * Return `true` if a non-expiring (within refresh buffer) token exists for `destination`.
   */
  isCached(destination: string): boolean {
    const key = `${this.agentId}:${destination}`;
    const entry = this._cache.get(key);
    if (!entry) return false;
    const threshold = Math.floor(Date.now() / 1000) + this.refreshBeforeExpiry;
    return entry.expiresAt > threshold;
  }

  /**
   * Force-clear the entire token cache (useful in tests).
   */
  clearCache(): void {
    this._cache.clear();
  }
}

// ─── A2AAxiosInterceptor (Task 27.4) ─────────────────────────────────────────

/**
 * Drop-in Axios request interceptor for auto-propagating STS tokens and actor chains.
 *
 * Once attached, **every** request through the axios instance automatically receives:
 * - `Authorization: Bearer <sts-per-hop-jwt>` (scoped to `destinationSpiffeId`)
 * - `X-Actor-Chain: <serialized actor chain>`
 *
 * No call-site changes required.
 *
 * Task 27.4: "Existing axios code only needs `A2AAxiosInterceptor.use(axiosInstance)`
 *             to gain auto-propagation."
 *
 * @example
 * ```typescript
 * import axios from 'axios';
 * import { A2AAxiosInterceptor } from '@agentiam/sdk';
 *
 * const axiosInstance = axios.create({ baseURL: 'https://analyzer.internal' });
 *
 * // Attach once:
 * const interceptorId = A2AAxiosInterceptor.use(
 *   axiosInstance,
 *   a2aClient,
 *   'spiffe://agentiam.local/eng/analyzer/prod-07',
 * );
 *
 * // All subsequent calls are auto-secured:
 * const result = await axiosInstance.post('/api/v1/analyze', { input: data });
 *
 * // Optionally remove:
 * A2AAxiosInterceptor.eject(axiosInstance, interceptorId);
 * ```
 */
export class A2AAxiosInterceptor {
  /**
   * Attach the A2A interceptor to an axios instance.
   *
   * @param axiosInstance  Axios instance to intercept (duck-typed; no `axios` peer dep required)
   * @param client         `A2AClient` to use for STS token acquisition
   * @param defaultDestination  Default destination SPIFFE ID applied to all requests.
   *   Override per-request by setting `config.a2aDestination` on the axios request config.
   * @returns Interceptor ID — pass to `A2AAxiosInterceptor.eject()` to remove
   */
  static use(
    axiosInstance: AxiosInstanceLike,
    client: A2AClient,
    defaultDestination?: string,
  ): number {
    return axiosInstance.interceptors.request.use(
      async (config: AxiosRequestConfigLike): Promise<AxiosRequestConfigLike> => {
        // Per-request destination override takes precedence
        const destination: string | undefined =
          (config as AxiosRequestConfigWithA2A).a2aDestination ?? defaultDestination;

        if (!destination) {
          // No destination configured — pass request through unchanged
          return config;
        }

        // Throws StsExchangeError on permanent failure — request never proceeds
        const { token, actorChain } = await client.getToken(destination);

        // Update context for subsequent hops within this request's async tree
        A2AClient.setContext({ actorChain });

        // Merge auth headers (safe even when config.headers is an AxiosHeaders object)
        config.headers = config.headers ?? {};
        (config.headers as Record<string, string>)['Authorization'] = `Bearer ${token}`;
        (config.headers as Record<string, string>)[STS_ACTOR_CHAIN_HEADER] =
          JSON.stringify(actorChain);

        return config;
      },
    );
  }

  /**
   * Remove a previously attached A2A interceptor.
   *
   * @param axiosInstance  The same axios instance passed to `use()`
   * @param interceptorId  ID returned by `use()`
   */
  static eject(axiosInstance: AxiosInstanceLike, interceptorId: number): void {
    axiosInstance.interceptors.request.eject(interceptorId);
  }
}

// ─── A2AFetchMiddleware (Task 27.5) ───────────────────────────────────────────

/**
 * Options for `A2AFetchMiddleware.create()`.
 */
export interface A2AFetchMiddlewareOptions {
  /**
   * SPIFFE ID of the destination agent/service.
   * Used as the STS `aud` claim for every call through the wrapped fetch.
   */
  destinationSpiffeId: string;
}

/**
 * Drop-in native Fetch wrapper for auto-propagating STS tokens and actor chains.
 *
 * Works with Node.js 20+ native `fetch`. No polyfill required.
 *
 * Task 27.5: "Works with Node.js 20 native fetch; no polyfill required."
 *
 * @example
 * ```typescript
 * import { A2AFetchMiddleware } from '@agentiam/sdk';
 *
 * const authenticatedFetch = A2AFetchMiddleware.create(a2aClient, {
 *   destinationSpiffeId: 'spiffe://agentiam.local/eng/analyzer/prod-07',
 * });
 *
 * // Drop-in for standard fetch:
 * const response = await authenticatedFetch('https://analyzer.internal/api/v1/analyze', {
 *   method: 'POST',
 *   body: JSON.stringify({ input: payload }),
 *   headers: { 'X-Request-Id': requestId },
 * });
 * ```
 */
export class A2AFetchMiddleware {
  /**
   * Create a fetch-compatible function that auto-injects STS auth headers.
   *
   * The returned function has the same signature as the global `fetch` and can
   * be used as a drop-in replacement without any call-site changes.
   *
   * @param client   `A2AClient` to use for STS token acquisition
   * @param options  Middleware options (destination SPIFFE ID)
   * @returns A `fetch`-compatible async function
   *
   * @throws {StsExchangeError} If STS exchange fails after all retries
   */
  static create(
    client: A2AClient,
    options: A2AFetchMiddlewareOptions,
  ): (input: string | URL, init?: RequestInit) => Promise<Response> {
    return async (
      input: string | URL,
      init?: RequestInit,
    ): Promise<Response> => {
      // Throws StsExchangeError on permanent failure — request never proceeds
      const { token, actorChain } = await client.getToken(options.destinationSpiffeId);

      // Update context for subsequent hops within this request's async tree
      A2AClient.setContext({ actorChain });

      // Merge headers (preserve caller-supplied headers; STS headers always win)
      const merged = new Headers(init?.headers);
      merged.set('Authorization', `Bearer ${token}`);
      merged.set(STS_ACTOR_CHAIN_HEADER, JSON.stringify(actorChain));

      return fetch(input, {
        ...init,
        headers: merged,
      });
    };
  }
}

// ─── Internal Utilities ────────────────────────────────────────────────────────

function delay(ms: number): Promise<void> {
  return new Promise<void>((resolve) => setTimeout(resolve, ms));
}

// ─── Axios Type Shims ──────────────────────────────────────────────────────────
// Minimal structural interfaces so `A2AAxiosInterceptor` works without requiring
// `axios` as a package dependency. Axios instances satisfy these interfaces.

/** Minimal axios request config shape */
interface AxiosRequestConfigLike {
  headers?: Record<string, unknown> | unknown;
  [key: string]: unknown;
}

/** Extended request config allowing per-request destination override */
interface AxiosRequestConfigWithA2A extends AxiosRequestConfigLike {
  /** Override the destination SPIFFE ID for this specific request */
  a2aDestination?: string;
}

/** Minimal axios interceptors.request shape */
interface AxiosInterceptorsRequestLike {
  use(
    onFulfilled: (
      config: AxiosRequestConfigLike,
    ) => AxiosRequestConfigLike | Promise<AxiosRequestConfigLike>,
  ): number;
  eject(id: number): void;
}

/** Minimal axios instance shape required by `A2AAxiosInterceptor` */
interface AxiosInstanceLike {
  interceptors: {
    request: AxiosInterceptorsRequestLike;
  };
}
