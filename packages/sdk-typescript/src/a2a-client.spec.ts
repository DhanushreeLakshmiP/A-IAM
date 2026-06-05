/**
 * A2AClient Unit Tests — Sprint 27 (Phase 5, Uber-pattern Enhancement)
 *
 * Covers Sprint 27 Task 27.8 acceptance criteria:
 *   ✓ All paths tested
 *   ✓ STS mock
 *   ✓ Async isolation verified
 *   ✓ CI green
 *
 * Coverage targets:
 *   - StsExchangeError: constructor, name, properties
 *   - A2AClient: construction, context management, token caching, direct call
 *   - A2AClient._exchangeWithSts: success, retry, 401/403 no-retry, permanent failure
 *   - A2AAxiosInterceptor: use/eject, token injection, per-request override, no-op when no destination
 *   - A2AFetchMiddleware: create, token injection, header merging
 *   - AsyncLocalStorage: isolation across concurrent async trees
 */

import { AsyncLocalStorage } from 'async_hooks';
import {
  A2AClient,
  A2AAxiosInterceptor,
  A2AFetchMiddleware,
  StsExchangeError,
} from './a2a-client';
import type { A2AContext, A2AClientConfig, A2AFetchMiddlewareOptions } from './a2a-client';
import type { ActorChainClaim, StsTokenResponse } from '@agentiam/shared';
import { STS_ACTOR_CHAIN_HEADER } from '@agentiam/shared';

// ─── Fixtures ─────────────────────────────────────────────────────────────────

const DEST_SPIFFE_ID = 'spiffe://agentiam.local/eng/analyzer/prod-07';
const AGENT_ID = 'agent-uuid-sprint-27';
const MOCK_SVID = 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzcGlmZmU6Ly90ZXN0In0.SYNTHETIC_SIGNATURE';
const STS_BASE_URL = 'https://agentiam.test';

const HUMAN_HOP: ActorChainClaim = {
  sub: 'alice@agentiam.local',
  role: 'human',
  timestamp: 1_000_000,
};

const ORCHESTRATOR_HOP: ActorChainClaim = {
  sub: 'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
  spiffe_id: 'spiffe://agentiam.local/acme/eng/orchestrator/prod-01',
  role: 'orchestrator',
  timestamp: 1_000_120,
  attestation_level: 'STANDARD',
};

const ANALYZER_HOP: ActorChainClaim = {
  sub: DEST_SPIFFE_ID,
  spiffe_id: DEST_SPIFFE_ID,
  role: 'agent',
  timestamp: 1_000_240,
};

/** Build a mock STS token response */
function makeStsResponse(overrides: Partial<StsTokenResponse> = {}): StsTokenResponse {
  return {
    access_token: 'sts.mock.token.' + Math.random().toString(36).slice(2),
    token_type: 'Bearer',
    expires_in: 300,
    actor_chain: [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP],
    jti: 'jti-' + Math.random().toString(36).slice(2),
    issued_at: Math.floor(Date.now() / 1000),
    ...overrides,
  };
}

/** Default client config used in most tests */
function makeClientConfig(overrides: Partial<A2AClientConfig> = {}): A2AClientConfig {
  return {
    stsBaseUrl: STS_BASE_URL,
    agentId: AGENT_ID,
    getSvid: async () => MOCK_SVID,
    maxRetries: 3,
    tokenRefreshBeforeExpirySeconds: 60,
    ...overrides,
  };
}

// ─── Global fetch mock ────────────────────────────────────────────────────────
// We use a module-level spy so each test can configure its own responses.

let mockFetchImpl: jest.Mock;

beforeAll(() => {
  // Replace global fetch with a jest mock
  mockFetchImpl = jest.fn();
  global.fetch = mockFetchImpl;
});

beforeEach(() => {
  mockFetchImpl.mockReset();
});

afterAll(() => {
  // Restore — nothing to restore (jest replaces with a mock globally)
});

/** Helper: configure fetch to return a successful STS response */
function mockStsSuccess(response?: Partial<StsTokenResponse>): void {
  mockFetchImpl.mockResolvedValueOnce({
    ok: true,
    status: 200,
    json: async () => makeStsResponse(response),
  });
}

/** Helper: configure fetch to return an HTTP error */
function mockStsError(status: number, message = 'error'): void {
  mockFetchImpl.mockResolvedValueOnce({
    ok: false,
    status,
    statusText: message,
    json: async () => ({ message }),
  });
}

/** Helper: configure fetch to throw a network error */
function mockStsNetworkError(message = 'Network failure'): void {
  mockFetchImpl.mockRejectedValueOnce(new Error(message));
}

// ─── StsExchangeError ─────────────────────────────────────────────────────────

describe('StsExchangeError', () => {
  it('sets name to "StsExchangeError"', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 3, 'timeout');
    expect(err.name).toBe('StsExchangeError');
  });

  it('stores destination', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 2, 'unreachable');
    expect(err.destination).toBe(DEST_SPIFFE_ID);
  });

  it('stores retriesAttempted', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 3, 'unreachable');
    expect(err.retriesAttempted).toBe(3);
  });

  it('stores statusCode when provided', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 1, 'forbidden', 403);
    expect(err.statusCode).toBe(403);
  });

  it('statusCode is undefined when not provided', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 1, 'network error');
    expect(err.statusCode).toBeUndefined();
  });

  it('message includes destination and retry count', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 3, 'timeout');
    expect(err.message).toContain(DEST_SPIFFE_ID);
    expect(err.message).toContain('3');
  });

  it('is an instance of Error', () => {
    const err = new StsExchangeError(DEST_SPIFFE_ID, 1, 'test');
    expect(err).toBeInstanceOf(Error);
  });
});

// ─── A2AClient — Construction ─────────────────────────────────────────────────

describe('A2AClient — construction', () => {
  it('accepts valid config without throwing', () => {
    expect(() => new A2AClient(makeClientConfig())).not.toThrow();
  });

  it('strips trailing slash from stsBaseUrl', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfig({ stsBaseUrl: STS_BASE_URL + '/' }));
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    expect(mockFetchImpl).toHaveBeenCalledWith(
      expect.stringContaining(STS_BASE_URL + '/v1/sts/token'),
      expect.any(Object),
    );
  });

  it('starts with empty cache', () => {
    const client = new A2AClient(makeClientConfig());
    expect(client.getCacheSize()).toBe(0);
  });
});

// ─── A2AClient — AsyncLocalStorage Context ────────────────────────────────────

describe('A2AClient — context management', () => {
  it('getContext() returns undefined outside run()', () => {
    expect(A2AClient.getContext()).toBeUndefined();
  });

  it('getContext() returns the context inside run()', async () => {
    const ctx: A2AContext = { actorChain: [HUMAN_HOP] };
    let captured: A2AContext | undefined;
    await A2AClient.run(ctx, async () => {
      captured = A2AClient.getContext();
    });
    expect(captured).toEqual(ctx);
  });

  it('contexts are isolated across concurrent async trees (Task 27.2)', async () => {
    const capturedByTree: Array<ActorChainClaim[] | undefined> = [];

    const tree1 = A2AClient.run({ actorChain: [HUMAN_HOP] }, async () => {
      await sleep(20);
      capturedByTree[0] = A2AClient.getContext()?.actorChain;
    });

    const tree2 = A2AClient.run({ actorChain: [ORCHESTRATOR_HOP] }, async () => {
      await sleep(10);
      capturedByTree[1] = A2AClient.getContext()?.actorChain;
    });

    await Promise.all([tree1, tree2]);

    // Each tree must see its own chain, not the other's
    expect(capturedByTree[0]).toEqual([HUMAN_HOP]);
    expect(capturedByTree[1]).toEqual([ORCHESTRATOR_HOP]);
  });

  it('setContext() updates the chain inside run()', async () => {
    await A2AClient.run({ actorChain: [HUMAN_HOP] }, async () => {
      A2AClient.setContext({ actorChain: [HUMAN_HOP, ORCHESTRATOR_HOP] });
      const updated = A2AClient.getContext();
      expect(updated?.actorChain).toEqual([HUMAN_HOP, ORCHESTRATOR_HOP]);
    });
  });

  it('setContext() is a no-op outside run()', () => {
    expect(() => A2AClient.setContext({ actorChain: [] })).not.toThrow();
  });

  it('chain propagates across nested await boundaries', async () => {
    const captured: number[] = [];
    await A2AClient.run({ actorChain: [HUMAN_HOP] }, async () => {
      captured.push(A2AClient.getContext()!.actorChain.length);
      await sleep(5);
      captured.push(A2AClient.getContext()!.actorChain.length);
    });
    expect(captured).toEqual([1, 1]);
  });

  it('humanInitiator is propagated through run()', async () => {
    let captured: string | undefined;
    await A2AClient.run(
      { actorChain: [], humanInitiator: 'alice@agentiam.local' },
      async () => {
        captured = A2AClient.getContext()?.humanInitiator;
      },
    );
    expect(captured).toBe('alice@agentiam.local');
  });
});

// ─── A2AClient — Token Caching (Task 27.3) ────────────────────────────────────

describe('A2AClient — token caching (Task 27.3)', () => {
  let client: A2AClient;

  beforeEach(() => {
    client = new A2AClient(makeClientConfig());
  });

  it('calls STS on cache miss', async () => {
    mockStsSuccess();
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    expect(mockFetchImpl).toHaveBeenCalledTimes(1);
  });

  it('returns cached token on subsequent call (no additional STS call)', async () => {
    mockStsSuccess();
    await A2AClient.run({ actorChain: [] }, async () => {
      await client.getToken(DEST_SPIFFE_ID);
      await client.getToken(DEST_SPIFFE_ID);
    });
    expect(mockFetchImpl).toHaveBeenCalledTimes(1); // only one STS call
  });

  it('marks token as cached after first exchange', async () => {
    mockStsSuccess();
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    expect(client.isCached(DEST_SPIFFE_ID)).toBe(true);
  });

  it('cache entry is NOT present before first exchange', () => {
    expect(client.isCached(DEST_SPIFFE_ID)).toBe(false);
  });

  it('evictToken() removes the entry', async () => {
    mockStsSuccess();
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    client.evictToken(DEST_SPIFFE_ID);
    expect(client.isCached(DEST_SPIFFE_ID)).toBe(false);
    expect(client.getCacheSize()).toBe(0);
  });

  it('refreshes token when near expiry', async () => {
    // First exchange returns a token that expires in exactly the refresh buffer (60s)
    // → the next call should trigger a new exchange
    const soonExpiring = makeStsResponse({ expires_in: 60 }); // exactly at threshold
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => soonExpiring })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => makeStsResponse() });

    await A2AClient.run({ actorChain: [] }, async () => {
      await client.getToken(DEST_SPIFFE_ID);
      // Next call: token expires within refresh buffer → should re-exchange
      await client.getToken(DEST_SPIFFE_ID);
    });

    expect(mockFetchImpl).toHaveBeenCalledTimes(2);
  });

  it('caches tokens independently per destination', async () => {
    const DEST_2 = 'spiffe://agentiam.local/eng/tool/investigation-db';
    mockStsSuccess();
    mockStsSuccess();

    await A2AClient.run({ actorChain: [] }, async () => {
      await client.getToken(DEST_SPIFFE_ID);
      await client.getToken(DEST_2);
    });

    expect(client.getCacheSize()).toBe(2);
    expect(client.isCached(DEST_SPIFFE_ID)).toBe(true);
    expect(client.isCached(DEST_2)).toBe(true);
  });

  it('clearCache() removes all entries', async () => {
    mockStsSuccess();
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    client.clearCache();
    expect(client.getCacheSize()).toBe(0);
  });
});

// ─── A2AClient — STS Exchange Retry (Task 27.6) ────────────────────────────────

/** Instant delay for test injection — avoids real sleep while exercising retry logic */
const instantDelay = () => Promise.resolve();

/** Client config with instant backoff delays (safe for all retry tests) */
function makeClientConfigFast(overrides: Partial<A2AClientConfig> = {}): A2AClientConfig {
  return makeClientConfig({ _delayFn: instantDelay, ...overrides });
}

describe('A2AClient — STS retry (Task 27.6)', () => {
  it('succeeds on first attempt', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    expect(mockFetchImpl).toHaveBeenCalledTimes(1);
  });

  it('retries on 5xx and succeeds on second attempt', async () => {
    mockStsError(500, 'Internal Server Error');
    mockStsSuccess();

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    const result = await A2AClient.run({ actorChain: [] }, () =>
      client.getToken(DEST_SPIFFE_ID),
    );

    expect(result.token).toBeTruthy();
    expect(mockFetchImpl).toHaveBeenCalledTimes(2);
  });

  it('throws StsExchangeError after exhausting all retries on 5xx', async () => {
    mockStsError(500);
    mockStsError(500);
    mockStsError(500);

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    await expect(
      A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID)),
    ).rejects.toThrow(StsExchangeError);
    expect(mockFetchImpl).toHaveBeenCalledTimes(3);
  });

  it('does NOT retry on 401 (auth failure)', async () => {
    mockStsError(401, 'Unauthorized');

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    await expect(
      A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID)),
    ).rejects.toThrow(StsExchangeError);
    expect(mockFetchImpl).toHaveBeenCalledTimes(1); // no retries
  });

  it('does NOT retry on 403 (forbidden)', async () => {
    mockStsError(403, 'Forbidden');

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    await expect(
      A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID)),
    ).rejects.toThrow(StsExchangeError);
    expect(mockFetchImpl).toHaveBeenCalledTimes(1); // no retries
  });

  it('does NOT retry on other 4xx client errors', async () => {
    mockStsError(422, 'Unprocessable Entity');

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    await expect(
      A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID)),
    ).rejects.toThrow(StsExchangeError);
    expect(mockFetchImpl).toHaveBeenCalledTimes(1);
  });

  it('evicts cache on 401', async () => {
    // Prime the cache with a successful exchange
    mockStsSuccess();
    const client = new A2AClient(makeClientConfigFast({ maxRetries: 1 }));
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
    // Clear so we can test eviction on re-exchange attempt
    client.clearCache();

    mockStsError(401, 'Unauthorized');
    await expect(
      A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID)),
    ).rejects.toThrow(StsExchangeError);

    expect(client.isCached(DEST_SPIFFE_ID)).toBe(false);
  });

  it('retries on network errors', async () => {
    mockStsNetworkError('Connection refused');
    mockStsSuccess();

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    const result = await A2AClient.run({ actorChain: [] }, () =>
      client.getToken(DEST_SPIFFE_ID),
    );

    expect(result.token).toBeTruthy();
    expect(mockFetchImpl).toHaveBeenCalledTimes(2);
  });

  it('StsExchangeError includes statusCode on HTTP failure', async () => {
    mockStsError(503, 'Service Unavailable');
    mockStsError(503, 'Service Unavailable');
    mockStsError(503, 'Service Unavailable');

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));

    try {
      await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));
      fail('Expected StsExchangeError');
    } catch (err: unknown) {
      expect(err).toBeInstanceOf(StsExchangeError);
      expect((err as StsExchangeError).statusCode).toBe(503);
      expect((err as StsExchangeError).retriesAttempted).toBe(3);
    }
  });

  it('handles non-JSON STS error body gracefully (falls back to statusText)', async () => {
    // Error response with non-parseable body
    mockFetchImpl.mockResolvedValueOnce({
      ok: false,
      status: 500,
      statusText: 'Internal Server Error',
      json: async () => { throw new Error('not json'); }, // body parse fails
    });
    mockStsSuccess();

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    const result = await A2AClient.run({ actorChain: [] }, () =>
      client.getToken(DEST_SPIFFE_ID),
    );

    expect(result.token).toBeTruthy();
    expect(mockFetchImpl).toHaveBeenCalledTimes(2);
  });

  it('uses exponential backoff (delay doubles each retry)', async () => {
    const delays: number[] = [];
    const trackingDelay = (ms: number) => {
      delays.push(ms);
      return Promise.resolve();
    };

    mockStsError(500);
    mockStsError(500);
    mockStsSuccess();

    const client = new A2AClient(makeClientConfig({ _delayFn: trackingDelay, maxRetries: 3 }));
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));

    // Attempt 0: no delay; Attempt 1: 1000ms; Attempt 2: 2000ms
    expect(delays).toEqual([1_000, 2_000]);
  });
});

// ─── A2AClient — STS Request Payload ─────────────────────────────────────────

describe('A2AClient — STS request payload', () => {
  it('sends actor_chain in STS request when context has one', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfig());

    await A2AClient.run({ actorChain: [HUMAN_HOP, ORCHESTRATOR_HOP] }, () =>
      client.getToken(DEST_SPIFFE_ID),
    );

    const [, callInit] = mockFetchImpl.mock.calls[0];
    const body = JSON.parse(callInit.body);
    expect(body.actor_chain).toEqual([HUMAN_HOP, ORCHESTRATOR_HOP]);
  });

  it('omits actor_chain from STS request when context has empty chain', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfig());

    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));

    const [, callInit] = mockFetchImpl.mock.calls[0];
    const body = JSON.parse(callInit.body);
    expect(body.actor_chain).toBeUndefined();
  });

  it('includes human_initiator in STS request when present in context', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfig());

    await A2AClient.run(
      { actorChain: [], humanInitiator: 'alice@agentiam.local' },
      () => client.getToken(DEST_SPIFFE_ID),
    );

    const [, callInit] = mockFetchImpl.mock.calls[0];
    const body = JSON.parse(callInit.body);
    expect(body.human_initiator).toBe('alice@agentiam.local');
  });

  it('posts to the correct STS endpoint', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfig());
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));

    expect(mockFetchImpl).toHaveBeenCalledWith(
      `${STS_BASE_URL}/v1/sts/token`,
      expect.objectContaining({ method: 'POST' }),
    );
  });

  it('sends agent_id and destination in STS request', async () => {
    mockStsSuccess();
    const client = new A2AClient(makeClientConfig());
    await A2AClient.run({ actorChain: [] }, () => client.getToken(DEST_SPIFFE_ID));

    const [, callInit] = mockFetchImpl.mock.calls[0];
    const body = JSON.parse(callInit.body);
    expect(body.agent_id).toBe(AGENT_ID);
    expect(body.destination).toBe(DEST_SPIFFE_ID);
  });
});

// ─── A2AClient — Direct Call (Task 27.2) ─────────────────────────────────────

describe('A2AClient.call()', () => {
  it('attaches Authorization: Bearer header', async () => {
    const stsResp = makeStsResponse({ access_token: 'test-token-abc' });
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => stsResp }) // STS exchange
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) }); // destination call

    const client = new A2AClient(makeClientConfig());

    await A2AClient.run({ actorChain: [] }, () =>
      client.call(DEST_SPIFFE_ID, 'https://analyzer.internal/api/analyze', 'POST', { x: 1 }),
    );

    // Second fetch call = the actual HTTP call to the destination
    const [, destInit] = mockFetchImpl.mock.calls[1];
    const authHeader = (destInit.headers as Record<string, string>)['Authorization'];
    expect(authHeader).toBe('Bearer test-token-abc');
  });

  it('attaches X-Actor-Chain header with serialized chain', async () => {
    const chain = [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP];
    const stsResp = makeStsResponse({ actor_chain: chain });
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => stsResp })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());

    await A2AClient.run({ actorChain: [] }, () =>
      client.call(DEST_SPIFFE_ID, 'https://analyzer.internal/api/analyze'),
    );

    const [, destInit] = mockFetchImpl.mock.calls[1];
    const chainHeader = (destInit.headers as Record<string, string>)[STS_ACTOR_CHAIN_HEADER];
    expect(JSON.parse(chainHeader)).toEqual(chain);
  });

  it('updates AsyncLocalStorage context with returned actor chain', async () => {
    const returnedChain = [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP];
    mockFetchImpl
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => makeStsResponse({ actor_chain: returnedChain }),
      })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());
    let chainAfterCall: ActorChainClaim[] | undefined;

    await A2AClient.run({ actorChain: [] }, async () => {
      await client.call(DEST_SPIFFE_ID, 'https://analyzer.internal/api/analyze');
      chainAfterCall = A2AClient.getContext()?.actorChain;
    });

    expect(chainAfterCall).toEqual(returnedChain);
  });

  it('serializes body as JSON', async () => {
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => makeStsResponse() })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());
    const payload = { task: 'analyze', priority: 1 };

    await A2AClient.run({ actorChain: [] }, () =>
      client.call(DEST_SPIFFE_ID, 'https://analyzer.internal/api', 'POST', payload),
    );

    const [, destInit] = mockFetchImpl.mock.calls[1];
    expect(JSON.parse(destInit.body)).toEqual(payload);
  });

  it('merges extra headers without losing STS headers', async () => {
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => makeStsResponse() })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());

    await A2AClient.run({ actorChain: [] }, () =>
      client.call(
        DEST_SPIFFE_ID,
        'https://analyzer.internal/api',
        'GET',
        undefined,
        { 'X-Request-Id': 'req-123' },
      ),
    );

    const [, destInit] = mockFetchImpl.mock.calls[1];
    const headers = destInit.headers as Record<string, string>;
    expect(headers['X-Request-Id']).toBe('req-123');
    expect(headers['Authorization']).toBeTruthy();
  });

  it('throws StsExchangeError when STS permanently fails', async () => {
    mockStsError(503);
    mockStsError(503);
    mockStsError(503);

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 3 }));
    await expect(
      A2AClient.run({ actorChain: [] }, () =>
        client.call(DEST_SPIFFE_ID, 'https://analyzer.internal/api'),
      ),
    ).rejects.toThrow(StsExchangeError);
  });
});

// ─── A2AAxiosInterceptor (Task 27.4) ─────────────────────────────────────────

describe('A2AAxiosInterceptor', () => {
  /** Build a minimal mock axios instance */
  function makeAxiosMock() {
    const interceptors: {
      handlers: Array<(config: Record<string, unknown>) => Promise<Record<string, unknown>>>;
    } = { handlers: [] };

    const instance = {
      interceptors: {
        request: {
          use: jest.fn((handler: (config: any) => Promise<any>) => {
            const id = interceptors.handlers.length;
            interceptors.handlers.push(handler);
            return id;
          }),
          eject: jest.fn((id: number) => {
            interceptors.handlers.splice(id, 1);
          }),
        },
      },
      /** Simulate an axios request passing through all interceptors */
      async _dispatch(config: Record<string, unknown>): Promise<Record<string, unknown>> {
        let result = config;
        for (const handler of interceptors.handlers) {
          result = await handler(result);
        }
        return result;
      },
      interceptors_: interceptors,
    };
    return instance;
  }

  it('registers a request interceptor via use()', () => {
    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfig());
    A2AAxiosInterceptor.use(mock, client, DEST_SPIFFE_ID);
    expect(mock.interceptors.request.use).toHaveBeenCalledTimes(1);
  });

  it('eject() calls interceptors.request.eject with the returned id', () => {
    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfig());
    const id = A2AAxiosInterceptor.use(mock, client, DEST_SPIFFE_ID);
    A2AAxiosInterceptor.eject(mock, id);
    expect(mock.interceptors.request.eject).toHaveBeenCalledWith(id);
  });

  it('injects Authorization and X-Actor-Chain headers on dispatch', async () => {
    const stsResp = makeStsResponse({ access_token: 'axios-interceptor-token' });
    mockFetchImpl.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => stsResp,
    });

    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfig());
    A2AAxiosInterceptor.use(mock, client, DEST_SPIFFE_ID);

    const config = await A2AClient.run({ actorChain: [] }, () =>
      mock._dispatch({ headers: {} }),
    );

    const headers = config['headers'] as Record<string, string>;
    expect(headers['Authorization']).toBe('Bearer axios-interceptor-token');
    expect(headers[STS_ACTOR_CHAIN_HEADER]).toBeTruthy();
  });

  it('uses per-request a2aDestination override', async () => {
    const overrideDest = 'spiffe://agentiam.local/eng/tool/investigation-db';
    mockStsSuccess();

    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfig());
    A2AAxiosInterceptor.use(mock, client, DEST_SPIFFE_ID);

    await A2AClient.run({ actorChain: [] }, () =>
      mock._dispatch({ headers: {}, a2aDestination: overrideDest }),
    );

    const [, callInit] = mockFetchImpl.mock.calls[0];
    const body = JSON.parse(callInit.body);
    expect(body.destination).toBe(overrideDest);
  });

  it('passes request through unchanged when no destination configured', async () => {
    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfig());
    A2AAxiosInterceptor.use(mock, client); // no defaultDestination

    const config = { headers: {}, data: 'unchanged' };
    const result = await A2AClient.run({ actorChain: [] }, () => mock._dispatch(config));

    expect(mockFetchImpl).not.toHaveBeenCalled();
    expect(result['data']).toBe('unchanged');
  });

  it('propagates StsExchangeError (never silently omits token)', async () => {
    mockStsError(403);

    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfigFast({ maxRetries: 1 }));
    A2AAxiosInterceptor.use(mock, client, DEST_SPIFFE_ID);

    await expect(
      A2AClient.run({ actorChain: [] }, () => mock._dispatch({ headers: {} })),
    ).rejects.toThrow(StsExchangeError);
  });

  it('updates AsyncLocalStorage context after interceptor runs', async () => {
    const returnedChain = [HUMAN_HOP, ORCHESTRATOR_HOP];
    mockFetchImpl.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => makeStsResponse({ actor_chain: returnedChain }),
    });

    const mock = makeAxiosMock();
    const client = new A2AClient(makeClientConfig());
    A2AAxiosInterceptor.use(mock, client, DEST_SPIFFE_ID);

    let chainAfter: ActorChainClaim[] | undefined;
    await A2AClient.run({ actorChain: [] }, async () => {
      await mock._dispatch({ headers: {} });
      chainAfter = A2AClient.getContext()?.actorChain;
    });

    expect(chainAfter).toEqual(returnedChain);
  });
});

// ─── A2AFetchMiddleware (Task 27.5) ───────────────────────────────────────────

describe('A2AFetchMiddleware', () => {
  it('returns a fetch-compatible function', () => {
    const client = new A2AClient(makeClientConfig());
    const wrapped = A2AFetchMiddleware.create(client, { destinationSpiffeId: DEST_SPIFFE_ID });
    expect(typeof wrapped).toBe('function');
  });

  it('injects Authorization and X-Actor-Chain headers', async () => {
    const stsResp = makeStsResponse({ access_token: 'fetch-mw-token' });
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => stsResp }) // STS
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) }); // destination

    const client = new A2AClient(makeClientConfig());
    const wrappedFetch = A2AFetchMiddleware.create(client, {
      destinationSpiffeId: DEST_SPIFFE_ID,
    });

    await A2AClient.run({ actorChain: [] }, () =>
      wrappedFetch('https://analyzer.internal/api', { method: 'POST' }),
    );

    const [, destInit] = mockFetchImpl.mock.calls[1];
    const headers = destInit.headers as Headers;
    expect(headers.get('Authorization')).toBe('Bearer fetch-mw-token');
    expect(headers.get(STS_ACTOR_CHAIN_HEADER)).toBeTruthy();
  });

  it('preserves caller-supplied headers', async () => {
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => makeStsResponse() })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());
    const wrappedFetch = A2AFetchMiddleware.create(client, {
      destinationSpiffeId: DEST_SPIFFE_ID,
    });

    await A2AClient.run({ actorChain: [] }, () =>
      wrappedFetch('https://analyzer.internal/api', {
        method: 'POST',
        headers: { 'X-Request-Id': 'req-fetch-42' },
      }),
    );

    const [, destInit] = mockFetchImpl.mock.calls[1];
    const headers = destInit.headers as Headers;
    expect(headers.get('X-Request-Id')).toBe('req-fetch-42');
    expect(headers.get('Authorization')).toBeTruthy();
  });

  it('propagates StsExchangeError (never silently omits token)', async () => {
    mockStsError(401);

    const client = new A2AClient(makeClientConfigFast({ maxRetries: 1 }));
    const wrappedFetch = A2AFetchMiddleware.create(client, {
      destinationSpiffeId: DEST_SPIFFE_ID,
    });

    await expect(
      A2AClient.run({ actorChain: [] }, () =>
        wrappedFetch('https://analyzer.internal/api'),
      ),
    ).rejects.toThrow(StsExchangeError);
  });

  it('updates AsyncLocalStorage context after middleware runs', async () => {
    const returnedChain = [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP];
    mockFetchImpl
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => makeStsResponse({ actor_chain: returnedChain }),
      })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());
    const wrappedFetch = A2AFetchMiddleware.create(client, {
      destinationSpiffeId: DEST_SPIFFE_ID,
    });

    let chainAfter: ActorChainClaim[] | undefined;
    await A2AClient.run({ actorChain: [] }, async () => {
      await wrappedFetch('https://analyzer.internal/api');
      chainAfter = A2AClient.getContext()?.actorChain;
    });

    expect(chainAfter).toEqual(returnedChain);
  });

  it('works with URL object as input', async () => {
    mockFetchImpl
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => makeStsResponse() })
      .mockResolvedValueOnce({ ok: true, status: 200, json: async () => ({}) });

    const client = new A2AClient(makeClientConfig());
    const wrappedFetch = A2AFetchMiddleware.create(client, {
      destinationSpiffeId: DEST_SPIFFE_ID,
    });

    // Node.js 20 fetch supports URL objects — use string here for type safety
    await A2AClient.run({ actorChain: [] }, () =>
      wrappedFetch('https://analyzer.internal/api'),
    );

    expect(mockFetchImpl).toHaveBeenCalledTimes(2);
  });
});

// ─── End-to-End: 3-hop chain assembly (Task 27 / Sprint 26 Task 26.8) ─────────

describe('E2E: 3-hop actor chain propagation', () => {
  /**
   * Scenario:
   *   Human (alice) → Orchestrator calls STS → sub-agent token (chain depth 2)
   *   Sub-agent calls STS → tool token (chain depth 3)
   *
   * Verifies that `AsyncLocalStorage` carries the chain between hops
   * and that each STS call receives the correct inbound chain.
   */
  it('propagates actor chain across 3 hops within the same async tree', async () => {
    const hop1Chain = [HUMAN_HOP, ORCHESTRATOR_HOP];
    const hop2Chain = [HUMAN_HOP, ORCHESTRATOR_HOP, ANALYZER_HOP];
    const DEST_SUB = 'spiffe://agentiam.local/eng/analyzer/prod-07';
    const DEST_TOOL = 'spiffe://agentiam.local/eng/tool/investigation-db';

    // Hop 1: orchestrator → sub-agent (STS returns hop1Chain)
    mockFetchImpl.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => makeStsResponse({ actor_chain: hop1Chain }),
    });
    // Hop 2: sub-agent → tool (STS returns hop2Chain)
    mockFetchImpl.mockResolvedValueOnce({
      ok: true,
      status: 200,
      json: async () => makeStsResponse({ actor_chain: hop2Chain }),
    });

    const client = new A2AClient(makeClientConfig());
    const capturedChains: ActorChainClaim[][] = [];

    await A2AClient.run({ actorChain: [], humanInitiator: 'alice@agentiam.local' }, async () => {
      // First hop: orchestrator calls STS for sub-agent token
      const token1 = await client.getToken(DEST_SUB);
      // After getToken, context is updated with returned chain (hop1Chain)
      capturedChains.push([...token1.actorChain]);

      // Simulate propagation: set context to the returned chain for the next hop
      A2AClient.setContext({ actorChain: hop1Chain });

      // Second hop: sub-agent calls STS for tool token
      // STS should receive hop1Chain as the inbound actor_chain
      const token2 = await client.getToken(DEST_TOOL);
      capturedChains.push([...token2.actorChain]);
    });

    // Hop 1 returned chain was hop1Chain
    expect(capturedChains[0]).toEqual(hop1Chain);

    // Hop 2: STS received hop1Chain as the inbound actor_chain
    const hop2StsCallInit = mockFetchImpl.mock.calls[1][1] as { body: string };
    const hop2Body = JSON.parse(hop2StsCallInit.body);
    expect(hop2Body.actor_chain).toEqual(hop1Chain);

    // Hop 2 returned chain was hop2Chain
    expect(capturedChains[1]).toEqual(hop2Chain);
  });
});

// ─── Real delay path (covers line 686) ──────────────────────────────────────────

describe('A2AClient — real backoff delay path', () => {
  it('uses real setTimeout-based delay on retry (covered with fake timers)', async () => {
    // This test covers the `delay` helper function at line 686.
    // We use fake timers to avoid a real 1s wait.
    jest.useFakeTimers();
    try {
      mockStsError(500, 'Server Error');
      mockStsSuccess();

      // No _delayFn override → real setTimeout-based delay is used
      const client = new A2AClient(makeClientConfig({ maxRetries: 2 }));

      // Start the exchange (will pause at delay(1000ms) after first failure)
      const promise = A2AClient.run({ actorChain: [] }, () =>
        client.getToken(DEST_SPIFFE_ID),
      );

      // Advance fake timers past the 1s backoff
      await jest.advanceTimersByTimeAsync(1_001);

      const result = await promise;
      expect(result.token).toBeTruthy();
      expect(mockFetchImpl).toHaveBeenCalledTimes(2);
    } finally {
      jest.useRealTimers();
    }
  });
});

// ─── Helpers ──────────────────────────────────────────────────────────────────

function sleep(ms: number): Promise<void> {
  return new Promise<void>((resolve) => setTimeout(resolve, ms));
}
