import { createHash, createSign, randomUUID } from 'crypto';
import { WPT_HEADER } from '@agentiam/shared';
import type { WptClaims, WptGenerationOptions } from '@agentiam/shared';

/** Maximum WPT TTL in seconds (5 minutes). */
const MAX_WPT_TTL_SECONDS = 300;

/** Default WPT TTL in seconds (60 seconds). */
const DEFAULT_WPT_TTL_SECONDS = 60;

/**
 * Configuration for the WPT-enabled client.
 */
export interface WptClientConfig {
  /** Agent's SPIFFE ID (becomes iss and sub claims) */
  spiffeId: string;
  /** RSA private key (PEM) for signing WPTs */
  privateKey: string;
  /** Key ID for the JWT header */
  kid: string;
  /** Target audience for WPTs (typically the server's identity) */
  audience: string;
  /** Default TTL in seconds (default: 60, max: 300) */
  defaultTtlSeconds?: number;
}

/**
 * WIMSE Proof Token Client — Sprint 5, Task 5.4
 *
 * SDK component that auto-generates and injects the `Workload-Proof-Token`
 * HTTP header into outgoing requests. This binds each request to the agent's
 * SPIFFE identity via a signed, request-specific JWT.
 *
 * Usage:
 * ```typescript
 * const wptClient = new WptClient({
 *   spiffeId: 'spiffe://agentiam.local/eng/platform/autonomous/abc123',
 *   privateKey: privateKeyPem,
 *   kid: 'key-id-hash',
 *   audience: 'spiffe://agentiam.local/services/api',
 * });
 *
 * // Generate WPT for a specific request
 * const token = wptClient.generateToken('POST', '/api/v1/data');
 *
 * // Get headers with WPT auto-injected
 * const headers = wptClient.getAuthHeaders('GET', '/api/v1/agents');
 * ```
 */
export class WptClient {
  private readonly config: Required<WptClientConfig>;

  constructor(config: WptClientConfig) {
    this.config = {
      ...config,
      defaultTtlSeconds: Math.min(
        config.defaultTtlSeconds || DEFAULT_WPT_TTL_SECONDS,
        MAX_WPT_TTL_SECONDS,
      ),
    };
  }

  /**
   * Generate a WIMSE Proof Token bound to a specific HTTP request.
   */
  generateToken(httpMethod: string, httpUri: string, ttlSeconds?: number): string {
    const ttl = Math.min(ttlSeconds || this.config.defaultTtlSeconds, MAX_WPT_TTL_SECONDS);
    const now = Math.floor(Date.now() / 1000);
    const jti = randomUUID();

    const wth = createHash('sha256')
      .update(this.config.spiffeId)
      .digest('base64url');

    const claims: WptClaims = {
      iss: this.config.spiffeId,
      sub: this.config.spiffeId,
      aud: this.config.audience,
      exp: now + ttl,
      iat: now,
      jti,
      wth,
      htm: httpMethod.toUpperCase(),
      htu: httpUri,
    };

    const header = {
      alg: 'RS256',
      typ: 'wpt+jwt',
      kid: this.config.kid,
    };

    const encodedHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
    const encodedPayload = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const sign = createSign('SHA256');
    sign.update(signingInput);
    const signature = sign.sign(this.config.privateKey, 'base64url');

    return `${signingInput}.${signature}`;
  }

  /**
   * Get HTTP headers with the Workload-Proof-Token auto-injected.
   *
   * Returns a headers object containing the WPT_HEADER with a freshly
   * generated, request-bound proof token.
   */
  getAuthHeaders(httpMethod: string, httpUri: string): Record<string, string> {
    const token = this.generateToken(httpMethod, httpUri);
    return {
      [WPT_HEADER]: token,
    };
  }

  /**
   * Create a fetch wrapper that auto-injects WPT headers.
   *
   * Returns a function with the same signature as `fetch` but which
   * automatically generates and attaches a WPT for each request.
   */
  createAuthenticatedFetch(): (input: string | URL, init?: RequestInit) => Promise<Response> {
    return async (input: string | URL, init?: RequestInit): Promise<Response> => {
      const url = typeof input === 'string' ? input : input.toString();
      const method = init?.method || 'GET';

      // Parse the path from the URL
      let path: string;
      try {
        const parsed = new URL(url);
        path = parsed.pathname + parsed.search;
      } catch {
        path = url;
      }

      const wptHeaders = this.getAuthHeaders(method, path);

      const headers = new Headers(init?.headers);
      for (const [key, value] of Object.entries(wptHeaders)) {
        headers.set(key, value);
      }

      return fetch(input, {
        ...init,
        headers,
      });
    };
  }

  /**
   * Get the configured SPIFFE ID.
   */
  get spiffeId(): string {
    return this.config.spiffeId;
  }

  /**
   * Get the configured audience.
   */
  get audience(): string {
    return this.config.audience;
  }
}
