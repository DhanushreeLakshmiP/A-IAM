import { SPIFFE_ID_PREFIX } from '../constants';

/**
 * SPIFFE ID format validation per SPIFFE specification and WIMSE identifier draft.
 * Format: spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>
 */

const SPIFFE_ID_REGEX =
  /^spiffe:\/\/[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*\/[a-zA-Z0-9._-]+(\/[a-zA-Z0-9._-]+)*$/;

const TRUST_DOMAIN_REGEX = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/;

const PATH_SEGMENT_REGEX = /^[a-zA-Z0-9._-]+$/;

export function isValidSpiffeId(spiffeId: string): boolean {
  return SPIFFE_ID_REGEX.test(spiffeId);
}

export function isValidTrustDomain(trustDomain: string): boolean {
  return TRUST_DOMAIN_REGEX.test(trustDomain);
}

export function isValidPathSegment(segment: string): boolean {
  return PATH_SEGMENT_REGEX.test(segment);
}

/**
 * Build a hierarchical SPIFFE ID for an agent.
 * Format: spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>
 */
export function buildSpiffeId(params: {
  trustDomain: string;
  organization: string;
  team: string;
  agentType: string;
  instanceId: string;
}): string {
  const { trustDomain, organization, team, agentType, instanceId } = params;

  if (!isValidTrustDomain(trustDomain)) {
    throw new Error(`Invalid trust domain: ${trustDomain}`);
  }
  for (const [name, value] of Object.entries({ organization, team, agentType, instanceId })) {
    if (!isValidPathSegment(value)) {
      throw new Error(`Invalid path segment for ${name}: ${value}`);
    }
  }

  return `${SPIFFE_ID_PREFIX}${trustDomain}/${organization}/${team}/${agentType}/${instanceId}`;
}

/**
 * Parse a SPIFFE ID into its component parts.
 */
export function parseSpiffeId(spiffeId: string): {
  trustDomain: string;
  organization: string;
  team: string;
  agentType: string;
  instanceId: string;
} | null {
  if (!isValidSpiffeId(spiffeId)) {
    return null;
  }

  const withoutPrefix = spiffeId.slice(SPIFFE_ID_PREFIX.length);
  const [trustDomain, ...pathParts] = withoutPrefix.split('/');

  if (pathParts.length < 4) {
    return null;
  }

  return {
    trustDomain,
    organization: pathParts[0],
    team: pathParts[1],
    agentType: pathParts[2],
    instanceId: pathParts[3],
  };
}
