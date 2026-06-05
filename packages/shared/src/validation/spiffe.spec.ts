import {
  isValidSpiffeId,
  isValidTrustDomain,
  isValidPathSegment,
  buildSpiffeId,
  parseSpiffeId,
} from './spiffe';

describe('SPIFFE ID Validation', () => {
  describe('isValidSpiffeId', () => {
    it('should accept valid SPIFFE IDs in hierarchical format', () => {
      expect(isValidSpiffeId('spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc123')).toBe(true);
      expect(isValidSpiffeId('spiffe://example.com/org/team/delegated/inst-1')).toBe(true);
    });

    it('should reject invalid SPIFFE IDs', () => {
      expect(isValidSpiffeId('')).toBe(false);
      expect(isValidSpiffeId('not-a-spiffe-id')).toBe(false);
      expect(isValidSpiffeId('spiffe://')).toBe(false);
      expect(isValidSpiffeId('spiffe://UPPERCASE/org/team/type/inst')).toBe(false);
      expect(isValidSpiffeId('http://agentiam.local/org/team/type/inst')).toBe(false);
    });

    it('should reject SPIFFE IDs with invalid path characters', () => {
      expect(isValidSpiffeId('spiffe://agentiam.local/org/team with space/type/inst')).toBe(false);
      expect(isValidSpiffeId('spiffe://agentiam.local/org/team/type/inst@bad')).toBe(false);
    });
  });

  describe('isValidTrustDomain', () => {
    it('should accept valid trust domains', () => {
      expect(isValidTrustDomain('agentiam.local')).toBe(true);
      expect(isValidTrustDomain('example.com')).toBe(true);
      expect(isValidTrustDomain('my-domain')).toBe(true);
    });

    it('should reject invalid trust domains', () => {
      expect(isValidTrustDomain('')).toBe(false);
      expect(isValidTrustDomain('UPPERCASE')).toBe(false);
      expect(isValidTrustDomain('-starts-with-dash')).toBe(false);
      expect(isValidTrustDomain('has space')).toBe(false);
    });
  });

  describe('isValidPathSegment', () => {
    it('should accept valid path segments', () => {
      expect(isValidPathSegment('acme-corp')).toBe(true);
      expect(isValidPathSegment('platform_eng')).toBe(true);
      expect(isValidPathSegment('agent.v1')).toBe(true);
    });

    it('should reject invalid path segments', () => {
      expect(isValidPathSegment('')).toBe(false);
      expect(isValidPathSegment('has space')).toBe(false);
      expect(isValidPathSegment('has/slash')).toBe(false);
    });
  });

  describe('buildSpiffeId', () => {
    it('should build correct SPIFFE ID from components', () => {
      const spiffeId = buildSpiffeId({
        trustDomain: 'agentiam.local',
        organization: 'acme-corp',
        team: 'platform-eng',
        agentType: 'autonomous',
        instanceId: 'abc12345',
      });
      expect(spiffeId).toBe('spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345');
    });

    it('should throw on invalid trust domain', () => {
      expect(() =>
        buildSpiffeId({
          trustDomain: 'INVALID',
          organization: 'org',
          team: 'team',
          agentType: 'type',
          instanceId: 'inst',
        }),
      ).toThrow('Invalid trust domain');
    });

    it('should throw on invalid path segments', () => {
      expect(() =>
        buildSpiffeId({
          trustDomain: 'agentiam.local',
          organization: 'invalid org',
          team: 'team',
          agentType: 'type',
          instanceId: 'inst',
        }),
      ).toThrow('Invalid path segment');
    });
  });

  describe('parseSpiffeId', () => {
    it('should parse a valid hierarchical SPIFFE ID', () => {
      const result = parseSpiffeId('spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345');
      expect(result).toEqual({
        trustDomain: 'agentiam.local',
        organization: 'acme-corp',
        team: 'platform-eng',
        agentType: 'autonomous',
        instanceId: 'abc12345',
      });
    });

    it('should return null for invalid SPIFFE IDs', () => {
      expect(parseSpiffeId('not-valid')).toBeNull();
    });

    it('should return null for SPIFFE IDs with too few path segments', () => {
      expect(parseSpiffeId('spiffe://agentiam.local/only-one')).toBeNull();
    });
  });
});
