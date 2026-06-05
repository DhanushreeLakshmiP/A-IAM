import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { ForbiddenException } from '@nestjs/common';
import { KeycloakService } from './keycloak.service';

// Mock global fetch
const mockFetch = jest.fn();
global.fetch = mockFetch;

describe('KeycloakService', () => {
  let service: KeycloakService;

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      const config: Record<string, any> = {
        'app.keycloak.baseUrl': 'http://keycloak:8080',
        'app.keycloak.realm': 'agentiam',
        'app.keycloak.clientId': 'agentiam-server',
        'app.keycloak.clientSecret': 'test-secret',
      };
      return config[key] ?? defaultValue;
    }),
  };

  const mockTokenResponse = {
    ok: true,
    json: jest.fn().mockResolvedValue({
      access_token: 'mock-admin-token',
      expires_in: 300,
    }),
    text: jest.fn(),
  };

  const mockUser = {
    id: 'kc-user-1',
    username: 'alice',
    email: 'alice@acme-corp.example',
    firstName: 'Alice',
    lastName: 'Smith',
    enabled: true,
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        KeycloakService,
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<KeycloakService>(KeycloakService);
    jest.clearAllMocks();
  });

  describe('findUserById', () => {
    it('should return user when found in Keycloak', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: jest.fn().mockResolvedValue(mockUser),
        });

      const result = await service.findUserById('kc-user-1');

      expect(result).toEqual(mockUser);
      expect(mockFetch).toHaveBeenCalledTimes(2);
    });

    it('should return null when user not found (404)', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: false,
          status: 404,
        });

      const result = await service.findUserById('nonexistent');

      expect(result).toBeNull();
    });

    it('should throw on Keycloak server error', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: false,
          status: 500,
        });

      await expect(service.findUserById('kc-user-1')).rejects.toThrow('Keycloak user lookup failed');
    });

    it('should return null when Keycloak is unreachable', async () => {
      mockFetch.mockRejectedValue(new Error('ECONNREFUSED'));

      const result = await service.findUserById('kc-user-1');

      expect(result).toBeNull();
    });
  });

  describe('findUserByEmail', () => {
    it('should return user when found by email', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: true,
          json: jest.fn().mockResolvedValue([mockUser]),
        });

      const result = await service.findUserByEmail('alice@acme-corp.example');

      expect(result).toEqual(mockUser);
    });

    it('should return null when no user matches email', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: true,
          json: jest.fn().mockResolvedValue([]),
        });

      const result = await service.findUserByEmail('unknown@example.com');

      expect(result).toBeNull();
    });
  });

  describe('validateSponsor', () => {
    it('should validate an active sponsor', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: jest.fn().mockResolvedValue(mockUser),
        });

      const result = await service.validateSponsor('kc-user-1');

      expect(result).toEqual(mockUser);
    });

    it('should throw ForbiddenException when sponsor not found', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: false,
          status: 404,
        });

      await expect(service.validateSponsor('nonexistent')).rejects.toThrow(ForbiddenException);
    });

    it('should throw ForbiddenException when sponsor is disabled', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse)
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: jest.fn().mockResolvedValue({ ...mockUser, enabled: false }),
        });

      await expect(service.validateSponsor('kc-user-1')).rejects.toThrow(ForbiddenException);
    });
  });

  describe('token caching', () => {
    it('should reuse cached admin token within TTL', async () => {
      mockFetch
        .mockResolvedValueOnce(mockTokenResponse) // first token request
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: jest.fn().mockResolvedValue(mockUser),
        })
        .mockResolvedValueOnce({
          ok: true,
          status: 200,
          json: jest.fn().mockResolvedValue(mockUser),
        });

      await service.findUserById('kc-user-1');
      await service.findUserById('kc-user-2');

      // Token endpoint should only be called once
      const tokenCalls = mockFetch.mock.calls.filter(
        (call) => call[0].includes('/protocol/openid-connect/token'),
      );
      expect(tokenCalls).toHaveLength(1);
    });
  });

  describe('authentication failure', () => {
    it('should throw when admin token request fails', async () => {
      mockFetch.mockResolvedValueOnce({
        ok: false,
        status: 401,
        text: jest.fn().mockResolvedValue('Unauthorized'),
      });

      await expect(service.findUserById('kc-user-1')).rejects.toThrow('Keycloak authentication failed');
    });
  });
});
