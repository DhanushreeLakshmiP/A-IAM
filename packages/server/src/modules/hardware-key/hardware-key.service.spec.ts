/**
 * HardwareKeyService Unit Tests — Sprint 4
 *
 * Tests covering:
 * - Task 4.7: Hardware-backed key storage integration
 *
 * Acceptance criteria:
 * - Private keys stored in TPM when available
 * - Fallback to in-memory with warning log
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { HardwareKeyService, KeyStorageBackend } from './hardware-key.service';

describe('HardwareKeyService', () => {
  let service: HardwareKeyService;

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      // No forced backend — will use software fallback in test env
      return defaultValue;
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        HardwareKeyService,
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    service = module.get<HardwareKeyService>(HardwareKeyService);
    jest.clearAllMocks();
  });

  describe('getCapabilities (Task 4.7)', () => {
    it('should detect capabilities and return status', () => {
      const capabilities = service.getCapabilities();

      expect(capabilities).toHaveProperty('tpmAvailable');
      expect(capabilities).toHaveProperty('enclaveAvailable');
      expect(capabilities).toHaveProperty('activeBackend');
      expect(capabilities).toHaveProperty('isHardwareBacked');
    });

    it('should use SOFTWARE backend in test environment (no TPM/enclave)', () => {
      const capabilities = service.getCapabilities();

      // In CI/test env, no hardware is available
      expect(capabilities.activeBackend).toBe(KeyStorageBackend.SOFTWARE);
      expect(capabilities.isHardwareBacked).toBe(false);
    });
  });

  describe('generateKeyPair (Task 4.7)', () => {
    it('should generate EC-P256 key pair by default', async () => {
      const metadata = await service.generateKeyPair('agent-1');

      expect(metadata.keyId).toBeDefined();
      expect(metadata.agentId).toBe('agent-1');
      expect(metadata.algorithm).toBe('EC-P256');
      expect(metadata.publicKeyFingerprint).toBeDefined();
      expect(metadata.publicKeyFingerprint).toHaveLength(64); // SHA-256 hex
      expect(metadata.createdAt).toBeInstanceOf(Date);
      expect(metadata.expiresAt).toBeInstanceOf(Date);
    });

    it('should generate EC-P384 key pair when specified', async () => {
      const metadata = await service.generateKeyPair('agent-2', {
        algorithm: 'EC-P384',
      });

      expect(metadata.algorithm).toBe('EC-P384');
    });

    it('should generate RSA-2048 key pair when specified', async () => {
      const metadata = await service.generateKeyPair('agent-3', {
        algorithm: 'RSA-2048',
      });

      expect(metadata.algorithm).toBe('RSA-2048');
    });

    it('should generate RSA-4096 key pair when specified', async () => {
      const metadata = await service.generateKeyPair('agent-4', {
        algorithm: 'RSA-4096',
      });

      expect(metadata.algorithm).toBe('RSA-4096');
    });

    it('should respect custom TTL', async () => {
      const metadata = await service.generateKeyPair('agent-5', {
        ttlSeconds: 7200,
      });

      const expectedExpiry = metadata.createdAt.getTime() + 7200 * 1000;
      expect(Math.abs(metadata.expiresAt.getTime() - expectedExpiry)).toBeLessThan(1000);
    });

    it('should mark keys as software-backed in test environment', async () => {
      const metadata = await service.generateKeyPair('agent-6');

      expect(metadata.hardwareBacked).toBe(false);
      expect(metadata.backend).toBe(KeyStorageBackend.SOFTWARE);
    });
  });

  describe('key lifecycle', () => {
    it('should store and retrieve key metadata', async () => {
      const metadata = await service.generateKeyPair('agent-7');
      const retrieved = service.getKeyMetadata(metadata.keyId);

      expect(retrieved).toBeDefined();
      expect(retrieved!.keyId).toBe(metadata.keyId);
    });

    it('should list keys for a specific agent', async () => {
      await service.generateKeyPair('agent-8');
      await service.generateKeyPair('agent-8');
      await service.generateKeyPair('agent-9');

      const agent8Keys = service.getAgentKeys('agent-8');
      const agent9Keys = service.getAgentKeys('agent-9');

      expect(agent8Keys).toHaveLength(2);
      expect(agent9Keys).toHaveLength(1);
    });

    it('should delete keys', async () => {
      const metadata = await service.generateKeyPair('agent-10');

      const deleted = await service.deleteKey(metadata.keyId);
      expect(deleted).toBe(true);

      const retrieved = service.getKeyMetadata(metadata.keyId);
      expect(retrieved).toBeUndefined();
    });

    it('should return false when deleting non-existent key', async () => {
      const deleted = await service.deleteKey('nonexistent');
      expect(deleted).toBe(false);
    });

    it('should cleanup expired keys', async () => {
      // Generate a key with very short TTL
      const metadata = await service.generateKeyPair('agent-11', {
        ttlSeconds: -1, // Already expired (negative TTL for testing)
      });

      // Force expiry by directly manipulating
      const stored = service.getKeyMetadata(metadata.keyId);
      if (stored) {
        (stored as any).expiresAt = new Date(Date.now() - 1000);
      }

      const count = await service.cleanupExpiredKeys();
      expect(count).toBeGreaterThanOrEqual(1);
    });
  });

  describe('forced backend', () => {
    it('should respect forceBackend config for TPM', async () => {
      mockConfigService.get.mockImplementation((key: string, defaultValue?: any) => {
        if (key === 'app.keyStorage.forceBackend') return 'TPM';
        return defaultValue;
      });

      // Re-create service with forced backend
      const module: TestingModule = await Test.createTestingModule({
        providers: [
          HardwareKeyService,
          { provide: ConfigService, useValue: mockConfigService },
        ],
      }).compile();

      const forcedService = module.get<HardwareKeyService>(HardwareKeyService);
      const capabilities = forcedService.getCapabilities();

      expect(capabilities.tpmAvailable).toBe(true);
      expect(capabilities.activeBackend).toBe(KeyStorageBackend.TPM);
      expect(capabilities.isHardwareBacked).toBe(true);
    });
  });
});
