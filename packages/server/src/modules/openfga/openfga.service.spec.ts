import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { OpenFgaService } from './openfga.service';

/**
 * Unit tests for OpenFgaService — Sprint 36 (Phase 6)
 *
 * These tests mock the @openfga/sdk OpenFgaClient to avoid network
 * dependencies. They verify the service's logic (bootstrap, check,
 * listObjects, listUsers, writeTuples, helper static methods, etc.).
 */

// ── Mock OpenFgaClient ────────────────────────────────────────────────────────

const mockCheck = jest.fn();
const mockListObjects = jest.fn();
const mockListUsers = jest.fn();
const mockExpand = jest.fn();
const mockWrite = jest.fn();
const mockRead = jest.fn();
const mockListStores = jest.fn();
const mockCreateStore = jest.fn();
const mockReadAuthorizationModels = jest.fn();
const mockWriteAuthorizationModel = jest.fn();

jest.mock('@openfga/sdk', () => {
  return {
    OpenFgaClient: jest.fn().mockImplementation(() => ({
      listStores: mockListStores,
      createStore: mockCreateStore,
      readAuthorizationModels: mockReadAuthorizationModels,
      writeAuthorizationModel: mockWriteAuthorizationModel,
      check: mockCheck,
      listObjects: mockListObjects,
      listUsers: mockListUsers,
      expand: mockExpand,
      write: mockWrite,
      read: mockRead,
    })),
    CredentialsMethod: { None: 'none' },
  };
});

// ── Test Suite ────────────────────────────────────────────────────────────────

describe('OpenFgaService', () => {
  let service: OpenFgaService;
  let configService: ConfigService;

  const mockStoreId = 'store-abc-123';
  const mockModelId = 'model-xyz-456';

  beforeEach(async () => {
    jest.clearAllMocks();

    // Default bootstrap mocks — store and model already exist
    mockListStores.mockResolvedValue({ stores: [{ name: 'agentiam', id: mockStoreId }] });
    mockReadAuthorizationModels.mockResolvedValue({
      authorization_models: [{ id: mockModelId }],
    });

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        OpenFgaService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn().mockImplementation((key: string, defaultVal?: unknown) => {
              const config: Record<string, unknown> = {
                'app.openfga.apiUrl': 'http://localhost:3001',
                'app.openfga.storeId': undefined,
                'app.openfga.authorizationModelId': undefined,
              };
              return config[key] ?? defaultVal;
            }),
          },
        },
      ],
    }).compile();

    service = module.get<OpenFgaService>(OpenFgaService);
    configService = module.get<ConfigService>(ConfigService);

    // Bootstrap
    await service.onModuleInit();
  });

  // ── Bootstrap ───────────────────────────────────────────────────────────────

  describe('onModuleInit', () => {
    it('should find and use an existing store', () => {
      expect(service.isAvailable()).toBe(true);
      expect(service.getStoreId()).toBe(mockStoreId);
    });

    it('should use an existing authorization model', () => {
      expect(service.getAuthorizationModelId()).toBe(mockModelId);
    });

    it('should create a store if none exists', async () => {
      jest.clearAllMocks();
      mockListStores.mockResolvedValue({ stores: [] });
      mockCreateStore.mockResolvedValue({ id: 'new-store-id' });
      mockReadAuthorizationModels.mockResolvedValue({ authorization_models: [{ id: mockModelId }] });

      await service.onModuleInit();

      expect(mockCreateStore).toHaveBeenCalledWith({ name: 'agentiam' });
      expect(service.getStoreId()).toBe('new-store-id');
    });

    it('should write a new authorization model if none exists', async () => {
      jest.clearAllMocks();
      mockListStores.mockResolvedValue({ stores: [{ name: 'agentiam', id: mockStoreId }] });
      mockReadAuthorizationModels.mockResolvedValue({ authorization_models: [] });
      mockWriteAuthorizationModel.mockResolvedValue({ authorization_model_id: 'new-model-id' });

      await service.onModuleInit();

      expect(mockWriteAuthorizationModel).toHaveBeenCalled();
      expect(service.getAuthorizationModelId()).toBe('new-model-id');
    });

    it('should mark unavailable if OpenFGA server is unreachable', async () => {
      jest.clearAllMocks();
      mockListStores.mockRejectedValue(new Error('ECONNREFUSED'));

      await service.onModuleInit();

      expect(service.isAvailable()).toBe(false);
    });
  });

  // ── Check ───────────────────────────────────────────────────────────────────

  describe('check', () => {
    it('should return allowed=true when OpenFGA returns true', async () => {
      mockCheck.mockResolvedValue({ allowed: true });

      const result = await service.check(
        'agent:spiffe://agentiam.local/eng/ml/auto/001',
        'viewer',
        'resource:db://prod/users',
      );

      expect(result.allowed).toBe(true);
      expect(mockCheck).toHaveBeenCalledWith(
        expect.objectContaining({
          user: 'agent:spiffe://agentiam.local/eng/ml/auto/001',
          relation: 'viewer',
          object: 'resource:db://prod/users',
        }),
      );
    });

    it('should return allowed=false when OpenFGA returns false', async () => {
      mockCheck.mockResolvedValue({ allowed: false });

      const result = await service.check('agent:spiffe://...', 'editor', 'resource:db://prod/pii');

      expect(result.allowed).toBe(false);
    });

    it('should pass contextual tuples in the request', async () => {
      mockCheck.mockResolvedValue({ allowed: true });

      const contextualTuples = [
        { user: 'agent:spiffe://...', relation: 'approved_resource', object: 'resource:task-123' },
      ];

      await service.check('agent:spiffe://...', 'viewer', 'resource:task-123', contextualTuples);

      expect(mockCheck).toHaveBeenCalledWith(
        expect.objectContaining({
          context: expect.objectContaining({
            contextual_tuples: contextualTuples,
          }),
        }),
      );
    });

    it('should throw when OpenFGA is unavailable', async () => {
      // Force unavailable by making bootstrap fail
      mockListStores.mockRejectedValue(new Error('conn refused'));
      await service.onModuleInit();

      await expect(service.check('agent:x', 'viewer', 'resource:y')).rejects.toThrow(
        'OpenFGA is not available',
      );
    });
  });

  // ── ListObjects ─────────────────────────────────────────────────────────────

  describe('listObjects', () => {
    it('should return list of accessible object IDs', async () => {
      mockListObjects.mockResolvedValue({
        objects: ['resource:db://prod/users', 'resource:s3://data/reports'],
      });

      const result = await service.listObjects(
        'agent:spiffe://agentiam.local/eng/ml/auto/001',
        'viewer',
        'resource',
      );

      expect(result).toEqual(['resource:db://prod/users', 'resource:s3://data/reports']);
    });

    it('should return empty array when no objects found', async () => {
      mockListObjects.mockResolvedValue({ objects: [] });

      const result = await service.listObjects('agent:spiffe://...', 'editor', 'resource');

      expect(result).toEqual([]);
    });
  });

  // ── ListUsers ───────────────────────────────────────────────────────────────

  describe('listUsers', () => {
    it('should return list of users with the relation on the object', async () => {
      mockListUsers.mockResolvedValue({
        users: [
          { object: { type: 'agent', id: 'spiffe://agentiam.local/eng/ml/auto/001' } },
          { object: { type: 'agent', id: 'spiffe://agentiam.local/eng/ml/auto/002' } },
        ],
      });

      const result = await service.listUsers('resource:db://prod/users', 'viewer', 'agent');

      expect(result).toEqual([
        'agent:spiffe://agentiam.local/eng/ml/auto/001',
        'agent:spiffe://agentiam.local/eng/ml/auto/002',
      ]);
    });
  });

  // ── WriteTuples ─────────────────────────────────────────────────────────────

  describe('writeTuples', () => {
    it('should call client.write with correct tuple keys', async () => {
      mockWrite.mockResolvedValue({});

      await service.writeTuples(
        [{ user: 'agent:spiffe://...', relation: 'member', object: 'team:eng/ml' }],
        [],
      );

      // SDK ClientWriteRequest: writes is TupleKey[], not { tuple_keys: [...] }
      expect(mockWrite).toHaveBeenCalledWith(
        expect.objectContaining({
          writes: [{ user: 'agent:spiffe://...', relation: 'member', object: 'team:eng/ml' }],
        }),
      );
    });

    it('should not call client.write when both arrays are empty', async () => {
      await service.writeTuples([], []);

      expect(mockWrite).not.toHaveBeenCalled();
    });
  });

  // ── syncAgentRegistration ───────────────────────────────────────────────────

  describe('syncAgentRegistration', () => {
    it('should write team/org/tenant membership tuples', async () => {
      mockWrite.mockResolvedValue({});

      await service.syncAgentRegistration({
        spiffeId: 'spiffe://agentiam.local/eng/ml/auto/001',
        organization: 'eng',
        team: 'ml',
        trustDomain: 'agentiam.local',
        sponsorEmail: 'alice@example.com',
      });

      // SDK ClientWriteRequest: writes is TupleKey[], not { tuple_keys: [...] }
      expect(mockWrite).toHaveBeenCalledWith(
        expect.objectContaining({
          writes: expect.arrayContaining([
            expect.objectContaining({ relation: 'member', object: 'team:eng/ml' }),
            expect.objectContaining({ relation: 'parent', object: 'organization:eng' }),
            expect.objectContaining({ relation: 'parent', object: 'tenant:agentiam.local' }),
            expect.objectContaining({ relation: 'sponsor' }),
          ]),
        }),
      );
    });

    it('should not throw when OpenFGA is unavailable', async () => {
      mockListStores.mockRejectedValue(new Error('unavailable'));
      await service.onModuleInit();

      // Should resolve (not throw) even when unavailable
      await expect(
        service.syncAgentRegistration({
          spiffeId: 'spiffe://...',
          organization: 'eng',
          team: 'ml',
          trustDomain: 'agentiam.local',
        }),
      ).resolves.toBeUndefined();
    });
  });

  // ── Static helpers ──────────────────────────────────────────────────────────

  describe('static helper methods', () => {
    it('should format agent user string', () => {
      expect(OpenFgaService.agentUser('spiffe://agentiam.local/eng/ml/auto/001')).toBe(
        'agent:spiffe://agentiam.local/eng/ml/auto/001',
      );
    });

    it('should format human user string', () => {
      expect(OpenFgaService.humanUser('alice@example.com')).toBe('user:alice@example.com');
    });

    it('should format resource object string', () => {
      expect(OpenFgaService.resourceObject('db://prod/users')).toBe('resource:db://prod/users');
    });

    it('should format team object string', () => {
      expect(OpenFgaService.teamObject('eng', 'ml-ops')).toBe('team:eng/ml-ops');
    });

    it('should format organization object string', () => {
      expect(OpenFgaService.organizationObject('engineering')).toBe('organization:engineering');
    });

    it('should format tenant object string', () => {
      expect(OpenFgaService.tenantObject('agentiam.local')).toBe('tenant:agentiam.local');
    });

    it('should format guardian object string', () => {
      expect(OpenFgaService.guardianObject('spiffe://agentiam.local/guardian/001')).toBe(
        'guardian_agent:spiffe://agentiam.local/guardian/001',
      );
    });
  });
});
