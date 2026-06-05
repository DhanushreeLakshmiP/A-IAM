import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { A2AService } from './a2a.service';
import { A2AAgentCardService } from './a2a-agent-card.service';
import { A2ATaskTokenService } from './a2a-task-token.service';
import { A2ADelegationTrackerService } from './a2a-delegation-tracker.service';
import { A2AGatewayService } from './a2a-gateway.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { A2A_METHODS } from '@agentiam/shared';

/**
 * A2A Protocol Integration Tests — Sprint 19, Task 19.6
 *
 * Tests the complete A2A task lifecycle per acceptance criteria:
 * - "Two agents discover each other, negotiate capabilities"
 * - "Execute collaborative task with Transaction Tokens and full audit trail"
 * - "Tokens properly scoped and exchanged"
 * - "Audit chain spans both agents"
 *
 * Test suites:
 * 1. Agent Card Validation (Tasks 19.1 & 19.2)
 * 2. Task-Scoped Token Lifecycle (Task 19.3)
 * 3. Cross-Agent Delegation Tracking (Task 19.4)
 * 4. A2A Gateway Pipeline (Task 19.5)
 * 5. Full Integration Lifecycle (Task 19.6)
 */

const CLIENT_SPIFFE_ID = 'spiffe://agentiam.local/test/a2a/client-agent/test-001';
const SERVER_SPIFFE_ID = 'spiffe://agentiam.local/test/a2a/server-agent/test-001';
const TEST_TASK_ID = '11111111-1111-1111-1111-111111111111';
const TEST_CHAIN_ID = '22222222-2222-2222-2222-222222222222';
const TEST_CORRELATION_ID = '33333333-3333-3333-3333-333333333333';

/** Build a mock A2A Agent Card */
function buildMockAgentCard(spiffeId: string, name: string, capabilities: string[], signed = false) {
  const trustDomain = spiffeId.split('//')[1].split('/')[0];
  const card: Record<string, unknown> = {
    agentId: spiffeId,
    name,
    description: `Test agent: ${name}`,
    version: '1.0.0',
    protocolVersion: '0.3',
    capabilities,
    taskEndpoint: `https://${trustDomain}/a2a/tasks`,
    security: [{ type: 'oauth2', requiredScopes: ['a2a:tasks'] }],
    trustDomain,
    issuedAt: new Date().toISOString(),
  };

  if (signed) {
    card.signature = 'dGVzdC1zaWduYXR1cmU'; // base64url("test-signature")
    card.signingKeyFingerprint = 'sha256:aabbccdd';
  }

  return card;
}

describe('A2AService (Sprint 19 Integration Tests)', () => {
  let a2aService: A2AService;
  let agentCardService: A2AAgentCardService;
  let taskTokenService: A2ATaskTokenService;
  let delegationTracker: A2ADelegationTrackerService;
  let gatewayService: A2AGatewayService;

  // ─── Mock Dependencies ──────────────────────────────────────────────────────

  const mockPrisma = {
    agent: {
      findFirst: jest.fn(),
      findUnique: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
    },
    agentCredential: {
      findFirst: jest.fn(),
    },
    a2AAgentCard: {
      findUnique: jest.fn(),
      findMany: jest.fn(),
      count: jest.fn(),
      upsert: jest.fn(),
      updateMany: jest.fn(),
    },
    a2ATask: {
      findUnique: jest.fn(),
      findMany: jest.fn(),
      count: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
      updateMany: jest.fn(),
    },
    a2ADelegationHop: {
      create: jest.fn(),
      findFirst: jest.fn(),
      findMany: jest.fn(),
      count: jest.fn(),
      updateMany: jest.fn(),
    },
  };

  const mockAudit = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockConfig = {
    get: jest.fn((key: string, def?: unknown) => {
      const values: Record<string, unknown> = {
        'app.trustDomain': 'agentiam.local',
        'A2A_TASK_TOKEN_SIGNING_KEY': 'test-signing-key-sprint-19-a2a-integration-test-key-256bit',
      };
      return values[key] ?? def;
    }),
  };

  beforeEach(async () => {
    jest.clearAllMocks();

    // Default mock: active agents
    mockPrisma.agent.findFirst.mockImplementation(({ where }: any) => {
      if (where?.name === 'AgentIAM Platform') {
        return Promise.resolve({ id: '00000000-0000-0000-0000-000000000000' });
      }
      if (where?.status === 'ACTIVE') {
        return Promise.resolve({ id: '77777777-7777-7777-7777-777777777777' });
      }
      return Promise.resolve({ id: '77777777-7777-7777-7777-777777777777', status: 'ACTIVE' });
    });

    // Default: no existing agent card in DB
    mockPrisma.a2AAgentCard.findUnique.mockResolvedValue(null);
    mockPrisma.a2AAgentCard.upsert.mockResolvedValue({});
    mockPrisma.a2AAgentCard.findMany.mockResolvedValue([]);
    mockPrisma.a2AAgentCard.count.mockResolvedValue(0);

    // Default: task mock
    mockPrisma.a2ATask.create.mockImplementation((data: any) =>
      Promise.resolve({
        id: TEST_TASK_ID,
        clientAgentSpiffeId: data.data.clientAgentSpiffeId,
        serverAgentSpiffeId: data.data.serverAgentSpiffeId,
        status: 'PENDING',
        taskDescription: data.data.taskDescription,
        taskIntent: data.data.taskIntent,
        input: data.data.input,
        output: null,
        errorMessage: null,
        correlationId: data.data.correlationId,
        chainId: data.data.chainId,
        requestedScopes: data.data.requestedScopes,
        tokenFingerprint: null,
        tokenExpiresAt: null,
        createdAt: new Date(),
        updatedAt: new Date(),
        completedAt: null,
      }),
    );

    mockPrisma.a2ATask.findUnique.mockImplementation(({ where }: any) =>
      Promise.resolve({
        id: where.id || TEST_TASK_ID,
        clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        serverAgentSpiffeId: SERVER_SPIFFE_ID,
        status: 'IN_PROGRESS',
        taskDescription: 'Test task',
        taskIntent: 'testing',
        input: {},
        output: null,
        errorMessage: null,
        correlationId: TEST_CORRELATION_ID,
        chainId: TEST_CHAIN_ID,
        requestedScopes: ['read:data'],
        tokenFingerprint: 'abc123',
        tokenExpiresAt: new Date(Date.now() + 3600000),
        createdAt: new Date(),
        updatedAt: new Date(),
        completedAt: null,
      }),
    );

    mockPrisma.a2ATask.update.mockImplementation(({ where, data }: any) =>
      Promise.resolve({
        id: where.id,
        clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        serverAgentSpiffeId: SERVER_SPIFFE_ID,
        status: data.status || 'IN_PROGRESS',
        taskDescription: 'Test task',
        taskIntent: 'testing',
        input: {},
        output: data.output || null,
        errorMessage: data.errorMessage || null,
        correlationId: TEST_CORRELATION_ID,
        chainId: TEST_CHAIN_ID,
        requestedScopes: ['read:data'],
        tokenFingerprint: data.tokenFingerprint ?? 'abc123',
        tokenExpiresAt: data.tokenExpiresAt ?? new Date(Date.now() + 3600000),
        createdAt: new Date(),
        updatedAt: new Date(),
        completedAt: data.completedAt || null,
      }),
    );

    mockPrisma.a2ATask.findMany.mockResolvedValue([]);
    mockPrisma.a2ATask.count.mockResolvedValue(0);

    // Delegation hop mocks
    mockPrisma.a2ADelegationHop.create.mockImplementation((data: any) =>
      Promise.resolve({
        id: '44444444-4444-4444-4444-444444444444',
        chainId: data.data.chainId,
        depth: 0,
        delegatorSpiffeId: data.data.delegatorSpiffeId,
        delegateeSpiffeId: data.data.delegateeSpiffeId,
        scopes: data.data.scopes,
        parentScopes: data.data.parentScopes,
        taskId: data.data.taskId,
        correlationId: data.data.correlationId,
        isActive: true,
        createdAt: new Date(),
        expiresAt: data.data.expiresAt,
      }),
    );

    mockPrisma.a2ADelegationHop.findFirst.mockResolvedValue(null); // No existing hops
    mockPrisma.a2ADelegationHop.findMany.mockResolvedValue([]);
    mockPrisma.a2ADelegationHop.count.mockResolvedValue(0);
    mockPrisma.a2ADelegationHop.updateMany.mockResolvedValue({ count: 1 });
    mockPrisma.agentCredential.findFirst.mockResolvedValue(null);

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        A2AService,
        A2AAgentCardService,
        A2ATaskTokenService,
        A2ADelegationTrackerService,
        A2AGatewayService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAudit },
        { provide: ConfigService, useValue: mockConfig },
      ],
    }).compile();

    a2aService = module.get<A2AService>(A2AService);
    agentCardService = module.get<A2AAgentCardService>(A2AAgentCardService);
    taskTokenService = module.get<A2ATaskTokenService>(A2ATaskTokenService);
    delegationTracker = module.get<A2ADelegationTrackerService>(A2ADelegationTrackerService);
    gatewayService = module.get<A2AGatewayService>(A2AGatewayService);
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Task 19.1 & 19.2 — Agent Card Validation
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Task 19.1: A2A Agent Card Validation', () => {
    it('should validate a well-formed Agent Card with SPIFFE identity', async () => {
      const card = buildMockAgentCard(
        CLIENT_SPIFFE_ID,
        'Test Client Agent',
        ['urn:agentiam:capability:data-analysis'],
      );

      const result = await agentCardService.validateAgentCard(card);

      expect(result.valid).toBe(true);
      expect(result.agentId).toBe(CLIENT_SPIFFE_ID);
      expect(result.identityVerified).toBe(true);
      expect(result.capabilities).toContain('urn:agentiam:capability:data-analysis');
    });

    it('should reject a card with missing required fields', async () => {
      const incompleteCard = {
        agentId: CLIENT_SPIFFE_ID,
        name: 'Test Agent',
        // missing: description, version, protocolVersion, capabilities, taskEndpoint, security
      };

      const result = await agentCardService.validateAgentCard(incompleteCard);

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('MISSING_REQUIRED_FIELDS');
      expect(result.error).toContain('Missing required Agent Card fields');
    });

    it('should reject a card with an invalid SPIFFE ID', async () => {
      const card = buildMockAgentCard(
        'not-a-spiffe-id',
        'Invalid Agent',
        ['urn:capability:test'],
      );

      const result = await agentCardService.validateAgentCard(card);

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('INVALID_SPIFFE_ID');
    });

    it('should reject a card with mismatched trust domain', async () => {
      const card = {
        ...buildMockAgentCard(CLIENT_SPIFFE_ID, 'Test', ['cap:test']),
        trustDomain: 'untrusted-other-domain.example.com', // Doesn't match SPIFFE trust domain
      };

      const result = await agentCardService.validateAgentCard(card);

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('UNTRUSTED_DOMAIN');
    });

    it('should fail capability matching when required capabilities are not declared', async () => {
      const card = buildMockAgentCard(
        SERVER_SPIFFE_ID,
        'Limited Server Agent',
        ['urn:capability:basic'],
      );

      const result = await agentCardService.validateAgentCard(card, {
        requiredCapabilities: ['urn:agentiam:capability:report-generation'],
      });

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('CAPABILITY_MISMATCH');
      expect(result.error).toContain('urn:agentiam:capability:report-generation');
    });

    it('should succeed when all required capabilities are present', async () => {
      const card = buildMockAgentCard(
        SERVER_SPIFFE_ID,
        'Full Server Agent',
        ['urn:agentiam:capability:report-generation', 'urn:agentiam:capability:data-analysis'],
      );

      const result = await agentCardService.validateAgentCard(card, {
        requiredCapabilities: ['urn:agentiam:capability:report-generation'],
      });

      expect(result.valid).toBe(true);
      expect(result.capabilities).toContain('urn:agentiam:capability:report-generation');
    });

    it('should persist the validated card to the database', async () => {
      const card = buildMockAgentCard(CLIENT_SPIFFE_ID, 'Persisted Agent', ['cap:test']);

      await agentCardService.validateAgentCard(card);

      expect(mockPrisma.a2AAgentCard.upsert).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { agentSpiffeId: CLIENT_SPIFFE_ID },
          create: expect.objectContaining({ agentSpiffeId: CLIENT_SPIFFE_ID, identityVerified: true }),
        }),
      );
    });
  });

  describe('Task 19.2: Signed Security Card Verification', () => {
    it('should accept a valid unsigned card when signature is not required', async () => {
      const card = buildMockAgentCard(CLIENT_SPIFFE_ID, 'Unsigned Agent', ['cap:test'], false);

      const result = await agentCardService.validateAgentCard(card, { requireSignature: false });

      expect(result.valid).toBe(true);
      expect(result.signatureVerified).toBe(false);
    });

    it('should reject an unsigned card when signature is required', async () => {
      const card = buildMockAgentCard(CLIENT_SPIFFE_ID, 'Unsigned Agent', ['cap:test'], false);

      const result = await agentCardService.validateAgentCard(card, { requireSignature: true });

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('MISSING_SIGNATURE');
    });

    it('should reject a signed card when signing key is not found', async () => {
      mockPrisma.agentCredential.findFirst.mockResolvedValue(null);

      const card = buildMockAgentCard(CLIENT_SPIFFE_ID, 'Signed Agent', ['cap:test'], true);
      // Card has signature but we have no registered key

      const result = await agentCardService.validateAgentCard(card);

      // Should fail because the signing key fingerprint cannot be resolved
      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('INVALID_SIGNATURE');
    });

    it('should invalidate cached card and re-validate on key rotation', async () => {
      // First validate to populate cache
      const card = buildMockAgentCard(CLIENT_SPIFFE_ID, 'Rotating Agent', ['cap:test']);
      await agentCardService.validateAgentCard(card);

      // Simulate key rotation — invalidate the card
      await agentCardService.invalidateCard(CLIENT_SPIFFE_ID);

      // Check DB update was called
      expect(mockPrisma.a2AAgentCard.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { agentSpiffeId: CLIENT_SPIFFE_ID },
          data: expect.objectContaining({ identityVerified: false, signatureVerified: false }),
        }),
      );
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Task 19.3 — Task-Scoped Token Lifecycle
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Task 19.3: Task-Scoped Tokens for A2A Interactions', () => {
    it('should issue a task-scoped token for a PENDING task', async () => {
      mockPrisma.a2ATask.findUnique.mockResolvedValueOnce({
        id: TEST_TASK_ID,
        clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        serverAgentSpiffeId: SERVER_SPIFFE_ID,
        status: 'PENDING',
        correlationId: TEST_CORRELATION_ID,
        chainId: TEST_CHAIN_ID,
        requestedScopes: ['read:data', 'write:reports'],
        taskIntent: 'testing',
        taskDescription: 'Test task',
        input: {},
        output: null,
        errorMessage: null,
        tokenFingerprint: null,
        tokenExpiresAt: null,
        createdAt: new Date(),
        updatedAt: new Date(),
        completedAt: null,
      });

      const result = await taskTokenService.issueTaskToken({
        taskId: TEST_TASK_ID,
        clientSpiffeId: CLIENT_SPIFFE_ID,
        serverSpiffeId: SERVER_SPIFFE_ID,
        chainId: TEST_CHAIN_ID,
        correlationId: TEST_CORRELATION_ID,
        taskIntent: 'data-analysis',
        requestedScopes: ['read:data'],
        accessToken: 'test-access-token',
      });

      expect(result.token).toBeTruthy();
      expect(result.expiresAt).toBeInstanceOf(Date);
      expect(result.fingerprint).toMatch(/^[a-f0-9]{64}$/);
    });

    it('should validate a valid task token', async () => {
      // First, issue a token
      const { token } = await taskTokenService.issueTaskToken({
        taskId: TEST_TASK_ID,
        clientSpiffeId: CLIENT_SPIFFE_ID,
        serverSpiffeId: SERVER_SPIFFE_ID,
        chainId: TEST_CHAIN_ID,
        correlationId: TEST_CORRELATION_ID,
        taskIntent: 'data-analysis',
        requestedScopes: ['read:data'],
        accessToken: 'test-access-token',
      });

      // Mock task as IN_PROGRESS for validation
      mockPrisma.a2ATask.findUnique.mockResolvedValueOnce({
        id: TEST_TASK_ID,
        status: 'IN_PROGRESS',
        clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        serverAgentSpiffeId: SERVER_SPIFFE_ID,
        correlationId: TEST_CORRELATION_ID,
        chainId: TEST_CHAIN_ID,
        requestedScopes: ['read:data'],
        taskIntent: 'data-analysis',
        taskDescription: 'Test task',
        input: {},
        output: null,
        errorMessage: null,
        tokenFingerprint: null,
        tokenExpiresAt: null,
        createdAt: new Date(),
        updatedAt: new Date(),
        completedAt: null,
      });

      const validation = await taskTokenService.validateTaskToken(
        token,
        SERVER_SPIFFE_ID,
        TEST_TASK_ID,
      );

      expect(validation.valid).toBe(true);
      expect(validation.taskId).toBe(TEST_TASK_ID);
      expect(validation.clientAgentSpiffeId).toBe(CLIENT_SPIFFE_ID);
      expect(validation.claims?.task_id).toBe(TEST_TASK_ID);
      expect(validation.claims?.chain_id).toBe(TEST_CHAIN_ID);
      expect(validation.claims?.token_type).toBe('a2a-task-token');
    });

    it('should reject token with wrong audience', async () => {
      const { token } = await taskTokenService.issueTaskToken({
        taskId: TEST_TASK_ID,
        clientSpiffeId: CLIENT_SPIFFE_ID,
        serverSpiffeId: SERVER_SPIFFE_ID,
        chainId: TEST_CHAIN_ID,
        correlationId: TEST_CORRELATION_ID,
        taskIntent: 'testing',
        requestedScopes: ['read:data'],
        accessToken: 'test-token',
      });

      // Mock IN_PROGRESS task
      mockPrisma.a2ATask.findUnique.mockResolvedValueOnce({
        id: TEST_TASK_ID, status: 'IN_PROGRESS', correlationId: TEST_CORRELATION_ID,
        chainId: TEST_CHAIN_ID, requestedScopes: ['read:data'], clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        serverAgentSpiffeId: SERVER_SPIFFE_ID, taskIntent: 'testing', taskDescription: 'Test',
        input: {}, output: null, errorMessage: null, tokenFingerprint: null, tokenExpiresAt: null,
        createdAt: new Date(), updatedAt: new Date(), completedAt: null,
      });

      const result = await taskTokenService.validateTaskToken(
        token,
        'spiffe://agentiam.local/wrong/agent/id', // wrong audience
        TEST_TASK_ID,
      );

      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('AUDIENCE_MISMATCH');
    });

    it('should auto-revoke token when task is COMPLETED', async () => {
      const { token } = await taskTokenService.issueTaskToken({
        taskId: TEST_TASK_ID,
        clientSpiffeId: CLIENT_SPIFFE_ID,
        serverSpiffeId: SERVER_SPIFFE_ID,
        chainId: TEST_CHAIN_ID,
        correlationId: TEST_CORRELATION_ID,
        taskIntent: 'testing',
        requestedScopes: ['read:data'],
        accessToken: 'test-token',
      });

      // Mock task as COMPLETED (terminal state)
      mockPrisma.a2ATask.findUnique.mockResolvedValueOnce({
        id: TEST_TASK_ID,
        status: 'COMPLETED', // Terminal state
        correlationId: TEST_CORRELATION_ID,
        chainId: TEST_CHAIN_ID,
        requestedScopes: ['read:data'],
        clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        serverAgentSpiffeId: SERVER_SPIFFE_ID,
        taskIntent: 'testing',
        taskDescription: 'Test',
        input: {}, output: {}, errorMessage: null,
        tokenFingerprint: null, tokenExpiresAt: null,
        createdAt: new Date(), updatedAt: new Date(), completedAt: new Date(),
      });

      const result = await taskTokenService.validateTaskToken(
        token,
        SERVER_SPIFFE_ID,
        TEST_TASK_ID,
      );

      // Token should be rejected because task is completed
      expect(result.valid).toBe(false);
      expect(result.failureReason).toBe('TASK_COMPLETED');
    });

    it('should not issue token for a COMPLETED task', async () => {
      mockPrisma.a2ATask.findUnique.mockResolvedValueOnce({
        id: TEST_TASK_ID,
        status: 'COMPLETED',
      });

      await expect(
        taskTokenService.issueTaskToken({
          taskId: TEST_TASK_ID,
          clientSpiffeId: CLIENT_SPIFFE_ID,
          serverSpiffeId: SERVER_SPIFFE_ID,
          chainId: TEST_CHAIN_ID,
          correlationId: TEST_CORRELATION_ID,
          taskIntent: 'testing',
          requestedScopes: ['read:data'],
          accessToken: 'test-token',
        }),
      ).rejects.toThrow('Cannot issue token for task in COMPLETED state');
    });

    it('should revoke task token and emit audit event', async () => {
      mockPrisma.a2ATask.findUnique.mockResolvedValueOnce({
        id: TEST_TASK_ID,
        clientAgentSpiffeId: CLIENT_SPIFFE_ID,
        tokenFingerprint: 'abc123def456',
        chainId: TEST_CHAIN_ID,
      });

      await taskTokenService.revokeTaskTokens(TEST_TASK_ID, 'completed', TEST_CORRELATION_ID);

      expect(mockPrisma.a2ATask.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: TEST_TASK_ID },
          data: expect.objectContaining({ tokenFingerprint: null, tokenExpiresAt: null }),
        }),
      );
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'A2A_TASK_TOKEN_REVOKED' }),
      );
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Task 19.4 — Cross-Agent Delegation Tracking
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Task 19.4: Cross-Agent Delegation Tracking', () => {
    it('should record a delegation hop when a task is submitted', async () => {
      const expiresAt = new Date(Date.now() + 3600000);

      const result = await delegationTracker.recordDelegationHop({
        chainId: TEST_CHAIN_ID,
        delegatorSpiffeId: CLIENT_SPIFFE_ID,
        delegateeSpiffeId: SERVER_SPIFFE_ID,
        scopes: ['read:data'],
        parentScopes: ['read:data'],
        taskId: TEST_TASK_ID,
        correlationId: TEST_CORRELATION_ID,
        expiresAt,
      });

      expect(result.chainId).toBe(TEST_CHAIN_ID);
      expect(result.depth).toBe(0);
      expect(result.hop.delegatorSpiffeId).toBe(CLIENT_SPIFFE_ID);
      expect(result.hop.delegateeSpiffeId).toBe(SERVER_SPIFFE_ID);
      expect(mockPrisma.a2ADelegationHop.create).toHaveBeenCalled();
    });

    it('should emit audit event for delegation hop creation', async () => {
      await delegationTracker.recordDelegationHop({
        chainId: TEST_CHAIN_ID,
        delegatorSpiffeId: CLIENT_SPIFFE_ID,
        delegateeSpiffeId: SERVER_SPIFFE_ID,
        scopes: ['read:data'],
        parentScopes: ['read:data'],
        taskId: TEST_TASK_ID,
        correlationId: TEST_CORRELATION_ID,
        expiresAt: new Date(Date.now() + 3600000),
      });

      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'A2A_DELEGATION_HOP_CREATED',
          delegatedSubject: SERVER_SPIFFE_ID,
          metadata: expect.objectContaining({
            chainId: TEST_CHAIN_ID,
            depth: 0,
            delegatorSpiffeId: CLIENT_SPIFFE_ID,
            delegateeSpiffeId: SERVER_SPIFFE_ID,
          }),
        }),
      );
    });

    it('should enforce maximum delegation depth', async () => {
      // Simulate an existing chain at depth 2 (would be depth 3 = at limit)
      mockPrisma.a2ADelegationHop.findFirst.mockResolvedValueOnce({ depth: 2 });

      await expect(
        delegationTracker.recordDelegationHop({
          chainId: TEST_CHAIN_ID,
          parentChainId: TEST_CHAIN_ID, // signals continuation of existing chain
          delegatorSpiffeId: SERVER_SPIFFE_ID,
          delegateeSpiffeId: 'spiffe://agentiam.local/test/a2a/deep-agent/001',
          scopes: ['read:data'],
          parentScopes: ['read:data'],
          taskId: TEST_TASK_ID,
          correlationId: TEST_CORRELATION_ID,
          expiresAt: new Date(Date.now() + 3600000),
        }),
      ).rejects.toThrow('delegation depth limit exceeded');
    });

    it('should deactivate delegation chain on task completion', async () => {
      mockPrisma.a2ADelegationHop.updateMany.mockResolvedValueOnce({ count: 1 });

      await delegationTracker.deactivateDelegationChain(TEST_TASK_ID, TEST_CORRELATION_ID);

      expect(mockPrisma.a2ADelegationHop.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { taskId: TEST_TASK_ID, isActive: true },
          data: { isActive: false },
        }),
      );
    });

    it('should retrieve delegation chain summary for forensic reconstruction', async () => {
      const now = new Date();
      mockPrisma.a2ADelegationHop.findMany.mockResolvedValueOnce([
        {
          id: '44444444-4444-4444-4444-444444444444',
          chainId: TEST_CHAIN_ID,
          depth: 0,
          delegatorSpiffeId: CLIENT_SPIFFE_ID,
          delegateeSpiffeId: SERVER_SPIFFE_ID,
          scopes: ['read:data'],
          parentScopes: ['read:data'],
          taskId: TEST_TASK_ID,
          correlationId: TEST_CORRELATION_ID,
          isActive: false,
          createdAt: now,
          expiresAt: new Date(now.getTime() + 3600000),
        },
      ]);

      const summary = await delegationTracker.getChainSummary(TEST_CHAIN_ID);

      expect(summary.chainId).toBe(TEST_CHAIN_ID);
      expect(summary.totalHops).toBe(1);
      expect(summary.rootClientSpiffeId).toBe(CLIENT_SPIFFE_ID);
      expect(summary.terminalServerSpiffeId).toBe(SERVER_SPIFFE_ID);
      expect(summary.hops[0].delegatorSpiffeId).toBe(CLIENT_SPIFFE_ID);
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Task 19.5 — A2A Gateway Plugin
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Task 19.5: A2A Gateway Plugin', () => {
    beforeEach(() => {
      // Return a valid agent card from the card service cache
      jest.spyOn(agentCardService, 'getValidatedCard').mockResolvedValue({
        agentId: SERVER_SPIFFE_ID,
        name: 'Test Server Agent',
        description: 'Test',
        version: '1.0.0',
        protocolVersion: '0.3',
        capabilities: ['urn:agentiam:capability:data-analysis', 'urn:agentiam:capability:report-generation'],
        taskEndpoint: 'https://agentiam.local/a2a/tasks',
        security: [{ type: 'oauth2' }],
        trustDomain: 'agentiam.local',
        issuedAt: new Date().toISOString(),
      });
    });

    it('should route a capabilities discovery request (always allowed)', async () => {
      const result = await gatewayService.routeA2ARequest(
        {
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          method: A2A_METHODS.CAPABILITIES_LIST,
          correlationId: TEST_CORRELATION_ID,
          authHeader: 'Bearer test-token',
        },
        {
          jsonrpc: '2.0',
          method: A2A_METHODS.CAPABILITIES_LIST,
          params: {},
          id: 'test-1',
        },
      );

      expect(result.allowed).toBe(true);
      expect(result.authorizationDecision).toBe('ALLOW');
      expect(result.appliedPolicies).toContain('a2a:discovery-always-allowed');
    });

    it('should apply auth/authz/audit uniformly for task submission', async () => {
      const result = await gatewayService.routeA2ARequest(
        {
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          method: A2A_METHODS.TASK_SUBMIT,
          correlationId: TEST_CORRELATION_ID,
          authHeader: 'Bearer test-token',
        },
        {
          jsonrpc: '2.0',
          method: A2A_METHODS.TASK_SUBMIT,
          params: { taskDescription: 'Test task' },
          id: 'test-2',
        },
      );

      expect(result.allowed).toBe(true);
      expect(result.authorizationDecision).toBe('ALLOW');
      // Audit should have been emitted
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'A2A_GATEWAY_REQUEST_PROCESSED' }),
      );
    });

    it('should deny request with no authentication credentials', async () => {
      const result = await gatewayService.routeA2ARequest(
        {
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          method: A2A_METHODS.TASK_SUBMIT,
          correlationId: TEST_CORRELATION_ID,
          // No auth headers
        },
        {
          jsonrpc: '2.0',
          method: A2A_METHODS.TASK_SUBMIT,
          params: {},
          id: 'test-3',
        },
      );

      expect(result.allowed).toBe(false);
      expect(result.authorizationDecision).toBe('DENY');
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'A2A_GATEWAY_REQUEST_DENIED' }),
      );
    });

    it('should deny request for server agent without a validated Agent Card', async () => {
      jest.spyOn(agentCardService, 'getValidatedCard').mockResolvedValueOnce(null);

      const result = await gatewayService.routeA2ARequest(
        {
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          method: A2A_METHODS.TASK_SUBMIT,
          correlationId: TEST_CORRELATION_ID,
          authHeader: 'Bearer test-token',
        },
        {
          jsonrpc: '2.0',
          method: A2A_METHODS.TASK_SUBMIT,
          params: {},
          id: 'test-4',
        },
      );

      expect(result.allowed).toBe(false);
      expect(result.denyReason).toContain('No validated Agent Card');
    });

    it('should reject invalid JSON-RPC 2.0 request', async () => {
      const result = await gatewayService.routeA2ARequest(
        {
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          method: 'invalid',
          correlationId: TEST_CORRELATION_ID,
          authHeader: 'Bearer test-token',
        },
        {
          jsonrpc: '1.0' as any, // Invalid version
          method: 'invalid',
          params: {},
          id: 'test-5',
        },
      );

      expect(result.allowed).toBe(false);
    });

    it('should build correct JSON-RPC error response', () => {
      const response = gatewayService.buildRpcErrorResponse('req-1', -32000, 'Unauthorized');

      expect(response.jsonrpc).toBe('2.0');
      expect(response.error?.code).toBe(-32000);
      expect(response.error?.message).toBe('Unauthorized');
      expect(response.id).toBe('req-1');
    });
  });

  // ═══════════════════════════════════════════════════════════════════════════
  // Task 19.6 — Full A2A Integration Test
  // ═══════════════════════════════════════════════════════════════════════════

  describe('Task 19.6: Full A2A Integration Test', () => {
    beforeEach(() => {
      // Setup: integration test requires more extensive mocking

      // Agents exist and are active
      mockPrisma.agent.findFirst.mockImplementation(({ where }: any) => {
        if (where?.name === 'AgentIAM Platform') {
          return Promise.resolve({ id: '00000000-0000-0000-0000-000000000000' });
        }
        return Promise.resolve({ id: '77777777-7777-7777-7777-777777777777', status: 'ACTIVE' });
      });

      mockPrisma.agent.create.mockImplementation((data: any) =>
        Promise.resolve({ id: '88888888-8888-8888-8888-888888888888', ...data.data }),
      );

      mockPrisma.agent.update.mockResolvedValue({});

      // Task create returns fresh task
      mockPrisma.a2ATask.create.mockImplementation((data: any) =>
        Promise.resolve({
          id: TEST_TASK_ID,
          status: 'PENDING',
          clientAgentSpiffeId: data.data.clientAgentSpiffeId,
          serverAgentSpiffeId: data.data.serverAgentSpiffeId,
          taskDescription: data.data.taskDescription,
          taskIntent: data.data.taskIntent,
          input: data.data.input,
          output: null,
          errorMessage: null,
          correlationId: data.data.correlationId || TEST_CORRELATION_ID,
          chainId: data.data.chainId,
          requestedScopes: data.data.requestedScopes,
          tokenFingerprint: null,
          tokenExpiresAt: null,
          createdAt: new Date(),
          updatedAt: new Date(),
          completedAt: null,
        }),
      );

      // First findUnique after submission: PENDING
      // Second findUnique (token validation): IN_PROGRESS
      // Third findUnique (task completion): IN_PROGRESS
      // Fourth findUnique (token revocation check): COMPLETED
      let findUniqueCallCount = 0;
      mockPrisma.a2ATask.findUnique.mockImplementation(({ where }: any) => {
        findUniqueCallCount++;
        const statuses = ['PENDING', 'IN_PROGRESS', 'IN_PROGRESS', 'COMPLETED', 'COMPLETED'];
        const status = statuses[findUniqueCallCount - 1] || 'IN_PROGRESS';
        return Promise.resolve({
          id: where.id || TEST_TASK_ID,
          status,
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          taskDescription: 'Test task',
          taskIntent: 'data-analysis-and-reporting',
          input: {},
          output: null,
          errorMessage: null,
          correlationId: TEST_CORRELATION_ID,
          chainId: TEST_CHAIN_ID,
          requestedScopes: ['read:data', 'write:reports'],
          tokenFingerprint: 'test-fingerprint',
          tokenExpiresAt: new Date(Date.now() + 3600000),
          createdAt: new Date(),
          updatedAt: new Date(),
          completedAt: status === 'COMPLETED' ? new Date() : null,
        });
      });

      mockPrisma.a2ATask.update.mockImplementation(({ where, data }: any) =>
        Promise.resolve({
          id: where.id || TEST_TASK_ID,
          status: data.status || 'COMPLETED',
          clientAgentSpiffeId: CLIENT_SPIFFE_ID,
          serverAgentSpiffeId: SERVER_SPIFFE_ID,
          taskDescription: 'Test task',
          taskIntent: 'data-analysis-and-reporting',
          input: {},
          output: data.output || null,
          errorMessage: data.errorMessage || null,
          correlationId: TEST_CORRELATION_ID,
          chainId: TEST_CHAIN_ID,
          requestedScopes: ['read:data', 'write:reports'],
          tokenFingerprint: data.tokenFingerprint ?? null,
          tokenExpiresAt: data.tokenExpiresAt ?? null,
          createdAt: new Date(),
          updatedAt: new Date(),
          completedAt: data.completedAt || new Date(),
        }),
      );

      // Delegation hops
      mockPrisma.a2ADelegationHop.create.mockImplementation((data: any) =>
        Promise.resolve({
          id: '44444444-4444-4444-4444-444444444444',
          chainId: data.data.chainId,
          depth: 0,
          delegatorSpiffeId: data.data.delegatorSpiffeId,
          delegateeSpiffeId: data.data.delegateeSpiffeId,
          scopes: data.data.scopes,
          parentScopes: data.data.parentScopes,
          taskId: data.data.taskId,
          correlationId: data.data.correlationId,
          isActive: false, // Deactivated after completion
          createdAt: new Date(),
          expiresAt: data.data.expiresAt,
        }),
      );

      // Return hop for chain reconstruction
      mockPrisma.a2ADelegationHop.findMany.mockResolvedValue([
        {
          id: '44444444-4444-4444-4444-444444444444',
          chainId: TEST_CHAIN_ID,
          depth: 0,
          delegatorSpiffeId: CLIENT_SPIFFE_ID,
          delegateeSpiffeId: SERVER_SPIFFE_ID,
          scopes: ['read:data', 'write:reports'],
          parentScopes: ['read:data', 'write:reports'],
          taskId: TEST_TASK_ID,
          correlationId: TEST_CORRELATION_ID,
          isActive: false,
          createdAt: new Date(),
          expiresAt: new Date(Date.now() + 3600000),
        },
      ]);
    });

    it('should complete the full A2A task lifecycle with audit trail spanning both agents', async () => {
      const result = await a2aService.runIntegrationTest();

      // Overall success
      expect(result.success).toBe(true);
      expect(result.error).toBeUndefined();
      expect(result.taskId).toBeTruthy();
      expect(result.chainId).toBeTruthy();
      expect(result.correlationId).toBeTruthy();
      expect(result.totalDurationMs).toBeGreaterThan(0);

      // All steps should succeed
      const failedSteps = result.steps.filter(s => !s.success);
      expect(failedSteps).toHaveLength(0);

      // Verify step names cover the full lifecycle (Task 19.6 acceptance criteria)
      const stepNames = result.steps.map(s => s.step);
      expect(stepNames).toContain('register_test_agents');
      expect(stepNames).toContain('publish_and_validate_agent_cards'); // Cards parsed, identity verified
      expect(stepNames).toContain('gateway_capability_discovery'); // Capability negotiation
      expect(stepNames).toContain('submit_a2a_task'); // Task submitted with token
      expect(stepNames).toContain('validate_task_token'); // Tokens properly scoped/exchanged
      expect(stepNames).toContain('gateway_task_get'); // Gateway routes in-progress request
      expect(stepNames).toContain('complete_task_and_verify_token_revocation'); // Token auto-revoked
      expect(stepNames).toContain('reconstruct_delegation_chain'); // Audit chain spans both agents
    });

    it('should verify agents discovered each other via capability negotiation', async () => {
      const result = await a2aService.runIntegrationTest();

      const discoveryStep = result.steps.find(s => s.step === 'gateway_capability_discovery');
      expect(discoveryStep?.success).toBe(true);
      expect(discoveryStep?.details?.allowed).toBe(true);
    });

    it('should verify task-scoped token is properly bound to the task', async () => {
      const result = await a2aService.runIntegrationTest();

      const tokenStep = result.steps.find(s => s.step === 'validate_task_token');
      expect(tokenStep?.success).toBe(true);
      expect(tokenStep?.details?.valid).toBe(true);
      expect(tokenStep?.details?.taskId).toBe(TEST_TASK_ID);
    });

    it('should verify delegation chain spans both agents', async () => {
      const result = await a2aService.runIntegrationTest();

      const chainStep = result.steps.find(s => s.step === 'reconstruct_delegation_chain');
      expect(chainStep?.success).toBe(true);
      expect(chainStep?.details?.totalHops).toBe(1);
      expect(chainStep?.details?.isActive).toBe(false); // Chain deactivated on completion
    });

    it('should verify audit events were emitted for both client and server agents', async () => {
      await a2aService.runIntegrationTest();

      // Multiple audit events should have been emitted across the lifecycle
      expect(mockAudit.emit).toHaveBeenCalledTimes(
        expect.any(Number), // At least several events
      );

      const auditCalls = mockAudit.emit.mock.calls.map((c: any[]) => c[0].action);
      expect(auditCalls).toContain('A2A_AGENT_CARD_VALIDATED');
      expect(auditCalls).toContain('A2A_TASK_SUBMITTED');
      expect(auditCalls).toContain('A2A_TASK_TOKEN_ISSUED');
      expect(auditCalls).toContain('A2A_GATEWAY_REQUEST_PROCESSED');
      expect(auditCalls).toContain('A2A_INTEGRATION_TEST_COMPLETED');
    });
  });
});
