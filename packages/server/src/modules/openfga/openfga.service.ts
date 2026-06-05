import {
  Injectable,
  Logger,
  OnModuleInit,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  OpenFgaClient,
  CredentialsMethod,
} from '@openfga/sdk';
import type {
  TupleKey,
  TupleKeyWithoutCondition,
  WriteAuthorizationModelRequest,
  User,
} from '@openfga/sdk';
import { AGENTIAM_AUTHORIZATION_MODEL } from './openfga-model';
import type { ContextualTupleDto } from './dto/openfga.dto';

/**
 * Result of an OpenFGA Check call.
 */
export interface FgaCheckResult {
  allowed: boolean;
  /** Debug resolution path (if returned by server) */
  resolution?: string;
}

/**
 * A single relationship tuple (user, relation, object).
 */
export interface FgaTuple {
  user: string;
  relation: string;
  object: string;
}

/**
 * OpenFGA Fine-Grained Authorization Service — Sprint 36 (Phase 6)
 *
 * Provides relationship-based access control (ReBAC) backed by OpenFGA,
 * an open-source Google Zanzibar–inspired authorization engine.
 *
 * Responsibilities:
 *   - Bootstrap the AgentIAM authorization model on first startup
 *   - Expose Check, ListObjects, ListUsers, Expand, WriteTuples helpers
 *   - Support contextual tuples for purpose-bound / ephemeral permissions
 *
 * Integration points:
 *   - ReBACService       — routes relationship checks through here
 *   - AuthZENService     — routes evaluation requests here (PDP)
 *   - PurposeBoundAuth   — uses contextual tuples for task-scoped grants
 *   - GuardianService    — writes monitor tuples on guardian registration
 *   - AgentRegistryService — writes org/team tuples on agent registration
 *
 * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 6/8):
 * Authorization decisions SHALL be consistent, auditable, and low-latency.
 * OpenFGA achieves sub-millisecond checks for direct relationships and
 * scales to 1 M RPS / 100 B tuples.
 */
@Injectable()
export class OpenFgaService implements OnModuleInit {
  private readonly logger = new Logger(OpenFgaService.name);

  private client!: OpenFgaClient;
  private storeId: string | undefined;
  private authorizationModelId: string | undefined;

  /** Whether OpenFGA is reachable and bootstrapped. */
  private available = false;

  constructor(private readonly configService: ConfigService) {}

  // ── Lifecycle ───────────────────────────────────────────────────────────────

  async onModuleInit(): Promise<void> {
    const apiUrl = this.configService.get<string>(
      'app.openfga.apiUrl',
      'http://localhost:3001',
    );

    this.storeId = this.configService.get<string | undefined>('app.openfga.storeId');
    this.authorizationModelId = this.configService.get<string | undefined>(
      'app.openfga.authorizationModelId',
    );

    this.client = new OpenFgaClient({
      apiUrl,
      credentials: { method: CredentialsMethod.None },
    });

    try {
      await this.bootstrap();
      this.available = true;
      this.logger.log(
        `OpenFGA initialized — store=${this.storeId} model=${this.authorizationModelId}`,
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.logger.warn(
        `OpenFGA unavailable at ${apiUrl}: ${msg}. ` +
          'ReBAC checks will fall back to the Prisma-based engine.',
      );
      this.available = false;
    }
  }

  /**
   * Bootstrap the OpenFGA store and authorization model.
   *
   * - If OPENFGA_STORE_ID and OPENFGA_MODEL_ID are set, uses them directly.
   * - Otherwise creates a new store named "agentiam" and writes the
   *   AGENTIAM_AUTHORIZATION_MODEL, then logs the IDs so operators can
   *   persist them in the environment.
   */
  private async bootstrap(): Promise<void> {
    const apiUrl = this.configService.get<string>('app.openfga.apiUrl', 'http://localhost:3001');

    if (this.storeId && this.authorizationModelId) {
      // Re-initialise with both IDs pinned
      this.client = new OpenFgaClient({
        apiUrl,
        storeId: this.storeId,
        authorizationModelId: this.authorizationModelId,
        credentials: { method: CredentialsMethod.None },
      });
      this.logger.log('Using pre-configured OpenFGA store and model.');
      return;
    }

    // ── Ensure a store called "agentiam" exists (create if not) ────────────
    let targetStoreId = this.storeId;

    if (!targetStoreId) {
      const { stores } = await this.client.listStores();
      const existing = (stores ?? []).find(
        (s: { name?: string; id?: string }) => s.name === 'agentiam',
      );

      if (existing?.id) {
        targetStoreId = existing.id;
        this.logger.log(`Found existing OpenFGA store: ${targetStoreId}`);
      } else {
        const created = await this.client.createStore({ name: 'agentiam' });
        targetStoreId = created.id;
        this.logger.log(
          `Created OpenFGA store: ${targetStoreId}` +
            ' — set OPENFGA_STORE_ID in .env to persist across restarts.',
        );
      }
    }

    // Re-initialise client with the resolved store ID
    this.storeId = targetStoreId;
    this.client = new OpenFgaClient({
      apiUrl,
      storeId: this.storeId,
      credentials: { method: CredentialsMethod.None },
    });

    // ── Ensure the authorization model exists ───────────────────────────────
    let targetModelId = this.authorizationModelId;

    if (!targetModelId) {
      const { authorization_models } = await this.client.readAuthorizationModels();
      const latest = (authorization_models ?? [])[0];

      if (latest?.id) {
        targetModelId = latest.id;
        this.logger.log(`Found existing authorization model: ${targetModelId}`);
      } else {
        const written = await this.client.writeAuthorizationModel(
          AGENTIAM_AUTHORIZATION_MODEL as unknown as WriteAuthorizationModelRequest,
        );
        targetModelId = written.authorization_model_id;
        this.logger.log(
          `Wrote AgentIAM authorization model: ${targetModelId}` +
            ' — set OPENFGA_MODEL_ID in .env to persist across restarts.',
        );
      }
    }

    this.authorizationModelId = targetModelId;

    // Re-initialise once more with both IDs pinned
    this.client = new OpenFgaClient({
      apiUrl,
      storeId: this.storeId,
      authorizationModelId: this.authorizationModelId,
      credentials: { method: CredentialsMethod.None },
    });
  }

  // ── Public API ──────────────────────────────────────────────────────────────

  /** Whether OpenFGA was successfully bootstrapped and is reachable. */
  isAvailable(): boolean {
    return this.available;
  }

  /** Active store ID (undefined if OpenFGA is unavailable). */
  getStoreId(): string | undefined {
    return this.storeId;
  }

  /** Active authorization model ID (undefined if OpenFGA is unavailable). */
  getAuthorizationModelId(): string | undefined {
    return this.authorizationModelId;
  }

  /**
   * Check whether `user` has `relation` on `object`.
   *
   * @param user     Subject formatted as "<type>:<id>", e.g. "agent:spiffe://..."
   * @param relation The relationship to check (e.g. "viewer", "can_revoke")
   * @param object   Object formatted as "<type>:<id>", e.g. "resource:db://prod/users"
   * @param contextualTuples Optional ephemeral tuples injected for this request only
   *                         (used by purpose-bound auth — never written to the store)
   */
  async check(
    user: string,
    relation: string,
    object: string,
    contextualTuples?: FgaTuple[],
  ): Promise<FgaCheckResult> {
    if (!this.available) {
      throw new Error('OpenFGA is not available');
    }

    const body = {
      user,
      relation,
      object,
      ...(contextualTuples && contextualTuples.length > 0
        ? {
            context: {
              contextual_tuples: contextualTuples.map((t) => ({
                user: t.user,
                relation: t.relation,
                object: t.object,
              })),
            },
          }
        : {}),
    };

    const response = await this.client.check(body);

    return {
      allowed: response.allowed ?? false,
      resolution: response.resolution,
    };
  }

  /**
   * List all objects of `type` that `user` has `relation` on.
   *
   * @example
   *   listObjects('agent:spiffe://...', 'viewer', 'resource')
   *   // → ['resource:db://prod/users', 'resource:s3://data-bucket/...']
   */
  async listObjects(
    user: string,
    relation: string,
    type: string,
    contextualTuples?: FgaTuple[],
  ): Promise<string[]> {
    if (!this.available) {
      throw new Error('OpenFGA is not available');
    }

    const body = {
      user,
      relation,
      type,
      ...(contextualTuples && contextualTuples.length > 0
        ? {
            context: {
              contextual_tuples: contextualTuples.map((t) => ({
                user: t.user,
                relation: t.relation,
                object: t.object,
              })),
            },
          }
        : {}),
    };

    const response = await this.client.listObjects(body);
    return response.objects ?? [];
  }

  /**
   * List all users of `userType` that have `relation` on `object`.
   *
   * @example
   *   listUsers('resource:db://prod/users', 'viewer', 'agent')
   *   // → ['agent:spiffe://...001', 'agent:spiffe://...002']
   */
  async listUsers(
    object: string,
    relation: string,
    userType: string,
  ): Promise<string[]> {
    if (!this.available) {
      throw new Error('OpenFGA is not available');
    }

    const colonIdx = object.indexOf(':');
    const objectType = colonIdx > -1 ? object.slice(0, colonIdx) : object;
    const objectId = colonIdx > -1 ? object.slice(colonIdx + 1) : '';

    const response = await this.client.listUsers({
      object: { type: objectType, id: objectId },
      relation,
      user_filters: [{ type: userType }],
    });

    return (response.users ?? []).map((u: User) => {
      if (u.object) {
        return `${u.object.type}:${u.object.id}`;
      }
      return '';
    }).filter(Boolean);
  }

  /**
   * Expand the relationship graph for a given relation on an object.
   * Useful for debugging permission chains.
   *
   * Note: OpenFGA's Expand API takes (relation, object) — not a user subject.
   */
  async expand(
    _user: string,
    relation: string,
    object: string,
  ): Promise<unknown> {
    if (!this.available) {
      throw new Error('OpenFGA is not available');
    }

    const response = await this.client.expand({
      relation,
      object,
    });

    return response.tree;
  }

  /**
   * Write (create or delete) relationship tuples in a single atomic transaction.
   *
   * @param writes  Tuples to add
   * @param deletes Tuples to remove
   */
  async writeTuples(
    writes: FgaTuple[] = [],
    deletes: FgaTuple[] = [],
  ): Promise<void> {
    if (!this.available) {
      throw new Error('OpenFGA is not available');
    }

    if (writes.length === 0 && deletes.length === 0) return;

    const writeKeys: TupleKey[] = writes.map((t) => ({
      user: t.user,
      relation: t.relation,
      object: t.object,
    }));

    const deleteKeys: TupleKeyWithoutCondition[] = deletes.map((t) => ({
      user: t.user,
      relation: t.relation,
      object: t.object,
    }));

    await this.client.write({
      writes: writeKeys.length > 0 ? writeKeys : undefined,
      deletes: deleteKeys.length > 0 ? deleteKeys : undefined,
    });
  }

  /**
   * Read raw tuples from the store (no graph traversal applied).
   * Useful for administrative inspection.
   */
  async readTuples(filter: {
    user?: string;
    relation?: string;
    object?: string;
  }): Promise<FgaTuple[]> {
    if (!this.available) {
      throw new Error('OpenFGA is not available');
    }

    const response = await this.client.read(filter);
    return (response.tuples ?? []).map((t) => ({
      user: t.key?.user ?? '',
      relation: t.key?.relation ?? '',
      object: t.key?.object ?? '',
    }));
  }

  // ── Convenience helpers ─────────────────────────────────────────────────────

  /**
   * Build a canonical OpenFGA user string for an AI agent.
   * @param spiffeId Full SPIFFE ID, e.g. "spiffe://agentiam.local/eng/ml/auto/001"
   */
  static agentUser(spiffeId: string): string {
    return `agent:${spiffeId}`;
  }

  /**
   * Build a canonical OpenFGA user string for a human sponsor.
   * @param email Sponsor email address
   */
  static humanUser(email: string): string {
    return `user:${email}`;
  }

  /**
   * Build a canonical OpenFGA object string for a resource.
   * @param uri Resource URI, e.g. "db://prod/users", "s3://bucket/key"
   */
  static resourceObject(uri: string): string {
    return `resource:${uri}`;
  }

  /** Build a canonical OpenFGA object string for a tool. */
  static toolObject(spiffeId: string): string {
    return `tool:${spiffeId}`;
  }

  /** Build a canonical OpenFGA object string for a team. */
  static teamObject(org: string, team: string): string {
    return `team:${org}/${team}`;
  }

  /** Build a canonical OpenFGA object string for an organization. */
  static organizationObject(org: string): string {
    return `organization:${org}`;
  }

  /** Build a canonical OpenFGA object string for a tenant. */
  static tenantObject(trustDomain: string): string {
    return `tenant:${trustDomain}`;
  }

  /** Build a canonical OpenFGA object string for a mission. */
  static missionObject(missionId: string): string {
    return `mission:${missionId}`;
  }

  /** Build a canonical OpenFGA object string for a guardian agent. */
  static guardianObject(spiffeId: string): string {
    return `guardian_agent:${spiffeId}`;
  }

  /**
   * Write agent membership tuples for a newly registered agent.
   * Called by AgentRegistryService on createAgent().
   */
  async syncAgentRegistration(params: {
    spiffeId: string;
    organization: string;
    team: string;
    trustDomain: string;
    sponsorEmail?: string;
  }): Promise<void> {
    if (!this.available) return; // no-op if OpenFGA is not running

    const agentUser = OpenFgaService.agentUser(params.spiffeId);
    const writes: FgaTuple[] = [
      // Agent is a member of their team
      {
        user: agentUser,
        relation: 'member',
        object: OpenFgaService.teamObject(params.organization, params.team),
      },
      // Team belongs to the organization
      {
        user: OpenFgaService.teamObject(params.organization, params.team),
        relation: 'parent',
        object: OpenFgaService.organizationObject(params.organization),
      },
      // Organization belongs to the tenant (trust domain)
      {
        user: OpenFgaService.organizationObject(params.organization),
        relation: 'parent',
        object: OpenFgaService.tenantObject(params.trustDomain),
      },
    ];

    if (params.sponsorEmail) {
      writes.push({
        user: OpenFgaService.humanUser(params.sponsorEmail),
        relation: 'sponsor',
        object: agentUser,
      });
    }

    try {
      await this.writeTuples(writes);
      this.logger.debug(`Synced agent registration tuples for ${params.spiffeId}`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      // Log but don't fail agent registration — ReBAC is a secondary check
      this.logger.warn(`Failed to sync agent registration to OpenFGA: ${msg}`);
    }
  }

  /**
   * Remove agent membership tuples when an agent is deprovisioned.
   * Called by AgentRegistryService on deleteAgent().
   */
  async removeAgentRegistration(params: {
    spiffeId: string;
    organization: string;
    team: string;
    trustDomain: string;
    sponsorEmail?: string;
  }): Promise<void> {
    if (!this.available) return;

    const agentUser = OpenFgaService.agentUser(params.spiffeId);
    const deletes: FgaTuple[] = [
      {
        user: agentUser,
        relation: 'member',
        object: OpenFgaService.teamObject(params.organization, params.team),
      },
    ];

    if (params.sponsorEmail) {
      deletes.push({
        user: OpenFgaService.humanUser(params.sponsorEmail),
        relation: 'sponsor',
        object: agentUser,
      });
    }

    try {
      await this.writeTuples([], deletes);
      this.logger.debug(`Removed agent registration tuples for ${params.spiffeId}`);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.logger.warn(`Failed to remove agent from OpenFGA: ${msg}`);
    }
  }

  /**
   * Write guardian-monitors-agent tuples on guardian registration.
   * Called by GuardianAgentService on registerGuardian().
   */
  async syncGuardianRegistration(params: {
    guardianSpiffeId: string;
    monitoredAgentSpiffeIds: string[];
  }): Promise<void> {
    if (!this.available) return;

    const writes: FgaTuple[] = params.monitoredAgentSpiffeIds.map((agentSpiffeId) => ({
      user: OpenFgaService.agentUser(agentSpiffeId),
      relation: 'monitors',
      object: OpenFgaService.guardianObject(params.guardianSpiffeId),
    }));

    try {
      await this.writeTuples(writes);
      this.logger.debug(
        `Synced guardian registration tuples for ${params.guardianSpiffeId} ` +
          `(monitoring ${writes.length} agents)`,
      );
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : String(err);
      this.logger.warn(`Failed to sync guardian registration to OpenFGA: ${msg}`);
    }
  }

  // ── Type helper for DTO conversion ──────────────────────────────────────────

  /** Convert DTO contextual tuples to FgaTuple format. */
  static fromContextualTupleDtos(dtos: ContextualTupleDto[]): FgaTuple[] {
    return dtos.map((d) => ({ user: d.user, relation: d.relation, object: d.object }));
  }
}
