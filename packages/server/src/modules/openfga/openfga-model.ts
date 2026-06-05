/**
 * AgentIAM — OpenFGA Authorization Model (Sprint 36)
 *
 * Defines the Relationship-Based Access Control (ReBAC) authorization model
 * for the AgentIAM platform using OpenFGA schema 1.1.
 *
 * Entity mapping:
 *   user           → Human sponsors identified by email (user:<email>)
 *   agent          → AI agents identified by SPIFFE ID (agent:<spiffeId>)
 *   team           → Agent team group (team:<org>/<team-name>)
 *   organization   → Trust-domain organization (organization:<org>)
 *   tenant         → Multi-tenant SaaS isolation unit (tenant:<trustDomain>)
 *   resource       → Data/API/tool resources (resource:<uri>)
 *   tool           → Invocable tools — MCP, A2A, etc. (tool:<spiffeId>)
 *   mission        → Purpose/task scope for purpose-bound auth (mission:<id>)
 *   guardian_agent → Supervisory AI agent (guardian_agent:<spiffeId>)
 *
 * Key design decisions:
 *   - Relations are inherited upward through the org hierarchy
 *     (tenant → organization → team → agent)
 *   - Resource viewer is transitive across parent/child resources
 *     (folder viewer → sub-document viewer)
 *   - Purpose-bound auth uses contextual tuples on mission objects;
 *     no DB write is needed for temporary task-scoped grants
 *   - Guardian monitors relationship allows can_revoke + can_audit
 *     to be checked with a single OpenFGA Check call
 *
 * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 6/8):
 * ReBAC policies SHALL evaluate relationship tuples for all authorization
 * decisions; models SHALL be versioned and auditable.
 */

/** Raw OpenFGA authorization model JSON (schema 1.1). */
export const AGENTIAM_AUTHORIZATION_MODEL = {
  schema_version: '1.1',
  type_definitions: [
    // ── Human Sponsor ───────────────────────────────────────────────────────
    {
      type: 'user',
      // No relations — users are leaf principals; their relationships
      // are expressed on other objects (e.g., organization admin).
      relations: {},
      metadata: {
        relations: {},
      },
    },

    // ── AI Agent ─────────────────────────────────────────────────────────────
    {
      type: 'agent',
      relations: {
        // Human sponsor accountable for this agent
        sponsor: {
          this: {},
        },
      },
      metadata: {
        relations: {
          sponsor: {
            directly_related_user_types: [{ type: 'user' }],
          },
        },
      },
    },

    // ── Team (group of agents) ────────────────────────────────────────────────
    {
      type: 'team',
      relations: {
        // Parent organization this team belongs to
        parent: {
          this: {},
        },
        // Agents that are members of this team
        member: {
          union: {
            child: [
              { this: {} },
              // All org members propagate into team membership
              { computedUserset: { object: '', relation: 'member' } },
            ],
          },
        },
        // Human leads/admins of this team
        lead: {
          this: {},
        },
      },
      metadata: {
        relations: {
          parent: {
            directly_related_user_types: [{ type: 'organization' }],
          },
          member: {
            directly_related_user_types: [{ type: 'agent' }],
          },
          lead: {
            directly_related_user_types: [{ type: 'user' }],
          },
        },
      },
    },

    // ── Organization ──────────────────────────────────────────────────────────
    {
      type: 'organization',
      relations: {
        // Parent tenant this organization belongs to
        parent: {
          this: {},
        },
        // Agents registered in this organization
        member: {
          this: {},
        },
        // Human admin of this organization
        admin: {
          this: {},
        },
      },
      metadata: {
        relations: {
          parent: {
            directly_related_user_types: [{ type: 'tenant' }],
          },
          member: {
            directly_related_user_types: [{ type: 'agent' }],
          },
          admin: {
            directly_related_user_types: [{ type: 'user' }],
          },
        },
      },
    },

    // ── Tenant (multi-tenant isolation unit) ─────────────────────────────────
    {
      type: 'tenant',
      relations: {
        // Human admins of this tenant (can manage all resources within tenant)
        admin: {
          this: {},
        },
        // All agents belonging to this tenant (transitive via organization)
        member: {
          union: {
            child: [
              { this: {} },
              // Tenant admins are implicitly members
              { computedUserset: { object: '', relation: 'admin' } },
            ],
          },
        },
      },
      metadata: {
        relations: {
          admin: {
            directly_related_user_types: [{ type: 'user' }],
          },
          member: {
            directly_related_user_types: [{ type: 'agent' }],
          },
        },
      },
    },

    // ── Resource ──────────────────────────────────────────────────────────────
    {
      type: 'resource',
      relations: {
        // Parent resource (e.g., folder containing documents)
        parent: {
          this: {},
        },
        // Owner has full control (human or agent)
        owner: {
          this: {},
        },
        // Editor can modify the resource; owner is implicitly editor
        editor: {
          union: {
            child: [
              { this: {} },
              { computedUserset: { object: '', relation: 'owner' } },
            ],
          },
        },
        // Viewer can read the resource; transitive from parent resource
        viewer: {
          union: {
            child: [
              { this: {} },
              { computedUserset: { object: '', relation: 'editor' } },
              // Inherit viewer from parent resource (folder hierarchy)
              {
                tupleToUserset: {
                  tupleset: { object: '', relation: 'parent' },
                  computedUserset: { object: '', relation: 'viewer' },
                },
              },
            ],
          },
        },
        // reader is an alias for viewer — used for backward compat with ReBAC tuples
        reader: {
          computedUserset: { object: '', relation: 'viewer' },
        },
        // writer is an alias for editor — used for backward compat
        writer: {
          computedUserset: { object: '', relation: 'editor' },
        },
      },
      metadata: {
        relations: {
          parent: {
            directly_related_user_types: [{ type: 'resource' }],
          },
          owner: {
            directly_related_user_types: [{ type: 'user' }, { type: 'agent' }],
          },
          editor: {
            directly_related_user_types: [{ type: 'agent' }],
          },
          viewer: {
            directly_related_user_types: [{ type: 'agent' }],
          },
          reader: {
            directly_related_user_types: [],
          },
          writer: {
            directly_related_user_types: [],
          },
        },
      },
    },

    // ── Tool ─────────────────────────────────────────────────────────────────
    {
      type: 'tool',
      relations: {
        // Human owner / admin of this tool
        owner: {
          this: {},
        },
        // Agents approved to invoke this tool (from capability manifest)
        approved_for: {
          this: {},
        },
      },
      metadata: {
        relations: {
          owner: {
            directly_related_user_types: [{ type: 'user' }],
          },
          approved_for: {
            directly_related_user_types: [{ type: 'agent' }],
          },
        },
      },
    },

    // ── Mission (purpose-bound task scope) ───────────────────────────────────
    {
      type: 'mission',
      relations: {
        // Agent executing this mission
        actor: {
          this: {},
        },
        // Tools approved for this mission (contextual tuples for purpose-bound auth)
        approved_tool: {
          this: {},
        },
        // Resources approved for this mission
        approved_resource: {
          this: {},
        },
      },
      metadata: {
        relations: {
          actor: {
            directly_related_user_types: [{ type: 'agent' }],
          },
          approved_tool: {
            directly_related_user_types: [{ type: 'tool' }],
          },
          approved_resource: {
            directly_related_user_types: [{ type: 'resource' }],
          },
        },
      },
    },

    // ── Guardian Agent (supervisory AI) ──────────────────────────────────────
    {
      type: 'guardian_agent',
      relations: {
        // Agents this guardian monitors
        monitors: {
          this: {},
        },
        // Guardian can invoke emergency revocation for monitored agents
        can_revoke: {
          computedUserset: { object: '', relation: 'monitors' },
        },
        // Guardian can query audit trail for monitored agents
        can_audit: {
          union: {
            child: [
              { computedUserset: { object: '', relation: 'monitors' } },
              { computedUserset: { object: '', relation: 'can_revoke' } },
            ],
          },
        },
      },
      metadata: {
        relations: {
          monitors: {
            directly_related_user_types: [{ type: 'agent' }],
          },
          can_revoke: {
            directly_related_user_types: [],
          },
          can_audit: {
            directly_related_user_types: [],
          },
        },
      },
    },
  ],
} as const;

/**
 * OpenFGA DSL representation for documentation / playground use.
 * Kept in sync with AGENTIAM_AUTHORIZATION_MODEL above.
 */
export const AGENTIAM_AUTHORIZATION_MODEL_DSL = `
model
  schema 1.1

type user

type agent
  relations
    define sponsor: [user]

type team
  relations
    define parent: [organization]
    define member: [agent] or member from parent
    define lead: [user]

type organization
  relations
    define parent: [tenant]
    define member: [agent]
    define admin: [user]

type tenant
  relations
    define admin: [user]
    define member: [agent] or admin

type resource
  relations
    define parent: [resource]
    define owner: [user, agent]
    define editor: [agent] or owner
    define viewer: [agent] or editor or viewer from parent
    define reader: viewer
    define writer: editor

type tool
  relations
    define owner: [user]
    define approved_for: [agent]

type mission
  relations
    define actor: [agent]
    define approved_tool: [tool]
    define approved_resource: [resource]

type guardian_agent
  relations
    define monitors: [agent]
    define can_revoke: monitors
    define can_audit: monitors or can_revoke
`.trim();
