-- Migration: Add tenant_id to core models for Row-Level Security (Sprint 21 Task 21.1)
--
-- Adds tenant_id FK to agents, agent_credentials, and delegation_chains so that
-- the Prisma query middleware in PrismaService can enforce per-tenant data isolation.
--
-- The column is nullable to allow zero-downtime deployment:
--   Phase 1 (this migration): add nullable column
--   Phase 2 (backfill job): populate tenant_id for existing rows
--   Phase 3 (future migration): add NOT NULL constraint once backfill is complete
--
-- Run with: npx prisma migrate deploy

-- ─── agents ──────────────────────────────────────────────────────────────────

ALTER TABLE "agents"
  ADD COLUMN IF NOT EXISTS "tenant_id" UUID
    REFERENCES "tenants" ("id") ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS "idx_agents_tenant_id"
  ON "agents" ("tenant_id");

-- ─── agent_credentials ───────────────────────────────────────────────────────

ALTER TABLE "agent_credentials"
  ADD COLUMN IF NOT EXISTS "tenant_id" UUID
    REFERENCES "tenants" ("id") ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS "idx_agent_credentials_tenant_id"
  ON "agent_credentials" ("tenant_id");

-- ─── delegation_chains ───────────────────────────────────────────────────────

ALTER TABLE "delegation_chains"
  ADD COLUMN IF NOT EXISTS "tenant_id" UUID
    REFERENCES "tenants" ("id") ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS "idx_delegation_chains_tenant_id"
  ON "delegation_chains" ("tenant_id");
