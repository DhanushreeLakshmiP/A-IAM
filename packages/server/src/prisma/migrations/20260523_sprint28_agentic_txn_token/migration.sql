-- Migration: Sprint 28 — OAuth Transaction Tokens for Agents
-- (draft-oauth-transaction-tokens-for-agents-06)
--
-- Adds two new nullable columns to the `agents` table:
--
--   client_id       — OAuth client_id used by the agent for Client Credentials /
--                     JWT-bearer flows. Enables the TTS to look up the agent from
--                     the `client_id` claim in an inbound access token, so it can
--                     populate `agentic_ctx` without requiring the SPIFFE ID.
--
--   assurance_level — Standardized assurance level vocabulary required by the IETF
--                     draft (low / medium / high). Derived from the existing
--                     `attestation_level` column but expressed in the interoperable
--                     three-tier vocabulary needed for min_assurance_level monotonic
--                     attenuation across agent hops.
--
-- Both columns are nullable for zero-downtime deployment.
-- Existing rows can be backfilled as follows:
--   UPDATE agents SET assurance_level =
--     CASE attestation_level
--       WHEN 'HIGH'     THEN 'high'
--       WHEN 'STANDARD' THEN 'medium'
--       ELSE                 'low'
--     END
--   WHERE assurance_level IS NULL;
--
-- Run with: npx prisma migrate deploy

-- ─── agents.client_id ────────────────────────────────────────────────────────

ALTER TABLE "agents"
  ADD COLUMN IF NOT EXISTS "client_id" TEXT;

CREATE INDEX IF NOT EXISTS "idx_agents_client_id"
  ON "agents" ("client_id");

-- ─── agents.assurance_level ───────────────────────────────────────────────────

ALTER TABLE "agents"
  ADD COLUMN IF NOT EXISTS "assurance_level" TEXT;

-- Backfill assurance_level from existing attestation_level values
UPDATE "agents"
SET "assurance_level" = CASE "attestation_level"
  WHEN 'HIGH'     THEN 'high'
  WHEN 'STANDARD' THEN 'medium'
  ELSE                 'low'
END
WHERE "assurance_level" IS NULL
  AND "attestation_level" IS NOT NULL;
