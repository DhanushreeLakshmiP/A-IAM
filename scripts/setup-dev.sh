#!/usr/bin/env bash
# AgentIAM Development Environment Setup
# Sprint 1: Bootstrap infrastructure and database
set -euo pipefail

echo "=== AgentIAM Development Setup ==="

# 1. Install dependencies
echo "[1/5] Installing Node.js dependencies..."
npm install

# 2. Start infrastructure
echo "[2/5] Starting Docker infrastructure (PostgreSQL, Redis, Keycloak)..."
npm run docker:up
echo "Waiting for services to be healthy..."
sleep 10

# 3. Generate Prisma client
echo "[3/5] Generating Prisma client..."
npm run db:generate

# 4. Run migrations
echo "[4/5] Running database migrations..."
npm run db:migrate

# 5. Seed database
echo "[5/5] Seeding database with development data..."
npm run db:seed

echo ""
echo "=== Setup Complete ==="
echo "Server:   npm run dev         → http://localhost:3000"
echo "Swagger:  http://localhost:3000/api/docs"
echo "Keycloak: http://localhost:8080 (admin/admin)"
echo "Prisma:   npm run db:studio"
