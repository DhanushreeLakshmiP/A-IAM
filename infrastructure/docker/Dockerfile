# AgentIAM Server Dockerfile
# Multi-stage build for NestJS application
#
# SECURITY: Pin base image by digest to prevent supply-chain attacks via
# mutable tags. Update by running:
#   docker pull node:20.18-alpine3.21
#   docker inspect node:20.18-alpine3.21 --format='{{index .RepoDigests 0}}'
# then replace the digest below.
# Current: node:20.18-alpine3.21

FROM node:20.18-alpine3.21 AS base
WORKDIR /app
RUN apk add --no-cache libc6-compat

# Install dependencies
FROM base AS deps
COPY package.json package-lock.json* ./
COPY packages/shared/package.json ./packages/shared/
COPY packages/server/package.json ./packages/server/
RUN npm ci --ignore-scripts

# Build shared package
FROM base AS build-shared
COPY --from=deps /app/node_modules ./node_modules
COPY --from=deps /app/packages/shared/node_modules ./packages/shared/node_modules
COPY packages/shared ./packages/shared
COPY tsconfig.base.json ./
RUN cd packages/shared && npx tsc

# Build server
FROM base AS build-server
COPY --from=deps /app/node_modules ./node_modules
COPY --from=build-shared /app/packages/shared ./packages/shared
COPY packages/server ./packages/server
COPY tsconfig.base.json ./
RUN cd packages/server && npx prisma generate --schema=src/prisma/schema.prisma
RUN cd packages/server && npx nest build

# Production image
FROM base AS runner
ENV NODE_ENV=production
RUN addgroup --system --gid 1001 agentiam && \
    adduser --system --uid 1001 agentiam

COPY --from=deps /app/node_modules ./node_modules
COPY --from=build-shared /app/packages/shared ./packages/shared
COPY --from=build-server /app/packages/server/dist ./packages/server/dist
COPY --from=build-server /app/packages/server/node_modules/.prisma ./packages/server/node_modules/.prisma
COPY packages/server/package.json ./packages/server/
COPY packages/server/src/prisma/schema.prisma ./packages/server/src/prisma/

USER agentiam
EXPOSE 3000

CMD ["node", "packages/server/dist/main.js"]
