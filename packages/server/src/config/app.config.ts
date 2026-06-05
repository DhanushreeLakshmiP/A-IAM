import { registerAs } from '@nestjs/config';

/**
 * Require an environment variable to be set and non-empty.
 * Throws at startup rather than silently using a weak default.
 */
function requireEnv(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() === '') {
    throw new Error(
      `Required environment variable '${name}' is not set. ` +
      `See .env.example for configuration guidance.`,
    );
  }
  return value;
}

/**
 * Return an optional env var, or undefined if absent/empty.
 * Never substitute a hardcoded credential default.
 */
function optionalEnv(name: string): string | undefined {
  const value = process.env[name];
  return value && value.trim() !== '' ? value : undefined;
}

const isProduction = process.env.NODE_ENV === 'production';

export default registerAs('app', () => ({
  port: parseInt(process.env.PORT || '3000', 10),
  environment: process.env.NODE_ENV || 'development',
  trustDomain: process.env.TRUST_DOMAIN || 'agentiam.local',
  database: {
    // In production, DATABASE_URL must be explicitly configured — no credential default.
    url: isProduction
      ? requireEnv('DATABASE_URL')
      : process.env.DATABASE_URL || 'postgresql://agentiam:agentiam@localhost:5432/agentiam',
  },
  redis: {
    host: process.env.REDIS_HOST || 'localhost',
    port: parseInt(process.env.REDIS_PORT || '6379', 10),
    password: optionalEnv('REDIS_PASSWORD'),
    tls: process.env.REDIS_TLS === 'true',
    connectTimeout: parseInt(process.env.REDIS_CONNECT_TIMEOUT || '5000', 10),
  },
  keycloak: {
    // In production, Keycloak MUST be reached over HTTPS and the client secret must be set.
    baseUrl: isProduction
      ? requireEnv('KEYCLOAK_BASE_URL')
      : process.env.KEYCLOAK_BASE_URL || 'http://localhost:8080',
    realm: process.env.KEYCLOAK_REALM || 'agentiam',
    clientId: process.env.KEYCLOAK_CLIENT_ID || 'agentiam-server',
    // Empty string is explicitly disallowed to prevent accidental unauthenticated Keycloak access.
    clientSecret: isProduction
      ? requireEnv('KEYCLOAK_CLIENT_SECRET')
      : optionalEnv('KEYCLOAK_CLIENT_SECRET') ?? '',
  },
  spire: {
    serverAddress: process.env.SPIRE_SERVER_ADDRESS || 'spire-server:8081',
    trustDomain: process.env.SPIRE_TRUST_DOMAIN || 'agentiam.local',
  },
  credential: {
    defaultTtlSeconds: parseInt(process.env.CREDENTIAL_DEFAULT_TTL || '900', 10),
    maxTtlSeconds: parseInt(process.env.CREDENTIAL_MAX_TTL || '3600', 10),
    rotationThresholdSeconds: parseInt(process.env.CREDENTIAL_ROTATION_THRESHOLD || '300', 10),
  },
  attestation: {
    approvedDigests: process.env.APPROVED_IMAGE_DIGESTS || '',
  },
  provisioning: {
    webhookSecret: optionalEnv('PROVISIONING_WEBHOOK_SECRET') ?? '',
  },
  keyStorage: {
    forceBackend: optionalEnv('KEY_STORAGE_FORCE_BACKEND') ?? '',
  },
  opa: {
    url: process.env.OPA_URL || 'http://localhost:8181',
  },
  openfga: {
    // REST API URL for the OpenFGA server
    apiUrl: process.env.OPENFGA_API_URL || 'http://localhost:3001',
    // Store ID — auto-created on first bootstrap; must be persisted in env for restarts
    storeId: optionalEnv('OPENFGA_STORE_ID'),
    // Authorization Model ID — auto-created on first bootstrap
    authorizationModelId: optionalEnv('OPENFGA_MODEL_ID'),
  },
}));
