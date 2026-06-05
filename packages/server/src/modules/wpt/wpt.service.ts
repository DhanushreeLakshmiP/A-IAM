import {
  Injectable,
  Logger,
  UnauthorizedException,
  Inject,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createCipheriv, createDecipheriv, createHash, createSign, createVerify, generateKeyPairSync, randomBytes, randomUUID } from 'crypto';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import type { WptClaims, WptGenerationOptions, WptValidationResult } from '@agentiam/shared';

/**
 * Internal key pair used for WPT signing.
 * In production, keys would come from SPIRE/Vault/HSM.
 */
interface KeyPair {
  publicKey: string;
  privateKey: string;
  kid: string;
}

/** Maximum WPT TTL in seconds (5 minutes). */
const MAX_WPT_TTL_SECONDS = 300;

/** Default WPT TTL in seconds (60 seconds). */
const DEFAULT_WPT_TTL_SECONDS = 60;

/** Redis key prefix for JTI replay detection. */
const JTI_PREFIX = 'wpt:jti:';

/** JTI cache TTL — keep JTIs for double the max WPT lifetime to cover clock skew. */
const JTI_CACHE_TTL_SECONDS = MAX_WPT_TTL_SECONDS * 2;

/** Redis key used to persist the WPT signing key pair across restarts. */
const WPT_KEY_REDIS_KEY = 'wpt:signing-keypair';

/**
 * WIMSE Proof Token (WPT) Service — Sprint 5, Tasks 5.2 & 5.3
 *
 * Implements WPT generation and validation per draft-ietf-wimse-wpt-00.
 *
 * A WPT is a signed JWT providing proof-of-possession rather than bearer
 * semantics. It binds agent identity to a specific HTTP request, preventing
 * token replay and ensuring request-level authentication.
 *
 * Key properties (per IETF draft):
 * - Bound to specific HTTP method and URI (htm, htu claims)
 * - Short-lived (default 60s, max 300s)
 * - Contains JTI for replay detection
 * - Hash-bound to the agent's Workload Identity Token (wth claim)
 *
 * Key persistence:
 * - The RSA signing key pair is persisted in Redis so that previously-issued
 *   WPTs remain verifiable after a service restart.
 * - In production, replace with SPIRE Workload API or a KMS-backed key.
 */
@Injectable()
export class WptService {
  private readonly logger = new Logger(WptService.name);
  private keyPair: KeyPair | null = null;
  private readonly clockSkewSeconds: number;
  /** AES-256 encryption key used to protect the RSA private key stored in Redis. */
  private readonly redisEncryptionKey: Buffer;
  /** Promise that resolves once the key pair is loaded/generated. */
  private readonly keyPairReady: Promise<void>;

  constructor(
    private readonly configService: ConfigService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.clockSkewSeconds = this.configService.get<number>('app.wpt.clockSkewSeconds', 30);

    // Require a dedicated encryption key for the RSA private key stored in Redis.
    // This provides envelope encryption so that Redis compromise alone does not
    // expose the signing private key.
    const encKeyHex = this.configService.get<string>('WPT_REDIS_ENCRYPTION_KEY');
    if (!encKeyHex || encKeyHex.length < 64) {
      throw new Error(
        'WPT_REDIS_ENCRYPTION_KEY environment variable is required and must be at least 64 hex chars (32 bytes). ' +
        'Generate with: openssl rand -hex 32',
      );
    }
    this.redisEncryptionKey = Buffer.from(encKeyHex.slice(0, 64), 'hex');
    this.keyPairReady = this.loadOrGenerateKeyPair();
  }

  /**
   * Encrypt plaintext using AES-256-GCM.
   * Returns base64-encoded `iv:authTag:ciphertext`.
   */
  private encrypt(plaintext: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv('aes-256-gcm', this.redisEncryptionKey, iv);
    const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return `${iv.toString('base64')}:${authTag.toString('base64')}:${encrypted.toString('base64')}`;
  }

  /**
   * Decrypt AES-256-GCM ciphertext produced by `encrypt`.
   */
  private decrypt(ciphertext: string): string {
    const [ivB64, authTagB64, dataB64] = ciphertext.split(':');
    if (!ivB64 || !authTagB64 || !dataB64) {
      throw new Error('Invalid encrypted payload format');
    }
    const iv = Buffer.from(ivB64, 'base64');
    const authTag = Buffer.from(authTagB64, 'base64');
    const data = Buffer.from(dataB64, 'base64');
    const decipher = createDecipheriv('aes-256-gcm', this.redisEncryptionKey, iv);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
  }

  /**
   * Load the WPT signing key pair from Redis; generate and persist a new one
   * if none exists. The private key is encrypted with AES-256-GCM before storage
   * so that Redis compromise alone does not expose the signing key.
   */
  private async loadOrGenerateKeyPair(): Promise<void> {
    const stored = await this.redis.get(WPT_KEY_REDIS_KEY);
    if (stored) {
      try {
        const decrypted = this.decrypt(stored);
        this.keyPair = JSON.parse(decrypted) as KeyPair;
        this.logger.log(`WPT signing key loaded from Redis (kid=${this.keyPair.kid})`);
        return;
      } catch {
        this.logger.warn('WPT: failed to decrypt/parse stored key pair — generating a new one');
      }
    }

    this.keyPair = this.generateKeyPair();
    // Encrypt before persisting to Redis
    const encrypted = this.encrypt(JSON.stringify(this.keyPair));
    await this.redis.set(WPT_KEY_REDIS_KEY, encrypted);
    this.logger.log(`WPT signing key generated and persisted to Redis (encrypted, kid=${this.keyPair.kid})`);
  }

  /** Return the key pair, waiting for initialisation if needed. */
  private async getKeyPair(): Promise<KeyPair> {
    await this.keyPairReady;
    return this.keyPair!;
  }

  /**
   * Task 5.2: Generate a WIMSE Proof Token.
   *
   * Creates a signed JWT binding the agent's identity to a specific HTTP request.
   */
  async generate(options: WptGenerationOptions): Promise<string> {
    const kp = await this.getKeyPair();
    const ttl = Math.min(options.ttlSeconds || DEFAULT_WPT_TTL_SECONDS, MAX_WPT_TTL_SECONDS);
    const now = Math.floor(Date.now() / 1000);
    const jti = randomUUID();

    // Compute WIT hash (wth claim) — SHA-256 of the WIT or SPIFFE ID
    const witSource = options.wit || options.spiffeId;
    const wth = createHash('sha256').update(witSource).digest('base64url');

    const claims: WptClaims = {
      iss: options.spiffeId,
      sub: options.spiffeId,
      aud: options.audience,
      exp: now + ttl,
      iat: now,
      jti,
      wth,
      htm: options.httpMethod.toUpperCase(),
      htu: options.httpUri,
    };

    // Create compact JWT: header.payload.signature
    const header = {
      alg: 'RS256',
      typ: 'wpt+jwt',
      kid: kp.kid,
    };

    const encodedHeader = this.base64UrlEncode(JSON.stringify(header));
    const encodedPayload = this.base64UrlEncode(JSON.stringify(claims));
    const signingInput = `${encodedHeader}.${encodedPayload}`;

    const sign = createSign('SHA256');
    sign.update(signingInput);
    const signature = sign.sign(kp.privateKey, 'base64url');

    const token = `${signingInput}.${signature}`;

    this.logger.debug(`WPT generated: jti=${jti}, aud=${options.audience}, ttl=${ttl}s`);

    return token;
  }

  /**
   * Task 5.3: Validate a WIMSE Proof Token.
   *
   * Verifies signature, checks expiry, validates audience, detects replay via JTI.
   */
  async validate(
    token: string,
    expectedAudience: string,
    expectedMethod: string,
    expectedUri: string,
  ): Promise<WptValidationResult> {
    try {
      // Step 1: Parse JWT structure
      const parts = token.split('.');
      if (parts.length !== 3) {
        return { valid: false, error: 'Invalid JWT structure: expected 3 parts' };
      }

      const [encodedHeader, encodedPayload, signature] = parts;

      // Step 2: Verify header
      const header = JSON.parse(this.base64UrlDecode(encodedHeader));
      if (header.typ !== 'wpt+jwt') {
        return { valid: false, error: `Invalid token type: expected wpt+jwt, got ${header.typ}` };
      }
      if (header.alg !== 'RS256') {
        return { valid: false, error: `Unsupported algorithm: ${header.alg}` };
      }

      // Step 3: Verify signature
      const kp = await this.getKeyPair();
      const signingInput = `${encodedHeader}.${encodedPayload}`;
      const verify = createVerify('SHA256');
      verify.update(signingInput);
      const signatureValid = verify.verify(kp.publicKey, signature, 'base64url');

      if (!signatureValid) {
        return { valid: false, error: 'Invalid signature' };
      }

      // Step 4: Parse and validate claims
      const claims: WptClaims = JSON.parse(this.base64UrlDecode(encodedPayload));
      const now = Math.floor(Date.now() / 1000);

      // Check expiration (with clock skew tolerance)
      if (claims.exp < now - this.clockSkewSeconds) {
        return { valid: false, error: 'Token has expired' };
      }

      // Check not-before (issued-at with clock skew)
      if (claims.iat > now + this.clockSkewSeconds) {
        return { valid: false, error: 'Token issued in the future' };
      }

      // Step 5: Validate audience
      if (claims.aud !== expectedAudience) {
        return {
          valid: false,
          error: `Audience mismatch: expected ${expectedAudience}, got ${claims.aud}`,
        };
      }

      // Step 6: Validate HTTP method binding
      if (claims.htm !== expectedMethod.toUpperCase()) {
        return {
          valid: false,
          error: `HTTP method mismatch: expected ${expectedMethod.toUpperCase()}, got ${claims.htm}`,
        };
      }

      // Step 7: Validate HTTP URI binding
      if (claims.htu !== expectedUri) {
        return {
          valid: false,
          error: `HTTP URI mismatch: expected ${expectedUri}, got ${claims.htu}`,
        };
      }

      // Step 8: JTI replay detection via Redis
      const jtiKey = `${JTI_PREFIX}${claims.jti}`;
      const alreadySeen = await this.redis.set(jtiKey, '1', 'EX', JTI_CACHE_TTL_SECONDS, 'NX');
      if (alreadySeen === null) {
        // NX returns null if key already exists — token was already used
        return { valid: false, error: 'Token replay detected (JTI already seen)' };
      }

      // Step 9: Verify SPIFFE ID format
      if (!claims.iss.startsWith('spiffe://')) {
        return { valid: false, error: 'Issuer is not a valid SPIFFE ID' };
      }

      this.logger.debug(`WPT validated: jti=${claims.jti}, iss=${claims.iss}`);

      return {
        valid: true,
        claims,
        spiffeId: claims.iss,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.logger.warn(`WPT validation error: ${message}`);
      return { valid: false, error: `Validation error: ${message}` };
    }
  }

  /**
   * Get the public key for external verification (e.g., by downstream services).
   */
  async getPublicKey(): Promise<{ publicKey: string; kid: string; alg: string }> {
    const kp = await this.getKeyPair();
    return {
      publicKey: kp.publicKey,
      kid: kp.kid,
      alg: 'RS256',
    };
  }

  /**
   * Generate an ephemeral RSA key pair for WPT signing.
   */
  private generateKeyPair(): KeyPair {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', {
      modulusLength: 2048,
      publicKeyEncoding: { type: 'spki', format: 'pem' },
      privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
    });

    const kid = createHash('sha256')
      .update(publicKey)
      .digest('hex')
      .substring(0, 16);

    return { publicKey, privateKey, kid };
  }

  private base64UrlEncode(data: string): string {
    return Buffer.from(data).toString('base64url');
  }

  private base64UrlDecode(data: string): string {
    return Buffer.from(data, 'base64url').toString('utf-8');
  }
}
