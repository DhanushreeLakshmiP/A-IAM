import { NestFactory } from '@nestjs/core';
import { ValidationPipe, Logger } from '@nestjs/common';
import { SwaggerModule, DocumentBuilder } from '@nestjs/swagger';
import { json, urlencoded } from 'express';
import helmet from 'helmet';
import { AppModule } from './app.module';

async function bootstrap() {
  const app = await NestFactory.create(AppModule);
  const logger = new Logger('Bootstrap');

  app.setGlobalPrefix('api/v1');

  // Security headers (OWASP A05: Security Misconfiguration)
  // helmet sets: X-Content-Type-Options, X-Frame-Options, X-XSS-Protection,
  // Strict-Transport-Security, Content-Security-Policy, Referrer-Policy, etc.
  app.use(
    helmet({
      // HSTS: require HTTPS for 1 year, include subdomains
      hsts: {
        maxAge: 31536000,
        includeSubDomains: true,
        preload: true,
      },
      // Deny framing to prevent clickjacking
      frameguard: { action: 'deny' },
      // Prevent MIME-type sniffing
      noSniff: true,
      // Restrict referrer information
      referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
      // Content Security Policy: restrict sources for API server (no browser rendering)
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'none'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'"],
          connectSrc: ["'self'"],
          fontSrc: ["'self'"],
          objectSrc: ["'none'"],
          mediaSrc: ["'none'"],
          frameSrc: ["'none'"],
        },
      },
      // Disable X-Powered-By to avoid fingerprinting
      hidePoweredBy: true,
    }),
  );

  // Limit request body size to prevent DoS via large payloads
  app.use(json({ limit: '1mb' }));
  app.use(urlencoded({ limit: '1mb', extended: true }));

  app.useGlobalPipes(
    new ValidationPipe({
      whitelist: true,
      forbidNonWhitelisted: true,
      transform: true,
      transformOptions: { enableImplicitConversion: true },
    }),
  );

  // CORS: require explicit origin whitelist; never fall back to wildcard
  const rawOrigins = process.env.CORS_ORIGIN;
  if (!rawOrigins) {
    logger.warn('CORS_ORIGIN is not set — CORS is disabled. Set CORS_ORIGIN to allow browser clients.');
  }
  const allowedOrigins = rawOrigins
    ? rawOrigins.split(',').map((o) => o.trim()).filter(Boolean)
    : [];

  app.enableCors({
    origin: (origin, callback) => {
      // Allow same-origin / non-browser requests (no Origin header)
      if (!origin) return callback(null, true);
      if (allowedOrigins.includes(origin)) return callback(null, true);
      callback(new Error(`CORS policy: origin '${origin}' is not allowed`));
    },
    methods: 'GET,HEAD,PUT,PATCH,POST,DELETE',
    credentials: true,
  });

  const config = new DocumentBuilder()
    .setTitle('AgentIAM API')
    .setDescription(
      'Enterprise-grade Identity and Access Management for AI Agents.\n\n' +
      'Aligned with IETF draft-klrc-aiagent-auth-00 (AIMS/WIMSE), OpenID Foundation ' +
      'Agentic AI Whitepaper, and NIST AI Agent Standards Initiative.\n\n' +
      '**AIMS Layer Coverage:**\n' +
      '- Layer 1 (Identifier): WIMSE-compliant agent registration with SPIFFE ID assignment\n' +
      '- Layer 2 (Credentials): Short-lived credential management\n' +
      '- Layer 3 (Attestation): Multi-signal workload attestation\n' +
      '- Layer 4 (Provisioning): Automated credential provisioning and rotation\n' +
      '- Layer 5 (Authentication): mTLS + WIMSE Proof Tokens (WPT)\n' +
      '- Layer 7 (Audit): Tamper-evident audit trail with IETF-mandated fields\n\n' +
      '**SPIFFE ID Format:** `spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>`',
    )
    .setVersion('0.5.0')
    .addTag('agents', 'Agent identity registration and lifecycle management (AIMS Layer 1)')
    .addTag('authentication', 'mTLS and WPT agent authentication (AIMS Layer 5)')
    .addTag('gateway', 'Agent Identity Gateway — routing and auth enforcement (AIMS Layer 5-6)')
    .addTag('audit', 'Tamper-evident audit trail (AIMS Layer 7)')
    .addTag('health', 'Platform health checks')
    .addBearerAuth()
    .build();

  const document = SwaggerModule.createDocument(app, config);
  SwaggerModule.setup('api/docs', app, document, {
    swaggerOptions: {
      persistAuthorization: true,
      docExpansion: 'list',
      filter: true,
      tagsSorter: 'alpha',
      operationsSorter: 'method',
    },
  });

  const port = process.env.PORT || 3000;
  await app.listen(port);
  console.log(`AgentIAM server running on port ${port}`);
  console.log(`Swagger UI: http://localhost:${port}/api/docs`);
  console.log(`OpenAPI JSON: http://localhost:${port}/api/docs-json`);
}
bootstrap();
