/**
 * CSRF Middleware — Double-Submit Cookie Pattern (OWASP A07)
 *
 * Strategy (OWASP CSRF Prevention Cheat Sheet — "Double Submit Cookie"):
 *   1. On every response the server sets a `XSRF-TOKEN` cookie (httpOnly=false)
 *      so the browser JavaScript can read it.
 *   2. The admin-console client reads the cookie and attaches its value as the
 *      `X-XSRF-TOKEN` request header on every state-changing request.
 *   3. This middleware validates that the header value matches the cookie value.
 *      A cross-origin attacker cannot read the cookie due to the Same-Origin
 *      Policy, so they cannot forge the header.
 *
 * Exclusions:
 *   - GET / HEAD / OPTIONS — safe methods; no side effects.
 *   - Paths under /api/v1/health — health-check probes do not mutate state.
 *   - The CSRF token endpoint itself (/api/v1/csrf-token) — seed on first load.
 */
import {
  Injectable,
  NestMiddleware,
  ForbiddenException,
  Logger,
} from '@nestjs/common';
import { Request, Response, NextFunction } from 'express';
import { randomBytes, timingSafeEqual } from 'crypto';

const CSRF_COOKIE = 'XSRF-TOKEN';
const CSRF_HEADER = 'x-xsrf-token';
const TOKEN_BYTES = 32;
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);
const EXCLUDED_PATHS = ['/api/v1/health', '/api/v1/csrf-token'];

/**
 * Parse cookies from the raw Cookie header without requiring cookie-parser.
 * Returns an empty object when the header is absent.
 */
function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  if (!cookieHeader) return {};
  return Object.fromEntries(
    cookieHeader.split(';').map((pair) => {
      const idx = pair.indexOf('=');
      if (idx === -1) return [pair.trim(), ''];
      return [pair.slice(0, idx).trim(), decodeURIComponent(pair.slice(idx + 1).trim())];
    }),
  );
}

@Injectable()
export class CsrfMiddleware implements NestMiddleware {
  private readonly logger = new Logger(CsrfMiddleware.name);

  use(req: Request, res: Response, next: NextFunction): void {
    const cookies = parseCookies(req.headers.cookie);

    // Issue a new token if the cookie is absent or appears tampered.
    let token = cookies[CSRF_COOKIE];
    if (!token || !/^[0-9a-f]{64}$/i.test(token)) {
      token = randomBytes(TOKEN_BYTES).toString('hex');
      res.cookie(CSRF_COOKIE, token, {
        httpOnly: false,          // must be readable by JS (intentional)
        sameSite: 'strict',
        secure: process.env.NODE_ENV === 'production',
        path: '/',
      });
    }

    // Skip validation for safe methods and excluded paths.
    const path = req.path || '';
    if (
      SAFE_METHODS.has(req.method.toUpperCase()) ||
      EXCLUDED_PATHS.some((p) => path.startsWith(p))
    ) {
      return next();
    }

    // Validate the double-submit.
    const headerToken = (req.headers[CSRF_HEADER] as string) || '';
    if (!headerToken || !token) {
      this.logger.warn(`CSRF validation failed — missing token [${req.method} ${path}]`);
      throw new ForbiddenException('CSRF token missing. Reload the page and try again.');
    }

    try {
      const headerBuf = Buffer.from(headerToken, 'utf8');
      const cookieBuf = Buffer.from(token, 'utf8');
      if (
        headerBuf.length !== cookieBuf.length ||
        !timingSafeEqual(headerBuf, cookieBuf)
      ) {
        throw new Error('mismatch');
      }
    } catch {
      this.logger.warn(`CSRF token mismatch [${req.method} ${path}]`);
      throw new ForbiddenException('CSRF token invalid. Reload the page and try again.');
    }

    next();
  }
}
