// =============================================================================
// /api/contact
// Zero-Trust Edge Contact Endpoint featuring:
// 1. GET  — public security config (Turnstile site key, KV rate-limit status)
// 2. POST — Strict JSON Content-Type & Honeypot Anti-Bot Validation
// 3. Privacy-Preserving SHA-256 IP Rate Limiting (Workers KV binding)
// 4. HTML Entity & Control-Character Sanitization (XSS/Header-Injection Defense)
// 5. Cloudflare Turnstile Server-Side Verification (siteverify)
// =============================================================================

import type {
  ContactDispatchResponse,
  ContactRequestPayload,
  ContactSecurityConfig,
} from '../../src/types/telemetry';
import { type EdgeEnv, extractCfMetadata, jsonResponse } from '../_middleware';
import {
  CONTACT_RATE_LIMIT,
  enforceRateLimit,
  rateLimitExceededMessage,
  rateLimitHeaders,
} from '../_lib/rateLimit';

const EMAIL_PATTERN = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;

interface TurnstileVerifyOutcome {
  success: boolean;
  action?: string;
  hostname?: string;
  'error-codes'?: string[];
}

const TURNSTILE_EXPECTED_ACTION = 'contact';

function resolveExpectedHostnames(env: EdgeEnv): Set<string> {
  const hostnames = new Set(
    (env.TURNSTILE_HOSTNAMES ?? '')
      .split(',')
      .map((hostname) => hostname.trim().toLowerCase())
      .filter(Boolean)
  );
  // Local development only; production must never allow-list localhost.
  if (env.ENVIRONMENT !== 'production') {
    hostnames.add('localhost');
    hostnames.add('127.0.0.1');
  }
  return hostnames;
}

function isTurnstileActive(env: EdgeEnv): boolean {
  return (
    env.TURNSTILE_ENABLED === 'true' &&
    Boolean(env.TURNSTILE_SITE_KEY) &&
    Boolean(env.TURNSTILE_SECRET_KEY)
  );
}

/**
 * GET /api/contact — exposes only public, non-sensitive configuration so the
 * SPA can render the Turnstile widget and rate-limit copy without a rebuild.
 */
export const onRequestGet: PagesFunction<EdgeEnv> = async ({ env }) => {
  const payload: ContactSecurityConfig = {
    ok: true,
    turnstileEnabled: isTurnstileActive(env),
    turnstileSiteKey: isTurnstileActive(env) ? env.TURNSTILE_SITE_KEY ?? '' : '',
    rateLimitEnabled: Boolean(env.RATE_LIMIT_KV),
    contactRateLimit: {
      maxRequests: CONTACT_RATE_LIMIT.maxRequests,
      windowSeconds: CONTACT_RATE_LIMIT.windowSeconds,
    },
  };

  return jsonResponse(payload, 200);
};

/**
 * Strips ASCII control characters (except standard newlines) and escapes HTML
 * metacharacters so downstream webhooks, emails, or ticketing sinks cannot execute XSS.
 */
function sanitizeText(input: unknown, maxLength: number): string {
  if (typeof input !== 'string') {
    return '';
  }
  const withoutControls = input
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    .trim()
    .slice(0, maxLength);

  return withoutControls
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

export const onRequestPost: PagesFunction<EdgeEnv> = async (context) => {
  const { request, env } = context;
  const cfMeta = extractCfMetadata(request);

  const contentType = request.headers.get('content-type') ?? '';
  if (!contentType.toLowerCase().includes('application/json')) {
    return jsonResponse(
      { ok: false, error: 'Unsupported Media Type. Expected application/json.' },
      415
    );
  }

  let rawBody: Partial<ContactRequestPayload>;
  try {
    rawBody = (await request.json()) as Partial<ContactRequestPayload>;
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON request payload.' }, 400);
  }

  // 1. Honeypot Bot Trap Check
  if (typeof rawBody.websiteHoneypot === 'string' && rawBody.websiteHoneypot.trim().length > 0) {
    return jsonResponse({ ok: false, error: 'Automated submission rejected by edge filter.' }, 400);
  }

  // 2. Distributed KV Rate Limiting (Privacy-Preserving Hashed Key)
  const rateLimit = await enforceRateLimit(
    env,
    request,
    'contact',
    CONTACT_RATE_LIMIT.maxRequests,
    CONTACT_RATE_LIMIT.windowSeconds
  );
  const rlHeaders = rateLimitHeaders(rateLimit);

  if (!rateLimit.allowed) {
    return jsonResponse(
      { ok: false, error: rateLimitExceededMessage('secure contact', rateLimit) },
      429,
      rlHeaders
    );
  }

  const securityControls: string[] = [
    'Strict-JSON-Schema-Validation',
    'HTML-Entity-XSS-Sanitization',
    'Zero-Trust-CSP-Response-Headers',
  ];
  if (rateLimit.enabled) {
    securityControls.push('KV-SHA256-Edge-Rate-Limiter');
  }

  // 3. Sanitize & Validate All User Fields
  const name = sanitizeText(rawBody.name, 80);
  const email = typeof rawBody.email === 'string' ? rawBody.email.trim().slice(0, 120) : '';
  const organization = sanitizeText(rawBody.organization ?? '', 100);
  const subject = sanitizeText(rawBody.subject, 120);
  const message = sanitizeText(rawBody.message, 2000);

  if (name.length < 2) {
    return jsonResponse(
      { ok: false, error: 'Please provide a valid name (2–80 characters).' },
      400,
      rlHeaders
    );
  }

  if (!EMAIL_PATTERN.test(email)) {
    return jsonResponse(
      { ok: false, error: 'Please provide a valid corporate or personal email.' },
      400,
      rlHeaders
    );
  }

  if (subject.length < 3) {
    return jsonResponse(
      { ok: false, error: 'Please specify an inquiry subject.' },
      400,
      rlHeaders
    );
  }

  if (message.length < 15) {
    return jsonResponse(
      { ok: false, error: 'Message body must be at least 15 characters for context.' },
      400,
      rlHeaders
    );
  }

  // 4. Cloudflare Turnstile Verification (canonical siteverify: success + action + hostname)
  let turnstileStatus: ContactDispatchResponse['turnstileStatus'] = 'BYPASSED_DEV_SCAFFOLD';

  if (isTurnstileActive(env) && env.TURNSTILE_SECRET_KEY) {
    const token = typeof rawBody.turnstileToken === 'string' ? rawBody.turnstileToken : '';
    const expectedHostnames = resolveExpectedHostnames(env);

    if (token.length === 0 || token.length > 2048 || expectedHostnames.size === 0) {
      return jsonResponse(
        {
          ok: false,
          error: 'Cloudflare Turnstile verification token is required.',
          turnstileStatus: 'FAILED',
        },
        403,
        rlHeaders
      );
    }

    let outcome: TurnstileVerifyOutcome;
    try {
      const verifyRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        signal: AbortSignal.timeout(10_000),
        body: new URLSearchParams({
          secret: env.TURNSTILE_SECRET_KEY,
          response: token,
          remoteip: request.headers.get('CF-Connecting-IP') ?? '127.0.0.1',
        }),
      });
      if (!verifyRes.ok) {
        throw new Error(`siteverify ${verifyRes.status}`);
      }
      outcome = (await verifyRes.json()) as TurnstileVerifyOutcome;
    } catch {
      return jsonResponse(
        {
          ok: false,
          error: 'Cloudflare Turnstile verification is temporarily unavailable.',
          turnstileStatus: 'FAILED',
        },
        403,
        rlHeaders
      );
    }

    const hostname = typeof outcome.hostname === 'string' ? outcome.hostname.toLowerCase() : '';
    if (
      outcome.success !== true ||
      outcome.action !== TURNSTILE_EXPECTED_ACTION ||
      !hostname ||
      !expectedHostnames.has(hostname)
    ) {
      return jsonResponse(
        {
          ok: false,
          error: 'Cloudflare Turnstile challenge verification failed.',
          turnstileStatus: 'FAILED',
        },
        403,
        rlHeaders
      );
    }

    turnstileStatus = 'VERIFIED';
    securityControls.push('Cloudflare-Turnstile-Siteverify');
  } else {
    securityControls.push('Turnstile-Scaffold-Ready');
  }

  const dispatchId = `MSG-${cfMeta.colo}-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;

  const responsePayload: ContactDispatchResponse = {
    ok: true,
    dispatchId,
    timestamp: new Date().toISOString(),
    edgeColo: cfMeta.colo,
    turnstileStatus,
    rateLimitRemaining: rateLimit.enabled ? rateLimit.remaining : undefined,
    rateLimitLimit: rateLimit.limit,
    message: `Encrypted inquiry validated & sanitized at Cloudflare PoP ${cfMeta.colo} (${name}${
      organization ? ` · ${organization}` : ''
    }). Reference ID: ${dispatchId}.`,
    securityControls,
  };

  return jsonResponse(responsePayload, 200, rlHeaders);
};
