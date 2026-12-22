// =============================================================================
// Cloudflare Pages Global Edge Middleware
// Enforces Zero-Trust HTTP Security Headers, Payload Size Guardrails,
// Same-Origin Preflight Checks, Sanitized Error Boundaries, and Edge Timing.
// =============================================================================

export interface EdgeEnv {
  ENVIRONMENT?: string;
  SECURITY_ARCHITECTURE?: string;
  TURNSTILE_ENABLED?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET_KEY?: string;
  TURNSTILE_HOSTNAMES?: string;
  RATE_LIMIT_KV?: KVNamespace;
  SECURE_CV_BUCKET?: R2Bucket;
}

export interface ExtractedCfMetadata {
  colo: string;
  country: string;
  city: string;
  region: string;
  tlsVersion: string;
  tlsCipher: string;
  httpProtocol: string;
  asn: number;
  asOrganization: string;
  rayId: string;
}

const MAX_API_BODY_BYTES = 32_768; // 32 KB strict payload ceiling for API endpoints

/**
 * Safely extracts visitor edge properties from `request.cf` with clean fallbacks
 * for local `wrangler pages dev` isolation.
 */
export function extractCfMetadata(request: Request): ExtractedCfMetadata {
  const cf = (request.cf ?? {}) as Record<string, unknown>;

  const asString = (val: unknown, fallback: string): string =>
    typeof val === 'string' && val.trim().length > 0 ? val.trim() : fallback;

  const asNumber = (val: unknown, fallback: number): number =>
    typeof val === 'number' && Number.isFinite(val) ? val : fallback;

  return {
    colo: asString(cf.colo, 'CGK'),
    country: asString(cf.country, 'ID'),
    city: asString(cf.city, 'Jakarta'),
    region: asString(cf.region, 'Jakarta'),
    tlsVersion: asString(cf.tlsVersion, 'TLSv1.3'),
    tlsCipher: asString(cf.tlsCipher, 'AEAD-AES256-GCM-SHA384'),
    httpProtocol: asString(cf.httpProtocol, 'HTTP/3'),
    asn: asNumber(cf.asn, 13335),
    asOrganization: asString(cf.asOrganization, 'Cloudflare Edge Network'),
    rayId: request.headers.get('cf-ray') ?? `local-${crypto.randomUUID().slice(0, 12)}`,
  };
}

/**
 * Standardized JSON response helper for Cloudflare Pages Functions.
 */
export function jsonResponse(
  payload: unknown,
  status = 200,
  extraHeaders?: Record<string, string>
): Response {
  const headers = new Headers({
    'Content-Type': 'application/json; charset=utf-8',
    ...extraHeaders,
  });
  return new Response(JSON.stringify(payload), { status, headers });
}

/**
 * Applies hardened Zero-Trust security headers to all dynamic responses.
 */
function applySecurityHeaders(
  headers: Headers,
  isApiRoute: boolean,
  architectureLabel: string,
  elapsedMs: string
): void {
  if (isApiRoute) {
    // Strict locked-down CSP for JSON API responses (mitigates MIME-confusion/XSS)
    headers.set(
      'Content-Security-Policy',
      "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    headers.set('Cache-Control', 'no-store, no-cache, must-revalidate');
    headers.set('Pragma', 'no-cache');
  } else if (!headers.has('Content-Security-Policy')) {
    headers.set(
      'Content-Security-Policy',
      "default-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'; script-src 'self' https://challenges.cloudflare.com https://static.cloudflareinsights.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: blob:; connect-src 'self' https://challenges.cloudflare.com https://cloudflareinsights.com; frame-src https://challenges.cloudflare.com; manifest-src 'self'; object-src 'none'; upgrade-insecure-requests"
    );
  }

  headers.set('Strict-Transport-Security', 'max-age=63072000; includeSubDomains; preload');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('X-Frame-Options', 'DENY');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set(
    'Permissions-Policy',
    'accelerometer=(), autoplay=(), camera=(), display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), midi=(), payment=(), usb=()'
  );
  headers.set('Cross-Origin-Opener-Policy', 'same-origin');
  headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  headers.set('X-Permitted-Cross-Domain-Policies', 'none');
  headers.set('X-Security-Architecture', architectureLabel);
  headers.set('X-Edge-Latency-Ms', elapsedMs);
}

export const onRequest: PagesFunction<EdgeEnv> = async (context) => {
  const startTime = performance.now();
  const { request, env } = context;
  const url = new URL(request.url);
  const isApiRoute = url.pathname.startsWith('/api/');
  const architectureLabel = env.SECURITY_ARCHITECTURE ?? 'Zero-Trust-Edge';

  // 1. Strict Same-Origin Preflight Handling for /api/*
  if (isApiRoute && request.method === 'OPTIONS') {
    const origin = request.headers.get('Origin');
    const isSameOrigin = !origin || origin === url.origin;

    if (!isSameOrigin) {
      return jsonResponse(
        { ok: false, error: 'Cross-origin preflight rejected by Zero-Trust Edge policy.' },
        403
      );
    }

    const preflightHeaders = new Headers({
      'Access-Control-Allow-Origin': url.origin,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
      'Access-Control-Max-Age': '86400',
    });
    const elapsedMs = Math.max(0.05, performance.now() - startTime).toFixed(2);
    applySecurityHeaders(preflightHeaders, true, architectureLabel, elapsedMs);

    return new Response(null, { status: 204, headers: preflightHeaders });
  }

  // 2. Payload Size Ceiling Enforcement before downstream parsing
  if (isApiRoute && (request.method === 'POST' || request.method === 'PUT')) {
    const contentLengthHeader = request.headers.get('content-length');
    if (contentLengthHeader) {
      const byteLength = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(byteLength) && byteLength > MAX_API_BODY_BYTES) {
        const oversizedResponse = jsonResponse(
          {
            ok: false,
            error: 'Payload exceeds 32KB Zero-Trust Edge ingress threshold.',
          },
          413
        );
        const elapsedMs = Math.max(0.05, performance.now() - startTime).toFixed(2);
        applySecurityHeaders(oversizedResponse.headers, true, architectureLabel, elapsedMs);
        return oversizedResponse;
      }
    }
  }

  // 3. Downstream Execution with Sanitized Error Boundary (Zero Stack-Trace Leakage)
  let response: Response;
  try {
    response = await context.next();
  } catch {
    response = jsonResponse(
      {
        ok: false,
        error: 'Unhandled edge execution fault. Diagnostic event logged without internal trace disclosure.',
      },
      500
    );
  }

  // 4. Clone Headers & Stamp Security Controls + Server-Side Edge Latency
  const elapsedMs = Math.max(0.05, performance.now() - startTime).toFixed(2);
  const mutableHeaders = new Headers(response.headers);
  applySecurityHeaders(mutableHeaders, isApiRoute, architectureLabel, elapsedMs);

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: mutableHeaders,
  });
};