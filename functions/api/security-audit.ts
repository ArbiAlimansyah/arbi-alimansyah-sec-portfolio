// =============================================================================
// GET /api/security-audit
// Live self-audit of this deployment's real Cloudflare Edge security posture:
// transport (request.cf), HTTP security headers, CSP hardening, security.txt,
// immutable asset caching, and API isolation. No mocked values are returned
// when executed on Cloudflare Pages.
// =============================================================================

import type {
  AuditCheckStatus,
  EdgeSecurityAuditResponse,
  SecurityAuditCheck,
} from '../../src/types/telemetry';
import { type EdgeEnv, extractCfMetadata, jsonResponse } from '../_middleware';
import {
  AUDIT_RATE_LIMIT,
  enforceRateLimit,
  rateLimitExceededMessage,
  rateLimitHeaders,
} from '../_lib/rateLimit';

function parseCsp(csp: string): Map<string, string> {
  const directives = new Map<string, string>();
  for (const segment of csp.split(';')) {
    const trimmed = segment.trim();
    if (!trimmed) continue;
    const spaceIdx = trimmed.indexOf(' ');
    const name = (spaceIdx === -1 ? trimmed : trimmed.slice(0, spaceIdx)).toLowerCase();
    const value = spaceIdx === -1 ? '' : trimmed.slice(spaceIdx + 1).trim();
    directives.set(name, value);
  }
  return directives;
}

function truncate(value: string, max = 180): string {
  return value.length > max ? `${value.slice(0, max)}…` : value;
}

function buildCheck(
  base: Omit<SecurityAuditCheck, 'status' | 'evidence' | 'recommendation'>,
  status: AuditCheckStatus,
  evidence: string,
  recommendation: string
): SecurityAuditCheck {
  return { ...base, status, evidence, recommendation: status === 'pass' ? '' : recommendation };
}

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const startTime = performance.now();
  const { request, env } = context;

  const rateLimit = await enforceRateLimit(
    env,
    request,
    'security-audit',
    AUDIT_RATE_LIMIT.maxRequests,
    AUDIT_RATE_LIMIT.windowSeconds
  );
  const rlHeaders = rateLimitHeaders(rateLimit);
  if (!rateLimit.allowed) {
    return jsonResponse(
      { ok: false, error: rateLimitExceededMessage('edge security audit', rateLimit) },
      429,
      rlHeaders
    );
  }

  const cfMeta = extractCfMetadata(request);
  const origin = new URL(request.url).origin;

  let siteHeaders = new Headers();
  let siteHtml = '';
  let siteStatus = 0;
  try {
    const siteRes = await fetch(`${origin}/`, {
      headers: { 'User-Agent': 'Arbi-Edge-Self-Audit/1.0', 'Cache-Control': 'no-cache' },
    });
    siteStatus = siteRes.status;
    siteHeaders = siteRes.headers;
    siteHtml = await siteRes.text();
  } catch {
    siteStatus = 0;
  }

  // Probe security.txt
  let securityTxtStatus = 0;
  let securityTxtBody = '';
  try {
    const secRes = await fetch(`${origin}/.well-known/security.txt`, {
      headers: { 'User-Agent': 'Arbi-Edge-Self-Audit/1.0' },
    });
    securityTxtStatus = secRes.status;
    securityTxtBody = await secRes.text();
  } catch {
    securityTxtStatus = 0;
  }

  // Probe the first built JS/CSS asset for immutable caching
  let assetPath: string | null = null;
  let assetCacheControl = '';
  const assetMatch = siteHtml.match(/\/assets\/[A-Za-z0-9._-]+\.(?:js|css)/);
  if (assetMatch) {
    assetPath = assetMatch[0];
    try {
      const assetRes = await fetch(`${origin}${assetPath}`, {
        method: 'HEAD',
        headers: { 'User-Agent': 'Arbi-Edge-Self-Audit/1.0' },
      });
      assetCacheControl = assetRes.headers.get('cache-control') ?? '';
    } catch {
      assetCacheControl = '';
    }
  }

  // Probe the JSON API hardening posture
  let apiCsp = '';
  let apiCacheControl = '';
  let apiContentType = '';
  try {
    const apiRes = await fetch(`${origin}/api/edge-telemetry`, {
      headers: { 'User-Agent': 'Arbi-Edge-Self-Audit/1.0' },
    });
    apiCsp = apiRes.headers.get('content-security-policy') ?? '';
    apiCacheControl = apiRes.headers.get('cache-control') ?? '';
    apiContentType = apiRes.headers.get('content-type') ?? '';
  } catch {
    apiCsp = '';
    apiCacheControl = '';
    apiContentType = '';
  }

  const csp = siteHeaders.get('content-security-policy') ?? '';
  const cspDirectives = parseCsp(csp);
  const hsts = siteHeaders.get('strict-transport-security') ?? '';
  const hstsMaxAge = Number.parseInt(/max-age=(\d+)/i.exec(hsts)?.[1] ?? '0', 10) || 0;
  const scriptSrc = cspDirectives.get('script-src') ?? '';
  const checks: SecurityAuditCheck[] = [];

  // 1. Transport — TLS
  const tls13 = cfMeta.tlsVersion === 'TLSv1.3';
  checks.push(
    buildCheck(
      {
        id: 'transport-tls',
        category: 'Transport',
        title: 'TLS 1.3 negotiated at the edge',
        weight: 12,
      },
      tls13 ? 'pass' : cfMeta.tlsVersion.startsWith('TLSv1.2') ? 'warn' : 'fail',
      `request.cf.tlsVersion=${cfMeta.tlsVersion}; cipher=${cfMeta.tlsCipher}`,
      'Enforce TLS 1.3 with AEAD cipher suites at the Cloudflare edge (Minimum TLS Version = 1.2/1.3).'
    )
  );

  // 2. Transport — HTTP protocol
  const modernHttp = cfMeta.httpProtocol === 'HTTP/2' || cfMeta.httpProtocol === 'HTTP/3';
  checks.push(
    buildCheck(
      {
        id: 'transport-http',
        category: 'Transport',
        title: 'Modern HTTP protocol (HTTP/2 or HTTP/3)',
        weight: 6,
      },
      modernHttp ? 'pass' : 'warn',
      `request.cf.httpProtocol=${cfMeta.httpProtocol}`,
      'Enable HTTP/3 (QUIC) in Cloudflare Speed settings for lower latency and improved transport security.'
    )
  );

  // 3. HSTS
  const hstsComplete =
    hstsMaxAge >= 31536000 && /includeSubDomains/i.test(hsts) && /preload/i.test(hsts);
  checks.push(
    buildCheck(
      {
        id: 'hsts',
        category: 'Headers',
        title: 'Strict-Transport-Security (2-year preload)',
        weight: 12,
      },
      hstsComplete ? 'pass' : hsts ? 'warn' : 'fail',
      hsts ? truncate(hsts) : 'Header absent',
      'Set HSTS to max-age=63072000; includeSubDomains; preload.'
    )
  );

  // 4. CSP baseline
  const cspBaseline =
    cspDirectives.get('default-src') === "'none'" &&
    cspDirectives.get('object-src') === "'none'" &&
    cspDirectives.get('frame-ancestors') === "'none'" &&
    cspDirectives.has('upgrade-insecure-requests');
  checks.push(
    buildCheck(
      {
        id: 'csp-baseline',
        category: 'Browser Isolation',
        title: "CSP deny-by-default (default-src 'none', object-src 'none')",
        weight: 14,
      },
      cspBaseline ? 'pass' : csp ? 'warn' : 'fail',
      csp ? truncate(csp) : 'Content-Security-Policy header absent',
      "Declare default-src 'none', object-src 'none', frame-ancestors 'none' and upgrade-insecure-requests."
    )
  );

  // 5. CSP script hardening
  const scriptHardened =
    scriptSrc.length > 0 &&
    !/'unsafe-inline'/.test(scriptSrc) &&
    !/'unsafe-eval'/.test(scriptSrc) &&
    !scriptSrc.includes('*');
  checks.push(
    buildCheck(
      {
        id: 'csp-script-hardening',
        category: 'Browser Isolation',
        title: 'No unsafe-inline / unsafe-eval in script-src',
        weight: 10,
      },
      scriptHardened ? 'pass' : scriptSrc ? 'warn' : 'fail',
      scriptSrc ? truncate(`script-src ${scriptSrc}`) : 'script-src directive absent',
      "Restrict script-src to explicit self/allow-listed origins without 'unsafe-inline' or 'unsafe-eval'."
    )
  );

  // 6. X-Content-Type-Options
  const xcto = (siteHeaders.get('x-content-type-options') ?? '').toLowerCase() === 'nosniff';
  checks.push(
    buildCheck(
      { id: 'xcto', category: 'Headers', title: 'X-Content-Type-Options: nosniff', weight: 6 },
      xcto ? 'pass' : 'fail',
      `x-content-type-options: ${siteHeaders.get('x-content-type-options') ?? 'absent'}`,
      'Send X-Content-Type-Options: nosniff to block MIME confusion attacks.'
    )
  );

  // 7. X-Frame-Options / clickjacking
  const xfo = (siteHeaders.get('x-frame-options') ?? '').toUpperCase() === 'DENY';
  checks.push(
    buildCheck(
      { id: 'xfo', category: 'Headers', title: 'X-Frame-Options: DENY (clickjacking)', weight: 6 },
      xfo ? 'pass' : siteHeaders.has('x-frame-options') ? 'warn' : 'fail',
      `x-frame-options: ${siteHeaders.get('x-frame-options') ?? 'absent'}; frame-ancestors: ${
        cspDirectives.get('frame-ancestors') ?? 'absent'
      }`,
      'Send X-Frame-Options: DENY together with CSP frame-ancestors none.'
    )
  );

  // 8. Referrer-Policy
  const referrer = (siteHeaders.get('referrer-policy') ?? '').toLowerCase();
  const referrerOk = ['strict-origin-when-cross-origin', 'no-referrer', 'same-origin'].includes(
    referrer
  );
  checks.push(
    buildCheck(
      { id: 'referrer-policy', category: 'Headers', title: 'Referrer-Policy minimized', weight: 5 },
      referrerOk ? 'pass' : referrer ? 'warn' : 'fail',
      `referrer-policy: ${referrer || 'absent'}`,
      'Use strict-origin-when-cross-origin or no-referrer.'
    )
  );

  // 9. Permissions-Policy
  const permissions = siteHeaders.get('permissions-policy') ?? '';
  const permissionsOk =
    permissions.includes('camera=()') &&
    permissions.includes('microphone=()') &&
    permissions.includes('geolocation=()');
  checks.push(
    buildCheck(
      {
        id: 'permissions-policy',
        category: 'Browser Isolation',
        title: 'Permissions-Policy disables sensitive browser APIs',
        weight: 5,
      },
      permissionsOk ? 'pass' : permissions ? 'warn' : 'fail',
      permissions ? truncate(permissions) : 'Header absent',
      'Disable camera, microphone, geolocation and other unused browser capabilities.'
    )
  );

  // 10. COOP
  const coop = (siteHeaders.get('cross-origin-opener-policy') ?? '').toLowerCase();
  checks.push(
    buildCheck(
      {
        id: 'coop',
        category: 'Browser Isolation',
        title: 'Cross-Origin-Opener-Policy: same-origin',
        weight: 4,
      },
      coop === 'same-origin' ? 'pass' : 'warn',
      `cross-origin-opener-policy: ${coop || 'absent'}`,
      'Isolate the browsing context with COOP: same-origin.'
    )
  );

  // 11. CORP
  const corp = (siteHeaders.get('cross-origin-resource-policy') ?? '').toLowerCase();
  checks.push(
    buildCheck(
      {
        id: 'corp',
        category: 'Browser Isolation',
        title: 'Cross-Origin-Resource-Policy: same-origin',
        weight: 4,
      },
      corp === 'same-origin' ? 'pass' : 'warn',
      `cross-origin-resource-policy: ${corp || 'absent'}`,
      'Block cross-origin embedding of your assets with CORP: same-origin.'
    )
  );

  // 12. security.txt
  const secTxtOk =
    securityTxtStatus === 200 &&
    /^Contact:/im.test(securityTxtBody) &&
    /^Expires:/im.test(securityTxtBody);
  checks.push(
    buildCheck(
      {
        id: 'security-txt',
        category: 'Disclosure',
        title: 'RFC 9116 security.txt published',
        weight: 6,
      },
      secTxtOk ? 'pass' : securityTxtStatus === 200 ? 'warn' : 'fail',
      `GET /.well-known/security.txt → HTTP ${securityTxtStatus || 'unreachable'}; ${
        securityTxtBody.split('\n').filter(Boolean).length
      } lines`,
      'Publish /.well-known/security.txt with Contact and future Expires fields.'
    )
  );

  // 13. Immutable asset caching
  const assetAge = Number.parseInt(/max-age=(\d+)/i.exec(assetCacheControl)?.[1] ?? '0', 10) || 0;
  const assetOk = /immutable/i.test(assetCacheControl) && assetAge >= 31536000;
  checks.push(
    buildCheck(
      {
        id: 'asset-immutable-cache',
        category: 'Caching',
        title: 'Fingerprinted assets served with immutable cache',
        weight: 5,
      },
      assetOk ? 'pass' : assetPath ? 'warn' : 'fail',
      assetPath
        ? `${assetPath} → cache-control: ${assetCacheControl || 'absent'}`
        : 'No fingerprinted /assets/* file referenced in HTML',
      'Serve /assets/* with max-age=31536000, immutable.'
    )
  );

  // 14. API isolation
  const apiOk =
    apiCacheControl.includes('no-store') &&
    apiCsp.includes("default-src 'none'") &&
    apiContentType.includes('application/json');
  checks.push(
    buildCheck(
      {
        id: 'api-isolation',
        category: 'Edge Runtime',
        title: 'JSON API responses locked down (no-store + CSP none)',
        weight: 5,
      },
      apiOk ? 'pass' : 'warn',
      `cache-control: ${apiCacheControl || 'absent'}; csp: ${truncate(apiCsp, 90) || 'absent'}`,
      'Set Cache-Control: no-store and a default-src none CSP on /api/* JSON responses.'
    )
  );

  // 15. Edge timing / runtime
  const ttfbMs = Number(Math.max(0.1, performance.now() - startTime).toFixed(2));
  const edgeLatencyHeader = siteHeaders.get('x-edge-latency-ms');
  checks.push(
    buildCheck(
      {
        id: 'edge-runtime',
        category: 'Edge Runtime',
        title: 'Pages Functions middleware timing header present',
        weight: 2,
      },
      edgeLatencyHeader ? 'pass' : siteStatus === 200 ? 'warn' : 'fail',
      `x-edge-latency-ms: ${edgeLatencyHeader ?? 'absent'}; self-fetch HTTP ${siteStatus || 'failed'}`,
      'Stamp X-Edge-Latency-Ms and X-Security-Architecture from the Pages Functions middleware.'
    )
  );

  const totalWeight = checks.reduce((sum, c) => sum + c.weight, 0);
  const earnedWeight = checks.reduce(
    (sum, c) => sum + (c.status === 'pass' ? c.weight : c.status === 'warn' ? c.weight * 0.5 : 0),
    0
  );
  const score = Math.round((earnedWeight / totalWeight) * 100);
  const grade: EdgeSecurityAuditResponse['grade'] =
    score >= 95 ? 'A+' : score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';

  const payload: EdgeSecurityAuditResponse = {
    auditId: `aud-${crypto.randomUUID().slice(0, 8)}`,
    score,
    grade,
    passed: checks.filter((c) => c.status === 'pass').length,
    warnings: checks.filter((c) => c.status === 'warn').length,
    failed: checks.filter((c) => c.status === 'fail').length,
    total: checks.length,
    checks,
    edge: {
      colo: cfMeta.colo,
      country: cfMeta.country,
      tlsVersion: cfMeta.tlsVersion,
      tlsCipher: cfMeta.tlsCipher,
      httpProtocol: cfMeta.httpProtocol,
      rayId: cfMeta.rayId,
      asn: cfMeta.asn,
      asOrganization: cfMeta.asOrganization,
    },
    ttfbMs,
    scannedAt: new Date().toISOString(),
    timestamp: new Date().toISOString(),
    isLocalFallback: false,
  };

  return jsonResponse(payload, 200, rlHeaders);
};
