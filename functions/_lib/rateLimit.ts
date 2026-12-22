// =============================================================================
// Shared Cloudflare Pages Functions Helpers
// Privacy-preserving KV rate limiter (SHA-256 hashed client identifier) and
// rate-limit response header stamping.
// =============================================================================

import type { EdgeEnv } from '../_middleware';

export interface RateLimitResult {
  enabled: boolean;
  allowed: boolean;
  limit: number;
  remaining: number;
  windowSeconds: number;
}

export const CONTACT_RATE_LIMIT = { maxRequests: 5, windowSeconds: 600 } as const;
export const SIMULATION_RATE_LIMIT = { maxRequests: 30, windowSeconds: 60 } as const;
export const AUDIT_RATE_LIMIT = { maxRequests: 20, windowSeconds: 60 } as const;

export function getClientIp(request: Request): string {
  return request.headers.get('CF-Connecting-IP') ?? '127.0.0.1';
}

/**
 * Hashes the client IP with SHA-256 before KV storage (data minimization:
 * zero raw visitor IPs persisted at rest — UU PDP / ISO 27701 privacy-by-design).
 */
export async function hashClientIdentifier(ip: string): Promise<string> {
  const encoded = new TextEncoder().encode(`arbi-edge-rl-v1:${ip}`);
  const digest = await crypto.subtle.digest('SHA-256', encoded);
  const bytes = Array.from(new Uint8Array(digest));
  return bytes
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Fixed-window distributed rate limiter backed by Workers KV. When the
 * RATE_LIMIT_KV binding is absent (local Vite dev), requests pass through.
 */
export async function enforceRateLimit(
  env: EdgeEnv,
  request: Request,
  bucket: string,
  maxRequests: number,
  windowSeconds: number
): Promise<RateLimitResult> {
  if (!env.RATE_LIMIT_KV) {
    return {
      enabled: false,
      allowed: true,
      limit: maxRequests,
      remaining: maxRequests,
      windowSeconds,
    };
  }

  const hashedIp = await hashClientIdentifier(getClientIp(request));
  const kvKey = `rl:${bucket}:${hashedIp}`;
  const currentRaw = await env.RATE_LIMIT_KV.get(kvKey);
  const current = currentRaw ? Number.parseInt(currentRaw, 10) || 0 : 0;

  if (current >= maxRequests) {
    return {
      enabled: true,
      allowed: false,
      limit: maxRequests,
      remaining: 0,
      windowSeconds,
    };
  }

  const updated = current + 1;
  await env.RATE_LIMIT_KV.put(kvKey, String(updated), { expirationTtl: windowSeconds });

  return {
    enabled: true,
    allowed: true,
    limit: maxRequests,
    remaining: Math.max(0, maxRequests - updated),
    windowSeconds,
  };
}

export function rateLimitHeaders(result: RateLimitResult): Record<string, string> {
  const headers: Record<string, string> = {
    'X-RateLimit-Limit': String(result.limit),
    'X-RateLimit-Remaining': String(result.remaining),
    'X-RateLimit-Window': String(result.windowSeconds),
  };
  if (!result.allowed) {
    headers['Retry-After'] = String(result.windowSeconds);
  }
  return headers;
}

export function rateLimitExceededMessage(bucketLabel: string, result: RateLimitResult): string {
  return `Edge rate limit exceeded for ${bucketLabel} (max ${result.limit} requests per ${result.windowSeconds}s). Please retry shortly.`;
}
