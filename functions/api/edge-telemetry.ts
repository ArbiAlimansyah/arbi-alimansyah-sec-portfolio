// =============================================================================
// GET /api/edge-telemetry
// Returns real-time visitor connection posture extracted from Cloudflare's
// `request.cf` object at the serving Edge PoP.
// =============================================================================

import type { EdgeTelemetryResponse } from '../../src/types/telemetry';
import { type EdgeEnv, extractCfMetadata, jsonResponse } from '../_middleware';

export const onRequestGet: PagesFunction<EdgeEnv> = async (context) => {
  const handlerStart = performance.now();
  const { request, env } = context;

  const cfMeta = extractCfMetadata(request);
  const architectureHeader = env.SECURITY_ARCHITECTURE ?? 'Zero-Trust-Edge';
  const edgeLatencyMs = Number(Math.max(0.12, performance.now() - handlerStart).toFixed(2));

  const payload: EdgeTelemetryResponse = {
    colo: cfMeta.colo,
    country: cfMeta.country,
    city: cfMeta.city,
    region: cfMeta.region,
    tlsVersion: cfMeta.tlsVersion,
    tlsCipher: cfMeta.tlsCipher,
    httpProtocol: cfMeta.httpProtocol,
    asn: cfMeta.asn,
    asOrganization: cfMeta.asOrganization,
    rayId: cfMeta.rayId,
    securityHeaders: {
      csp: 'ENFORCED',
      hsts: 'ENFORCED',
      xFrameOptions: 'DENY',
      xContentTypeOptions: 'nosniff',
      architectureHeader,
    },
    edgeLatencyMs,
    timestamp: new Date().toISOString(),
    isLocalFallback: false,
  };

  return jsonResponse(payload, 200);
};