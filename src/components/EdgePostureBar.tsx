import { Activity, Globe, Lock, RefreshCw, ShieldCheck, Zap } from 'lucide-react';
import type { EdgeTelemetryResponse } from '../types/telemetry';

interface EdgePostureBarProps {
  telemetry: EdgeTelemetryResponse | null;
  headerLatencyMs: number | null;
  loading: boolean;
  onRefresh: () => void;
}

export function EdgePostureBar({
  telemetry,
  headerLatencyMs,
  loading,
  onRefresh,
}: EdgePostureBarProps) {
  const latencyDisplay =
    headerLatencyMs !== null
      ? `${headerLatencyMs.toFixed(2)}ms`
      : telemetry
      ? `${telemetry.edgeLatencyMs.toFixed(2)}ms`
      : '...';

  return (
    <header className="sticky top-0 z-40 border-b border-hairline bg-canvas/90 backdrop-blur-md">
      {/* Live edge telemetry strip */}
      <div className="border-b border-hairline bg-well/60 px-4 py-2 text-xs text-ink-muted">
        <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
            <span className="inline-flex items-center gap-1.5 font-medium text-ink">
              <span className="h-2 w-2 rounded-full bg-pass-fg" aria-hidden="true" />
              Cloudflare Edge Telemetry
              <span className="badge-static">
                {telemetry?.isLocalFallback ? 'LOCAL SIM' : 'LIVE request.cf'}
              </span>
            </span>

            <span className="inline-flex items-center gap-1.5">
              <Globe className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              PoP:
              <strong className="font-semibold text-ink">
                {telemetry ? `${telemetry.colo} (${telemetry.country})` : 'PROBING...'}
              </strong>
            </span>

            <span className="inline-flex items-center gap-1.5">
              <Lock className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              TLS:
              <strong className="font-semibold text-ink">
                {telemetry ? telemetry.tlsVersion : '...'}
              </strong>
              <span className="hidden text-ink-subtle xl:inline">
                ({telemetry?.tlsCipher ?? 'AEAD'})
              </span>
            </span>

            <span className="hidden items-center gap-1.5 sm:inline-flex">
              <Activity className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              Proto:
              <strong className="font-semibold text-ink">{telemetry?.httpProtocol ?? 'HTTP/3'}</strong>
            </span>

            <span className="hidden items-center gap-1.5 lg:inline-flex">
              ASN:
              <strong className="font-medium text-ink-muted">
                {telemetry ? `AS${telemetry.asn} · ${telemetry.asOrganization}` : '...'}
              </strong>
            </span>
          </div>

          <div className="flex items-center gap-3">
            <span className="badge-static badge-pass">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" />
              CSP/HSTS: {telemetry?.securityHeaders.csp ?? 'ENFORCED'}
            </span>

            <span className="hidden items-center gap-1 text-ink-muted md:inline-flex">
              <Zap className="h-3 w-3 text-ink-subtle" aria-hidden="true" />
              Edge: {latencyDisplay}
            </span>

            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              title="Re-probe GET /api/edge-telemetry"
              className="btn-secondary px-2.5 py-1 text-xs"
            >
              <RefreshCw
                className={`h-3 w-3 ${loading ? 'animate-spin text-action' : ''}`}
                aria-hidden="true"
              />
              Probe
            </button>
          </div>
        </div>
      </div>

      {/* Executive command navigation */}
      <nav className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3">
        <a href="#top" className="group flex items-center gap-2.5">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-action/30 bg-action-soft text-action transition group-hover:border-action">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-tight text-ink">ARBI ALIMANSYAH</div>
            <div className="font-mono text-xs uppercase tracking-wider text-ink-muted">
              Zero-Trust Security Architecture
            </div>
          </div>
        </a>

        <div className="hidden items-center gap-6 text-sm font-medium text-ink-muted md:flex">
          <a href="#architecture-lab" className="transition hover:text-ink">
            Living Architecture Lab
          </a>
          <a href="#career-timeline" className="transition hover:text-ink">
            Career &amp; Impact
          </a>
          <a href="#capabilities" className="transition hover:text-ink">
            Capabilities &amp; GRC Matrix
          </a>
          <a href="#secure-contact" className="btn-primary px-3.5 py-1.5 text-xs">
            Secure Channel
          </a>
        </div>
      </nav>
    </header>
  );
}
