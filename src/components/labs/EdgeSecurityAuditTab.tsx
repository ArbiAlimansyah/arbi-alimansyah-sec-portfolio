import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Globe,
  Info,
  Lock,
  RefreshCw,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { runSecurityAudit } from '../../services/api';
import type {
  ApiRateLimitReadout,
  AuditCheckStatus,
  EdgeSecurityAuditResponse,
} from '../../types/telemetry';

function statusBadgeClass(status: AuditCheckStatus): string {
  switch (status) {
    case 'pass':
      return 'badge-pass';
    case 'warn':
      return 'badge-warn';
    default:
      return 'badge-crit';
  }
}

export function EdgeSecurityAuditTab() {
  const [audit, setAudit] = useState<EdgeSecurityAuditResponse | null>(null);
  const [rateLimit, setRateLimit] = useState<ApiRateLimitReadout | undefined>(undefined);
  const [isScanning, setIsScanning] = useState<boolean>(false);

  const executeAudit = async () => {
    setIsScanning(true);
    const result = await runSecurityAudit();
    setAudit(result.data);
    setRateLimit(result.rateLimit);
    setIsScanning(false);
  };

  useEffect(() => {
    void executeAudit();
  }, []);

  return (
    <div className="space-y-6">
      {/* Action row */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
            Live Self-Audit · Response Headers, CSP, Transport &amp; Edge Runtime
          </div>
          <h3 className="mt-1 text-lg font-bold text-ink">
            Cloudflare Edge Security Posture Report
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {audit && (
            <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
              <span className="inline-flex items-center gap-1">
                <Globe className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
                PoP {audit.edge.colo} ({audit.edge.country})
              </span>
              <span className="inline-flex items-center gap-1">
                <Lock className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
                {audit.edge.tlsVersion} · {audit.edge.httpProtocol}
              </span>
              <span>TTFB {audit.ttfbMs.toFixed(2)}ms</span>
              {rateLimit && (
                <span className="hidden text-ink-subtle sm:inline">
                  KV Rate-Limit: {rateLimit.remaining}/{rateLimit.limit}
                </span>
              )}
            </div>
          )}

          <button
            type="button"
            onClick={() => void executeAudit()}
            disabled={isScanning}
            className="btn-primary"
          >
            <RefreshCw
              className={`h-4 w-4 ${isScanning ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            {isScanning ? 'Scanning Edge...' : 'Re-Audit Live Edge'}
          </button>
        </div>
      </div>

      <div className="helper-banner">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
        <span>
          Endpoint <code className="font-mono text-xs text-ink">GET /api/security-audit</code>{' '}
          melakukan self-fetch ke origin ini dari Cloudflare PoP terdekat dan menilai header respons,
          TLS, cache, serta isolasi API yang benar-benar sedang dilayani.
        </span>
      </div>

      {audit && (
        <>
          {/* Score summary */}
          <div className="grid gap-4 lg:grid-cols-12">
            <div className="panel-card lg:col-span-4">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                  Overall Grade
                </span>
                <span
                  className={`badge-static ${audit.isLocalFallback ? 'badge-warn' : 'badge-pass'}`}
                >
                  {audit.isLocalFallback ? 'LOCAL SIM' : 'LIVE EDGE'}
                </span>
              </div>

              <div className="mt-3 flex items-end gap-3">
                <span className="text-5xl font-bold leading-none tracking-tight text-ink">
                  {audit.grade}
                </span>
                <span className="pb-1 font-mono text-sm text-ink-muted">{audit.score}/100</span>
              </div>

              <div
                className="mt-4 h-2 w-full overflow-hidden rounded-full bg-well-strong"
                role="img"
                aria-label={`Security score ${audit.score} out of 100`}
              >
                <div className="h-full rounded-full bg-ink" style={{ width: `${audit.score}%` }} />
              </div>

              <div className="mt-4 flex flex-wrap gap-1.5">
                <span className="badge-static badge-pass">
                  <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                  {audit.passed} PASS
                </span>
                <span className="badge-static badge-warn">{audit.warnings} WARN</span>
                <span className="badge-static badge-crit">
                  <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                  {audit.failed} FAIL
                </span>
              </div>
            </div>

            <div className="panel-card lg:col-span-8">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2.5">
                <span className="inline-flex items-center gap-2 text-sm font-semibold text-ink">
                  <ShieldCheck className="h-4 w-4 text-pass-fg" aria-hidden="true" />
                  Edge Execution Context
                </span>
                <span className="badge-static badge-info">Audit ID {audit.auditId}</span>
              </div>

              <dl className="mt-3 grid gap-x-6 gap-y-2 font-mono text-xs sm:grid-cols-2">
                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <dt className="text-ink-muted">Serving PoP</dt>
                  <dd className="truncate font-semibold text-ink">
                    {audit.edge.colo} · AS{audit.edge.asn}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <dt className="text-ink-muted">Transport</dt>
                  <dd className="truncate font-semibold text-ink">
                    {audit.edge.httpProtocol} · {audit.edge.tlsVersion}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <dt className="text-ink-muted">Cipher Suite</dt>
                  <dd className="truncate text-ink-body">{audit.edge.tlsCipher}</dd>
                </div>
                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <dt className="text-ink-muted">AS Organization</dt>
                  <dd className="truncate text-ink-body">{audit.edge.asOrganization}</dd>
                </div>
              </dl>

              <div className="mt-3 font-mono text-xs text-ink-subtle">
                Scanned {new Date(audit.scannedAt).toLocaleString()} · Ray{' '}
                <span className="text-ink-muted">{audit.edge.rayId}</span>
              </div>
            </div>
          </div>

          {/* Checks grid */}
          <div>
            <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-ink-muted">
              Control Verification Matrix ({audit.checks.length} controls)
            </h4>

            <div className="grid gap-4 sm:grid-cols-2">
              {audit.checks.map((check) => (
                <div key={check.id} className="panel-card flex flex-col">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs text-ink-muted">{check.category}</span>
                    <span className={`badge-static ${statusBadgeClass(check.status)}`}>
                      {check.status.toUpperCase()} · w{check.weight}
                    </span>
                  </div>

                  <h5 className="mt-2 text-sm font-semibold leading-snug text-ink">
                    {check.title}
                  </h5>

                  <div className="mt-2 break-words rounded-lg bg-well px-2.5 py-1.5 font-mono text-xs leading-relaxed text-ink-muted">
                    {check.evidence}
                  </div>

                  {check.status !== 'pass' && check.recommendation && (
                    <p className="mt-2 text-sm leading-relaxed text-ink-body">
                      <strong className="text-ink">Fix:</strong> {check.recommendation}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>

          {/* Raw audit envelope */}
          <div className="overflow-hidden rounded-xl border border-hairline">
            <div className="console-header">
              <span className="inline-flex items-center gap-2">
                <Terminal className="h-4 w-4" aria-hidden="true" />
                Raw Audit Envelope · GET /api/security-audit
              </span>
              <span className="text-console-muted">{audit.auditId}</span>
            </div>
            <pre className="max-h-[300px] overflow-auto bg-console p-3.5 font-mono text-xs leading-relaxed text-slate-300">
              {JSON.stringify(audit, null, 2)}
            </pre>
          </div>
        </>
      )}
    </div>
  );
}
