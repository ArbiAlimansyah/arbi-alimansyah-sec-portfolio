import {
  ArrowRight,
  Cloud,
  Cpu,
  FileCheck2,
  GitMerge,
  MapPin,
  Shield,
  Terminal,
} from 'lucide-react';
import { EXECUTIVE_PROFILE } from '../data/profile';
import type { EdgeTelemetryResponse } from '../types/telemetry';

interface HeroSectionProps {
  telemetry: EdgeTelemetryResponse | null;
}

export function HeroSection({ telemetry }: HeroSectionProps) {
  const pillarIcons = [Cloud, GitMerge, Cpu, FileCheck2];

  return (
    <section id="top" className="relative overflow-hidden pb-16 pt-10 md:pb-20 md:pt-16">
      <div className="mx-auto max-w-7xl px-4">
        <div className="grid gap-10 lg:grid-cols-12 lg:items-center">
          {/* Left executive summary column */}
          <div className="space-y-6 lg:col-span-7">
            <div className="inline-flex flex-wrap items-center gap-2 text-xs font-semibold uppercase tracking-wider text-ink-muted">
              <Shield className="h-4 w-4 text-action" aria-hidden="true" />
              <span>Principal Security Architecture &amp; Cloudflare Edge Reference</span>
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-ink-subtle">
                <span className="inline-flex items-center gap-1">
                  <MapPin className="h-3.5 w-3.5" aria-hidden="true" />
                  {EXECUTIVE_PROFILE.location}
                </span>
                <span aria-hidden="true">•</span>
                <span>{EXECUTIVE_PROFILE.yearsExperience}</span>
              </div>

              <h1 className="text-3xl font-bold tracking-tight text-ink sm:text-5xl lg:leading-[1.12]">
                {EXECUTIVE_PROFILE.name}
                <span className="mt-2 block text-xl font-medium tracking-normal text-ink-body sm:text-2xl">
                  {EXECUTIVE_PROFILE.title}
                </span>
              </h1>
            </div>

            <p className="max-w-2xl text-base leading-relaxed text-ink-body">
              {EXECUTIVE_PROFILE.tagline} Bridging hands-on{' '}
              <span className="font-medium text-ink">ERP software engineering fluency</span> with{' '}
              <span className="font-medium text-ink">enterprise defense-in-depth</span> so security
              controls accelerate—rather than bottleneck—business delivery.
            </p>

            {/* Primary CTA controls */}
            <div className="flex flex-wrap items-center gap-3 pt-1">
              <a href="#architecture-lab" className="btn-primary">
                <Terminal className="h-4 w-4" aria-hidden="true" />
                Launch Interactive Architecture Lab
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </a>

              <a href="#capabilities" className="btn-secondary">
                Inspect GRC &amp; Tech Matrix
              </a>
            </div>

            {/* 4 core domain pillars (static) */}
            <div className="grid gap-3 pt-3 sm:grid-cols-2">
              {EXECUTIVE_PROFILE.corePillars.map((pillar, idx) => {
                const Icon = pillarIcons[idx % pillarIcons.length];
                return (
                  <div key={pillar.label} className="panel-card p-3.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-ink">
                      <Icon className="h-4 w-4 shrink-0 text-ink-subtle" aria-hidden="true" />
                      {pillar.label}
                    </div>
                    <p className="mt-1 font-mono text-xs text-ink-muted">{pillar.detail}</p>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right live edge inspector */}
          <div className="lg:col-span-5">
            <div className="panel-card relative overflow-hidden p-5">
              <div className="flex items-center justify-between gap-2 border-b border-hairline pb-3">
                <div className="flex items-center gap-2">
                  <span className="h-2.5 w-2.5 rounded-full bg-pass-fg" aria-hidden="true" />
                  <span className="text-sm font-semibold text-ink">
                    Visitor Zero-Trust Session Inspector
                  </span>
                </div>
                <span className="badge-static badge-info">GET /api/edge-telemetry</span>
              </div>

              <div className="mt-4 space-y-2 font-mono text-xs">
                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <span className="text-ink-muted">Serving Cloudflare PoP</span>
                  <span className="truncate font-semibold text-ink">
                    {telemetry
                      ? `${telemetry.colo} · ${telemetry.city}, ${telemetry.country}`
                      : 'Resolving...'}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <span className="text-ink-muted">Transport &amp; Cipher</span>
                  <span className="truncate font-semibold text-ink">
                    {telemetry ? `${telemetry.httpProtocol} · ${telemetry.tlsVersion}` : 'TLSv1.3'}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <span className="text-ink-muted">Cipher Suite</span>
                  <span className="max-w-[210px] truncate text-ink-body">
                    {telemetry?.tlsCipher ?? 'AEAD-AES256-GCM-SHA384'}
                  </span>
                </div>

                <div className="flex items-center justify-between gap-3 border-b border-hairline py-1.5">
                  <span className="text-ink-muted">Network Origin (ASN)</span>
                  <span className="max-w-[210px] truncate text-ink-body">
                    {telemetry ? `AS${telemetry.asn} (${telemetry.asOrganization})` : 'Inspecting...'}
                  </span>
                </div>

                <div className="rounded-lg border border-pass-bd bg-pass-bg p-3">
                  <div className="flex items-center justify-between text-xs font-semibold text-pass-fg">
                    <span>Security-by-design controls</span>
                    <span className="badge-static badge-pass">ACTIVE</span>
                  </div>
                  <div className="mt-2 grid grid-cols-2 gap-1.5 text-xs text-ink-muted">
                    <span>• CSP: default-src &apos;none&apos;</span>
                    <span>• HSTS: 2-Yr Preload</span>
                    <span>• X-Frame: DENY</span>
                    <span>• Sourcemaps: Stripped</span>
                    <span>• Middleware: Edge Timed</span>
                    <span>• CI/CD: GitLab Shift-Left</span>
                  </div>
                </div>
              </div>

              <div className="mt-3 flex items-center justify-between gap-2 font-mono text-xs text-ink-subtle">
                <span className="truncate">Ray: {telemetry?.rayId ?? 'initializing'}</span>
                <span className="truncate">
                  Arch: {telemetry?.securityHeaders.architectureHeader ?? 'Zero-Trust-Edge'}
                </span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
