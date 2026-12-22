import { useEffect, useRef, useState } from 'react';
import {
  Bot,
  CheckCircle2,
  FileCode2,
  GitMerge,
  Layers,
  Network,
  ShieldCheck,
  X,
} from 'lucide-react';
import { ARCHITECTURE_NODES } from '../data/profile';
import type { ArchitectureNodeDetail, ArchitectureTabId, EdgeTelemetryResponse } from '../types/telemetry';
import { EdgeSecurityAuditTab } from './labs/EdgeSecurityAuditTab';
import { GitlabDevSecOpsTab } from './labs/GitlabDevSecOpsTab';
import { SiemSoarTab } from './labs/SiemSoarTab';
import { ZeroTrustCloudTab } from './labs/ZeroTrustCloudTab';

interface ArchitectureLabProps {
  telemetry: EdgeTelemetryResponse | null;
}

const DRAWER_ID = 'architecture-rationale-drawer';

export function ArchitectureLab({ telemetry }: ArchitectureLabProps) {
  const [activeTab, setActiveTab] = useState<ArchitectureTabId>('siem');
  const [selectedNodeKey, setSelectedNodeKey] = useState<string | null>(null);

  const closeButtonRef = useRef<HTMLButtonElement>(null);
  const lastFocusedRef = useRef<HTMLElement | null>(null);

  const selectedNode: ArchitectureNodeDetail | null = selectedNodeKey
    ? ARCHITECTURE_NODES[selectedNodeKey] ?? null
    : null;

  // Drawer focus management, scroll lock and Escape handling.
  useEffect(() => {
    if (!selectedNodeKey) {
      return;
    }

    lastFocusedRef.current = document.activeElement as HTMLElement | null;
    document.body.style.overflow = 'hidden';
    closeButtonRef.current?.focus();

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setSelectedNodeKey(null);
      }
    };
    window.addEventListener('keydown', onKeyDown);

    return () => {
      window.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = '';
      lastFocusedRef.current?.focus?.();
    };
  }, [selectedNodeKey]);

  const tabs: {
    id: ArchitectureTabId;
    label: string;
    endpoint: string;
    icon: typeof Bot;
  }[] = [
    {
      id: 'siem',
      label: '1. SIEM / SOAR & AI SecOps',
      endpoint: 'POST /api/simulate-siem',
      icon: Bot,
    },
    {
      id: 'gitlab',
      label: '2. GitLab Shift-Left DevSecOps',
      endpoint: 'POST /api/simulate-gitlab',
      icon: GitMerge,
    },
    {
      id: 'ztna',
      label: '3. Zero Trust (ZTNA/PAM) & Multi-Cloud',
      endpoint: 'request.cf Live Broker',
      icon: Network,
    },
    {
      id: 'audit',
      label: '4. Cloudflare Edge Security Audit',
      endpoint: 'GET /api/security-audit',
      icon: ShieldCheck,
    },
  ];

  return (
    <section id="architecture-lab" className="py-14">
      <div className="mx-auto max-w-7xl px-4">
        {/* Section heading */}
        <div className="mb-8 flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
          <div>
            <div className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
              Interactive Command Center · Backed by Cloudflare Pages Functions
            </div>
            <h2 className="mt-1 text-2xl font-bold tracking-tight text-ink sm:text-3xl">
              &ldquo;Living&rdquo; Reference Security Architecture Lab
            </h2>
          </div>
          <p className="max-w-xl text-sm leading-relaxed text-ink-muted">
            Execute live edge API simulations across SecOps automation, Shift-Left CI/CD enforcement,
            and Zero-Trust multi-cloud access. Open any diagram stage to read its architectural
            rationale &amp; compliance controls.
          </p>
        </div>

        {/* Main shell */}
        <div className="overflow-hidden rounded-xl border border-hairline bg-surface shadow-card">
          {/* Segmented tab switcher */}
          <div className="border-b border-hairline bg-well/60 p-3">
            <div
              className="segmented-track grid w-full grid-cols-1 gap-1 sm:grid-cols-2 xl:grid-cols-4"
              role="tablist"
              aria-label="Architecture lab tabs"
            >
              {tabs.map((tab) => {
                const Icon = tab.icon;
                const isActive = activeTab === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    onClick={() => setActiveTab(tab.id)}
                    className={`segmented-item justify-start text-left ${
                      isActive ? 'segmented-item-active' : ''
                    }`}
                  >
                    <Icon
                      className={`h-4 w-4 shrink-0 ${isActive ? 'text-action' : 'text-ink-subtle'}`}
                      aria-hidden="true"
                    />
                    <span className="flex flex-col">
                      <span className="text-sm font-semibold">{tab.label}</span>
                      <span className="font-mono text-xs font-normal text-ink-subtle">
                        {tab.endpoint}
                      </span>
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Active lab panel body */}
          <div className="p-5 sm:p-6">
            {activeTab === 'siem' && (
              <SiemSoarTab
                onSelectNode={setSelectedNodeKey}
                selectedNodeKey={selectedNodeKey}
                drawerId={DRAWER_ID}
              />
            )}
            {activeTab === 'gitlab' && (
              <GitlabDevSecOpsTab
                onSelectNode={setSelectedNodeKey}
                selectedNodeKey={selectedNodeKey}
                drawerId={DRAWER_ID}
              />
            )}
            {activeTab === 'ztna' && (
              <ZeroTrustCloudTab
                telemetry={telemetry}
                onSelectNode={setSelectedNodeKey}
                selectedNodeKey={selectedNodeKey}
                drawerId={DRAWER_ID}
              />
            )}
            {activeTab === 'audit' && <EdgeSecurityAuditTab />}
          </div>
        </div>
      </div>

      {/* Slide-over rationale drawer */}
      {selectedNode && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-ink/30 backdrop-blur-sm"
          onClick={() => setSelectedNodeKey(null)}
        >
          <aside
            id={DRAWER_ID}
            role="dialog"
            aria-modal="true"
            aria-labelledby="drawer-title"
            className="relative flex h-full w-full max-w-lg flex-col overflow-y-auto border-l border-hairline bg-surface p-6 shadow-lift"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-4 border-b border-hairline pb-4">
              <div>
                <div className="inline-flex items-center gap-1.5 rounded-full bg-well px-2.5 py-0.5 font-mono text-xs font-semibold text-ink-muted">
                  <Layers className="h-3 w-3" aria-hidden="true" />
                  {selectedNode.layer}
                </div>
                <h3 id="drawer-title" className="mt-2 text-lg font-bold text-ink">
                  {selectedNode.title}
                </h3>
                <p className="font-mono text-xs text-ink-muted">{selectedNode.subtitle}</p>
              </div>

              <button
                ref={closeButtonRef}
                type="button"
                onClick={() => setSelectedNodeKey(null)}
                aria-label="Close architecture control drawer"
                className="btn-secondary p-1.5"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="mt-5 space-y-5 text-sm">
              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                  Architectural Rationale
                </h4>
                <p className="mt-1.5 leading-relaxed text-ink-body">{selectedNode.rationale}</p>
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                  Enforced Technical Controls
                </h4>
                <ul className="mt-2 space-y-2">
                  {selectedNode.securityControls.map((ctrl) => (
                    <li
                      key={ctrl}
                      className="flex items-start gap-2 rounded-lg border border-hairline bg-well/50 p-2.5 text-ink-body"
                    >
                      <CheckCircle2
                        className="mt-0.5 h-3.5 w-3.5 shrink-0 text-pass-fg"
                        aria-hidden="true"
                      />
                      <span>{ctrl}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div>
                <h4 className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
                  Regulatory &amp; Framework Mappings
                </h4>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {selectedNode.complianceMappings.map((fw) => (
                    <span key={fw} className="badge-static badge-info">
                      <ShieldCheck className="h-3 w-3" aria-hidden="true" />
                      {fw}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-ink-muted">
                  <FileCode2 className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
                  Reference Policy / Telemetry Contract (Synthetic)
                </h4>
                <pre className="console-panel mt-2">{selectedNode.telemetrySample}</pre>
              </div>
            </div>
          </aside>
        </div>
      )}
    </section>
  );
}
