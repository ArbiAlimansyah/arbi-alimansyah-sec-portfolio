import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  GitMerge,
  Info,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
  Zap,
} from 'lucide-react';
import { runGitlabSimulation } from '../../services/api';
import type {
  ApiRateLimitReadout,
  GitlabSimulationMode,
  GitlabSimulationResponse,
  GitlabStageId,
  GitlabStageStatus,
} from '../../types/telemetry';
import { FlowConnector } from '../ui/FlowConnector';
import { NodeCard, type NodeStatusTone } from '../ui/NodeCard';

interface GitlabDevSecOpsTabProps {
  onSelectNode: (nodeKey: string) => void;
  selectedNodeKey: string | null;
  drawerId: string;
}

const PIPELINE_SVG_NODES: {
  id: GitlabStageId;
  label: string;
  sub: string;
}[] = [
  { id: 'mr_trigger', label: 'GitLab MR', sub: 'Signed Git' },
  { id: 'secret_scan', label: 'Secret Scan', sub: 'Gitleaks' },
  { id: 'sast', label: 'SAST', sub: 'Semgrep' },
  { id: 'sca_sbom', label: 'SCA & SBOM', sub: 'CycloneDX' },
  { id: 'opa_iac', label: 'OPA / IaC', sub: 'Rego Plan' },
  { id: 'dast', label: 'DAST', sub: 'OWASP ZAP' },
  { id: 'security_gate', label: 'Sec Gate', sub: 'Policy Lock' },
  { id: 'prod_deploy', label: 'Prod Deploy', sub: 'CF Edge' },
];

const DESKTOP_COLUMNS = 4;

function statusTone(status: GitlabStageStatus | undefined): NodeStatusTone {
  switch (status) {
    case 'passed':
      return 'pass';
    case 'failed':
    case 'blocked':
      return 'crit';
    case 'skipped':
      return 'warn';
    default:
      return 'neutral';
  }
}

export function GitlabDevSecOpsTab({
  onSelectNode,
  selectedNodeKey,
  drawerId,
}: GitlabDevSecOpsTabProps) {
  const [mode, setMode] = useState<GitlabSimulationMode>('vulnerable');
  const [pipeline, setPipeline] = useState<GitlabSimulationResponse | null>(null);
  const [edgeLatency, setEdgeLatency] = useState<number | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [rateLimit, setRateLimit] = useState<ApiRateLimitReadout | undefined>(undefined);

  const triggerPipeline = async (selectedMode: GitlabSimulationMode) => {
    setLoading(true);
    const result = await runGitlabSimulation(selectedMode);
    setPipeline(result.data);
    setEdgeLatency(result.headerEdgeLatencyMs);
    setRateLimit(result.rateLimit);
    setLoading(false);
  };

  useEffect(() => {
    void triggerPipeline('vulnerable');
  }, []);

  const handleModeSwitch = (nextMode: GitlabSimulationMode) => {
    setMode(nextMode);
    void triggerPipeline(nextMode);
  };

  const stageMap = new Map(pipeline?.stages.map((s) => [s.stageId, s]) ?? []);
  const isClean = pipeline?.overallStatus === 'DEPLOYED';

  return (
    <div className="space-y-6">
      {/* Mode segmented control & verdict */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="segmented-track" role="group" aria-label="GitLab pipeline mode">
          <button
            type="button"
            onClick={() => handleModeSwitch('clean')}
            disabled={loading}
            aria-pressed={mode === 'clean'}
            className={`segmented-item ${mode === 'clean' ? 'segmented-item-active' : ''}`}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            Clean MR (!418)
          </button>
          <button
            type="button"
            onClick={() => handleModeSwitch('vulnerable')}
            disabled={loading}
            aria-pressed={mode === 'vulnerable'}
            className={`segmented-item ${mode === 'vulnerable' ? 'segmented-item-active' : ''}`}
          >
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Vulnerable MR (!419)
          </button>
        </div>

        {pipeline && (
          <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
            <span className="inline-flex items-center gap-1">
              <Zap className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
              PoP {pipeline.edgeColo}: {(edgeLatency ?? pipeline.edgeLatencyMs).toFixed(2)}ms
            </span>
            <span aria-hidden="true">•</span>
            <span>SBOM Audited: {pipeline.sbomPackagesAudited} pkgs</span>
            <span aria-hidden="true">•</span>
            <span className={`badge-static ${isClean ? 'badge-pass' : 'badge-crit'}`}>
              {pipeline.overallStatus}
            </span>
            {rateLimit && (
              <span className="hidden font-mono text-ink-subtle md:inline">
                KV RL: {rateLimit.remaining}/{rateLimit.limit}
              </span>
            )}
          </div>
        )}
      </div>

      {/* Pipeline diagram */}
      <div className="rounded-xl border border-hairline bg-well/50 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm text-ink-muted">
          <span className="inline-flex items-center gap-1.5">
            <GitMerge className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
            {pipeline
              ? `${pipeline.mrIid} (${pipeline.branch} @ ${pipeline.commitSha})`
              : 'Executing POST /api/simulate-gitlab...'}
          </span>
        </div>

        <div className="helper-banner mb-4">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
          <span>Klik kartu tahap CI/CD untuk membuka spesifikasi kebijakan DevSecOps.</span>
        </div>

        <div className="grid grid-cols-1 gap-y-4 md:grid-cols-4 md:gap-x-10 md:gap-y-6">
          {PIPELINE_SVG_NODES.map((node, idx) => {
            const stg = stageMap.get(node.id);
            const isRowEnd = (idx + 1) % DESKTOP_COLUMNS === 0;
            const isSelected = selectedNodeKey === `gitlab:${node.id}`;
            const flowState =
              stg?.status === 'passed'
                ? 'active'
                : stg?.status === 'failed' || stg?.status === 'blocked'
                ? 'blocked'
                : 'idle';

            return (
              <div key={node.id} className="relative">
                <NodeCard
                  index={idx + 1}
                  title={node.label}
                  subtitle={node.sub}
                  statusLabel={(stg?.status ?? 'WAIT').toUpperCase()}
                  statusTone={statusTone(stg?.status)}
                  meta={stg ? `${stg.durationSec}s · ${stg.findingsCount} findings` : '...'}
                  isSelected={isSelected}
                  onClick={() => onSelectNode(`gitlab:${node.id}`)}
                  drawerId={drawerId}
                />

                {idx < PIPELINE_SVG_NODES.length - 1 && (
                  <div className="flex justify-center py-1 md:hidden">
                    <FlowConnector orientation="vertical" state={flowState} />
                  </div>
                )}
                {idx < PIPELINE_SVG_NODES.length - 1 && !isRowEnd && (
                  <div className="absolute left-full top-1/2 z-10 hidden -translate-y-1/2 md:block">
                    <FlowConnector orientation="horizontal" state={flowState} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Console + verdict */}
      {pipeline && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="overflow-hidden rounded-xl border border-hairline lg:col-span-7">
            <div className="console-header">
              <span className="inline-flex items-center gap-2">
                <Terminal className="h-4 w-4" aria-hidden="true" />
                GitLab K8s SecOps Runner Console ({pipeline.pipelineId})
              </span>
              <span className="text-console-muted">POST /api/simulate-gitlab</span>
            </div>

            <div className="max-h-[360px] space-y-1.5 overflow-y-auto bg-console p-3.5 font-mono text-xs leading-relaxed">
              {pipeline.runnerLogs.map((line, idx) => {
                const isFail =
                  line.includes('[FAIL]') || line.includes('BLOCKED') || line.includes('ERROR:');
                const isPass =
                  line.includes('[PASS]') ||
                  line.includes('Job succeeded') ||
                  line.includes('all Shift-Left compliance gates green');
                const isSkip = line.includes('[SKIP]');
                const isCmd = line.startsWith('$');

                let textColor = 'text-console-text';
                if (isFail) textColor = 'text-[#FDA4AF] font-semibold';
                else if (isPass) textColor = 'text-[#6EE7B7]';
                else if (isSkip) textColor = 'text-[#FCD34D]';
                else if (isCmd) textColor = 'text-[#93C5FD]';

                return (
                  <div key={`${pipeline.pipelineId}-log-${idx}`} className={textColor}>
                    {line}
                  </div>
                );
              })}
            </div>
          </div>

          <div className="lg:col-span-5">
            {isClean ? (
              <div className="panel-card space-y-4 border-pass-bd">
                <div className="flex items-center gap-2.5 text-pass-fg">
                  <CheckCircle2 className="h-6 w-6 shrink-0" aria-hidden="true" />
                  <div>
                    <h4 className="text-sm font-bold text-ink">Shift-Left Security Gate Approved</h4>
                    <p className="font-mono text-xs text-pass-fg">
                      0 Secret Leaks · 0 High/Critical CVEs · 34/34 OPA Rego Passed
                    </p>
                  </div>
                </div>

                <p className="text-sm leading-relaxed text-ink-body">
                  Merge Request <strong className="text-ink">{pipeline.mrIid}</strong> passed
                  deterministic secret scanning, Semgrep AST analysis, CycloneDX SBOM attestation,
                  OPA Terraform/Edge policy verification, and ephemeral OWASP ZAP API fuzzing before
                  immutable promotion to Cloudflare Pages.
                </p>

                <div className="rounded-lg border border-hairline bg-well/50 p-3 font-mono text-xs text-ink-muted">
                  <div className="font-semibold text-ink">Archived Compliance Evidence:</div>
                  <div>• sbom-cyclonedx-{pipeline.commitSha}.json (Signed)</div>
                  <div>• semgrep-sast-report.sarif (0 Blocking)</div>
                  <div>• opa-conftest-attestation.json (34/34 Compliant)</div>
                  <div>• zap-openapi-dast-summary.json (CSP/HSTS Verified)</div>
                </div>
              </div>
            ) : (
              <div className="panel-card space-y-3 border-crit-bd">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2.5">
                  <div className="flex items-center gap-2 text-sm font-bold text-ink">
                    <XCircle className="h-4 w-4 text-crit-fg" aria-hidden="true" />
                    Merge Blocked — {pipeline.findings.length} Policy Violations
                  </div>
                  <span className="badge-static badge-crit">EXIT CODE 1</span>
                </div>

                <div className="max-h-[320px] space-y-2.5 overflow-y-auto pr-1">
                  {pipeline.findings.map((finding) => (
                    <div
                      key={finding.id}
                      className="space-y-1.5 rounded-lg border border-hairline bg-well/40 p-3 text-sm"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-xs text-ink-muted">{finding.scanner}</span>
                        <span
                          className={`badge-static ${
                            finding.severity === 'CRITICAL' ? 'badge-crit' : 'badge-warn'
                          }`}
                        >
                          <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                          {finding.severity}
                        </span>
                      </div>

                      <div className="font-semibold text-ink">{finding.title}</div>

                      <div className="break-all font-mono text-xs text-ink-muted">
                        {finding.location}
                      </div>

                      <div className="font-mono text-xs text-ink-subtle">
                        Ref: {finding.identifier}
                      </div>

                      <p className="border-t border-hairline pt-1.5 text-sm text-ink-body">
                        <strong className="text-pass-fg">Fix:</strong> {finding.remediation}
                      </p>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
