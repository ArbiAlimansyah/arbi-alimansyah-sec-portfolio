import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  Bot,
  CheckCircle2,
  Clock,
  Info,
  Play,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { runSiemSimulation } from '../../services/api';
import type {
  ApiRateLimitReadout,
  SiemNodeId,
  SiemScenarioId,
  SiemSimulationResponse,
} from '../../types/telemetry';
import { FlowConnector } from '../ui/FlowConnector';
import { NodeCard, type NodeStatusTone } from '../ui/NodeCard';

interface SiemSoarTabProps {
  onSelectNode: (nodeKey: string) => void;
  selectedNodeKey: string | null;
  drawerId: string;
}

const SCENARIO_OPTIONS: {
  id: SiemScenarioId;
  label: string;
  badge: string;
}[] = [
  {
    id: 'impossible_travel',
    label: 'Impossible Travel + Token Abuse',
    badge: 'IAM / OAuth2',
  },
  {
    id: 'priv_account_creation',
    label: 'Suspicious Privileged Account Creation',
    badge: 'PAM / Cloud IAM',
  },
  {
    id: 'cloud_storage_exfil',
    label: 'Mass Cloud Storage Exfiltration',
    badge: 'DLP / UU PDP',
  },
];

const SVG_NODES: {
  id: SiemNodeId;
  title: string;
  sub: string;
}[] = [
  { id: 'sources', title: 'Telemetry', sub: 'IdP·Cloud·EDR' },
  { id: 'ingestion', title: 'REST Ingest', sub: 'OCSF·Enrich' },
  { id: 'siem', title: 'SIEM Engine', sub: 'Correlate·UEBA' },
  { id: 'ai_copilot', title: 'AI Copilot', sub: 'RAG Triage' },
  { id: 'soar', title: 'Python SOAR', sub: 'Playbook API' },
  { id: 'containment', title: 'Containment', sub: 'Revoke·Isolate' },
];

const DESKTOP_COLUMNS = 3;

export function SiemSoarTab({ onSelectNode, selectedNodeKey, drawerId }: SiemSoarTabProps) {
  const [scenario, setScenario] = useState<SiemScenarioId>('impossible_travel');
  const [simulation, setSimulation] = useState<SiemSimulationResponse | null>(null);
  const [edgeHeaderLatency, setEdgeHeaderLatency] = useState<number | null>(null);
  const [activeStepIndex, setActiveStepIndex] = useState<number>(-1);
  const [isRunning, setIsRunning] = useState<boolean>(false);
  const [rateLimit, setRateLimit] = useState<ApiRateLimitReadout | undefined>(undefined);

  const executeSimulation = async (targetScenario: SiemScenarioId) => {
    setIsRunning(true);
    setActiveStepIndex(0);
    const result = await runSiemSimulation(targetScenario);
    setSimulation(result.data);
    setEdgeHeaderLatency(result.headerEdgeLatencyMs);
    setRateLimit(result.rateLimit);
  };

  useEffect(() => {
    void executeSimulation('impossible_travel');
  }, []);

  useEffect(() => {
    if (!simulation) {
      return;
    }
    setActiveStepIndex(0);
    const totalStages = simulation.stages.length;
    let current = 0;

    const timer = window.setInterval(() => {
      current += 1;
      if (current >= totalStages) {
        setActiveStepIndex(totalStages - 1);
        setIsRunning(false);
        window.clearInterval(timer);
      } else {
        setActiveStepIndex(current);
      }
    }, 420);

    return () => window.clearInterval(timer);
  }, [simulation]);

  const handleScenarioClick = (nextScenario: SiemScenarioId) => {
    setScenario(nextScenario);
    void executeSimulation(nextScenario);
  };

  const visibleStages = simulation
    ? simulation.stages.slice(0, Math.max(1, activeStepIndex + 1))
    : [];

  const nodeTone = (idx: number, reached: boolean): NodeStatusTone => {
    if (!reached) return 'neutral';
    if (idx >= 4) return 'pass';
    if (idx === 2 || idx === 3) return 'warn';
    return 'info';
  };

  const nodeLabel = (idx: number, reached: boolean): string => {
    if (!reached) return 'STANDBY';
    if (idx >= 4) return 'CONTAINED';
    if (idx === 2 || idx === 3) return 'TRIAGE';
    return 'ACTIVE';
  };

  return (
    <div className="space-y-6">
      {/* Scenario segmented control & action row */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="segmented-track" role="group" aria-label="SIEM scenario selection">
          {SCENARIO_OPTIONS.map((opt) => {
            const active = scenario === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => handleScenarioClick(opt.id)}
                aria-pressed={active}
                className={`segmented-item ${active ? 'segmented-item-active' : ''}`}
              >
                <span>{opt.label}</span>
                <span className="badge-static">{opt.badge}</span>
              </button>
            );
          })}
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={() => void executeSimulation(scenario)}
            disabled={isRunning}
            className="btn-primary"
          >
            <Play className="h-4 w-4" aria-hidden="true" />
            {isRunning ? 'Streaming Telemetry...' : 'Re-Run Simulation'}
          </button>

          {simulation && (
            <div className="flex flex-wrap items-center gap-3 text-xs text-ink-muted">
              <span className="inline-flex items-center gap-1">
                <Zap className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
                PoP {simulation.edgeColo}:
                <strong className="text-ink">
                  {(edgeHeaderLatency ?? simulation.edgeLatencyMs).toFixed(2)}ms
                </strong>
              </span>
              <span aria-hidden="true">•</span>
              <span className="inline-flex items-center gap-1">
                <Clock className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
                MTTR: <strong className="text-ink">{simulation.mttrSeconds}s</strong>
              </span>
              <span className="hidden text-ink-subtle sm:inline">
                (vs {simulation.manualBaselineMinutes}m manual)
              </span>
              {rateLimit && (
                <>
                  <span aria-hidden="true">•</span>
                  <span className="hidden font-mono text-ink-subtle md:inline">
                    KV RL: {rateLimit.remaining}/{rateLimit.limit}
                  </span>
                </>
              )}
            </div>
          )}
        </div>
      </div>

      {/* Pipeline diagram */}
      <div className="rounded-xl border border-hairline bg-well/50 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm text-ink-muted">
          <span>
            Live SecOps Pipeline —{' '}
            <strong className="text-ink">{simulation?.alertId ?? 'INITIALIZING'}</strong>{' '}
            <span className="text-ink-subtle">
              ({simulation?.scenarioTitle ?? 'Loading scenario...'})
            </span>
          </span>
        </div>

        <div className="helper-banner mb-4">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
          <span>Klik kartu tahap untuk membuka rationale &amp; kontrol keamanannya.</span>
        </div>

        <div className="grid grid-cols-1 gap-y-4 md:grid-cols-3 md:gap-x-10 md:gap-y-6">
          {SVG_NODES.map((node, idx) => {
            const reached = activeStepIndex >= idx;
            const isRowEnd = (idx + 1) % DESKTOP_COLUMNS === 0;
            const isSelected = selectedNodeKey === `siem:${node.id}`;
            return (
              <div key={node.id} className="relative">
                <NodeCard
                  index={idx + 1}
                  title={node.title}
                  subtitle={node.sub}
                  statusLabel={nodeLabel(idx, reached)}
                  statusTone={nodeTone(idx, reached)}
                  isSelected={isSelected}
                  onClick={() => onSelectNode(`siem:${node.id}`)}
                  drawerId={drawerId}
                />

                {idx < SVG_NODES.length - 1 && (
                  <div className="flex justify-center py-1 md:hidden">
                    <FlowConnector orientation="vertical" state={reached ? 'active' : 'idle'} />
                  </div>
                )}
                {idx < SVG_NODES.length - 1 && !isRowEnd && (
                  <div className="absolute left-full top-1/2 z-10 hidden -translate-y-1/2 md:block">
                    <FlowConnector orientation="horizontal" state={reached ? 'active' : 'idle'} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Telemetry console + AI triage */}
      {simulation && (
        <div className="grid gap-5 lg:grid-cols-12">
          <div className="overflow-hidden rounded-xl border border-hairline lg:col-span-7">
            <div className="console-header">
              <span className="inline-flex items-center gap-2">
                <Terminal className="h-4 w-4" aria-hidden="true" />
                Live Pipeline Telemetry ({visibleStages.length}/{simulation.stages.length})
              </span>
              <span className="text-console-muted">Sim ID: {simulation.simulationId}</span>
            </div>
            <div className="max-h-[410px] space-y-3 overflow-y-auto bg-console p-3.5 font-mono text-xs">
              {visibleStages.map((stg) => {
                const tone =
                  stg.status === 'contained'
                    ? 'badge-pass'
                    : stg.status === 'critical'
                    ? 'badge-crit'
                    : stg.status === 'warning'
                    ? 'badge-warn'
                    : 'badge-info';

                return (
                  <div key={stg.stageId} className="rounded-lg border border-white/10 bg-console-panel p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-semibold text-console-text">{stg.stageName}</span>
                      <div className="flex items-center gap-2">
                        <span className="text-console-muted">+{stg.timestampOffsetMs}ms</span>
                        <span className={`badge-static ${tone}`}>{stg.status}</span>
                      </div>
                    </div>
                    <p className="mt-1.5 font-sans text-sm leading-relaxed text-console-text">
                      {stg.summary}
                    </p>
                    <pre className="mt-2 overflow-x-auto rounded border border-white/10 bg-black/40 p-2.5 text-xs text-slate-300">
                      {JSON.stringify(stg.rawEvent, null, 2)}
                    </pre>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="space-y-4 lg:col-span-5">
            <div className="panel-card border-warn-bd">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2.5">
                <div className="flex items-center gap-2 text-sm font-bold text-ink">
                  <Bot className="h-4 w-4 text-warn-fg" aria-hidden="true" />
                  AI Security Copilot Triage
                </div>
                <span className="badge-static badge-warn">
                  Confidence {simulation.aiTriage.confidenceScore}% · FP{' '}
                  {simulation.aiTriage.falsePositiveLikelihood}
                </span>
              </div>

              <p className="mt-3 text-sm leading-relaxed text-ink-body">
                {simulation.aiTriage.executiveSummary}
              </p>

              <div className="mt-3 flex flex-wrap gap-1.5">
                {simulation.aiTriage.mitreTechniques.map((tech) => (
                  <span key={tech} className="badge-static badge-crit">
                    <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                    {tech}
                  </span>
                ))}
              </div>

              <div className="mt-3 space-y-1 border-t border-hairline pt-2.5">
                <div className="text-xs font-semibold uppercase text-ink-muted">
                  Hardening Recommendations
                </div>
                {simulation.aiTriage.recommendedActions.map((rec) => (
                  <div key={rec} className="flex items-start gap-1.5 text-sm text-ink-body">
                    <span className="mt-0.5 text-ink-subtle" aria-hidden="true">
                      ▸
                    </span>
                    <span>{rec}</span>
                  </div>
                ))}
              </div>
            </div>

            <div className="panel-card border-pass-bd">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-hairline pb-2.5">
                <div className="flex items-center gap-2 text-sm font-bold text-ink">
                  <ShieldCheck className="h-4 w-4 text-pass-fg" aria-hidden="true" />
                  Python SOAR Containment Verification
                </div>
                <span className="badge-static badge-pass">MTTR {simulation.mttrSeconds}s</span>
              </div>

              <div className="mt-3 space-y-2.5">
                {simulation.containmentActions.map((act) => (
                  <div key={act.action} className="rounded-lg border border-hairline bg-well/40 p-3 text-sm">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 font-semibold text-ink">
                        <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-pass-fg" aria-hidden="true" />
                        {act.action}
                      </span>
                      <span className="badge-static badge-pass">
                        {act.status} ({act.executionMs}ms)
                      </span>
                    </div>
                    <div className="mt-1 font-mono text-xs text-ink-muted">
                      Target: <span className="text-ink-body">{act.target}</span>
                    </div>
                    <div className="font-mono text-xs text-ink-subtle">fn: {act.playbookModule}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
