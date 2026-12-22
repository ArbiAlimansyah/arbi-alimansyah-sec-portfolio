import { useState } from 'react';
import {
  CheckCircle2,
  Fingerprint,
  Globe,
  Info,
  Key,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  XCircle,
} from 'lucide-react';
import type {
  EdgeTelemetryResponse,
  ZtnaEvaluationStep,
  ZtnaNodeId,
  ZtnaSessionMode,
} from '../../types/telemetry';
import { FlowConnector } from '../ui/FlowConnector';
import { NodeCard, type NodeStatusTone } from '../ui/NodeCard';

interface ZeroTrustCloudTabProps {
  telemetry: EdgeTelemetryResponse | null;
  onSelectNode: (nodeKey: string) => void;
  selectedNodeKey: string | null;
  drawerId: string;
}

const ZTNA_SVG_NODES: {
  id: ZtnaNodeId;
  title: string;
  sub: string;
}[] = [
  { id: 'identity', title: 'Identity', sub: 'Human & Workload' },
  { id: 'posture', title: 'SSO + MFA + Posture', sub: 'FIDO2 · EDR · TPM' },
  { id: 'ztna_broker', title: 'Cloudflare ZTNA', sub: 'Edge Policy Broker' },
  { id: 'pam_kms', title: 'PAM + KMS/mTLS', sub: 'JIT Certs · Vault' },
  { id: 'multicloud', title: 'Multi-Cloud Enclaves', sub: 'AWS·Azure·AliCloud' },
];

const DESKTOP_COLUMNS = 5;

function stepTone(status: ZtnaEvaluationStep['status']): NodeStatusTone {
  switch (status) {
    case 'VERIFIED':
      return 'pass';
    case 'WARNING':
      return 'warn';
    case 'BLOCKED':
      return 'crit';
    default:
      return 'neutral';
  }
}

export function ZeroTrustCloudTab({
  telemetry,
  onSelectNode,
  selectedNodeKey,
  drawerId,
}: ZeroTrustCloudTabProps) {
  const [sessionMode, setSessionMode] = useState<ZtnaSessionMode>('verified');

  const colo = telemetry?.colo ?? 'CGK';
  const country = telemetry?.country ?? 'ID';
  const tlsVersion = telemetry?.tlsVersion ?? 'TLSv1.3';
  const httpProto = telemetry?.httpProtocol ?? 'HTTP/3';
  const asn = telemetry?.asn ?? 13335;
  const isp = telemetry?.asOrganization ?? 'Cloudflare Edge Network';

  const isVerified = sessionMode === 'verified';

  const steps: ZtnaEvaluationStep[] = isVerified
    ? [
        {
          nodeId: 'identity',
          title: 'Human / Non-Human Identity Assertion',
          status: 'VERIFIED',
          detail: `Principal sr.cloud.arch@enterprise-ref.example requesting JIT access from ${country} (AS${asn} · ${isp}).`,
          policyRule: 'ZT-ID-001: Active HRIS status + zero standing admin privileges verified.',
        },
        {
          nodeId: 'posture',
          title: 'SSO + FIDO2 Passkey + Device Posture Check',
          status: 'VERIFIED',
          detail:
            'Hardware-backed WebAuthn Passkey verified; WARP posture confirms active EDR daemon, disk encryption, and MDM TPM client certificate.',
          policyRule: 'ZT-POSTURE-004: require(fido2_mfa && edr_healthy && tpm_cert_bound)',
        },
        {
          nodeId: 'ztna_broker',
          title: `Cloudflare Edge / ZTNA Policy Broker (PoP ${colo})`,
          status: 'VERIFIED',
          detail: `Evaluated live transport (${httpProto} / ${tlsVersion}) at PoP ${colo}. Micro-perimeter tunnel authorized exclusively to PAM API Gateway (0 inbound public firewall ports).`,
          policyRule: `ZT-EDGE-012 (${colo}): ALLOW app=pam-k8s-gateway | DENY lateral_subnet_scan`,
        },
        {
          nodeId: 'pam_kms',
          title: 'PAM Vault JIT Elevation + KMS/mTLS API Gateway',
          status: 'VERIFIED',
          detail:
            'Issued ephemeral short-lived SSH/K8s certificate (TTL: 45m) with session audit logging and mTLS 1.3 client-pinned transport.',
          policyRule: 'PAM-JIT-009: Ephemeral lease issued; standing secret exposure = 0.',
        },
        {
          nodeId: 'multicloud',
          title: 'AWS · Azure · AliCloud Regulated Workloads',
          status: 'VERIFIED',
          detail:
            'Scoped least-privilege session connected to isolated production enclave via private outbound connector with CSPM & DLP guardrails active.',
          policyRule: 'CLOUD-ENCLAVE-021: VPC Endpoint enforced + KMS CMK audit active.',
        },
      ]
    : [
        {
          nodeId: 'identity',
          title: 'Human / Non-Human Identity Assertion',
          status: 'WARNING',
          detail: `Principal contractor.ops@partner-ref.example attempting direct production DB & IAM privilege escalation from ${country} (AS${asn}).`,
          policyRule: 'ZT-ID-001: Principal holds standard tier only — unauthorized admin scope requested.',
        },
        {
          nodeId: 'posture',
          title: 'SSO + MFA + Device Posture Check',
          status: 'WARNING',
          detail:
            'Valid SSO token presented, but endpoint failed Device Posture: unmanaged host missing MDM TPM client certificate and EDR sensor inactive.',
          policyRule: 'ZT-POSTURE-004: posture_failure(mdm_tpm_cert=MISSING, edr_sensor=INACTIVE)',
        },
        {
          nodeId: 'ztna_broker',
          title: `Cloudflare Edge / ZTNA Policy Broker (PoP ${colo})`,
          status: 'BLOCKED',
          detail: `DYNAMICALLY BLOCKED AT EDGE PoP ${colo}: Untrusted device + privilege escalation attempt denied with HTTP 403 Zero-Trust Policy Block and streamed to SIEM.`,
          policyRule: `ZT-EDGE-DENY-99 (${colo}): TERMINATE_AT_EDGE & FORWARD_EVENT_TO_SIEM`,
        },
        {
          nodeId: 'pam_kms',
          title: 'PAM Vault + KMS/mTLS API Gateway',
          status: 'UNREACHABLE',
          detail:
            'Protected behind ZTNA Edge Broker. Request terminated at Cloudflare edge prior to touching PAM vault or internal mTLS gateway.',
          policyRule: 'DARK-CLOUD-PERIMETER: Zero direct public ingress routes exist.',
        },
        {
          nodeId: 'multicloud',
          title: 'AWS · Azure · AliCloud Regulated Workloads',
          status: 'UNREACHABLE',
          detail:
            'Zero workload packets traversed into AWS, Azure, or AliCloud enclaves. Lateral movement surface completely unexposed.',
          policyRule: 'BLAST-RADIUS-ZERO: Protected enclave isolated from untrusted device.',
        },
      ];

  const siemForwardedEvent = {
    schema: 'OCSF-1.1.0',
    source: `cloudflare-ztna-broker-${colo.toLowerCase()}`,
    decision: isVerified ? 'ALLOW_JIT_LEAST_PRIVILEGE' : 'DENY_UNTRUSTED_POSTURE_PRIV_ESC',
    visitor_edge_context: {
      colo,
      country,
      http_protocol: httpProto,
      tls_version: tlsVersion,
      asn,
      as_org: isp,
    },
    device_posture: isVerified
      ? { fido2_passkey: true, edr_active: true, mdm_tpm_cert: 'VALID' }
      : { fido2_passkey: false, edr_active: false, mdm_tpm_cert: 'MISSING' },
    pam_lease: isVerified ? 'ephemeral-cert-ttl-45m' : null,
    siem_alert_triggered: !isVerified,
    soar_followup: isVerified ? 'NONE' : 'pb_quarantine_partner_token_and_notify_soc.py',
  };

  return (
    <div className="space-y-6">
      {/* Session mode segmented control + live context */}
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="segmented-track" role="group" aria-label="Zero trust session mode">
          <button
            type="button"
            onClick={() => setSessionMode('verified')}
            aria-pressed={isVerified}
            className={`segmented-item ${isVerified ? 'segmented-item-active' : ''}`}
          >
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
            Verified JIT PAM Session
          </button>
          <button
            type="button"
            onClick={() => setSessionMode('untrusted')}
            aria-pressed={!isVerified}
            className={`segmented-item ${!isVerified ? 'segmented-item-active' : ''}`}
          >
            <ShieldAlert className="h-4 w-4" aria-hidden="true" />
            Untrusted Device (Edge Blocked)
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs text-ink-muted">
          <Globe className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
          <span>Live Edge Context:</span>
          <span className="badge-static">
            {colo} ({country}) · {tlsVersion} · AS{asn}
          </span>
        </div>
      </div>

      {/* Diagram */}
      <div className="rounded-xl border border-hairline bg-well/50 p-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2 text-sm text-ink-muted">
          <span className="inline-flex items-center gap-1.5">
            <Fingerprint className="h-3.5 w-3.5 text-ink-subtle" aria-hidden="true" />
            Zero-Trust Access Broker —{' '}
            {isVerified ? (
              <strong className="text-pass-fg">TUNNEL ESTABLISHED VIA PoP {colo}</strong>
            ) : (
              <strong className="text-crit-fg">
                TERMINATED AT ZTNA BROKER ({colo}) &amp; STREAMED TO SIEM
              </strong>
            )}
          </span>
        </div>

        <div className="helper-banner mb-4">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-ink-muted" aria-hidden="true" />
          <span>Klik pilar Zero-Trust untuk membuka kontrol IAM/PAM/Cloud-nya.</span>
        </div>

        <div className="grid grid-cols-1 gap-y-4 xl:grid-cols-5 xl:gap-x-10 xl:gap-y-6">
          {ZTNA_SVG_NODES.map((node, idx) => {
            const step = steps[idx];
            const isRowEnd = (idx + 1) % DESKTOP_COLUMNS === 0;
            const isSelected = selectedNodeKey === `ztna:${node.id}`;
            const flowState =
              step.status === 'VERIFIED'
                ? 'active'
                : step.status === 'BLOCKED'
                ? 'blocked'
                : 'idle';

            return (
              <div key={node.id} className="relative">
                <NodeCard
                  index={idx + 1}
                  title={node.title}
                  subtitle={node.sub}
                  statusLabel={step.status}
                  statusTone={stepTone(step.status)}
                  isSelected={isSelected}
                  onClick={() => onSelectNode(`ztna:${node.id}`)}
                  drawerId={drawerId}
                />

                {idx < ZTNA_SVG_NODES.length - 1 && (
                  <div className="flex justify-center py-1 xl:hidden">
                    <FlowConnector orientation="vertical" state={flowState} />
                  </div>
                )}
                {idx < ZTNA_SVG_NODES.length - 1 && !isRowEnd && (
                  <div className="absolute left-full top-1/2 z-10 hidden -translate-y-1/2 xl:block">
                    <FlowConnector orientation="horizontal" state={flowState} />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>

      {/* Step-by-step policy evaluation & JSON audit */}
      <div className="grid gap-5 lg:grid-cols-12">
        <div className="space-y-2.5 lg:col-span-7">
          {steps.map((step, idx) => {
            const isSelected = selectedNodeKey === `ztna:${step.nodeId}`;
            return (
              <button
                key={step.nodeId}
                type="button"
                onClick={() => onSelectNode(`ztna:${step.nodeId}`)}
                aria-expanded={isSelected}
                aria-controls={drawerId}
                className={`group w-full rounded-xl border bg-surface p-3.5 text-left shadow-2xs transition hover:border-action/50 hover:shadow-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-action focus-visible:ring-offset-2 focus-visible:ring-offset-canvas ${
                  isSelected ? 'border-action ring-2 ring-action/30' : 'border-hairline'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 text-sm font-bold text-ink">
                    {step.status === 'VERIFIED' ? (
                      <CheckCircle2 className="h-4 w-4 text-pass-fg" aria-hidden="true" />
                    ) : step.status === 'BLOCKED' ? (
                      <XCircle className="h-4 w-4 text-crit-fg" aria-hidden="true" />
                    ) : (
                      <Key className="h-4 w-4 text-warn-fg" aria-hidden="true" />
                    )}
                    <span className="font-mono text-xs text-ink-subtle">
                      {String(idx + 1).padStart(2, '0')}
                    </span>
                    {step.title}
                  </span>
                  <span className={`badge-static ${stepTone(step.status)}`}>{step.status}</span>
                </div>

                <p className="mt-1.5 text-sm leading-relaxed text-ink-body">{step.detail}</p>
                <div className="mt-2 rounded-lg bg-well px-2.5 py-1.5 font-mono text-xs text-ink-muted">
                  {step.policyRule}
                </div>
                <span className="mt-2 inline-block text-xs font-semibold text-action transition-transform group-hover:translate-x-0.5">
                  Inspect ↗
                </span>
              </button>
            );
          })}
        </div>

        <div className="lg:col-span-5">
          <div className="overflow-hidden rounded-xl border border-hairline">
            <div className="console-header">
              <span className="inline-flex items-center gap-2">
                <Terminal className="h-4 w-4" aria-hidden="true" />
                ZTNA Broker → SIEM Audit Payload
              </span>
              <span className="text-console-muted">request.cf bound</span>
            </div>
            <pre className="max-h-[420px] overflow-auto bg-console p-3.5 font-mono text-xs leading-relaxed text-slate-300">
              {JSON.stringify(siemForwardedEvent, null, 2)}
            </pre>
          </div>

          <p className="mt-3 text-sm leading-relaxed text-ink-muted">
            Notice how your live Cloudflare Edge attributes (
            <code className="rounded bg-well px-1 py-0.5 font-mono text-xs text-ink">{colo}</code>,{' '}
            <code className="rounded bg-well px-1 py-0.5 font-mono text-xs text-ink">
              {tlsVersion}
            </code>
            ,{' '}
            <code className="rounded bg-well px-1 py-0.5 font-mono text-xs text-ink">AS{asn}</code>)
            feed directly into the simulated Policy Enforcement Point—demonstrating how modern ZTNA
            eliminates legacy Layer-3 VPN lateral movement across AWS, Azure, and AliCloud.
          </p>
        </div>
      </div>
    </div>
  );
}
