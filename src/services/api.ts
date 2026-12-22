import type {
  ApiRateLimitReadout,
  ContactDispatchResponse,
  ContactRequestPayload,
  ContactSecurityConfig,
  EdgeSecurityAuditResponse,
  EdgeTelemetryResponse,
  GitlabSimulationMode,
  GitlabSimulationResponse,
  SecurityAuditCheck,
  SiemScenarioId,
  SiemSimulationResponse,
} from '../types/telemetry';

export interface EdgeApiResult<T> {
  data: T;
  headerEdgeLatencyMs: number | null;
  architectureHeader: string;
  rateLimit?: ApiRateLimitReadout;
}

function parseLatencyHeader(headers: Headers, fallbackMs: number): number {
  const raw = headers.get('x-edge-latency-ms');
  if (!raw) {
    return fallbackMs;
  }
  const parsed = Number.parseFloat(raw);
  return Number.isFinite(parsed) ? parsed : fallbackMs;
}

function parseRateLimitHeaders(headers: Headers): ApiRateLimitReadout | undefined {
  const limit = Number.parseInt(headers.get('x-ratelimit-limit') ?? '', 10);
  const remaining = Number.parseInt(headers.get('x-ratelimit-remaining') ?? '', 10);
  const windowSeconds = Number.parseInt(headers.get('x-ratelimit-window') ?? '', 10);
  if (!Number.isFinite(limit) || !Number.isFinite(remaining)) {
    return undefined;
  }
  return {
    limit,
    remaining,
    windowSeconds: Number.isFinite(windowSeconds) ? windowSeconds : 60,
  };
}

// -----------------------------------------------------------------------------
// Local Vite Dev Fallbacks (Used automatically if Wrangler is not running)
// -----------------------------------------------------------------------------
function createLocalEdgeTelemetryFallback(): EdgeTelemetryResponse {
  return {
    colo: 'CGK',
    country: 'ID',
    city: 'Jakarta',
    region: 'Jakarta',
    tlsVersion: 'TLSv1.3',
    tlsCipher: 'AEAD-AES256-GCM-SHA384',
    httpProtocol: 'HTTP/3',
    asn: 13335,
    asOrganization: 'Cloudflare Edge Sim (Local Vite Dev)',
    rayId: `vite-dev-${Math.random().toString(16).slice(2, 10)}`,
    securityHeaders: {
      csp: 'ENFORCED',
      hsts: 'ENFORCED',
      xFrameOptions: 'DENY',
      xContentTypeOptions: 'nosniff',
      architectureHeader: 'Zero-Trust-Edge',
    },
    edgeLatencyMs: 0.42,
    timestamp: new Date().toISOString(),
    isLocalFallback: true,
  };
}

function createLocalSiemFallback(scenario: SiemScenarioId): SiemSimulationResponse {
  const titles: Record<SiemScenarioId, { title: string; alertId: string; mttr: number }> = {
    impossible_travel: {
      title: 'Impossible Travel + OAuth Refresh Token Replay',
      alertId: 'ALT-IAM-2026-8841',
      mttr: 14.2,
    },
    priv_account_creation: {
      title: 'Unauthorized Cloud Admin & UID-0 Bastion Account Creation',
      alertId: 'ALT-PAM-2026-5519',
      mttr: 11.8,
    },
    cloud_storage_exfil: {
      title: 'Anomalous Mass Cloud Object Storage Exfiltration (PII Vault)',
      alertId: 'ALT-DLP-2026-3107',
      mttr: 9.6,
    },
  };
  const meta = titles[scenario];

  return {
    simulationId: `local-${scenario.slice(0, 6)}`,
    scenario,
    scenarioTitle: meta.title,
    alertId: meta.alertId,
    edgeColo: 'CGK',
    edgeLatencyMs: 0.58,
    mttrSeconds: meta.mttr,
    manualBaselineMinutes: 45,
    stages: [
      {
        stageId: 'sources',
        stageName: 'Endpoints / Cloud / IdP / APIs',
        timestampOffsetMs: 0,
        status: 'warning',
        summary: `High-risk synthetic event stream emitted for scenario [${meta.title}].`,
        rawEvent: { schema: 'OCSF-1.1.0', scenario, origin_colo: 'CGK', synthetic: true },
      },
      {
        stageId: 'ingestion',
        stageName: 'Custom REST API Ingestion',
        timestampOffsetMs: 150,
        status: 'info',
        summary: 'Normalized OCSF payload, scrubbed PII tokens, and enriched GeoIP/ASN/DLP labels.',
        rawEvent: { collector: 'ingest-edge-cgk', schema_check: 'PASSED', dlp_enriched: true },
      },
      {
        stageId: 'siem',
        stageName: 'SIEM Correlation Engine',
        timestampOffsetMs: 530,
        status: 'critical',
        summary: 'Cross-domain correlation rule matched anomalous identity + resource access pattern.',
        rawEvent: { risk_score: 96, pam_checkout_active: false, sla: 'P1_CRITICAL' },
      },
      {
        stageId: 'ai_copilot',
        stageName: 'AI Security Copilot Triage',
        timestampOffsetMs: 1840,
        status: 'critical',
        summary: 'AI Copilot verified threat indicators against internal runbooks (98% confidence).',
        rawEvent: { confidence: 0.98, fp_likelihood: 'VERY_LOW', playbook_selected: true },
      },
      {
        stageId: 'soar',
        stageName: 'Automated Python SOAR Playbook',
        timestampOffsetMs: 4120,
        status: 'contained',
        summary: 'Executed idempotent Python containment connectors across IdP, Cloud IAM/KMS & WAF.',
        rawEvent: { session_revoked: true, waf_block_applied: true, kms_grants_locked: true },
      },
      {
        stageId: 'containment',
        stageName: 'Containment: Isolate / Revoke / Alert SOC',
        timestampOffsetMs: Math.round(meta.mttr * 1000),
        status: 'contained',
        summary: `Threat neutralized in ${meta.mttr}s with zero unauthorized data egress; SOC dossier dispatched.`,
        rawEvent: { exfiltrated_bytes: 0, mttr_seconds: meta.mttr, status: 'CONTAINED' },
      },
    ],
    aiTriage: {
      confidenceScore: 98,
      severity: 'CRITICAL',
      mitreTactics: ['TA0001 Initial Access', 'TA0004 Privilege Escalation', 'TA0010 Exfiltration'],
      mitreTechniques: ['T1078.004 Cloud Accounts', 'T1528 Steal Application Access Token'],
      executiveSummary: `Synthetic reference simulation (${meta.title}): Anomalous non-compliant session attempted sensitive workload actions outside approved PAM/VPC guardrails. Automated SOAR containment revoked active credentials prior to impact.`,
      recommendedActions: [
        'Enforce phishing-resistant FIDO2/WebAuthn + mTLS device certificate binding.',
        'Lock sensitive cloud APIs & storage buckets behind private VPC Endpoints and JIT PAM leases.',
      ],
      falsePositiveLikelihood: 'VERY_LOW',
    },
    containmentActions: [
      {
        action: 'Revoke Active Tokens & Quarantine Principal',
        target: 'synthetic-principal@enterprise-ref.example',
        playbookModule: 'soar_identity_guard.revoke_all()',
        status: 'VERIFIED',
        executionMs: 365,
      },
      {
        action: 'Enforce Edge WAF / Cloud IAM Boundary Lock',
        target: '203.0.113.88/32 & Workload Policy',
        playbookModule: 'edge_policy_enforcer.lockdown()',
        status: 'EXECUTED',
        executionMs: 290,
      },
    ],
    timestamp: new Date().toISOString(),
  };
}

function createLocalGitlabFallback(mode: GitlabSimulationMode): GitlabSimulationResponse {
  const isClean = mode === 'clean';
  return {
    pipelineId: isClean ? 'gl-pipe-94820' : 'gl-pipe-94821',
    mode,
    mrIid: isClean ? '!418' : '!419',
    mrTitle: isClean
      ? 'feat(payment-api): enforce mTLS client cert binding & JWE payload tokenization'
      : 'hotfix(storage-sync): add partner settlement export job & bucket config',
    commitSha: isClean ? '8c4e91a2' : 'e31b07f9',
    branch: isClean ? 'feat/mtls-payment-tokenization' : 'hotfix/partner-export-bucket',
    overallStatus: isClean ? 'DEPLOYED' : 'BLOCKED_BY_SECURITY_GATE',
    edgeColo: 'CGK',
    edgeLatencyMs: 0.49,
    sbomPackagesAudited: isClean ? 148 : 151,
    stages: [
      {
        stageId: 'mr_trigger',
        name: 'GitLab MR',
        tool: 'Signed Commit & Webhook Trigger',
        status: 'passed',
        durationSec: 1.3,
        findingsCount: 0,
        consoleLogs: ['[git-verify] Branch checkout & commit attestation complete.'],
      },
      {
        stageId: 'secret_scan',
        name: 'Secret Scan',
        tool: 'GitLab Secret Detection (Gitleaks)',
        status: isClean ? 'passed' : 'failed',
        durationSec: 4.0,
        findingsCount: isClean ? 0 : 1,
        consoleLogs: [
          isClean
            ? '[gitleaks] 0 leaked credentials detected.'
            : '[gitleaks] CRITICAL: Hardcoded Cloud Key in partnerSettlementSync.ts:24 (AKIA****REDACTED)',
        ],
      },
      {
        stageId: 'sast',
        name: 'SAST',
        tool: 'Semgrep Pro AST Analysis',
        status: 'passed',
        durationSec: 9.4,
        findingsCount: 0,
        consoleLogs: ['[semgrep] 0 blocking AST taint vulnerabilities across TypeScript modules.'],
      },
      {
        stageId: 'sca_sbom',
        name: 'SCA & SBOM',
        tool: 'Trivy FS + CycloneDX v1.5',
        status: isClean ? 'passed' : 'failed',
        durationSec: 7.6,
        findingsCount: isClean ? 0 : 1,
        consoleLogs: [
          isClean
            ? '[cyclonedx] 148 packages audited (0 High/Critical CVEs).'
            : '[trivy] CRITICAL CVE-2024-39338 (CVSS 9.8) in legacy-xml-signer@1.2.0',
        ],
      },
      {
        stageId: 'opa_iac',
        name: 'Policy-as-Code (OPA/IaC)',
        tool: 'Conftest Rego + Checkov',
        status: isClean ? 'passed' : 'failed',
        durationSec: 4.9,
        findingsCount: isClean ? 0 : 1,
        consoleLogs: [
          isClean
            ? '[opa] 34/34 Rego cloud & edge security policies passed.'
            : '[opa] FAIL: settlement_bucket.tf sets public-read ACL & missing KMS CMK.',
        ],
      },
      {
        stageId: 'dast',
        name: 'DAST',
        tool: 'OWASP ZAP Ephemeral API Scan',
        status: isClean ? 'passed' : 'skipped',
        durationSec: isClean ? 15.8 : 0,
        findingsCount: 0,
        consoleLogs: [
          isClean
            ? '[zap] CSP, HSTS, and OpenAPI fuzz checks passed.'
            : '[zap] Skipped preview deployment due to upstream Shift-Left failures.',
        ],
      },
      {
        stageId: 'security_gate',
        name: 'Security Gate',
        tool: 'Zero-Vulnerability Merge Gate',
        status: isClean ? 'passed' : 'blocked',
        durationSec: 1.0,
        findingsCount: isClean ? 0 : 3,
        consoleLogs: [
          isClean
            ? '[sec-gate] APPROVED — Promoting immutable artifact.'
            : '[sec-gate] BLOCKED — 2 CRITICAL & 1 HIGH violation locked GitLab Merge button.',
        ],
      },
      {
        stageId: 'prod_deploy',
        name: 'Prod Deploy',
        tool: 'Cloudflare Wrangler Rollout',
        status: isClean ? 'passed' : 'skipped',
        durationSec: isClean ? 6.1 : 0,
        findingsCount: 0,
        consoleLogs: [
          isClean
            ? '[wrangler] Deployed to Zero-Trust Edge; post-deploy CSP probe GREEN.'
            : '[deploy] Aborted prior to production rollout.',
        ],
      },
    ],
    findings: isClean
      ? []
      : [
          {
            id: 'SEC-SECRET-001',
            stageId: 'secret_scan',
            scanner: 'GitLab Secret Detection (Gitleaks)',
            severity: 'CRITICAL',
            title: 'Hardcoded Cloud Storage Access Key & Secret in Source File',
            location: 'src/integrations/partnerSettlementSync.ts:24',
            identifier: 'CWE-798',
            remediation: 'Revoke keypair immediately and federate via Workload OIDC / PAM Vault.',
          },
          {
            id: 'SEC-SCA-002',
            stageId: 'sca_sbom',
            scanner: 'Trivy SCA & CycloneDX Audit',
            severity: 'CRITICAL',
            title: 'Critical RCE / SSRF in Transitive XML Signer Dependency',
            location: 'package-lock.json -> legacy-xml-signer@1.2.0',
            identifier: 'CVE-2024-39338 (CVSS 9.8)',
            remediation: 'Upgrade to @enterprise-sec/xmldsig@3.4.2+ and regenerate CycloneDX SBOM.',
          },
          {
            id: 'SEC-OPA-003',
            stageId: 'opa_iac',
            scanner: 'OPA Conftest (Rego Cloud Storage Benchmark)',
            severity: 'HIGH',
            title: 'Object Storage Bucket Provisioned with Public-Read ACL & No KMS Key',
            location: 'infra/terraform/settlement_bucket.tf:31',
            identifier: 'OPA-CLOUD-STORAGE-004 / ISO 27001 A.8.24',
            remediation: 'Enforce acl="private", block_public_access=true, and bind KMS CMK.',
          },
        ],
    runnerLogs: isClean
      ? [
          'Running with gitlab-runner 17.7.0 (executor: kubernetes-isolated-secops)',
          '[PASS] Commit signature verified | MR !418',
          '[PASS] Secret Detection (Gitleaks): 0 leaks found',
          '[PASS] SAST (Semgrep): 0 findings across 48 files',
          '[PASS] SCA & SBOM (Trivy + CycloneDX): 148 packages clean',
          '[PASS] OPA Policy-as-Code: 34/34 Rego controls compliant',
          '[PASS] DAST (OWASP ZAP): 0 runtime alerts, CSP/HSTS enforced',
          '[SECURITY GATE] APPROVED -> Deployed to Cloudflare Pages Edge (50.1s)',
        ]
      : [
          'Running with gitlab-runner 17.7.0 (executor: kubernetes-isolated-secops)',
          '$ git checkout -q e31b07f9 # MR !419: hotfix/partner-export-bucket',
          '[FAIL] Secret Detection: Hardcoded key in src/integrations/partnerSettlementSync.ts:24',
          '[PASS] SAST Semgrep: 0 AST taint vulnerabilities',
          '[FAIL] SCA Vulnerability: legacy-xml-signer@1.2.0 -> CVE-2024-39338 (CVSS 9.8 CRITICAL)',
          '[FAIL] OPA Policy Violation: settlement_bucket.tf sets acl="public-read" & kms_key_id=null',
          '[SKIP] DAST preview halted to prevent cloud exposure.',
          '[SECURITY GATE] BLOCKED: 3 Shift-Left violations prevented production breach (Exit code 1).',
        ],
    timestamp: new Date().toISOString(),
  };
}

// -----------------------------------------------------------------------------
// Exported Typed Edge API Client Functions
// -----------------------------------------------------------------------------
export async function fetchEdgeTelemetry(): Promise<EdgeApiResult<EdgeTelemetryResponse>> {
  try {
    const res = await fetch('/api/edge-telemetry', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });

    const contentType = res.headers.get('content-type') ?? '';
    if (!res.ok || !contentType.includes('application/json')) {
      throw new Error(`Unexpected response status ${res.status}`);
    }

    const data = (await res.json()) as EdgeTelemetryResponse;
    return {
      data,
      headerEdgeLatencyMs: parseLatencyHeader(res.headers, data.edgeLatencyMs),
      architectureHeader:
        res.headers.get('x-security-architecture') ?? data.securityHeaders.architectureHeader,
    };
  } catch {
    const fallback = createLocalEdgeTelemetryFallback();
    return {
      data: fallback,
      headerEdgeLatencyMs: fallback.edgeLatencyMs,
      architectureHeader: fallback.securityHeaders.architectureHeader,
    };
  }
}

export async function runSiemSimulation(
  scenario: SiemScenarioId
): Promise<EdgeApiResult<SiemSimulationResponse>> {
  try {
    const res = await fetch('/api/simulate-siem', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ scenario }),
    });

    const contentType = res.headers.get('content-type') ?? '';
    if (!res.ok || !contentType.includes('application/json')) {
      throw new Error(`SIEM API error: ${res.status}`);
    }

    const data = (await res.json()) as SiemSimulationResponse;
    return {
      data,
      headerEdgeLatencyMs: parseLatencyHeader(res.headers, data.edgeLatencyMs),
      architectureHeader: res.headers.get('x-security-architecture') ?? 'Zero-Trust-Edge',
      rateLimit: parseRateLimitHeaders(res.headers),
    };
  } catch {
    const fallback = createLocalSiemFallback(scenario);
    return {
      data: fallback,
      headerEdgeLatencyMs: fallback.edgeLatencyMs,
      architectureHeader: 'Zero-Trust-Edge (Vite Dev Sim)',
    };
  }
}

export async function runGitlabSimulation(
  mode: GitlabSimulationMode
): Promise<EdgeApiResult<GitlabSimulationResponse>> {
  try {
    const res = await fetch('/api/simulate-gitlab', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify({ mode }),
    });

    const contentType = res.headers.get('content-type') ?? '';
    if (!res.ok || !contentType.includes('application/json')) {
      throw new Error(`GitLab simulation API error: ${res.status}`);
    }

    const data = (await res.json()) as GitlabSimulationResponse;
    return {
      data,
      headerEdgeLatencyMs: parseLatencyHeader(res.headers, data.edgeLatencyMs),
      architectureHeader: res.headers.get('x-security-architecture') ?? 'Zero-Trust-Edge',
      rateLimit: parseRateLimitHeaders(res.headers),
    };
  } catch {
    const fallback = createLocalGitlabFallback(mode);
    return {
      data: fallback,
      headerEdgeLatencyMs: fallback.edgeLatencyMs,
      architectureHeader: 'Zero-Trust-Edge (Vite Dev Sim)',
    };
  }
}

function createLocalSecurityAuditFallback(): EdgeSecurityAuditResponse {
  const checks: SecurityAuditCheck[] = [
    {
      id: 'transport-tls',
      category: 'Transport',
      title: 'TLS 1.3 negotiated at the edge',
      status: 'pass',
      weight: 12,
      evidence: 'Simulated local posture: TLSv1.3 · AEAD-AES256-GCM-SHA384',
      recommendation: '',
    },
    {
      id: 'hsts',
      category: 'Headers',
      title: 'Strict-Transport-Security (2-year preload)',
      status: 'pass',
      weight: 12,
      evidence: 'max-age=63072000; includeSubDomains; preload (local simulation)',
      recommendation: '',
    },
    {
      id: 'csp-baseline',
      category: 'Browser Isolation',
      title: "CSP deny-by-default (default-src 'none', object-src 'none')",
      status: 'pass',
      weight: 14,
      evidence: "default-src 'none'; frame-ancestors 'none'; object-src 'none' (local simulation)",
      recommendation: '',
    },
    {
      id: 'csp-script-hardening',
      category: 'Browser Isolation',
      title: 'No unsafe-inline / unsafe-eval in script-src',
      status: 'pass',
      weight: 10,
      evidence: "script-src 'self' https://challenges.cloudflare.com (local simulation)",
      recommendation: '',
    },
    {
      id: 'security-txt',
      category: 'Disclosure',
      title: 'RFC 9116 security.txt published',
      status: 'warn',
      weight: 6,
      evidence: 'Local Vite dev has no Pages Function route for /.well-known/security.txt',
      recommendation: 'Deploy to Cloudflare Pages so the static security.txt endpoint is served.',
    },
    {
      id: 'api-isolation',
      category: 'Edge Runtime',
      title: 'JSON API responses locked down (no-store + CSP none)',
      status: 'warn',
      weight: 5,
      evidence: 'Local Vite dev proxy has no Wrangler edge middleware',
      recommendation: 'Run wrangler pages dev or deploy to Cloudflare Pages for live header probes.',
    },
  ];
  const totalWeight = checks.reduce((sum, c) => sum + c.weight, 0);
  const earned = checks.reduce(
    (sum, c) => sum + (c.status === 'pass' ? c.weight : c.status === 'warn' ? c.weight * 0.5 : 0),
    0
  );
  const score = Math.round((earned / totalWeight) * 100);

  return {
    auditId: `local-aud-${Math.random().toString(16).slice(2, 10)}`,
    score,
    grade: 'A',
    passed: checks.filter((c) => c.status === 'pass').length,
    warnings: checks.filter((c) => c.status === 'warn').length,
    failed: 0,
    total: checks.length,
    checks,
    edge: {
      colo: 'CGK',
      country: 'ID',
      tlsVersion: 'TLSv1.3',
      tlsCipher: 'AEAD-AES256-GCM-SHA384',
      httpProtocol: 'HTTP/3',
      rayId: `vite-dev-${Math.random().toString(16).slice(2, 10)}`,
      asn: 13335,
      asOrganization: 'Cloudflare Edge Sim (Local Vite Dev)',
    },
    ttfbMs: 0.4,
    scannedAt: new Date().toISOString(),
    timestamp: new Date().toISOString(),
    isLocalFallback: true,
  };
}

export async function runSecurityAudit(): Promise<EdgeApiResult<EdgeSecurityAuditResponse>> {
  try {
    const res = await fetch('/api/security-audit', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });

    const contentType = res.headers.get('content-type') ?? '';
    if (!res.ok || !contentType.includes('application/json')) {
      throw new Error(`Security audit API error: ${res.status}`);
    }

    const data = (await res.json()) as EdgeSecurityAuditResponse;
    return {
      data,
      headerEdgeLatencyMs: parseLatencyHeader(res.headers, data.ttfbMs),
      architectureHeader: res.headers.get('x-security-architecture') ?? 'Zero-Trust-Edge',
      rateLimit: parseRateLimitHeaders(res.headers),
    };
  } catch {
    const fallback = createLocalSecurityAuditFallback();
    return {
      data: fallback,
      headerEdgeLatencyMs: fallback.ttfbMs,
      architectureHeader: 'Zero-Trust-Edge (Vite Dev Sim)',
    };
  }
}

export async function fetchContactSecurityConfig(): Promise<ContactSecurityConfig> {
  try {
    const res = await fetch('/api/contact', {
      method: 'GET',
      headers: { Accept: 'application/json' },
    });
    const contentType = res.headers.get('content-type') ?? '';
    if (!res.ok || !contentType.includes('application/json')) {
      throw new Error(`Contact config error: ${res.status}`);
    }
    return (await res.json()) as ContactSecurityConfig;
  } catch {
    return {
      ok: true,
      turnstileEnabled: false,
      turnstileSiteKey: '',
      rateLimitEnabled: false,
      contactRateLimit: { maxRequests: 5, windowSeconds: 600 },
      isLocalFallback: true,
    };
  }
}

export async function submitSecureContact(
  payload: ContactRequestPayload
): Promise<ContactDispatchResponse> {
  try {
    const res = await fetch('/api/contact', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
      },
      body: JSON.stringify(payload),
    });

    const contentType = res.headers.get('content-type') ?? '';
    if (!contentType.includes('application/json')) {
      throw new Error('Edge contact function unreachable in standalone static preview.');
    }

    const json = (await res.json()) as ContactDispatchResponse & { error?: string };
    if (!res.ok || !json.ok) {
      throw new Error(json.error ?? 'Validation rejected by Zero-Trust Edge middleware.');
    }
    return json;
  } catch (err) {
    // Only fall back to local simulation if Vite is running without Wrangler
    if (
      err instanceof Error &&
      !err.message.includes('unreachable') &&
      !err.message.includes('Failed to fetch')
    ) {
      throw err;
    }
    return {
      ok: true,
      dispatchId: `MSG-LOCAL-${Math.random().toString(36).slice(2, 8).toUpperCase()}`,
      timestamp: new Date().toISOString(),
      edgeColo: 'CGK',
      turnstileStatus: 'BYPASSED_DEV_SCAFFOLD',
      message: `Local Vite preview validated payload for ${payload.name}. Deploy to Cloudflare Pages for live Workers execution.`,
      securityControls: [
        'Client-Schema-Precheck',
        'HTML-Entity-XSS-Sanitization-Ready',
        'Turnstile-Scaffold-Ready',
      ],
    };
  }
}