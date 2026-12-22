// =============================================================================
// POST /api/simulate-gitlab
// Simulates a Shift-Left GitLab DevSecOps CI/CD Pipeline comparing a hardened
// Merge Request against a Vulnerable Merge Request blocked by Policy-as-Code.
// =============================================================================

import type {
  GitlabFinding,
  GitlabSimulationMode,
  GitlabSimulationRequest,
  GitlabSimulationResponse,
  GitlabStageResult,
} from '../../src/types/telemetry';
import { type EdgeEnv, extractCfMetadata, jsonResponse } from '../_middleware';
import {
  SIMULATION_RATE_LIMIT,
  enforceRateLimit,
  rateLimitExceededMessage,
  rateLimitHeaders,
} from '../_lib/rateLimit';

const VALID_MODES: ReadonlySet<GitlabSimulationMode> = new Set(['clean', 'vulnerable']);

function buildCleanPipeline(colo: string): Omit<
  GitlabSimulationResponse,
  'pipelineId' | 'edgeColo' | 'edgeLatencyMs' | 'timestamp'
> {
  const stages: GitlabStageResult[] = [
    {
      stageId: 'mr_trigger',
      name: 'GitLab MR',
      tool: 'GitLab Webhook & Signed Commit Check',
      status: 'passed',
      durationSec: 1.4,
      findingsCount: 0,
      consoleLogs: [
        '[runner-k8s-01] Checking out 8c4e91a2 on branch feat/mtls-payment-tokenization...',
        '[git-verify] GPG/SSH commit signature verified (key ID: 4F92A11C8E01).',
      ],
    },
    {
      stageId: 'secret_scan',
      name: 'Secret Scan',
      tool: 'GitLab Secret Detection (Gitleaks v8.21)',
      status: 'passed',
      durationSec: 4.2,
      findingsCount: 0,
      consoleLogs: [
        '[gitleaks] Scanning 48 tracked files and MR diff commits...',
        '[gitleaks] 0 hardcoded API keys, private keys, or cloud tokens detected.',
      ],
    },
    {
      stageId: 'sast',
      name: 'SAST',
      tool: 'Semgrep Pro Ruleset (TS / Node / OWASP Top 10)',
      status: 'passed',
      durationSec: 9.8,
      findingsCount: 0,
      consoleLogs: [
        '[semgrep] Running 412 rules (p/typescript, p/owasp-top-ten, p/jwt)...',
        '[semgrep] 0 blocking code vulnerabilities detected. Parameterized queries & JWE verified.',
      ],
    },
    {
      stageId: 'sca_sbom',
      name: 'SCA & SBOM',
      tool: 'Trivy FS + CycloneDX v1.5 SBOM Attestation',
      status: 'passed',
      durationSec: 7.5,
      findingsCount: 0,
      consoleLogs: [
        '[trivy-sca] Audited 148 direct & transitive lockfile dependencies.',
        '[cyclonedx] Generated & signed artifact sbom-cyclonedx-8c4e91a2.json (0 Critical/High CVEs).',
      ],
    },
    {
      stageId: 'opa_iac',
      name: 'Policy-as-Code (OPA/IaC)',
      tool: 'Open Policy Agent (Conftest Rego + Checkov)',
      status: 'passed',
      durationSec: 5.1,
      findingsCount: 0,
      consoleLogs: [
        '[conftest] Evaluating Terraform & Wrangler plans against 34 enterprise Rego policies...',
        '[opa-pass] KMS encryption=true, public_acl=denied, TLS>=1.3, CSP/HSTS headers verified.',
      ],
    },
    {
      stageId: 'dast',
      name: 'DAST',
      tool: 'OWASP ZAP Ephemeral API Security Scan',
      status: 'passed',
      durationSec: 16.4,
      findingsCount: 0,
      consoleLogs: [
        `[zap-api] Probing ephemeral preview edge worker (${colo}) OpenAPI v3 specification...`,
        '[zap-api] Verified HSTS, CSP default-src none, mTLS client-cert rejection, and rate headers.',
      ],
    },
    {
      stageId: 'security_gate',
      name: 'Security Gate',
      tool: 'GitLab Merge Approval & Zero-Vulnerability Policy Gate',
      status: 'passed',
      durationSec: 1.1,
      findingsCount: 0,
      consoleLogs: [
        '[sec-gate] Aggregating SARIF & CycloneDX reports: Critical=0, High=0, PolicyViolations=0.',
        '[sec-gate] STATUS: APPROVED — Release artifact promoted to production rollout.',
      ],
    },
    {
      stageId: 'prod_deploy',
      name: 'Prod Deploy',
      tool: 'Cloudflare Wrangler / Zero-Trust Rollout',
      status: 'passed',
      durationSec: 6.3,
      findingsCount: 0,
      consoleLogs: [
        `[wrangler] Uploading compiled bundle + edge middleware via PoP ${colo}...`,
        '[deploy] Production rollout complete. Post-deploy synthetic health & CSP check: GREEN.',
      ],
    },
  ];

  const runnerLogs: string[] = [
    'Running with gitlab-runner 17.7.0 (executor: kubernetes-isolated-secops)',
    'Preparing environment on hardened rootless runner pod...',
    '$ git checkout -q 8c4e91a2 && verify-commit-signature --strict',
    '[PASS] Commit signature verified | MR !418 (feat/mtls-payment-tokenization)',
    '$ gitleaks detect --source . --redact --exit-code 1',
    '[PASS] Secret Detection: 0 leaks found (4.2s)',
    '$ semgrep scan --config p/owasp-top-ten --config p/typescript --error',
    '[PASS] SAST Semgrep: 0 findings across 48 files (9.8s)',
    '$ trivy fs --severity HIGH,CRITICAL --exit-code 1 . && cyclonedx-npm --output-file sbom.json',
    '[PASS] SCA & SBOM: 148 packages audited, 0 High/Critical CVEs, CycloneDX SBOM archived (7.5s)',
    '$ conftest test infra/tfplan.json wrangler.toml --policy policy/rego/',
    '[PASS] OPA Policy-as-Code: 34/34 Rego controls compliant (5.1s)',
    '$ zap-api-scan.py -t https://mr-418.preview.enterprise-ref.example/openapi.json -f openapi',
    '[PASS] DAST Ephemeral API Scan: 0 alerts, strict CSP & HSTS headers enforced (16.4s)',
    '[SECURITY GATE] All Shift-Left compliance gates green -> Promoting to Production Edge...',
    `$ wrangler pages deploy dist --branch=main (Served via Cloudflare Edge ${colo})`,
    'Job succeeded (Total pipeline duration: 51.8s)',
  ];

  return {
    mode: 'clean',
    mrIid: '!418',
    mrTitle: 'feat(payment-api): enforce mTLS client cert binding & JWE payload tokenization',
    commitSha: '8c4e91a2',
    branch: 'feat/mtls-payment-tokenization',
    overallStatus: 'DEPLOYED',
    sbomPackagesAudited: 148,
    stages,
    findings: [],
    runnerLogs,
  };
}

function buildVulnerablePipeline(colo: string): Omit<
  GitlabSimulationResponse,
  'pipelineId' | 'edgeColo' | 'edgeLatencyMs' | 'timestamp'
> {
  const findings: GitlabFinding[] = [
    {
      id: 'SEC-SECRET-001',
      stageId: 'secret_scan',
      scanner: 'GitLab Secret Detection (Gitleaks)',
      severity: 'CRITICAL',
      title: 'Hardcoded Cloud Storage Access Key & Secret in Source File',
      location: 'src/integrations/partnerSettlementSync.ts:24',
      identifier: 'CWE-798 (Use of Hard-coded Credentials)',
      remediation:
        'Revoke exposed keypair immediately via Cloud IAM console and inject short-lived credentials from PAM Vault / Workload OIDC.',
    },
    {
      id: 'SEC-SCA-002',
      stageId: 'sca_sbom',
      scanner: 'Trivy SCA & CycloneDX Audit',
      severity: 'CRITICAL',
      title: 'Critical Remote Code Execution / SSRF in Transitive XML Signer Dependency',
      location: 'package-lock.json -> legacy-xml-signer@1.2.0',
      identifier: 'CVE-2024-39338 (CVSS 9.8 CRITICAL)',
      remediation:
        'Upgrade to patched cryptographic library @enterprise-sec/xmldsig@3.4.2+ and regenerate lockfile + CycloneDX SBOM.',
    },
    {
      id: 'SEC-OPA-003',
      stageId: 'opa_iac',
      scanner: 'OPA Conftest (Rego Cloud Storage Benchmark)',
      severity: 'HIGH',
      title: 'Object Storage Bucket Provisioned with Public-Read ACL & Unencrypted At-Rest Config',
      location: 'infra/terraform/settlement_bucket.tf:31',
      identifier: 'OPA-CLOUD-STORAGE-004 / ISO 27001 A.8.24 / UU PDP Art. 35',
      remediation:
        'Set acl = "private", enable block_public_access = true, and bind server-side KMS Customer-Managed Key (CMK).',
    },
  ];

  const stages: GitlabStageResult[] = [
    {
      stageId: 'mr_trigger',
      name: 'GitLab MR',
      tool: 'GitLab Webhook & Branch Trigger',
      status: 'passed',
      durationSec: 1.2,
      findingsCount: 0,
      consoleLogs: [
        '[runner-k8s-02] Checking out e31b07f9 on branch hotfix/partner-export-bucket...',
        '[git-verify] Merge Request !419 pipeline triggered against target branch: main.',
      ],
    },
    {
      stageId: 'secret_scan',
      name: 'Secret Scan',
      tool: 'GitLab Secret Detection (Gitleaks v8.21)',
      status: 'failed',
      durationSec: 3.9,
      findingsCount: 1,
      consoleLogs: [
        '[gitleaks] CRITICAL: Cloud Access Key pattern matched in src/integrations/partnerSettlementSync.ts:24',
        '[gitleaks] Secret fingerprint: AKIA************9Q2M (Redacted in logs). Exit code 1.',
      ],
    },
    {
      stageId: 'sast',
      name: 'SAST',
      tool: 'Semgrep Pro Ruleset (TS / Node / OWASP Top 10)',
      status: 'passed',
      durationSec: 9.1,
      findingsCount: 0,
      consoleLogs: [
        '[semgrep] Completed static AST taint analysis across 49 files (0 SQLi/XSS sinks).',
      ],
    },
    {
      stageId: 'sca_sbom',
      name: 'SCA & SBOM',
      tool: 'Trivy FS + CycloneDX v1.5 SBOM Attestation',
      status: 'failed',
      durationSec: 7.8,
      findingsCount: 1,
      consoleLogs: [
        '[trivy-sca] CRITICAL CVE-2024-39338 (CVSS 9.8) in legacy-xml-signer@1.2.0 (fixed in >=3.4.2).',
        '[trivy-sca] Build threshold exceeded (--severity HIGH,CRITICAL). Exit code 1.',
      ],
    },
    {
      stageId: 'opa_iac',
      name: 'Policy-as-Code (OPA/IaC)',
      tool: 'Open Policy Agent (Conftest Rego + Checkov)',
      status: 'failed',
      durationSec: 4.7,
      findingsCount: 1,
      consoleLogs: [
        '[conftest] FAIL - infra/terraform/settlement_bucket.tf - main - rego.cloud.deny_public_bucket_acl',
        '[conftest] FAIL - Bucket lacks KMS Customer-Managed Key encryption binding (ISO 27001 A.8.24).',
      ],
    },
    {
      stageId: 'dast',
      name: 'DAST',
      tool: 'OWASP ZAP Ephemeral API Security Scan',
      status: 'skipped',
      durationSec: 0,
      findingsCount: 0,
      consoleLogs: [
        '[zap-api] Skipped ephemeral environment deployment: upstream Shift-Left static gates failed.',
      ],
    },
    {
      stageId: 'security_gate',
      name: 'Security Gate',
      tool: 'GitLab Merge Approval & Zero-Vulnerability Policy Gate',
      status: 'blocked',
      durationSec: 0.9,
      findingsCount: 3,
      consoleLogs: [
        `[sec-gate] Evaluated on edge runner (${colo}): 2 CRITICAL, 1 HIGH violation detected.`,
        '[sec-gate] MERGE BLOCKED — Mandatory Security Architect approval & remediation required.',
      ],
    },
    {
      stageId: 'prod_deploy',
      name: 'Prod Deploy',
      tool: 'Cloudflare Wrangler / Zero-Trust Rollout',
      status: 'skipped',
      durationSec: 0,
      findingsCount: 0,
      consoleLogs: [
        '[deploy] Production deployment aborted by Shift-Left Security Gate (Zero production exposure).',
      ],
    },
  ];

  const runnerLogs: string[] = [
    'Running with gitlab-runner 17.7.0 (executor: kubernetes-isolated-secops)',
    '$ git checkout -q e31b07f9 # MR !419: hotfix/partner-export-bucket',
    '$ gitleaks detect --source . --redact --exit-code 1',
    '[FAIL] Secret Detection: Hardcoded credential in src/integrations/partnerSettlementSync.ts:24 (AKIA****REDACTED)',
    '$ semgrep scan --config p/owasp-top-ten --config p/typescript --error',
    '[PASS] SAST Semgrep: 0 AST taint vulnerabilities (9.1s)',
    '$ trivy fs --severity HIGH,CRITICAL --exit-code 1 .',
    '[FAIL] SCA Vulnerability: legacy-xml-signer@1.2.0 -> CVE-2024-39338 (CVSS 9.8 CRITICAL)',
    '$ conftest test infra/tfplan.json --policy policy/rego/',
    '[FAIL] OPA Policy Violation [OPA-CLOUD-STORAGE-004]: settlement_bucket.tf sets acl="public-read" & kms_key_id=null',
    '[SKIP] DAST Staging Deployment halted to prevent exposing secret/public-bucket IaC to preview cloud.',
    `[SECURITY GATE - ${colo}] Pipeline #94821 BLOCKED: 3 Shift-Left policy violations prevented production breach.`,
    'ERROR: Job failed: exit code 1 (Merge button locked in GitLab MR !419)',
  ];

  return {
    mode: 'vulnerable',
    mrIid: '!419',
    mrTitle: 'hotfix(storage-sync): add partner settlement export job & bucket config',
    commitSha: 'e31b07f9',
    branch: 'hotfix/partner-export-bucket',
    overallStatus: 'BLOCKED_BY_SECURITY_GATE',
    sbomPackagesAudited: 151,
    stages,
    findings,
    runnerLogs,
  };
}

export const onRequestPost: PagesFunction<EdgeEnv> = async (context) => {
  const startTime = performance.now();
  const { request, env } = context;

  const rateLimit = await enforceRateLimit(
    env,
    request,
    'simulate-gitlab',
    SIMULATION_RATE_LIMIT.maxRequests,
    SIMULATION_RATE_LIMIT.windowSeconds
  );
  const rlHeaders = rateLimitHeaders(rateLimit);
  if (!rateLimit.allowed) {
    return jsonResponse(
      { ok: false, error: rateLimitExceededMessage('GitLab simulation', rateLimit) },
      429,
      rlHeaders
    );
  }

  let body: Partial<GitlabSimulationRequest>;
  try {
    body = (await request.json()) as Partial<GitlabSimulationRequest>;
  } catch {
    return jsonResponse({ ok: false, error: 'Malformed JSON body.' }, 400, rlHeaders);
  }

  const mode = body.mode;
  if (!mode || !VALID_MODES.has(mode)) {
    return jsonResponse(
      { ok: false, error: 'Invalid simulation mode. Expected clean or vulnerable.' },
      400,
      rlHeaders
    );
  }

  const cfMeta = extractCfMetadata(request);
  const pipelineData =
    mode === 'clean' ? buildCleanPipeline(cfMeta.colo) : buildVulnerablePipeline(cfMeta.colo);
  const edgeLatencyMs = Number(Math.max(0.15, performance.now() - startTime).toFixed(2));

  const response: GitlabSimulationResponse = {
    pipelineId: `gl-pipe-${mode === 'clean' ? '94820' : '94821'}`,
    edgeColo: cfMeta.colo,
    edgeLatencyMs,
    timestamp: new Date().toISOString(),
    ...pipelineData,
  };

  return jsonResponse(response, 200, rlHeaders);
};