// =============================================================================
// POST /api/simulate-siem
// Simulates an Enterprise SIEM / SOAR + AI Security Copilot SecOps pipeline
// using strictly generalized, NDA-safe synthetic reference telemetry.
// =============================================================================

import type {
  AiCopilotTriage,
  SiemContainmentAction,
  SiemScenarioId,
  SiemSimulationRequest,
  SiemSimulationResponse,
  SiemStageTelemetry,
} from '../../src/types/telemetry';
import { type EdgeEnv, extractCfMetadata, jsonResponse } from '../_middleware';
import {
  SIMULATION_RATE_LIMIT,
  enforceRateLimit,
  rateLimitExceededMessage,
  rateLimitHeaders,
} from '../_lib/rateLimit';

interface ScenarioBlueprint {
  title: string;
  alertId: string;
  mttrSeconds: number;
  manualBaselineMinutes: number;
  stages: SiemStageTelemetry[];
  aiTriage: AiCopilotTriage;
  containmentActions: SiemContainmentAction[];
}

const VALID_SCENARIOS: ReadonlySet<SiemScenarioId> = new Set([
  'impossible_travel',
  'priv_account_creation',
  'cloud_storage_exfil',
]);

function buildScenarioBlueprint(scenario: SiemScenarioId, colo: string): ScenarioBlueprint {
  switch (scenario) {
    case 'impossible_travel':
      return {
        title: 'Impossible Travel + OAuth Refresh Token Replay',
        alertId: 'ALT-IAM-2026-8841',
        mttrSeconds: 14.2,
        manualBaselineMinutes: 45,
        stages: [
          {
            stageId: 'sources',
            stageName: 'Endpoints / Cloud / IdP / APIs',
            timestampOffsetMs: 0,
            status: 'warning',
            summary:
              'Enterprise IdP & ERP API Gateway emitted dual session events for principal fin.controller@enterprise-ref.example across two continents within 240 seconds.',
            rawEvent: {
              schema: 'OCSF-1.1.0',
              principal: 'fin.controller@enterprise-ref.example',
              baseline_login: {
                ip: '198.51.100.24',
                geo: 'Jakarta, ID',
                asn: 17974,
                device_trust: 'MDM_MANAGED_TPM_VERIFIED',
              },
              anomalous_replay: {
                ip: '203.0.113.88',
                geo: 'Frankfurt, DE',
                asn: 64501,
                device_trust: 'UNMANAGED_HEADLESS_CLIENT',
                target_endpoint: 'POST /erp/v2/treasury/disbursements/export',
              },
            },
          },
          {
            stageId: 'ingestion',
            stageName: 'Custom REST API Ingestion',
            timestampOffsetMs: 185,
            status: 'info',
            summary:
              'Stateless Python/Edge ingestion collector normalized IdP webhook + API gateway logs, enriched GeoIP velocity (10,790 km / 4 min), and tagged session token fingerprint.',
            rawEvent: {
              collector_node: `ingest-edge-${colo.toLowerCase()}`,
              geo_distance_km: 10790,
              implied_velocity_kmh: 161850,
              token_jti_hash: 'sha256:9f84c2e0a11b4d3f88e1',
              schema_validation: 'PASSED',
            },
          },
          {
            stageId: 'siem',
            stageName: 'SIEM Correlation Engine',
            timestampOffsetMs: 640,
            status: 'critical',
            summary:
              'Correlation rule CORR-IAM-041 matched Impossible Travel with concurrent high-sensitivity ERP API enumeration lacking device client-certificate binding.',
            rawEvent: {
              rule_id: 'CORR-IAM-041',
              risk_score: 94,
              correlated_events: 7,
              ueba_deviation_sigma: 6.8,
              sla_tier: 'P1_CRITICAL',
            },
          },
          {
            stageId: 'ai_copilot',
            stageName: 'AI Security Copilot Triage',
            timestampOffsetMs: 2150,
            status: 'critical',
            summary:
              'AI Copilot ruled out corporate VPN split-tunneling via missing MDM client certificate on 203.0.113.88 and classified token theft replay with 97% confidence.',
            rawEvent: {
              model_pipeline: 'secops-rag-triage-v2',
              vpn_egress_allowlist_match: false,
              historical_fp_rate_for_pattern: 0.02,
              recommended_playbook: 'pb_revoke_idp_session_v3.py',
            },
          },
          {
            stageId: 'soar',
            stageName: 'Automated Python SOAR Playbook',
            timestampOffsetMs: 4890,
            status: 'contained',
            summary:
              'Executed pb_revoke_idp_session_v3.py: revoked active OAuth2 refresh/access tokens via IdP Admin API and pushed temporary WAF block on 203.0.113.88.',
            rawEvent: {
              playbook: 'pb_revoke_idp_session_v3.py',
              idp_revocation_http_status: 204,
              edge_waf_rule_action: 'BLOCK_IP_24H',
              fido2_step_up_enforced: true,
            },
          },
          {
            stageId: 'containment',
            stageName: 'Containment: Isolate / Revoke / Alert SOC',
            timestampOffsetMs: 14200,
            status: 'contained',
            summary:
              'Session terminated prior to ERP payload egress (0 bytes exfiltrated). Incident ticket INC-90412 dispatched to Tier-2 SOC with AI executive brief.',
            rawEvent: {
              data_egress_bytes: 0,
              account_state: 'QUARANTINED_PENDING_WEBAUTHN_REVERIFY',
              soc_notification: 'DISPATCHED_SLACK_AND_ITSM',
              mttr_seconds: 14.2,
            },
          },
        ],
        aiTriage: {
          confidenceScore: 97,
          severity: 'CRITICAL',
          mitreTactics: ['TA0001 Initial Access', 'TA0006 Credential Access', 'TA0009 Collection'],
          mitreTechniques: [
            'T1078.004 Valid Accounts: Cloud Accounts',
            'T1528 Steal Application Access Token',
          ],
          executiveSummary:
            'Valid OAuth2 session token issued in Jakarta (MDM-verified endpoint) was replayed 4 minutes later from an unmanaged European hosting ASN targeting ERP treasury export endpoints. Absent mTLS device posture confirms stolen bearer token replay rather than corporate roaming.',
          recommendedActions: [
            'Revoke all active OAuth2 refresh and access tokens for principal immediately.',
            'Enforce hardware-backed FIDO2/WebAuthn re-enrollment and continuous Token Binding (DPoP/mTLS).',
            'Inspect endpoint wkst-fin-019 browser extension inventory for infostealer artifacts.',
          ],
          falsePositiveLikelihood: 'VERY_LOW',
        },
        containmentActions: [
          {
            action: 'Revoke IdP OAuth2 Refresh & Access Tokens',
            target: 'fin.controller@enterprise-ref.example',
            playbookModule: 'idp_graph_connector.revoke_sessions()',
            status: 'EXECUTED',
            executionMs: 410,
          },
          {
            action: 'Block Anomalous Source IP at Edge WAF',
            target: '203.0.113.88/32 (ASN 64501)',
            playbookModule: 'cloudflare_waf_client.push_ip_denylist()',
            status: 'VERIFIED',
            executionMs: 285,
          },
          {
            action: 'Create Enriched ITSM & SOC Alert Card',
            target: 'INC-90412 (Tier-2 SecOps Queue)',
            playbookModule: 'soc_notifier.dispatch_incident_card()',
            status: 'EXECUTED',
            executionMs: 320,
          },
        ],
      };

    case 'priv_account_creation':
      return {
        title: 'Unauthorized Cloud Admin & UID-0 Bastion Account Creation',
        alertId: 'ALT-PAM-2026-5519',
        mttrSeconds: 11.8,
        manualBaselineMinutes: 60,
        stages: [
          {
            stageId: 'sources',
            stageName: 'Endpoints / Cloud / IdP / APIs',
            timestampOffsetMs: 0,
            status: 'warning',
            summary:
              'Cloud Audit Trail captured unscheduled iam:CreateUser + AdministratorAccess attachment alongside Linux EDR detecting useradd -o -u 0 on bastion-prd-02.',
            rawEvent: {
              cloud_event: 'iam:AttachUserPolicy',
              policy_arn: 'arn:cloud:iam::aws:policy/AdministratorAccess',
              created_principal: 'svc_diag_maint_temp',
              edr_host: 'bastion-prd-02.corp.internal',
              edr_cmdline: '/usr/sbin/useradd -o -u 0 -g 0 sys_audit_helper',
            },
          },
          {
            stageId: 'ingestion',
            stageName: 'Custom REST API Ingestion',
            timestampOffsetMs: 140,
            status: 'info',
            summary:
              'Ingestion worker correlated CloudTrail event stream with EDR process telemetry and queried ITSM Change Calendar REST endpoint (active_change_window: false).',
            rawEvent: {
              collector_node: `ingest-edge-${colo.toLowerCase()}`,
              itsm_change_ticket_found: false,
              pam_checkout_session_active: false,
              outside_maintenance_window: true,
            },
          },
          {
            stageId: 'siem',
            stageName: 'SIEM Correlation Engine',
            timestampOffsetMs: 520,
            status: 'critical',
            summary:
              'Rule CORR-PAM-019 triggered Critical alert: dual persistence attempt across Cloud IAM control plane and Linux UID-0 alias without PAM vault checkout.',
            rawEvent: {
              rule_id: 'CORR-PAM-019',
              risk_score: 98,
              pam_bypass_detected: true,
              cis_benchmark_violation: 'CIS-AWS-1.16 / CIS-Linux-5.4.2',
            },
          },
          {
            stageId: 'ai_copilot',
            stageName: 'AI Security Copilot Triage',
            timestampOffsetMs: 1920,
            status: 'critical',
            summary:
              'AI Copilot identified compromised CI runner credential abuse attempting shadow persistence via non-human IAM admin and root-equivalent UID-0 account.',
            rawEvent: {
              originating_actor: 'role/ci-legacy-deploy-worker',
              persistence_vectors: ['CLOUD_IAM_ADMIN', 'LINUX_UID_0_ALIAS'],
              recommended_playbook: 'pb_pam_quarantine_iam.py',
            },
          },
          {
            stageId: 'soar',
            stageName: 'Automated Python SOAR Playbook',
            timestampOffsetMs: 4310,
            status: 'contained',
            summary:
              'Executed pb_pam_quarantine_iam.py: detached AdministratorAccess, disabled rogue IAM principal, isolated bastion-prd-02 via EDR, and rotated CI role keys in PAM.',
            rawEvent: {
              playbook: 'pb_pam_quarantine_iam.py',
              iam_user_disabled: 'svc_diag_maint_temp',
              edr_network_isolation: 'ENABLED',
              pam_secret_rotation: 'COMPLETED',
            },
          },
          {
            stageId: 'containment',
            stageName: 'Containment: Isolate / Revoke / Alert SOC',
            timestampOffsetMs: 11800,
            status: 'contained',
            summary:
              'Shadow persistence neutralized in 11.8s. Bastion host quarantined with memory snapshot queued for forensic acquisition.',
            rawEvent: {
              privilege_escalation_blocked: true,
              forensic_snapshot_id: 'snap-0a98f12c44e9b102',
              mttr_seconds: 11.8,
            },
          },
        ],
        aiTriage: {
          confidenceScore: 99,
          severity: 'CRITICAL',
          mitreTactics: ['TA0003 Persistence', 'TA0004 Privilege Escalation'],
          mitreTechniques: [
            'T1136.003 Create Account: Cloud Account',
            'T1136.001 Create Account: Local Account (UID 0)',
            'T1098 Account Manipulation',
          ],
          executiveSummary:
            'A legacy CI deployment role executed out-of-band IAM user creation with full AdministratorAccess while simultaneously spawning a root-aliased (UID 0) local account on bastion-prd-02. Zero matching ITSM change records or PAM vault session leases exist.',
          recommendedActions: [
            'Enforce AWS/Cloud Organization SCP denying iam:CreateUser outside Terraform IaC pipeline role.',
            'Migrate static CI runner credentials to short-lived OIDC workload federation tokens.',
            'Re-image bastion-prd-02 from hardened golden AMI and transition SSH access to ephemeral ZTNA/PAM certificates.',
          ],
          falsePositiveLikelihood: 'VERY_LOW',
        },
        containmentActions: [
          {
            action: 'Detach Policy & Disable Rogue Cloud IAM Account',
            target: 'iam:user/svc_diag_maint_temp',
            playbookModule: 'cloud_iam_remediator.quarantine_user()',
            status: 'VERIFIED',
            executionMs: 380,
          },
          {
            action: 'Isolate Linux Bastion Host via EDR API',
            target: 'bastion-prd-02.corp.internal',
            playbookModule: 'edr_client.contain_endpoint(keep_edr_channel=True)',
            status: 'EXECUTED',
            executionMs: 510,
          },
          {
            action: 'Rotate Compromised CI Role Secrets in PAM Vault',
            target: 'role/ci-legacy-deploy-worker',
            playbookModule: 'pam_vault_client.force_rotate_credentials()',
            status: 'VERIFIED',
            executionMs: 440,
          },
        ],
      };

    case 'cloud_storage_exfil':
      return {
        title: 'Anomalous Mass Cloud Object Storage Exfiltration (PII Vault)',
        alertId: 'ALT-DLP-2026-3107',
        mttrSeconds: 9.6,
        manualBaselineMinutes: 50,
        stages: [
          {
            stageId: 'sources',
            stageName: 'Endpoints / Cloud / IdP / APIs',
            timestampOffsetMs: 0,
            status: 'warning',
            summary:
              'Object Storage Data Events logged 1,850 rapid GetObject requests (14.6 GB) and a failed PutBucketAcl call on restricted KYC bucket from unfamiliar egress IP 192.0.2.199.',
            rawEvent: {
              bucket: 'prd-regulated-kyc-vault-ap-se',
              principal: 'svc-reporting-batch@enterprise-ref.example',
              object_reads_60s: 1850,
              bytes_transferred: 15676630630,
              source_ip: '192.0.2.199',
              attempted_acl_mutation: 'PutBucketAcl (public-read)',
            },
          },
          {
            stageId: 'ingestion',
            stageName: 'Custom REST API Ingestion',
            timestampOffsetMs: 120,
            status: 'info',
            summary:
              'REST collector enriched storage telemetry with CSPM & DLP data catalog labels (CLASSIFICATION: RESTRICTED_PII | REGULATORY_SCOPE: UU_PDP_AND_ISO27701).',
            rawEvent: {
              collector_node: `ingest-edge-${colo.toLowerCase()}`,
              dlp_sensitivity_tag: 'RESTRICTED_PII',
              regulatory_frameworks: ['UU_PDP_ID', 'ISO_27701', 'PCI_DSS_4'],
              vpc_endpoint_origin: false,
            },
          },
          {
            stageId: 'siem',
            stageName: 'SIEM Correlation Engine',
            timestampOffsetMs: 460,
            status: 'critical',
            summary:
              'UEBA Rule CORR-DLP-088 detected 42x volumetric spike outside VPC Endpoint boundary combined with public ACL tampering attempt.',
            rawEvent: {
              rule_id: 'CORR-DLP-088',
              volume_multiplier_vs_30d_avg: 42.4,
              risk_score: 96,
              vpc_perimeter_bypass: true,
            },
          },
          {
            stageId: 'ai_copilot',
            stageName: 'AI Security Copilot Triage',
            timestampOffsetMs: 1680,
            status: 'critical',
            summary:
              'AI Copilot flagged UU PDP statutory notification threshold risk, confirmed legitimate batch jobs strictly traverse private VPC Endpoint vpce-091a, and triggered immediate containment.',
            rawEvent: {
              expected_network_path: 'vpce-091a22c (PrivateLink)',
              observed_network_path: 'Public Internet (192.0.2.199)',
              uu_pdp_assessment_required: true,
              recommended_playbook: 'pb_contain_storage_exfil.py',
            },
          },
          {
            stageId: 'soar',
            stageName: 'Automated Python SOAR Playbook',
            timestampOffsetMs: 3750,
            status: 'contained',
            summary:
              'Executed pb_contain_storage_exfil.py: attached explicit Deny inline IAM policy on service principal, enforced Bucket Policy VPC-Endpoint-Only lock, and revoked KMS decrypt grants.',
            rawEvent: {
              playbook: 'pb_contain_storage_exfil.py',
              iam_inline_deny_applied: true,
              kms_grant_revoked: 'key/pii-envelope-cmk-01',
              egress_ip_blackholed: '192.0.2.199',
            },
          },
          {
            stageId: 'containment',
            stageName: 'Containment: Isolate / Revoke / Alert SOC',
            timestampOffsetMs: 9600,
            status: 'contained',
            summary:
              'Transfer severed & KMS envelope decryption revoked in 9.6s. Automated DPIA/Incident Assessment brief queued for SOC Lead & Data Protection Officer (DPO).',
            rawEvent: {
              kms_ciphertext_protection: 'INTACT_CUSTOMER_MANAGED_KEY',
              dpo_compliance_brief_generated: true,
              mttr_seconds: 9.6,
            },
          },
        ],
        aiTriage: {
          confidenceScore: 98,
          severity: 'CRITICAL',
          mitreTactics: ['TA0009 Collection', 'TA0010 Exfiltration', 'TA0005 Defense Evasion'],
          mitreTechniques: [
            'T1530 Data from Cloud Storage',
            'T1537 Transfer Data to Cloud Account',
          ],
          executiveSummary:
            'Service principal credentials for svc-reporting-batch were used from external IP 192.0.2.199 (bypassing mandatory internal VPC Endpoint) to bulk-read encrypted objects from a restricted KYC bucket and attempt ACL weakening. KMS Customer-Managed Key grants were revoked mid-stream.',
          recommendedActions: [
            'Enforce permanent Bucket Policy condition aws:SourceVpce denying all non-VPC-Endpoint reads.',
            'Revoke and rotate service principal credentials; enforce IAM Roles Anywhere / workload mTLS.',
            'Review KMS CloudTrail Decrypt audit log with DPO to verify zero plaintext PII exposure under UU PDP.',
          ],
          falsePositiveLikelihood: 'LOW',
        },
        containmentActions: [
          {
            action: 'Inject Explicit IAM Deny & Revoke KMS Decrypt Grants',
            target: 'svc-reporting-batch@enterprise-ref.example',
            playbookModule: 'cloud_kms_guard.revoke_principal_grants()',
            status: 'VERIFIED',
            executionMs: 340,
          },
          {
            action: 'Lock Bucket Policy to Private VPC Endpoint Only',
            target: 'prd-regulated-kyc-vault-ap-se',
            playbookModule: 'cspm_enforcer.lock_bucket_vpce_boundary()',
            status: 'VERIFIED',
            executionMs: 295,
          },
          {
            action: 'Alert SOC & Generate UU PDP / ISO 27701 DPO Triage Dossier',
            target: 'SOC-P1 + DPO-Governance-Queue',
            playbookModule: 'grc_bridge.open_privacy_incident_record()',
            status: 'EXECUTED',
            executionMs: 260,
          },
        ],
      };
  }
}

export const onRequestPost: PagesFunction<EdgeEnv> = async (context) => {
  const startTime = performance.now();
  const { request, env } = context;

  const rateLimit = await enforceRateLimit(
    env,
    request,
    'simulate-siem',
    SIMULATION_RATE_LIMIT.maxRequests,
    SIMULATION_RATE_LIMIT.windowSeconds
  );
  const rlHeaders = rateLimitHeaders(rateLimit);
  if (!rateLimit.allowed) {
    return jsonResponse(
      { ok: false, error: rateLimitExceededMessage('SIEM simulation', rateLimit) },
      429,
      rlHeaders
    );
  }

  let body: Partial<SiemSimulationRequest>;
  try {
    body = (await request.json()) as Partial<SiemSimulationRequest>;
  } catch {
    return jsonResponse({ ok: false, error: 'Malformed JSON body.' }, 400, rlHeaders);
  }

  const scenario = body.scenario;
  if (!scenario || !VALID_SCENARIOS.has(scenario)) {
    return jsonResponse(
      {
        ok: false,
        error:
          'Invalid scenario. Expected one of: impossible_travel, priv_account_creation, cloud_storage_exfil.',
      },
      400,
      rlHeaders
    );
  }

  const cfMeta = extractCfMetadata(request);
  const blueprint = buildScenarioBlueprint(scenario, cfMeta.colo);
  const edgeLatencyMs = Number(Math.max(0.18, performance.now() - startTime).toFixed(2));

  const response: SiemSimulationResponse = {
    simulationId: `siem-${crypto.randomUUID().slice(0, 8)}`,
    scenario,
    scenarioTitle: blueprint.title,
    alertId: blueprint.alertId,
    edgeColo: cfMeta.colo,
    edgeLatencyMs,
    mttrSeconds: blueprint.mttrSeconds,
    manualBaselineMinutes: blueprint.manualBaselineMinutes,
    stages: blueprint.stages,
    aiTriage: blueprint.aiTriage,
    containmentActions: blueprint.containmentActions,
    timestamp: new Date().toISOString(),
  };

  return jsonResponse(response, 200, rlHeaders);
};