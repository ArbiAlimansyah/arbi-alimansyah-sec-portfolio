import type {
  ArchitectureNodeDetail,
  CapabilityCategory,
  CapabilityItem,
  CareerMilestone,
} from '../types/telemetry';

export const EXECUTIVE_PROFILE = {
  name: 'Arbi Alimansyah',
  title: 'Senior Cybersecurity Engineer & Security Architect',
  location: 'Jakarta, Indonesia',
  yearsExperience: '6 Years (Enterprise Cybersecurity & ERP Software Engineering)',
  tagline:
    'Designing resilient Zero-Trust architectures, AI-augmented SecOps pipelines, Shift-Left DevSecOps guardrails, and audit-ready multi-cloud platforms across regulated automotive, fintech, and enterprise ecosystems.',
  email: 'arbi.alimansyah.sec@proton.me',
  linkedinUrl: 'https://www.linkedin.com/in/arbi-alimansyah',
  githubUrl: 'https://github.com/arbi-alimansyah',
  corePillars: [
    {
      label: 'Multi-Cloud & Zero Trust',
      detail: 'AWS · Azure · AliCloud · ZTNA · IAM/PAM · KMS/mTLS',
    },
    {
      label: 'Shift-Left DevSecOps',
      detail: 'GitLab CI/CD · SAST/DAST/SCA · CycloneDX SBOM · OPA',
    },
    {
      label: 'AI-Augmented SecOps',
      detail: 'Custom SIEM Ingestion · Python SOAR · AI Copilot Triage',
    },
    {
      label: 'GRC & Regulatory Defense',
      detail: 'ISO 27001/27701 · UU PDP · BI-PJP · OJK · PCI-DSS · NIST',
    },
  ],
} as const;

// -----------------------------------------------------------------------------
// Interactive Architecture Node Encyclopedia (19 Clickable SVG Nodes)
// Strictly generalized enterprise reference models (NDA-Safe)
// -----------------------------------------------------------------------------
export const ARCHITECTURE_NODES: Record<string, ArchitectureNodeDetail> = {
  // TAB 1: SIEM / SOAR & AI-Assisted SecOps
  'siem:sources': {
    id: 'siem:sources',
    lab: 'siem',
    title: 'Endpoints, Multi-Cloud, IdP & API Gateways',
    subtitle: 'Distributed Telemetry Producers',
    layer: 'Layer 1 — Telemetry Generation',
    rationale:
      'Modern attacks traverse identity, cloud control planes, and application APIs simultaneously. Unifying EDR, IdP (SSO/MFA), Cloud Audit Trails, and API Gateway access logs eliminates blind spots between infrastructure and business logic.',
    securityControls: [
      'EDR kernel/process telemetry & tamper protection on servers and endpoints',
      'IdP OAuth2/OIDC authentication, token issuance, and conditional access logs',
      'AWS CloudTrail, Azure Activity Logs, AliCloud ActionTrail & Object Storage data events',
      'API Gateway structured JSON access & mTLS validation failure telemetry',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.15 (Logging)', 'NIST CSF 2.0 DE.CM-01', 'PCI-DSS v4.0 Req 10.2'],
    telemetrySample: `{
  "schema": "OCSF-1.1.0",
  "category": "Identity & Access Management",
  "event_type": "OAuth2TokenReplay",
  "device_trust": "UNMANAGED_HEADLESS_CLIENT"
}`,
  },
  'siem:ingestion': {
    id: 'siem:ingestion',
    lab: 'siem',
    title: 'Custom REST API Ingestion & Normalization',
    subtitle: 'Schema Validation, Enrichment & Dedup Worker',
    layer: 'Layer 2 — Edge & Collector Ingestion',
    rationale:
      'Off-the-shelf connectors frequently miss custom ERP, payment gateway, or regional cloud telemetry. Stateless Python/Edge REST collectors validate schemas, redact raw PII/secrets in transit, and enrich events with GeoIP velocity, ASN reputation, and DLP asset tags.',
    securityControls: [
      'mTLS & HMAC-authenticated webhook receivers with replay timestamp windows',
      'OCSF field normalization + automatic secret/PAN tokenization prior to indexing',
      'Real-time GeoIP impossible-travel velocity math & CMDB/DLP asset sensitivity tagging',
      'Backpressure queueing & dead-letter integrity monitoring',
    ],
    complianceMappings: ['ISO 27701 (PII Minimization in Logs)', 'UU PDP Art. 35', 'ISO 27001 A.8.16'],
    telemetrySample: `{
  "collector": "ingest-rest-worker-v3",
  "geo_velocity_kmh": 161850,
  "dlp_asset_tier": "RESTRICTED_PII",
  "pii_redaction": "APPLIED"
}`,
  },
  'siem:siem': {
    id: 'siem:siem',
    lab: 'siem',
    title: 'SIEM Correlation & UEBA Engine',
    subtitle: 'Stateful Cross-Domain Detection Rules',
    layer: 'Layer 3 — Detection & Risk Scoring',
    rationale:
      'Single-source alerts create SOC fatigue. Stateful correlation joins low-signal anomalies across identity, PAM checkout records, ITSM change windows, and volumetric data egress into high-fidelity composite detections mapped to MITRE ATT&CK.',
    securityControls: [
      'Detection-as-Code rules versioned in GitLab with automated replay unit tests',
      'UEBA 30-day rolling baseline deviation scoring for human & service principals',
      'ITSM Change Calendar & PAM active-lease join lookups to suppress authorized maintenance',
      'Dynamic risk-based alerting prioritized by crown-jewel asset criticality',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.16 (Monitoring Activities)', 'NIST CSF DE.AE-02', 'OJK SEOJK MRTI'],
    telemetrySample: `{
  "rule_id": "CORR-IAM-041",
  "composite_risk_score": 94,
  "mitre": ["T1078.004", "T1528"],
  "pam_lease_match": false
}`,
  },
  'siem:ai_copilot': {
    id: 'siem:ai_copilot',
    lab: 'siem',
    title: 'AI Security Copilot Triage',
    subtitle: 'Guardrailed LLM Investigation & Context Synthesis',
    layer: 'Layer 4 — Cognitive Triage & Decision Support',
    rationale:
      'Tier-1 analysts spend 30–45 minutes assembling context across 6+ consoles. An enterprise-guardrailed AI Security Copilot queries anonymized alert graphs, historical false-positive patterns, and runbooks to produce structured root-cause summaries and recommended SOAR actions in seconds.',
    securityControls: [
      'Zero-data-retention private enterprise LLM endpoint with strict PII/secret scrubbing',
      'Retrieval-Augmented Generation (RAG) grounded on internal SOPs & architecture runbooks',
      'Deterministic JSON schema output validator preventing prompt-injection command execution',
      'Human-in-the-loop override threshold for destructive production actions',
    ],
    complianceMappings: ['NIST AI RMF 1.0 (Govern & Map)', 'ISO 27001 A.5.25 (Assessment of Events)'],
    telemetrySample: `{
  "copilot_confidence": 0.97,
  "fp_probability": "VERY_LOW",
  "recommended_playbook": "pb_revoke_idp_session_v3.py",
  "human_brief_ready": true
}`,
  },
  'siem:soar': {
    id: 'siem:soar',
    lab: 'siem',
    title: 'Automated Python SOAR Playbook Engine',
    subtitle: 'Idempotent API Orchestration & Response',
    layer: 'Layer 5 — Automated Security Orchestration',
    rationale:
      'Attacker breakout times measure in minutes. Modular, idempotent Python SOAR playbooks execute pre-authorized containment APIs across IdP, EDR, Cloud IAM/KMS, and Edge WAF with full cryptographic audit logging.',
    securityControls: [
      'Least-privilege short-lived OAuth2/OIDC credentials per SOAR connector module',
      'Idempotent execution locks & VIP/critical-infrastructure blast-radius guardrails',
      'Automated forensic artifact snapshot trigger prior to host network quarantine',
      'Immutable playbook execution ledger streamed back into SIEM',
    ],
    complianceMappings: ['ISO 27001:2022 A.5.26 (Response to Incidents)', 'NIST CSF RS.MI-01', 'BI-PJP SecOps'],
    telemetrySample: `{
  "playbook": "pb_revoke_idp_session_v3.py",
  "idp_revoke_status": 204,
  "waf_denylist_pushed": true,
  "runtime_ms": 1015
}`,
  },
  'siem:containment': {
    id: 'siem:containment',
    lab: 'siem',
    title: 'Containment, Recovery & Regulatory Dispatch',
    subtitle: 'Host Isolation · Token Revocation · SOC/DPO Brief',
    layer: 'Layer 6 — Verified Containment & Governance',
    rationale:
      'Containment is incomplete without verification and governance alignment. Automated post-action checks confirm zero residual active sessions while generating audit-ready timelines for SOC leadership and statutory privacy assessment (UU PDP / ISO 27701).',
    securityControls: [
      'EDR host isolation maintaining encrypted EDR management channel only',
      'KMS Customer-Managed Key grant revocation & OAuth2/FIDO2 re-authentication lock',
      'Automated ITSM P1 ticket creation with MITRE timeline & MTTR SLA telemetry',
      'Automated DPO regulatory notification assessment trigger when PII assets are touched',
    ],
    complianceMappings: ['UU PDP Art. 46 (72h Notification Readiness)', 'ISO 27701', 'ISO 27001 A.5.28'],
    telemetrySample: `{
  "containment_verified": true,
  "exfiltrated_bytes": 0,
  "mttr_seconds": 14.2,
  "dpo_dossier_queued": true
}`,
  },

  // TAB 2: GitLab Shift-Left DevSecOps Pipeline
  'gitlab:mr_trigger': {
    id: 'gitlab:mr_trigger',
    lab: 'gitlab',
    title: 'GitLab Merge Request & Signed Commit Trigger',
    subtitle: 'Protected Branch & Identity Attestation',
    layer: 'Stage 1 — Source Integrity',
    rationale:
      'Supply-chain defense begins before CI runners execute build scripts. Enforcing GPG/SSH commit signatures, protected branch rules, and isolated rootless Kubernetes runners prevents unauthorized code injection and runner tampering.',
    securityControls: [
      'Mandatory GPG/SSH developer commit signature verification',
      'Protected main/release branches disallowing force-push or direct commits',
      'Ephemeral rootless Kubernetes CI pods per job with zero shared Docker socket',
      'CODEOWNERS enforcement on security-critical paths (functions/, infra/, auth/)',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.25 (Secure SDLC)', 'SLSA Build Level 2', 'PCI-DSS Req 6.3'],
    telemetrySample: `{
  "mr_iid": "!418",
  "commit_signature": "VERIFIED_SSH_ED25519",
  "runner_isolation": "k8s-rootless-ephemeral"
}`,
  },
  'gitlab:secret_scan': {
    id: 'gitlab:secret_scan',
    lab: 'gitlab',
    title: 'Secret Detection (Gitleaks / GitLab)',
    subtitle: 'Pre-Merge Credential & Entropy Scanner',
    layer: 'Stage 2 — Credential Leak Prevention',
    rationale:
      'Hardcoded cloud keys, JWT signing secrets, and webhook tokens remain a leading cause of cloud breaches. Diff-aware entropy and regex rules block credentials prior to main-branch merge and redact values in runner output.',
    securityControls: [
      'Custom enterprise regex patterns for AWS/AliCloud/Azure keys, PEM blocks & internal tokens',
      'Full MR commit-history diff scanning (catches add-then-delete commits in same MR)',
      'Automatic console log masking to prevent secret exposure in CI logs',
      'Automated revocation webhook alert when high-confidence live tokens are detected',
    ],
    complianceMappings: ['CWE-798 Mitigation', 'ISO 27001 A.5.17 (Authentication Info)', 'NIST SSDF PW.4'],
    telemetrySample: `{
  "scanner": "gitleaks-8.21",
  "files_scanned": 48,
  "redaction_policy": "STRICT",
  "exit_on_leak": 1
}`,
  },
  'gitlab:sast': {
    id: 'gitlab:sast',
    lab: 'gitlab',
    title: 'SAST (Semgrep AST Taint Analysis)',
    subtitle: 'Static Application Security Testing',
    layer: 'Stage 3 — Code Vulnerability Analysis',
    rationale:
      'Drawing from direct ERP software engineering background, custom Semgrep rules target framework-specific anti-patterns—injection sinks, broken object-level authorization (BOLA), insecure JWT verification, and unsafe deserialization—with low false-positive noise.',
    securityControls: [
      'Intra-file and cross-function taint tracking from HTTP request inputs to DB/exec sinks',
      'Custom enterprise guardrails banning dangerouslySetInnerHTML, eval(), and raw SQL strings',
      'Inline GitLab MR diff annotations providing developer-friendly secure code snippets',
      'Zero-tolerance fail gate on High and Critical severity findings',
    ],
    complianceMappings: ['OWASP Top 10 / API Top 10', 'ISO 27001:2022 A.8.28 (Secure Coding)', 'PCI-DSS Req 6.2.4'],
    telemetrySample: `{
  "engine": "semgrep-pro",
  "rulesets": ["p/typescript", "p/owasp-top-ten", "enterprise/payment-api"],
  "blocking_threshold": "HIGH"
}`,
  },
  'gitlab:sca_sbom': {
    id: 'gitlab:sca_sbom',
    lab: 'gitlab',
    title: 'SCA & CycloneDX SBOM Attestation',
    subtitle: 'Open-Source CVE & Supply-Chain Inventory',
    layer: 'Stage 4 — Software Composition & CRA Readiness',
    rationale:
      'Modern applications inherit 80%+ of their footprint from transitive dependencies. Deterministic lockfile scanning combined with signed CycloneDX SBOM generation enables rapid zero-day blast-radius queries and satisfies EU CRA / TPRM transparency mandates.',
    securityControls: [
      'Deterministic npm ci --ignore-scripts lockfile integrity check',
      'Trivy & npm audit reachability-aware vulnerability gating on High/Critical CVEs',
      'Automated CycloneDX v1.5 JSON SBOM generation archived per release commit',
      'License compliance policy blocking copyleft/unapproved packages in commercial workloads',
    ],
    complianceMappings: ['EU Cyber Resilience Act (CRA) SBOM', 'ISO 27001 A.5.21 (ICT Supply Chain)', 'NIST SSDF'],
    telemetrySample: `{
  "sbom_format": "CycloneDX-1.5",
  "packages_audited": 148,
  "critical_cves": 0,
  "scripts_disabled": true
}`,
  },
  'gitlab:opa_iac': {
    id: 'gitlab:opa_iac',
    lab: 'gitlab',
    title: 'Policy-as-Code (OPA Rego & IaC Guardrails)',
    subtitle: 'Terraform, Kubernetes & Edge Config Verification',
    layer: 'Stage 5 — Cloud & Infrastructure Governance',
    rationale:
      'Cloud misconfigurations (public object buckets, unencrypted volumes, missing CSP/HSTS headers, overly permissive IAM wildcards) must be rejected as code before Terraform apply or Wrangler deploy reaches production.',
    securityControls: [
      'Open Policy Agent (Conftest Rego) policies evaluating Terraform plan JSON & wrangler.toml',
      'Mandatory KMS Customer-Managed Key encryption & Block Public Access on storage buckets',
      'Edge HTTP header verification enforcing strict CSP, HSTS preload, and DENY framing',
      'IAM wildcard (Action: "*") prohibition across cloud workload roles',
    ],
    complianceMappings: ['CIS Cloud Benchmarks', 'ISO 27001 A.8.9 (Configuration Mgmt)', 'UU PDP Art. 35'],
    telemetrySample: `{
  "engine": "conftest-opa-rego",
  "policies_evaluated": 34,
  "kms_cmk_required": true,
  "public_acl_allowed": false
}`,
  },
  'gitlab:dast': {
    id: 'gitlab:dast',
    lab: 'gitlab',
    title: 'DAST Ephemeral Preview API Scan',
    subtitle: 'Runtime Security Header & OpenAPI Fuzzing',
    layer: 'Stage 6 — Dynamic Runtime Verification',
    rationale:
      'Static analysis cannot catch every runtime middleware ordering bug or CORS/CSP misconfiguration. Automated OWASP ZAP scans probe isolated Cloudflare Preview deployments using OpenAPI contracts before promoting artifacts.',
    securityControls: [
      'OpenAPI v3 schema-driven fuzzing for auth bypass, BOLA, and malformed JSON handling',
      'Live verification of Content-Security-Policy, HSTS, X-Frame-Options & cache directives',
      'Skipped automatically when upstream static gates fail to avoid deploying unsafe preview code',
      'Rate-limit and error-boundary inspection ensuring zero stack-trace leakage',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.29 (Security Testing in Dev)', 'PCI-DSS v4.0 Req 6.4', 'OWASP ASVS'],
    telemetrySample: `{
  "scanner": "owasp-zap-api",
  "target_env": "ephemeral-edge-preview",
  "csp_header_verified": true,
  "stack_trace_leak": false
}`,
  },
  'gitlab:security_gate': {
    id: 'gitlab:security_gate',
    lab: 'gitlab',
    title: 'Automated Shift-Left Security Gate',
    subtitle: 'SARIF Policy Aggregator & Merge Approval Lock',
    layer: 'Stage 7 — Governance Enforcement Point',
    rationale:
      'Security scanners only reduce risk when wired into enforceable release governance. The Security Gate aggregates SARIF and OPA outputs, locking GitLab merge buttons on policy violations unless an explicit time-boxed risk-acceptance record is signed by Security Architecture.',
    securityControls: [
      'Unified SARIF evaluation: 0 Critical, 0 High, 0 Secret Leaks, 0 OPA Rego failures',
      'GitLab Merge Request Approval Rule requiring Security Architect sign-off on exceptions',
      'Automated compliance evidence archiving for ISO 27001 / PCI-DSS audit sampling',
      'Slack/Teams developer feedback summary with actionable remediation diffs',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.32 (Change Management)', 'OJK IT Governance', 'SOC 2 CC8.1'],
    telemetrySample: `{
  "gate_decision": "ENFORCED",
  "max_critical": 0,
  "max_high": 0,
  "audit_artifact_signed": true
}`,
  },
  'gitlab:prod_deploy': {
    id: 'gitlab:prod_deploy',
    lab: 'gitlab',
    title: 'Zero-Trust Production Rollout',
    subtitle: 'Immutable Edge & Workload Deployment',
    layer: 'Stage 8 — Attested Production Delivery',
    rationale:
      'Only build artifacts that pass every upstream security control are promoted to production using scoped, least-privilege CI deployment tokens and immediate post-deploy synthetic security header checks.',
    securityControls: [
      'Immutable build artifact promotion (no re-compilation during deploy stage)',
      'Scoped Cloudflare Pages / Workload OIDC deployment credentials',
      'Source-map stripping ensuring proprietary TypeScript internals remain unexposed',
      'Post-deploy synthetic probe validating TLS 1.3, HSTS, and API health',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.31 (Separation of Dev/Test/Prod)', 'NIST CSF PR.PS-05'],
    telemetrySample: `{
  "target": "cloudflare-pages-global-edge",
  "sourcemaps_exposed": false,
  "post_deploy_csp_probe": "GREEN"
}`,
  },

  // TAB 3: Zero Trust (ZTNA), IAM/PAM & Multi-Cloud Security
  'ztna:identity': {
    id: 'ztna:identity',
    lab: 'ztna',
    title: 'Human & Non-Human Identities',
    subtitle: 'Workforce Principals, Contractors & Workload Identities',
    layer: 'Pillar 1 — Identity Perimeter',
    rationale:
      'Legacy castle-and-moat VPNs grant excessive Layer-3 network lateral movement once connected. Zero Trust treats every human user, third-party vendor, and CI/microservice workload as untrusted until cryptographically verified per request.',
    securityControls: [
      'Centralized lifecycle governance (Joiner-Mover-Leaver) integrated with HRIS',
      'Separation of standard daily-driver accounts from privileged administrative identities',
      'Workload identity federation (OIDC / SPIFFE mTLS) replacing static service account keys',
      'Role-Based & Attribute-Based Access Control (RBAC / ABAC) matrix',
    ],
    complianceMappings: ['ISO 27001:2022 A.5.15 (Access Control)', 'NIST SP 800-207 (Zero Trust)', 'BI-PJP IAM'],
    telemetrySample: `{
  "principal_type": "HUMAN_ENGINEER",
  "privilege_tier": "JIT_ELIGIBLE_ONLY",
  "static_vpn_access": "DEPRECATED"
}`,
  },
  'ztna:posture': {
    id: 'ztna:posture',
    lab: 'ztna',
    title: 'SSO + Phishing-Resistant MFA + Device Posture',
    subtitle: 'Continuous Identity & Endpoint Trust Signals',
    layer: 'Pillar 2 — Strong Authentication & Device Attestation',
    rationale:
      'Stolen credentials alone cannot access enterprise apps when authentication binds phishing-resistant FIDO2/WebAuthn MFA with live endpoint posture (MDM enrollment, disk encryption, active EDR sensor, and OS patch level).',
    securityControls: [
      'OIDC/SAML2 SSO enforcing hardware/platform FIDO2 Passkeys (WebAuthn)',
      'WARP / ZTNA client device posture check verifying active EDR daemon & BitLocker/FileVault',
      'Hardware TPM-backed client certificate attestation preventing token export',
      'Continuous session risk re-evaluation on ASN, Country, or posture drift',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.5 (Secure Authentication)', 'PCI-DSS v4.0 Req 8.4.2', 'NIST AAL3'],
    telemetrySample: `{
  "mfa_method": "FIDO2_WEBAUTHN_PASSKEY",
  "edr_healthy": true,
  "disk_encrypted": true,
  "mdm_compliant": true
}`,
  },
  'ztna:ztna_broker': {
    id: 'ztna:ztna_broker',
    lab: 'ztna',
    title: 'Cloudflare Edge / ZTNA Policy Broker',
    subtitle: 'Application-Layer Micro-Perimeters & WAF/DDoS Edge',
    layer: 'Pillar 3 — Edge Policy Enforcement Point (PEP)',
    rationale:
      'Positioned across 330+ global PoPs (`request.cf`), the ZTNA broker evaluates identity, device posture, TLS cipher hygiene, and geo/ASN signals at the edge before establishing outbound-only encrypted tunnels to internal apps—exposing zero inbound firewall ports.',
    securityControls: [
      'Per-application Reverse Proxy / ZTNA policies replacing broad Layer-3 VPN subnets',
      'Outbound-only encrypted Cloudflared / ZTNA connectors (zero public inbound cloud IPs)',
      'Edge WAF, DDoS mitigation, TLS 1.3 enforcement & anomalous ASN blocking',
      'Real-time blocked-access streaming directly to Enterprise SIEM for lateral-move alerting',
    ],
    complianceMappings: ['NIST SP 800-207 PEP/PDP Architecture', 'ISO 27001 A.8.20/A.8.22 (Network Segregation)'],
    telemetrySample: `{
  "pep": "cloudflare-ztna-edge",
  "inbound_public_ports": 0,
  "policy_action": "ALLOW_LEAST_PRIVILEGE",
  "siem_audit_stream": "ACTIVE"
}`,
  },
  'ztna:pam_kms': {
    id: 'ztna:pam_kms',
    lab: 'ztna',
    title: 'PAM Vault + KMS/HSM & mTLS API Gateway',
    subtitle: 'Just-in-Time Elevation, Ephemeral Certs & Tokenization',
    layer: 'Pillar 4 — Privileged Access & Cryptographic Plane',
    rationale:
      'Zero standing privileges eliminate persistent admin targets. Engineers check out ephemeral SSH/DB/Cloud roles via PAM with session recording, while payment and PII APIs enforce mutual TLS (mTLS), JWE tokenization, and HSM/KMS envelope encryption.',
    securityControls: [
      'Just-in-Time (JIT) PAM elevation with time-boxed credentials (TTL <= 60 min) & session audit',
      'Ephemeral SSH & Kubernetes short-lived certificates replacing static SSH keys',
      'mTLS API Gateway + PCI/PII vault tokenization protecting regulated financial flows',
      'Cloud KMS / HSM Customer-Managed Keys (CMK) with automated rotation & separation of duties',
    ],
    complianceMappings: ['ISO 27001:2022 A.8.2 (Privileged Access) & A.8.24 (Cryptography)', 'PCI-DSS Req 3 & 7'],
    telemetrySample: `{
  "pam_mode": "JIT_EPHEMERAL_CERT",
  "standing_admin_accounts": 0,
  "api_transport": "mTLS_1.3_PINNED",
  "encryption": "KMS_HSM_CMK"
}`,
  },
  'ztna:multicloud': {
    id: 'ztna:multicloud',
    lab: 'ztna',
    title: 'Multi-Cloud Regulated Workloads (AWS · Azure · AliCloud)',
    subtitle: 'CSPM-Monitored Microsegmented Production Enclaves',
    layer: 'Pillar 5 — Protected Workload Plane',
    rationale:
      'Enterprise ecosystems span AWS, Azure, and AliCloud due to business unit autonomy and Indonesian data-residency mandates. Unified CSPM baselines, private VPC/VNet endpoints, and DLP guardrails ensure consistent security posture across every cloud provider.',
    securityControls: [
      'Isolated VPC/VNet enclaves for Prod, PCI/Payment, PII Vault, and ERP core workloads',
      'Continuous CSPM drift detection across AWS, Azure, and AliCloud against CIS Benchmarks',
      'PrivateLink / VPC Endpoints restricting storage & DB traffic off the public internet',
      'Multi-region immutable backups & tested BCP/DRP failover runbooks',
    ],
    complianceMappings: ['UU PDP & PP 71 Data Governance', 'BI-PJP & OJK Cloud Risk Mgmt', 'ISO 27001 A.5.23 & A.5.30'],
    telemetrySample: `{
  "clouds": ["AWS", "Azure", "AliCloud"],
  "cspm_compliance": "99.4%_CIS_L2",
  "public_db_endpoints": 0,
  "bcp_drp_rto_tested": true
}`,
  },
};

// -----------------------------------------------------------------------------
// Career & Impact Timeline (Strictly NDA-Safe Generalized Enterprise Contexts)
// -----------------------------------------------------------------------------
export const CAREER_TIMELINE: CareerMilestone[] = [
  {
    id: 'senior-cybersecurity-automotive',
    role: 'Senior Cybersecurity (Security Engineering, Architecture & GRC)',
    industryContext: 'Enterprise Automotive Digital Ecosystem',
    period: 'Dec 2023 – Present',
    location: 'Jakarta, Indonesia',
    isCurrent: true,
    summary:
      'Spearheading end-to-end enterprise security architecture, AI-augmented SecOps automation, Zero-Trust network transformation, Shift-Left DevSecOps pipelines, and privacy/information security governance across multi-cloud digital platforms.',
    keyDeliverables: [
      'Architected custom REST API telemetry collectors integrating multi-cloud, IdP, and endpoint feeds into SIEM paired with automated Python SOAR containment playbooks and AI Security Copilot triage.',
      'Led enterprise Zero Trust (ZTNA) migration phasing out legacy perimeter VPNs in favor of identity- and device-posture-aware least-privilege application access, SSO/MFA, and PAM controls.',
      'Engineered GitLab Shift-Left DevSecOps guardrails embedding Secret Detection, SAST, SCA/SBOM generation, DAST, and Policy-as-Code verification prior to production release.',
      'Directed technical and operational alignment for ISO/IEC 27001:2022, ISO/IEC 27701, and Indonesia Personal Data Protection Law (UU PDP) including ROPA, DPIA, TPRM, BCP/DRP validation, and VA/Pentest remediation.',
    ],
    domains: [
      'SIEM / SOAR + AI Copilot',
      'ZTNA / IAM / PAM',
      'GitLab DevSecOps',
      'AWS & Azure Security',
      'ISO 27001 / 27701 & UU PDP',
      'BCP/DRP & Pentest Remediation',
    ],
  },
  {
    id: 'security-consultant-fintech',
    role: 'IT Security & Regulatory Compliance Consultant',
    industryContext: 'Fintech & Regulated Payment Systems',
    period: 'Feb 2023 – Nov 2023',
    location: 'Jakarta, Indonesia',
    summary:
      'Advised regulated payment service providers and financial technology platforms on central-bank licensing audits, cloud security reference architectures, payment API cryptography, and proactive threat modeling.',
    keyDeliverables: [
      'Guided technical architecture and regulatory readiness across Bank Indonesia Payment System Provider (BI-PJP), OJK IT Risk Management, and PCI-DSS security standards.',
      'Designed Alibaba Cloud (AliCloud) Security Reference Architectures covering network microsegmentation, KMS/HSM key management, WAF/Anti-DDoS, CSPM, and centralized audit logging.',
      'Hardened high-throughput Payment APIs utilizing mutual TLS (mTLS), payload signing, sensitive PAN/PII tokenization, and strict rate/anomaly controls.',
      'Conducted STRIDE Threat Modeling workshops across payment settlement flows and led multi-vendor security PoC evaluations (PAM, SIEM, WAF, and DLP).',
    ],
    domains: [
      'BI-PJP / OJK / PCI-DSS',
      'AliCloud Reference Architecture',
      'Payment API & Tokenization',
      'STRIDE Threat Modeling',
      'KMS / HSM Cryptography',
      'Security Vendor PoCs',
    ],
  },
  {
    id: 'software-developer-erp',
    role: 'Software Developer (In-House Enterprise ERP Platform)',
    industryContext: 'Multi-Entity Manufacturing Group',
    period: 'Jul 2021 – Jan 2023',
    location: 'Indonesia',
    summary:
      'Built mission-critical enterprise ERP modules across the full SDLC—establishing deep practical fluency in relational data modeling, transactional integrity, RBAC permissions, and developer-ergonomic security engineering.',
    keyDeliverables: [
      'Engineered end-to-end Finance, Warehouse Management, and Manufacturing ERP modules supporting daily multi-plant operational workflows and financial reconciliation.',
      'Designed normalized Entity-Relationship Diagrams (ERDs), transactional APIs, role-based approval hierarchies, and automated audit-trail logging.',
      'Led peer code reviews, SQL query optimization, input validation hardening, and business workflow automation—forming the foundation for pragmatic Shift-Left AppSec leadership.',
    ],
    domains: [
      'Full-Stack ERP SDLC',
      'Finance / Warehouse / Mfg Modules',
      'ERD & System Design',
      'RBAC & Transactional Integrity',
      'Code Reviews & Workflow Automation',
    ],
  },
];

// -----------------------------------------------------------------------------
// Filterable Capabilities & Regulatory Compliance Matrix
// -----------------------------------------------------------------------------
export const CAPABILITY_CATEGORIES: CapabilityCategory[] = [
  'All',
  'Cloud & Architecture',
  'DevSecOps',
  'SecOps & IAM',
  'GRC & Compliance',
];

export const CAPABILITIES_MATRIX: CapabilityItem[] = [
  // Cloud & Architecture
  {
    id: 'multicloud-arch',
    name: 'Multi-Cloud Security Architecture (AWS · Azure · AliCloud)',
    category: 'Cloud & Architecture',
    tier: 'Architecture',
    summary:
      'Landing-zone isolation, VPC/VNet microsegmentation, PrivateLink enclaves, WAF/DDoS edge protection, and regulated data-residency reference blueprints.',
    frameworksOrTools: ['AWS', 'Microsoft Azure', 'Alibaba Cloud', 'Cloudflare Edge'],
  },
  {
    id: 'cspm-dlp',
    name: 'CSPM & Data Loss Prevention (DLP)',
    category: 'Cloud & Architecture',
    tier: 'Engineering',
    summary:
      'Continuous cloud posture drift remediation against CIS Benchmarks paired with sensitive PII/financial data discovery and exfiltration controls.',
    frameworksOrTools: ['CSPM', 'CIS Benchmarks', 'DLP', 'Data Classification'],
  },
  {
    id: 'kms-hsm-api',
    name: 'KMS / HSM Cryptography & Payment API Tokenization',
    category: 'Cloud & Architecture',
    tier: 'Architecture',
    summary:
      'Customer-Managed Key lifecycle governance, envelope encryption, mutual TLS (mTLS), JWS/JWE payload integrity, and vault tokenization for payment/PII flows.',
    frameworksOrTools: ['KMS', 'HSM', 'mTLS', 'Tokenization', 'OAuth2 / OIDC'],
  },
  {
    id: 'stride-threat-modeling',
    name: 'STRIDE Threat Modeling & Security-by-Design Reviews',
    category: 'Cloud & Architecture',
    tier: 'Architecture',
    summary:
      'Pre-implementation architectural risk decomposition across trust boundaries, data-flow diagrams, abuse cases, and compensating control design.',
    frameworksOrTools: ['STRIDE', 'DFD Trust Boundaries', 'OWASP ASVS', 'API Security'],
  },

  // DevSecOps
  {
    id: 'gitlab-devsecops',
    name: 'GitLab CI/CD Shift-Left DevSecOps Pipelines',
    category: 'DevSecOps',
    tier: 'Engineering',
    summary:
      'Automated merge-request security pipelines running on isolated runners with developer-ergonomic inline triage and zero-vulnerability release gates.',
    frameworksOrTools: ['GitLab CI/CD', 'Secret Detection', 'Gitleaks', 'SARIF Gates'],
  },
  {
    id: 'sast-dast-sca-sbom',
    name: 'SAST, DAST, SCA & CycloneDX SBOM Attestation',
    category: 'DevSecOps',
    tier: 'Engineering',
    summary:
      'AST taint scanning, ephemeral preview API DAST probing, transitive dependency CVE auditing, and signed CycloneDX SBOM generation for supply-chain & CRA readiness.',
    frameworksOrTools: ['Semgrep SAST', 'OWASP ZAP DAST', 'Trivy SCA', 'CycloneDX SBOM'],
  },
  {
    id: 'policy-as-code',
    name: 'Policy-as-Code (OPA Rego & IaC Security)',
    category: 'DevSecOps',
    tier: 'Architecture',
    summary:
      'Declarative Rego & IaC policies validating Terraform plans, Kubernetes manifests, and Cloudflare edge headers prior to infrastructure provisioning.',
    frameworksOrTools: ['Open Policy Agent (OPA)', 'Conftest Rego', 'Checkov', 'Terraform IaC'],
  },
  {
    id: 'va-pentest-sdlc',
    name: 'VA / Pentest Remediation & ERP AppSec Engineering',
    category: 'DevSecOps',
    tier: 'Engineering',
    summary:
      'Root-cause code remediation backed by production ERP software development experience across SQL/ORM safety, RBAC enforcement, and business-logic flaws.',
    frameworksOrTools: ['VA / Pentest Triage', 'TypeScript / Node / Python', 'ERD & RBAC', 'OWASP Top 10'],
  },

  // SecOps & IAM
  {
    id: 'siem-soar-python',
    name: 'SIEM Correlation & Custom Python SOAR Automation',
    category: 'SecOps & IAM',
    tier: 'Engineering',
    summary:
      'Custom REST API log ingestion workers, MITRE ATT&CK cross-domain correlation rules, and idempotent Python SOAR playbooks slashing containment MTTR.',
    frameworksOrTools: ['SIEM', 'Python SOAR', 'Custom REST Collectors', 'MITRE ATT&CK'],
  },
  {
    id: 'ai-security-copilot',
    name: 'AI Security Copilot & Cognitive SecOps Triage',
    category: 'SecOps & IAM',
    tier: 'Architecture',
    summary:
      'Guardrailed LLM investigation pipelines with PII redaction and internal SOP retrieval accelerating alert triage, root-cause synthesis, and executive reporting.',
    frameworksOrTools: ['AI Security Copilot', 'RAG SecOps Runbooks', 'PII Scrubbing', 'Automated Triage'],
  },
  {
    id: 'ztna-transformation',
    name: 'Zero Trust Network Access (ZTNA) & VPN Deprecation',
    category: 'SecOps & IAM',
    tier: 'Architecture',
    summary:
      'Replacing flat perimeter VPNs with identity-centric, device-posture-verified application micro-perimeters and outbound-only edge connectors.',
    frameworksOrTools: ['ZTNA', 'Device Posture', 'Cloudflare Zero Trust', 'Microsegmentation'],
  },
  {
    id: 'iam-pam-sso-mfa',
    name: 'Enterprise IAM, Just-in-Time PAM & Phishing-Resistant SSO/MFA',
    category: 'SecOps & IAM',
    tier: 'Architecture',
    summary:
      'Zero standing privileges via PAM credential vaulting, session recording, ephemeral certificates, FIDO2/WebAuthn MFA, and automated JML access governance.',
    frameworksOrTools: ['IAM', 'PAM Vault', 'SSO / FIDO2 MFA', 'JIT Access'],
  },

  // GRC & Compliance
  {
    id: 'iso-nist-ism',
    name: 'ISO/IEC 27001:2022, ISO/IEC 27701 & NIST CSF 2.0',
    category: 'GRC & Compliance',
    tier: 'Governance',
    summary:
      'End-to-end ISMS & PIMS architecture, Statement of Applicability (SoA), technical control operationalization, internal audit readiness, and continuous risk metrics.',
    frameworksOrTools: ['ISO 27001:2022', 'ISO 27701', 'NIST CSF 2.0', 'BCP / DRP'],
  },
  {
    id: 'uupdp-privacy-ops',
    name: 'Indonesia UU PDP Privacy Engineering (DPIA & ROPA)',
    category: 'GRC & Compliance',
    tier: 'Governance',
    summary:
      'Translating Indonesia Personal Data Protection Law (UU No. 27/2022) into technical encryption, retention, consent, ROPA inventories, and DPIA workflows.',
    frameworksOrTools: ['UU PDP (Indonesia)', 'DPIA', 'ROPA', 'Privacy-by-Design'],
  },
  {
    id: 'fintech-bi-ojk-pci',
    name: 'Financial & Payment Regulations (BI-PJP · OJK · PCI-DSS)',
    category: 'GRC & Compliance',
    tier: 'Governance',
    summary:
      'Regulatory licensing and audit readiness for Indonesian financial ecosystems covering cardholder data environments, cryptographic key custody, and resilience.',
    frameworksOrTools: ['BI-PJP', 'OJK MRTI', 'PCI-DSS v4.0', 'Audit Evidence Ops'],
  },
  {
    id: 'tprm-cra-supplychain',
    name: 'Third-Party Risk Management (TPRM) & Cyber Resilience Act (CRA)',
    category: 'GRC & Compliance',
    tier: 'Governance',
    summary:
      'Vendor security due diligence, SaaS/Cloud contractual security annexes, SBOM vulnerability disclosure workflows, and software supply-chain assurance.',
    frameworksOrTools: ['TPRM', 'EU CRA Readiness', 'Vendor PoC & Due Diligence', 'BCP / DRP Drills'],
  },
];