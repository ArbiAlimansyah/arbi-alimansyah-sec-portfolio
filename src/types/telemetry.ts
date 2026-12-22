// =============================================================================
// Shared TypeScript Contracts — Edge Functions (functions/) & React SPA (src/)
// Pure TypeScript interfaces with zero DOM or Workers global coupling.
// =============================================================================

export interface EdgeSecurityHeaderStatus {
  csp: 'ENFORCED';
  hsts: 'ENFORCED';
  xFrameOptions: 'DENY';
  xContentTypeOptions: 'nosniff';
  architectureHeader: string;
}

export interface EdgeTelemetryResponse {
  colo: string;
  country: string;
  city: string;
  region: string;
  tlsVersion: string;
  tlsCipher: string;
  httpProtocol: string;
  asn: number;
  asOrganization: string;
  rayId: string;
  securityHeaders: EdgeSecurityHeaderStatus;
  edgeLatencyMs: number;
  timestamp: string;
  isLocalFallback?: boolean;
}

// -----------------------------------------------------------------------------
// Lab Architecture Shared Drawer Contract
// -----------------------------------------------------------------------------
export type LabTabId = 'siem' | 'gitlab' | 'ztna';

/** Lab tabs plus the live Cloudflare edge security audit tab. */
export type ArchitectureTabId = LabTabId | 'audit';

export interface ArchitectureNodeDetail {
  id: string;
  lab: LabTabId;
  title: string;
  subtitle: string;
  layer: string;
  rationale: string;
  securityControls: string[];
  complianceMappings: string[];
  telemetrySample: string;
}

// -----------------------------------------------------------------------------
// Tab 1: SIEM / SOAR & AI-Assisted SecOps Contracts
// -----------------------------------------------------------------------------
export type SiemScenarioId =
  | 'impossible_travel'
  | 'priv_account_creation'
  | 'cloud_storage_exfil';

export type SiemNodeId =
  | 'sources'
  | 'ingestion'
  | 'siem'
  | 'ai_copilot'
  | 'soar'
  | 'containment';

export interface SiemStageTelemetry {
  stageId: SiemNodeId;
  stageName: string;
  timestampOffsetMs: number;
  status: 'info' | 'warning' | 'critical' | 'contained';
  summary: string;
  rawEvent: Record<string, unknown>;
}

export interface AiCopilotTriage {
  confidenceScore: number;
  severity: 'HIGH' | 'CRITICAL';
  mitreTactics: string[];
  mitreTechniques: string[];
  executiveSummary: string;
  recommendedActions: string[];
  falsePositiveLikelihood: 'LOW' | 'VERY_LOW';
}

export interface SiemContainmentAction {
  action: string;
  target: string;
  playbookModule: string;
  status: 'EXECUTED' | 'VERIFIED';
  executionMs: number;
}

export interface SiemSimulationRequest {
  scenario: SiemScenarioId;
}

export interface SiemSimulationResponse {
  simulationId: string;
  scenario: SiemScenarioId;
  scenarioTitle: string;
  alertId: string;
  edgeColo: string;
  edgeLatencyMs: number;
  mttrSeconds: number;
  manualBaselineMinutes: number;
  stages: SiemStageTelemetry[];
  aiTriage: AiCopilotTriage;
  containmentActions: SiemContainmentAction[];
  timestamp: string;
}

// -----------------------------------------------------------------------------
// Tab 2: GitLab Shift-Left DevSecOps Pipeline Contracts
// -----------------------------------------------------------------------------
export type GitlabSimulationMode = 'clean' | 'vulnerable';

export type GitlabStageId =
  | 'mr_trigger'
  | 'secret_scan'
  | 'sast'
  | 'sca_sbom'
  | 'opa_iac'
  | 'dast'
  | 'security_gate'
  | 'prod_deploy';

export type GitlabStageStatus = 'passed' | 'failed' | 'blocked' | 'skipped';

export interface GitlabStageResult {
  stageId: GitlabStageId;
  name: string;
  tool: string;
  status: GitlabStageStatus;
  durationSec: number;
  findingsCount: number;
  consoleLogs: string[];
}

export interface GitlabFinding {
  id: string;
  stageId: GitlabStageId;
  scanner: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  title: string;
  location: string;
  identifier: string;
  remediation: string;
}

export interface GitlabSimulationRequest {
  mode: GitlabSimulationMode;
}

export interface GitlabSimulationResponse {
  pipelineId: string;
  mode: GitlabSimulationMode;
  mrIid: string;
  mrTitle: string;
  commitSha: string;
  branch: string;
  overallStatus: 'DEPLOYED' | 'BLOCKED_BY_SECURITY_GATE';
  edgeColo: string;
  edgeLatencyMs: number;
  sbomPackagesAudited: number;
  stages: GitlabStageResult[];
  findings: GitlabFinding[];
  runnerLogs: string[];
  timestamp: string;
}

// -----------------------------------------------------------------------------
// Tab 3: Zero Trust (ZTNA), IAM/PAM & Multi-Cloud Security Contracts
// -----------------------------------------------------------------------------
export type ZtnaSessionMode = 'verified' | 'untrusted';

export type ZtnaNodeId =
  | 'identity'
  | 'posture'
  | 'ztna_broker'
  | 'pam_kms'
  | 'multicloud';

export interface ZtnaEvaluationStep {
  nodeId: ZtnaNodeId;
  title: string;
  status: 'VERIFIED' | 'WARNING' | 'BLOCKED' | 'UNREACHABLE';
  detail: string;
  policyRule: string;
}

// -----------------------------------------------------------------------------
// Tab 4: Live Cloudflare Edge Security Audit
// -----------------------------------------------------------------------------
export type AuditCheckStatus = 'pass' | 'warn' | 'fail';

export interface SecurityAuditCheck {
  id: string;
  category: 'Transport' | 'Headers' | 'Browser Isolation' | 'Caching' | 'Disclosure' | 'Edge Runtime';
  title: string;
  status: AuditCheckStatus;
  weight: number;
  evidence: string;
  recommendation: string;
}

export interface EdgeSecurityAuditResponse {
  auditId: string;
  score: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  passed: number;
  warnings: number;
  failed: number;
  total: number;
  checks: SecurityAuditCheck[];
  edge: {
    colo: string;
    country: string;
    tlsVersion: string;
    tlsCipher: string;
    httpProtocol: string;
    rayId: string;
    asn: number;
    asOrganization: string;
  };
  ttfbMs: number;
  scannedAt: string;
  timestamp: string;
  isLocalFallback?: boolean;
}

// -----------------------------------------------------------------------------
// Career Timeline, Capabilities Matrix & Contact Form Contracts
// -----------------------------------------------------------------------------
export interface CareerMilestone {
  id: string;
  role: string;
  industryContext: string;
  period: string;
  location: string;
  isCurrent?: boolean;
  summary: string;
  keyDeliverables: string[];
  domains: string[];
}

export type CapabilityCategory =
  | 'All'
  | 'Cloud & Architecture'
  | 'DevSecOps'
  | 'SecOps & IAM'
  | 'GRC & Compliance';

export interface CapabilityItem {
  id: string;
  name: string;
  category: Exclude<CapabilityCategory, 'All'>;
  tier: 'Architecture' | 'Engineering' | 'Governance';
  summary: string;
  frameworksOrTools: string[];
}

export interface ContactRequestPayload {
  name: string;
  email: string;
  organization?: string;
  subject: string;
  message: string;
  turnstileToken?: string;
  websiteHoneypot?: string;
}

export interface ContactDispatchResponse {
  ok: boolean;
  dispatchId: string;
  timestamp: string;
  edgeColo: string;
  turnstileStatus: 'VERIFIED' | 'BYPASSED_DEV_SCAFFOLD' | 'FAILED';
  rateLimitRemaining?: number;
  rateLimitLimit?: number;
  message: string;
  securityControls: string[];
}

export interface ContactSecurityConfig {
  ok: boolean;
  turnstileEnabled: boolean;
  turnstileSiteKey: string;
  rateLimitEnabled: boolean;
  contactRateLimit: {
    maxRequests: number;
    windowSeconds: number;
  };
  isLocalFallback?: boolean;
}

export interface ApiRateLimitReadout {
  limit: number;
  remaining: number;
  windowSeconds: number;
}