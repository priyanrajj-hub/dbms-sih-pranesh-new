export type Origin = 'third_party' | 'first_party' | 'vendored' | 'unmanaged';
export type Scope = 'runtime' | 'dev' | 'optional' | 'test' | 'build' | 'unknown';
export type Confidence = 'high' | 'medium' | 'low';
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'unknown';
export type VulnStatus = 'vulnerable' | 'no_known_vulnerabilities' | 'not_checked';

export interface HashInfo {
  algorithm: string;
  value: string;
}

export interface Evidence {
  file: string;
  method: string;
  detail: string;
  line?: number | null;
}

export interface ComponentItem {
  key: string;
  name: string;
  namespace?: string | null;
  version?: string | null;
  version_constraint?: string | null;
  ecosystem: string;
  purl?: string | null;
  origin: Origin;
  scope: Scope;
  is_direct?: boolean | null;
  licenses: string[];
  supplier?: string | null;
  registry_url?: string | null;
  hashes: HashInfo[];
  evidence: Evidence[];
  confidence: Confidence;
  incomplete: boolean;
  properties: Record<string, string>;
}

export interface DependencyEdge {
  parent: string;
  child: string;
  scope: Scope;
}

export interface CompletenessIssue {
  file: string;
  ecosystem: string;
  reason: string;
  severity: string;
}

export interface VulnerabilityFinding {
  id: string;
  aliases: string[];
  component_key: string;
  component_name: string;
  component_version?: string | null;
  component_purl?: string | null;
  severity: Severity;
  cvss_score?: number | null;
  in_kev?: boolean;
  kev_date_added?: string | null;
  epss_score?: number | null;
  epss_percentile?: number | null;
  summary: string;
  fixed_versions: string[];
  advisory_url?: string | null;
  modified?: string | null;
  source: string;
}

export interface VulnerabilitySummary {
  checked: boolean;
  offline: boolean;
  checked_at?: string | null;
  skipped_first_party: number;
  skipped_no_purl: number;
  lookup_errors: string[];
  component_status: Record<string, VulnStatus>;
  findings: VulnerabilityFinding[];
}

export interface SecurityFinding {
  id: string;
  rule_id: string;
  category: 'sast' | 'taint' | 'api' | 'ai_deep' | 'secret' | 'iac' | 'web' | 'deployment' | 'leak' | 'bug' | string;
  severity: Severity;
  confidence: Confidence;
  title: string;
  description: string;
  remediation: string;
  file: string;
  line?: number | null;
  cwe?: string | null;
  owasp?: string | null;
  snippet: string;
  context?: string | null;
  call_chain?: string[];
  data_flow?: string | null;
  verification?: string | null;
  patch_suggestion?: string | null;
}

export interface SecuritySummary {
  checked: boolean;
  files_scanned: number;
  findings: SecurityFinding[];
}

export interface DeploymentTarget {
  platform: string;
  config_file: string;
  name?: string | null;
  project_id?: string | null;
  urls: string[];
  details: string[];
  issues: string[];
}

export interface ExposedArtifact {
  file: string;
  kind: string;
  severity: Severity;
  size_bytes: number;
  detail: string;
}

export interface RepoIntelSummary {
  checked: boolean;
  deployments: DeploymentTarget[];
  live_urls: string[];
  exposed_artifacts: ExposedArtifact[];
  config_errors: string[];
  leak_signals_count: number;
  high_entropy_hits: number;
  bug_error_hits: number;
}

export interface AITriageItem {
  finding_id: string;
  title: string;
  priority: number;
  severity: Severity;
  summary: string;
  remediation: string;
}

export interface AITriageReport {
  provider: string;
  model: string;
  generated_at: string;
  overview: string;
  items: AITriageItem[];
  note?: string | null;
}

export interface WebHeaderCheck {
  header: string;
  present: boolean;
  value?: string | null;
  status: 'pass' | 'warn' | 'fail' | string;
  detail: string;
}

export interface WebCookieSummary {
  name: string;
  domain: string;
  secure: boolean;
  http_only: boolean;
  same_site: string;
}

export interface TlsInfo {
  protocol?: string | null;
  cipher?: string | null;
  cipher_bits?: number | null;
  issuer?: string | null;
  subject?: string | null;
  sans: string[];
  not_before?: string | null;
  not_after?: string | null;
  days_remaining?: number | null;
  error?: string | null;
}

export interface CspDirective {
  directive: string;
  values: string[];
  issues: string[];
}

export interface TechSignal {
  name: string;
  category: string;
  evidence: string;
}

export interface WebLibAdvisory {
  id: string;
  cve_id?: string | null;
  severity: string;
  cvss_score?: number | null;
  epss_score?: number | null;
  in_kev: boolean;
  summary: string;
  fixed_version?: string | null;
  advisory_url?: string | null;
}

export interface WebDetectedLib {
  name: string;
  version: string;
  purl: string;
  source_url: string;
  vuln_count: number;
  vuln_ids: string[];
  advisories?: WebLibAdvisory[];
}

export interface PublicFileCheck {
  path: string;
  present: boolean;
  status_code?: number | null;
  detail: string;
  highlights: string[];
}

export interface JsBundleReport {
  url: string;
  size_bytes: number;
  sha256: string;
  source_map_hint?: string | null;
  sinks_found: string[];
  api_endpoints: string[];
  secrets_redacted: number;
}

export interface WebDeepInsights {
  score: number;
  grade: string;
  deductions: Array<{ reason: string; points: number; severity: string }>;
  quick_wins: string[];
  short_term: string[];
  architectural: string[];
  snippets: {
    nginx: string;
    vercel_json: string;
    express_helmet: string;
    fastapi: string;
  };
}

export interface RedirectHop {
  url: string;
  status_code: number;
  location?: string | null;
  elapsed_ms?: number | null;
}

export interface TransportMetrics {
  http_version?: string | null;
  ttfb_ms?: number | null;
  body_bytes: number;
  content_type?: string | null;
  content_encoding?: string | null;
  cache_control?: string | null;
  etag_present: boolean;
  charset_declared: boolean;
}

export interface HtmlDiagnostic {
  code: string;
  category: 'html' | 'a11y' | 'seo' | 'dom' | 'debug' | 'perf' | string;
  severity: 'high' | 'medium' | 'low' | 'info' | string;
  message: string;
  element?: string | null;
  line?: number | null;
  fix: string;
}

export interface AssetCheck {
  url: string;
  kind: string;
  status_code?: number | null;
  content_type?: string | null;
  size_bytes?: number | null;
  elapsed_ms?: number | null;
  ok: boolean;
  issue?: string | null;
}

export interface WebPerfVitals {
  ttfb_ms?: number | null;
  dom_content_loaded_ms?: number | null;
  load_event_ms?: number | null;
  fcp_ms?: number | null;
  dom_nodes?: number | null;
  transfer_kb?: number | null;
  desktop_overflow_px: number;
  mobile_overflow_px: number;
  broken_images_count: number;
  blank_page: boolean;
}

export interface NetworkRequestEntry {
  url: string;
  resource_type: string;
  status_code?: number | null;
  transfer_bytes: number;
  duration_ms: number;
  failed: boolean;
}

export interface NetworkSummary {
  total_requests: number;
  total_transfer_kb: number;
  failed_count: number;
  by_type: Record<string, { count: number; kb: number }>;
  slowest: NetworkRequestEntry[];
  largest: NetworkRequestEntry[];
  duplicate_urls: string[];
  requests: NetworkRequestEntry[];
}

export interface LighthouseAuditItem {
  category: 'performance' | 'accessibility' | 'best_practices' | 'seo' | string;
  id: string;
  title: string;
  passed: boolean;
  detail: string;
}

export interface LighthouseScores {
  engine: 'lighthouse-cli' | 'devtools-heuristic' | string;
  performance: number;
  accessibility: number;
  best_practices: number;
  seo: number;
  audits: LighthouseAuditItem[];
  note: string;
}

export interface WebAuditReport {
  url: string;
  final_url: string;
  status_code: number;
  checked_at: string;
  https_used: boolean;
  checks_passed: number;
  checks_total: number;
  headers: WebHeaderCheck[];
  findings: SecurityFinding[];
  browser_checked: boolean;
  browser_engine?: string | null;
  browser_note?: string | null;
  page_title?: string | null;
  load_ms?: number | null;
  rendered_html_sha256?: string | null;
  console_errors: string[];
  console_warnings?: string[];
  page_errors?: string[];
  failed_requests: string[];
  mixed_content_requests?: string[];
  third_party_origins?: string[];
  cookies_summary?: WebCookieSummary[];
  storage_keys_flagged?: string[];
  broken_images?: string[];
  dom_duplicate_ids?: string[];
  empty_buttons_count?: number;
  redirect_chain?: RedirectHop[];
  transport?: TransportMetrics | null;
  diagnostics?: HtmlDiagnostic[];
  asset_checks?: AssetCheck[];
  perf?: WebPerfVitals | null;
  network?: NetworkSummary | null;
  lighthouse?: LighthouseScores | null;
  tls?: TlsInfo | null;
  csp_directives?: CspDirective[];
  tech_stack?: TechSignal[];
  public_files?: PublicFileCheck[];
  detected_libs?: WebDetectedLib[];
  js_bundles?: JsBundleReport[];
  insights?: WebDeepInsights | null;
  ai_triage?: AITriageReport | null;
}

export interface PolicyViolation {
  rule: string;
  component_key: string;
  component_name: string;
  component_version?: string | null;
  detail: string;
}

export interface PolicyResult {
  passed: boolean;
  fail_on_severity?: Severity | null;
  license_violations: PolicyViolation[];
  severity_violations: PolicyViolation[];
}

export interface NTIAElementResult {
  element: string;
  passed: boolean;
  coverage_pct: number;
  detail: string;
  missing_examples: string[];
}

export interface NTIAReport {
  passed: boolean;
  elements: NTIAElementResult[];
}

export interface ScanMetadata {
  tool_name: string;
  tool_version: string;
  timestamp: string;
  author: string;
  supplier: string;
  organization?: string | null;
  root_name: string;
  root_version?: string | null;
  root_path: string;
  ecosystems_detected: string[];
  files_scanned: string[];
  lockfiles_used: string[];
  manifests_only: string[];
  git: { commit?: string | null; branch?: string | null; remote_url?: string | null };
  deep_mode: boolean;
  incomplete: boolean;
  completeness_issues: CompletenessIssue[];
  duration_ms: number;
  extra: Record<string, unknown>;
}

export interface ScanResult {
  id?: string;
  status?: string;
  source_type?: string;
  source_label?: string;
  created_at?: string;
  metadata: ScanMetadata;
  root_component: ComponentItem;
  components: ComponentItem[];
  edges: DependencyEdge[];
  vulnerabilities: VulnerabilitySummary;
  security?: SecuritySummary;
  repo_intel?: RepoIntelSummary;
  ai_triage?: AITriageReport | null;
  policy: PolicyResult;
  ntia?: NTIAReport | null;
  undeclared_imports: Array<{
    ecosystem: string;
    import_name: string;
    candidate_package: string;
    file: string;
    line: number;
  }>;
}

export interface ScanSummary {
  id: string;
  root_name: string;
  root_version?: string | null;
  source_type: string;
  source_label: string;
  created_at: string;
  duration_ms: number;
  clone_ms?: number | null;
  vuln_lookup_ms?: number | null;
  component_count: number;
  vuln_count: number;
  incomplete: boolean;
  policy_passed: boolean;
  status: string;
  error_message?: string | null;
}

export interface DiffResult {
  added: Array<{ identity: string; name: string; version?: string | null; purl?: string | null; ecosystem: string }>;
  removed: Array<{ identity: string; name: string; version?: string | null; purl?: string | null; ecosystem: string }>;
  upgraded: Array<{ identity: string; name: string; old_version?: string | null; new_version?: string | null; direction: string }>;
  downgraded: Array<{ identity: string; name: string; old_version?: string | null; new_version?: string | null; direction: string }>;
  changed: Array<{ identity: string; name: string; old_version?: string | null; new_version?: string | null; direction: string }>;
  unchanged_count: number;
}

export interface HealthResponse {
  status: string;
  version: string;
  uptime_sec: number;
  database: string;
  database_dialect?: string | null;
  database_latency_ms?: number | null;
  database_error?: string | null;
  serverless?: boolean;
  git_available?: boolean;
  git_archive_fallback?: boolean;
  ai_configured?: boolean;
  ai_provider?: string | null;
  ai_model?: string | null;
  browser_available?: boolean;
  browser_engine?: string | null;
  lighthouse_available?: boolean;
  auth_required?: boolean;
}

export interface DbStatsResponse {
  ok: boolean;
  dialect: string;
  target: string;
  latency_ms: number;
  error?: string | null;
  scans_count: number;
  scans_completed: number;
  scans_failed: number;
  osv_cache_count: number;
  pool_size?: number | null;
}

export interface AiModelsResponse {
  provider?: string | null;
  default_model?: string | null;
  models: string[];
}

export interface InstalledModelInfo {
  name: string;
  family?: string | null;
  parameter_size?: string | null;
  quantization?: string | null;
  size_gb?: number | null;
  context_length?: number | null;
  capabilities: string[];
  is_security_specialist?: boolean;
}

export interface RecommendedModelInfo {
  name: string;
  family: string;
  best_for: string;
  license: string;
  pull_cmd: string | null;
  source_url: string;
}

export interface ProviderPresetInfo {
  id: string;
  name: string;
  default_url: string;
  example_model: string;
  auth: string;
}

export interface ToolStatusItem {
  name: string;
  kind: 'builtin' | 'browser' | 'external' | 'threat_intel' | string;
  available: boolean;
  detail: string;
}

export interface AiCatalogResponse {
  provider?: string | null;
  base_url_configured: boolean;
  default_model?: string | null;
  reachable: boolean;
  cisco_models_detected?: boolean;
  installed_models: InstalledModelInfo[];
  recommended_models: RecommendedModelInfo[];
  provider_presets: ProviderPresetInfo[];
  tools: ToolStatusItem[];
}

export interface ConsensusVote {
  model: string;
  verdict: 'confirmed' | 'needs_review' | 'likely_safe' | string;
  rationale: string;
}

export interface ConsensusItem {
  finding_id: string;
  title: string;
  severity: Severity;
  in_kev: boolean;
  epss_pct?: string | null;
  file_context: string;
  consensus_verdict: 'unanimous_risk' | 'majority_risk' | 'split_review' | 'likely_benign' | string;
  agreement_pct: number;
  votes: ConsensusVote[];
}

export interface ConsensusReport {
  models_queried: string[];
  models_succeeded: string[];
  generated_at: string;
  items: ConsensusItem[];
  errors: string[];
  note: string;
}

export interface ChatMessage {
  role: 'user' | 'assistant';
  content: string;
}

export interface ChatReply {
  provider: string;
  model: string;
  reply: string;
  generated_at: string;
  note?: string | null;
}

export interface PatchDraft {
  finding_id: string;
  provider: string;
  model: string;
  root_cause: string;
  patch_code: string;
  verification_steps: string[];
  generated_at: string;
  note?: string | null;
}

const API_BASE = (import.meta.env.VITE_API_BASE_URL as string | undefined) || '/api/v1';
const KEY_STORAGE = 'sbomforge_api_key';

export const AUTH_CHANGE_EVENT = 'sbomforge:auth-change';
export const OPEN_KEY_MODAL_EVENT = 'sbomforge:open-key-modal';

export function getApiKey(): string {
  return sessionStorage.getItem(KEY_STORAGE) || '';
}

export function setApiKey(key: string): void {
  if (key.trim()) {
    sessionStorage.setItem(KEY_STORAGE, key.trim());
  } else {
    sessionStorage.removeItem(KEY_STORAGE);
  }
  window.dispatchEvent(new CustomEvent(AUTH_CHANGE_EVENT));
}

export function openApiKeyModal(): void {
  window.dispatchEvent(new CustomEvent(OPEN_KEY_MODAL_EVENT));
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  const key = getApiKey();
  if (key) {
    headers.set('X-API-Key', key);
  }
  const resp = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!resp.ok) {
    let msg = `${resp.status} ${resp.statusText}`;
    try {
      const body = await resp.json();
      if (body && typeof body.detail === 'string') {
        msg = body.detail;
      }
    } catch {
      // keep status text
    }
    throw new ApiError(resp.status, msg);
  }
  return resp.json() as Promise<T>;
}

let authRequiredCache: boolean | null = null;
let authRequiredPromise: Promise<boolean> | null = null;

export function getCachedAuthRequired(): boolean | null {
  return authRequiredCache;
}

export function fetchHealth(): Promise<HealthResponse> {
  return apiFetch<HealthResponse>('/health').then((h) => {
    authRequiredCache = h.auth_required !== false;
    return h;
  });
}

export function ensureAuthRequired(): Promise<boolean> {
  if (authRequiredCache !== null) {
    return Promise.resolve(authRequiredCache);
  }
  if (!authRequiredPromise) {
    authRequiredPromise = fetchHealth()
      .then((h) => h.auth_required !== false)
      .catch(() => true)
      .finally(() => {
        authRequiredPromise = null;
      });
  }
  return authRequiredPromise;
}

export function listScans(limit = 100): Promise<ScanSummary[]> {
  return apiFetch<ScanSummary[]>(`/scans?limit=${limit}`);
}

export function deleteScan(id: string): Promise<{ deleted: boolean; id: string }> {
  return apiFetch<{ deleted: boolean; id: string }>(`/scans/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export function fetchDbStats(): Promise<DbStatsResponse> {
  return apiFetch<DbStatsResponse>('/db/stats');
}

export function clearOsvCache(expiredOnly = false): Promise<{ deleted: number; expired_only: boolean }> {
  return apiFetch<{ deleted: number; expired_only: boolean }>(
    `/db/osv-cache/clear?expired_only=${expiredOnly ? 'true' : 'false'}`,
    { method: 'POST' },
  );
}

export function getScan(id: string): Promise<ScanResult> {
  return apiFetch<ScanResult>(`/scans/${encodeURIComponent(id)}`);
}

export function submitScan(form: FormData): Promise<{ id: string; status: string }> {
  return apiFetch<{ id: string; status: string }>('/scans', { method: 'POST', body: form });
}

export async function downloadSbom(id: string, format: string, fallbackName: string): Promise<void> {
  const headers = new Headers();
  const key = getApiKey();
  if (key) {
    headers.set('X-API-Key', key);
  }
  const resp = await fetch(
    `${API_BASE}/scans/${encodeURIComponent(id)}/sbom?format=${encodeURIComponent(format)}`,
    { headers },
  );
  if (!resp.ok) {
    throw new ApiError(resp.status, `Download failed (${resp.status})`);
  }
  const blob = await resp.blob();
  const cd = resp.headers.get('Content-Disposition') || '';
  const match = cd.match(/filename="([^"]+)"/);
  const filename = match ? match[1] : fallbackName;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function diffScansById(oldScanId: string, newScanId: string): Promise<DiffResult> {
  return apiFetch<DiffResult>('/diff', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ old_scan_id: oldScanId, new_scan_id: newScanId }),
  });
}

export function diffSbomFiles(oldFile: File, newFile: File): Promise<DiffResult> {
  const form = new FormData();
  form.append('old_file', oldFile);
  form.append('new_file', newFile);
  return apiFetch<DiffResult>('/diff', { method: 'POST', body: form });
}

export function fetchAiModels(): Promise<AiModelsResponse> {
  return apiFetch<AiModelsResponse>('/ai/models');
}

export function fetchAiCatalog(): Promise<AiCatalogResponse> {
  return apiFetch<AiCatalogResponse>('/ai/catalog');
}

export function runAiConsensus(scanId: string, models: string[]): Promise<ConsensusReport> {
  return apiFetch<ConsensusReport>(`/scans/${encodeURIComponent(scanId)}/ai-consensus`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ models }),
  });
}

export function sendScanChat(scanId: string, messages: ChatMessage[], model?: string): Promise<ChatReply> {
  return apiFetch<ChatReply>(`/scans/${encodeURIComponent(scanId)}/ai-chat`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ messages, ...(model ? { model } : {}) }),
  });
}

export function draftFindingPatch(scanId: string, findingId: string, model?: string): Promise<PatchDraft> {
  return apiFetch<PatchDraft>(`/scans/${encodeURIComponent(scanId)}/ai-patch`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ finding_id: findingId, ...(model ? { model } : {}) }),
  });
}

export interface CorrelatedIssue {
  priority: 'P0' | 'P1' | 'P2' | 'P3' | string;
  layer: string;
  title: string;
  root_cause: string;
  logic_chain: string;
  url_evidence?: string | null;
  repo_evidence?: string | null;
  fix_steps: string[];
  verify_check: string;
}

export interface AiModelReviewVerdict {
  model: string;
  is_cisco_model: boolean;
  executive_verdict: string;
  reasoning_summary?: string | null;
  root_causes: Array<{ issue_ref: string; layer: string; reasoning: string; fix_order: string; verification: string }>;
  quick_wins: string[];
  blind_spots: string[];
  error?: string | null;
}

export interface FullReviewAiReport {
  models_requested: string[];
  models_succeeded: string[];
  cisco_model_used: boolean;
  generated_at: string;
  verdicts: AiModelReviewVerdict[];
  note: string;
}

export interface RepoReviewSummary {
  scan_id?: string | null;
  repo_url: string;
  root_name: string;
  component_count: number;
  vuln_count: number;
  kev_count: number;
  security_count: number;
  deployments: string[];
  exposed_artifacts: string[];
  incomplete: boolean;
  duration_ms: number;
}

export interface ApplicabilityItem {
  vuln_id: string;
  package: string;
  version?: string | null;
  severity: string;
  in_kev: boolean;
  status: 'confirmed_live' | 'reachable_runtime' | 'transitive_runtime' | 'dev_or_build_only' | 'unverified' | string;
  surface: string;
  priority_adjustment: 'escalate' | 'normal' | 'deprioritize' | string;
  reason: string;
  evidence: string;
  fixed_version?: string | null;
}

export interface ApplicabilitySummary {
  total_evaluated: number;
  confirmed_live: number;
  reachable_runtime: number;
  transitive_runtime: number;
  dev_or_build_only: number;
  unverified: number;
  items: ApplicabilityItem[];
}

export interface OwaspCategoryStatus {
  code: string;
  title: string;
  status: 'pass' | 'gaps_found' | 'repo_required' | 'passive_limit' | string;
  findings_count: number;
  evidence_sources: string[];
  note: string;
}

export interface CodeFindingSummary {
  id: string;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  file: string;
  line?: number | null;
  cwe?: string | null;
  owasp?: string | null;
  snippet: string;
  code_excerpt?: string;
  data_flow?: string | null;
  remediation: string;
  patch_suggestion: string;
  context?: string | null;
}

export interface FullReviewReport {
  url: string;
  generated_at: string;
  discovered_github_urls: string[];
  repo_error?: string | null;
  web_audit: WebAuditReport;
  repo_summary?: RepoReviewSummary | null;
  action_plan: CorrelatedIssue[];
  code_findings?: CodeFindingSummary[];
  applicability?: ApplicabilitySummary;
  owasp_matrix?: OwaspCategoryStatus[];
  ai_review?: FullReviewAiReport | null;
}

export interface CodeFindingItem {
  id: string;
  rule_id: string;
  category: string;
  severity: string;
  title: string;
  description: string;
  file: string;
  line?: number | null;
  column?: number | null;
  cwe?: string | null;
  code_excerpt: string;
  data_flow?: string | null;
  remediation: string;
  patch_code: string;
  verification?: string | null;
  source: string;
}

export interface CodeAuditReport {
  filename: string;
  language: string;
  line_count: number;
  checked_at: string;
  models_used: string[];
  errors: string[];
  severity_counts: Record<string, number>;
  findings: CodeFindingItem[];
  fixed_full_code: string;
  note: string;
}

export interface LighthouseSecurityFinding {
  id: string;
  rule_id: string;
  severity: string;
  error_type: string;
  title: string;
  location: string;
  code_snap: string;
  remediation: string;
}

export interface LighthouseImportResult {
  url: string;
  version: string;
  vitals: Record<string, string>;
  lighthouse: LighthouseScores;
  security_findings: LighthouseSecurityFinding[];
}

export function importLighthouseJson(file: File): Promise<LighthouseImportResult> {
  const form = new FormData();
  form.append('file', file);
  return apiFetch<LighthouseImportResult>('/lighthouse/import', {
    method: 'POST',
    body: form,
  });
}

export function runCodeAudit(payload: {
  code: string;
  filename?: string;
  language?: string;
  run_ai?: boolean;
  model?: string;
}): Promise<CodeAuditReport> {
  return apiFetch<CodeAuditReport>('/code-audit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export interface BountyModelVote {
  model: string;
  weight: number;
  verdict: 'likely_valid' | 'needs_manual_triage' | 'informational_only' | 'out_of_scope_noise' | string;
  rationale: string;
}

export type SeverityLevel = 'most_critical' | 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface BountyTriageItem {
  item_id: string;
  title: string;
  layer: string;
  severity_level: SeverityLevel | string;
  signal_score: number;
  deterministic_class: string;
  final_class: 'likely_valid' | 'needs_manual_triage' | 'informational_only' | 'out_of_scope_noise' | string;
  confidence_pct: number;
  defensive_impact: string;
  remediation: string;
  verification: string;
  evidence: string;
  votes: BountyModelVote[];
}

export interface BountyTriageReport {
  target_url: string;
  generated_at: string;
  models_used: Array<{ name: string; weight: number }>;
  models_succeeded: string[];
  errors: string[];
  safe_harbor: { security_txt_present: boolean; highlights: string[]; note: string };
  severity_counts: Record<string, number>;
  likely_valid_count: number;
  manual_triage_count: number;
  informational_count: number;
  noise_filtered_count: number;
  items: BountyTriageItem[];
  markdown_draft: string;
  note: string;
}

export function runBountyTriage(review: FullReviewReport, models: string[]): Promise<BountyTriageReport> {
  return apiFetch<BountyTriageReport>('/full-review/bounty-triage', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ review, models }),
  });
}

export function runFullReview(payload: {
  url: string;
  repo_url?: string;
  auto_discover_repo?: boolean;
  use_browser?: boolean;
  check_vulns?: boolean;
  run_ai?: boolean;
  models?: string[];
}): Promise<FullReviewReport> {
  return apiFetch<FullReviewReport>('/full-review', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
}

export function sendWebAuditChat(
  report: WebAuditReport,
  messages: ChatMessage[],
  model?: string,
): Promise<ChatReply> {
  return apiFetch<ChatReply>('/web-audit/ai-chat', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ report, messages, ...(model ? { model } : {}) }),
  });
}

export function runAiTriage(scanId: string, model?: string): Promise<AITriageReport> {
  return apiFetch<AITriageReport>(`/scans/${encodeURIComponent(scanId)}/ai-triage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(model ? { model } : {}),
  });
}

export function runWebAudit(
  url: string,
  opts?: { useBrowser?: boolean; aiTriage?: boolean; model?: string },
): Promise<WebAuditReport> {
  return apiFetch<WebAuditReport>('/web-audit', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      url,
      use_browser: opts?.useBrowser ?? true,
      ai_triage: opts?.aiTriage ?? false,
      ...(opts?.model ? { model: opts.model } : {}),
    }),
  });
}

export async function downloadWebAuditHtml(
  url: string,
  opts?: { useBrowser?: boolean; aiTriage?: boolean; model?: string },
): Promise<void> {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  const key = getApiKey();
  if (key) headers.set('X-API-Key', key);
  const resp = await fetch(`${API_BASE}/web-audit`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      url,
      use_browser: opts?.useBrowser ?? true,
      ai_triage: opts?.aiTriage ?? false,
      report_format: 'html',
      ...(opts?.model ? { model: opts.model } : {}),
    }),
  });
  if (!resp.ok) {
    throw new ApiError(resp.status, `HTML export failed (${resp.status})`);
  }
  const blob = await resp.blob();
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = 'sbomforge-web-audit.html';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objUrl);
}

export async function downloadWebAuditSarif(
  url: string,
  opts?: { useBrowser?: boolean; aiTriage?: boolean; model?: string },
): Promise<void> {
  const headers = new Headers({ 'Content-Type': 'application/json' });
  const key = getApiKey();
  if (key) headers.set('X-API-Key', key);
  const resp = await fetch(`${API_BASE}/web-audit`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      url,
      use_browser: opts?.useBrowser ?? true,
      ai_triage: opts?.aiTriage ?? false,
      report_format: 'sarif',
      ...(opts?.model ? { model: opts.model } : {}),
    }),
  });
  if (!resp.ok) {
    throw new ApiError(resp.status, `SARIF export failed (${resp.status})`);
  }
  const blob = await resp.blob();
  const objUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = objUrl;
  a.download = 'sbomforge-web-audit.sarif.json';
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(objUrl);
}

export async function streamScanEvents(
  scanId: string,
  onEvent: (ev: { stage: string; message: string }) => void,
  signal: AbortSignal,
): Promise<void> {
  const headers = new Headers();
  const key = getApiKey();
  if (key) {
    headers.set('X-API-Key', key);
  }
  const resp = await fetch(`${API_BASE}/scans/${encodeURIComponent(scanId)}/events`, {
    headers,
    signal,
  });
  if (!resp.ok || !resp.body) {
    throw new ApiError(resp.status, `SSE stream failed (${resp.status})`);
  }
  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buf = '';
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    const parts = buf.split('\n\n');
    buf = parts.pop() || '';
    for (const block of parts) {
      const line = block.split('\n').find((l) => l.startsWith('data: '));
      if (!line) continue;
      try {
        onEvent(JSON.parse(line.slice(6)) as { stage: string; message: string });
      } catch {
        // skip malformed frame
      }
    }
  }
}
