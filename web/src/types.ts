// The shapes of the JSON API (docs/WEB_API.md).

export type Pair = [string, string]; // [English, Arabic]
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export interface Meta {
  version: string;
  hosted: boolean;
  features: Record<string, boolean>;
  capabilities: {
    sklearn?: boolean;
    external?: Record<string, boolean>;
    apk_tools?: Record<string, boolean>;
  };
  ai: { configured: boolean; label: string; local: boolean };
  rules: Record<string, number>;
  facts: Record<string, number>;
  samples: { id: string; name: string; name_ar?: string; path: string; kind: string }[];
  labs: { id: string; name: string; path: string; present: boolean; language?: string; about?: Pair }[];
  storage?: string;
}

export interface ScanOption {
  key: string;
  group: Pair;
  label: Pair;
  help: Pair;
  default: boolean | number | string;
  type: "bool" | "int" | "choice" | "text" | string;
  choices?: (string | number)[];
  min?: number;
  max?: number;
  step?: number;
  placeholder?: string;
  available?: boolean;
  note?: string;
}

export interface Stack {
  id: string;
  name: string;
  category: string;
  evidence: string[];
}

export interface StackInfo {
  kind?: string;
  stacks: Stack[];
  languages: Record<string, number>;
  manifests: string[];
  files: number;
  truncated: boolean;
}

export interface Detection {
  path: string;
  exists: boolean;
  kind: "folder" | "app" | "file" | "missing";
  note: string;
  note_ar?: string;
  stack: StackInfo;
  adjacent_apks?: string[];
  adjacent_folder?: string;
  split_error?: string;
  split_apks?: string[];
  previous?: { sid: string; started_at: string; score: number; grade: string } | null;
}

export interface JobEvent {
  i: number;
  kind: string;
  text: string;
  text_ar?: string;
  template?: string;
  args?: unknown[];
  data?: Record<string, unknown>;
}

export interface Job {
  job: string;
  kind: string;
  state: "running" | "done" | "failed" | "cancelled";
  progress: number;
  events: JobEvent[];
  result?: Record<string, unknown> | null;
  error?: string | null;
}

export interface Summary {
  sid: string;
  target: string;
  target_name: string;
  started_at: string;
  duration_seconds: number;
  files_scanned: number;
  lines_scanned: number;
  languages: Record<string, number>;
  stack: StackInfo;
  score: number;
  grade: string;
  counts: Record<Severity, number>;
  status: Record<string, number>;
  tiers: Record<string, number>;
  total: number;
  owasp: { id: string; name: string; count: number }[];
  mobile: { id: string; name?: string; count: number }[];
  masvs: { id: string; name?: string; count: number }[];
  top_files: { file: string; count: number; worst: Severity }[];
  rules_fired?: { id: string; title: string; count: number; open: number; worst: Severity; cwe: string; engines: string[] }[];
  engines_used: string[];
  engine_notes: Record<string, string>;
  ai: Record<string, unknown>;
  steps: string[];
  step_log?: { kind: string; text: string; text_ar?: string }[];
  file_tab?: string;
  has_previews?: boolean;
  is_app: boolean;
  has_inventory: boolean;
  saved: boolean;
  strict?: boolean;
}

export interface Finding {
  n: number;
  fingerprint: string;
  rule_id: string;
  rule_ids: string[];
  title: string;
  file: string;
  line: number;
  end_line: number;
  column: number;
  end_column: number;
  severity: Severity;
  cwe: string;
  kb_name?: string;
  focus?: string;
  description: string;
  fix: string;
  confidence: number;
  engines: string[];
  snippet: string;
  context: string;
  language: string;
  owasp: string;
  owasp_mobile: string;
  masvs: string;
  tainted: boolean;
  evidence: string[];
  tier: string;
  test_code: boolean;
  user_verdict: string;
  ml_score: number | null;
  ai_verdict: string;
  ai_confidence: number | null;
  ai_explanation: string;
  ai_fix: string;
  ai_model: string;
  risk_score: number;
  status: string;
  location_kind?: string;
  previewable?: boolean;
}

export interface FindingDetail extends Finding {
  explanation?: { why?: string; fix?: string; finding_description?: string };
  credential?: string;
  member?: string;
  cwe_info?: { name?: string; owasp?: string; description?: string; fix?: string; references?: string[] };
  text?: string;
  code?: { file: string; start: number; lines: string[]; highlight: [number, number]; column?: [number, number] | null; source?: string } | null;
}

export interface ReviewResult {
  finding: Finding;
  score: number;
  grade: string;
  counts: Record<Severity, number>;
  status: Record<string, number>;
}

export interface AppRow {
  label: Pair | string;
  value: string;
  value_ar?: string;
  level?: "ok" | "warn" | "bad" | "info" | string;
}

export interface AppFacts {
  present: boolean;
  facts: Record<string, unknown>;
  sections: { id: string; title: Pair | string; rows: AppRow[] }[];
}

export interface KeyAssessment {
  danger: number;
  level: string;
  status: string;
  provider: string;
  provider_name: string;
  category: string;
  impact: string[];
  damage: string[][];
  damage_kinds: string[];
  reasons: string[][];
  testable: boolean;
  no_check: string[];
  docs: string;
}

export interface KeyCheck {
  status: string;
  summary: string;
  checked_at?: string;
  live?: boolean;
  details?: Record<string, unknown>;
  assessment?: KeyAssessment;
  probes?: KeyProbe[];
  counts?: CheckCounts;
}

export interface CheckCounts {
  attempted: number;
  succeeded: number;
  denied: number;
  invalid: number;
  inconclusive: number;
  not_tested: number;
}

export interface KeyProbe {
  service: string;
  operation: string;
  endpoint: string;
  outcome: "succeeded" | "denied" | "invalid" | "inconclusive" | "not_tested";
  attempted: boolean;
  http_status?: number | null;
  reason?: string;
  interpretation?: string;
}

export interface KeyService {
  id: string;
  name: string;
  category: string;
  live_testable: boolean;
  operations: { name: string; endpoint: string }[];
  docs?: string;
  no_check?: string[];
}

export interface InventoryKey {
  id: string;
  kind: string;
  type?: string;
  service?: string;
  provider: string;
  masked: string;
  value?: string;
  value_available?: boolean;
  files: string[];
  locations: { file: string; line: number }[];
  testable: boolean;
  live_testable?: boolean;
  tests: string[];
  ref?: string;
  rules?: string[];
  public?: boolean;
  dismissed?: boolean;
  advice?: string;
  advice_text?: string;
  provenance?: { library?: string; symbol?: string; source?: string; commit?: string; sha256?: string };
  assessment?: KeyAssessment;
  check?: KeyCheck | null;
  [extra: string]: unknown;
}

export interface BackendResource {
  kind: string;
  service: string;
  resource: string;
  endpoint?: string;
  target?: string;
  source?: string;
  testable: boolean;
  assessment?: KeyAssessment & { authenticated?: boolean };
  check?: (KeyCheck & { authenticated?: boolean; details?: Record<string, unknown> }) | null;
  [extra: string]: unknown;
}

export interface Inventory {
  endpoints: Record<string, unknown>[];
  hosts: Record<string, unknown>[];
  keys: InventoryKey[];
  resources?: BackendResource[];
  firebase?: Record<string, unknown> | null;
  warnings?: (string | Record<string, unknown>)[];
  check_summary?: CheckCounts;
  active_key_jobs?: string[];
  [extra: string]: unknown;
}

export interface KeyTestResult extends KeyCheck {
  id: string;
  ref?: string;
  masked: string;
  value?: string;
  value_available?: boolean;
  provider: string;
}

export interface KeyTestJobResult {
  sid?: string;
  keys?: KeyTestResult[];
  firebase?: unknown[];
  counts?: CheckCounts;
  partial?: boolean;
  saved?: boolean;
}

export interface EndpointTarget {
  id: string;
  url: string;
  method: string;
  source: string;
  kind: string;
  provenance: string;
  skip_reason?: string;
}

export interface EndpointResult extends EndpointTarget {
  status: "reachable_json" | "public_metadata" | "auth_required" | "empty" | "missing" | "inconclusive" | "skipped";
  risk: { level: string; score: number; reason: string };
  http_status?: number | null;
  record_count: number | null;
  child_keys_returned?: number | null;
  objects_returned?: number | null;
  count_scope?: string;
  bytes_read: number;
  truncated: boolean;
  response_text: string;
  content_type: string;
  attempted: boolean;
  checked_at: string;
  scope: string;
  reason?: string;
  http_requests?: number;
  baseline?: { url?: string; http_status?: number | null; truncated?: boolean };
  baseline_reused?: boolean;
  request_url?: string;
  limit_reached?: boolean;
  content_read?: boolean;
}

export interface EndpointSummary {
  planned: number;
  attempted: number;
  succeeded: number;
  auth_required: number;
  empty: number;
  missing: number;
  inconclusive: number;
  skipped: number;
  http_requests?: number;
}

export interface EndpointBatchResult {
  apps?: { sid: string; target: string; summary?: EndpointSummary; key_summary?: CheckCounts; complete?: boolean; reused_keys?: number; reused_endpoints?: number }[];
  summary?: EndpointSummary;
  key_summary?: CheckCounts;
  new_key_summary?: CheckCounts;
  requests_this_run?: number;
  request_counts_incomplete?: boolean;
  reused_keys?: number;
  reused_endpoints?: number;
}

export interface EndpointInventory {
  targets: EndpointTarget[];
  results: EndpointResult[];
  summary: EndpointSummary;
  budgets: { max_targets: number; row_limit: number; byte_limit: number };
  dictionary?: string[];
  notes?: string[];
  active_jobs?: string[];
  coverage?: {
    total: number;
    eligible: number;
    skipped: number;
    budget_excluded: number;
    firebase?: { total: number; retained: number; excluded_count: number; truncated: boolean; limit: number };
    inventory_truncated?: Record<string, unknown>;
  };
}

export interface FileInfo {
  path: string;
  language: string;
  lines: number;
  origin: string;
  findings: number;
}

export interface FileContent {
  path: string;
  start: number;
  lines: string[];
  total: number;
  language: string;
}

export interface HistoryItem {
  sid: string;
  id: number;
  target: string;
  started_at: string;
  score: number;
  grade: string;
  counts: Record<Severity, number>;
  files: number;
}

export interface RuleRow {
  id: string;
  title: string;
  languages: string[];
  cwe: string;
  severity: Severity;
  confidence: number;
  origin: string;
  enabled: boolean;
  edited: boolean;
  kind: string;
  file?: string;
}

export interface Rule extends RuleRow {
  pattern: string;
  exclude: string;
  ignore_case: boolean;
  code_only?: boolean;
  files: string[];
  message: string;
  fix: string;
  examples_vulnerable: string[];
  examples_safe: string[];
  note?: string;
  source?: string | Record<string, unknown>;
  license?: string;
  extra_excludes?: string[];
  shipped?: Record<string, unknown> | null;
}

export interface RulesMeta {
  languages: string[];
  severities: Severity[];
  origins: string[];
  cwes: { id: string; name: string; owasp?: string }[];
  file_types: Record<string, string[]>;
  template: string;
  fields?: { key: string; label?: Pair; help: Pair }[];
  editable?: string[];
}

export interface Check {
  name: string;
  passed: boolean;
  detail: string;
}

export interface CheckReport {
  passed: boolean;
  checks: Check[];
  project_matches?: { file: string; line: number; text?: string }[];
  match_count?: number;
}

export interface Candidate {
  id: string;
  kind: string;
  status: string;
  title?: string;
  languages?: string[];
  cwe?: string;
  severity?: string;
  pattern?: string;
  exclude?: string;
  message?: string;
  fix?: string;
  origin?: string;
  source?: string;
  created_at?: string;
  examples_vulnerable?: string[];
  examples_safe?: string[];
  evidence?: { file?: string; line?: number; snippet?: string } | null;
  validation?: CheckReport;
  rule_id?: string;
  reason?: string;
  [extra: string]: unknown;
}

export interface Learning {
  pending: Candidate[];
  rejected: Candidate[];
  learned: Record<string, unknown>[];
  coverage: Record<string, Record<string, number>>;
  gaps: Record<string, string[]>;
  stats: Record<string, unknown>[];
  quarantined: unknown[];
  feedback: Record<string, unknown>[];
}

export interface AiConfig {
  presets: Record<string, { label: string; kind: string; base_url: string; key_env: string }>;
  config: { preset: string; base_url: string; model: string; has_key: boolean; key_env: string };
  status: { ok: boolean; message: string };
  local: boolean;
}

export interface AuditStep {
  role: string;
  text?: string;
  tool?: string;
  args?: Record<string, unknown>;
  result?: unknown;
  ok?: boolean;
  [extra: string]: unknown;
}
