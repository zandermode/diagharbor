// TypeScript mirrors of the DTOs serialized by the Tauri backend. Field names
// follow the Rust `snake_case` serialization; request payloads are converted to
// `camelCase` inside `lib/api.ts` where the backend expects it.

export type PageId =
  | "dashboard"
  | "import"
  | "explorer"
  | "timeline"
  | "compare"
  | "findings"
  | "nested"
  | "merge"
  | "notebooks"
  | "reports"
  | "evidence"
  | "settings";

export interface AppInfo {
  name: string;
  version: string;
  data_dir: string;
  reports_dir: string;
  db_path: string;
  platform: string;
  offline: boolean;
}

export interface AdapterDto {
  id: string;
  name: string;
  version: string;
  status: "stable" | "beta" | "pending";
  supported_versions: string[];
  source_reference: string;
  source?: "builtin" | "wasm" | string;
  sha256?: string;
  source_path?: string;
}

export interface BundleSummary {
  bundle_id: string;
  title: string;
  adapter_id: string;
  adapter_name: string;
  adapter_version: string;
  format: string;
  source_file_name: string;
  source_sha256?: string;
  imported_at: string;
  parse_status: string;
  authenticity: string;
  file_count: number;
  total_uncompressed_bytes: number;
  log_count: number;
  event_count: number;
  error_count: number;
  warning_count: number;
  undated_event_count: number;
  finding_count: number;
  critical_finding_count: number;
  package_count: number;
  service_count: number;
  container_count: number;
  hostname?: string;
  os?: string;
  warnings: number;
  limitations: string[];
}

export interface SourceFingerprint {
  size: number;
  modified_secs?: number;
  modified_nanos?: number;
  sha256?: string;
}

export interface SourceCheck {
  bundle_id: string;
  title: string;
  source_path: string;
  status: "unchanged" | "changed" | "missing" | "unknown" | string;
  detail?: string;
}

export interface StoredBundle {
  summary: BundleSummary;
  source_path: string;
  stored_at: string;
  source_fingerprint?: SourceFingerprint;
}

export interface DashboardStats {
  bundle_count: number;
  total_events: number;
  total_errors: number;
  total_warnings: number;
  total_findings: number;
  total_critical_findings: number;
  total_files: number;
  total_size_bytes: number;
  report_count: number;
  adapters_used: string[];
  latest_import_at?: string;
  storage_bytes: number;
  data_dir: string;
  reports_dir: string;
}

export interface ImportProgressEvent {
  job_id: string;
  stage: string;
  percent: number;
  message: string;
}

export interface ExplorerEntry {
  path: string;
  kind: "file" | "directory" | "symlink" | "special" | string;
  size: number;
  compressed_size?: number;
  modified?: string;
  modified_raw?: string;
  sha256?: string;
  category?: string;
  parse_status?: string;
  is_nested_archive: boolean;
  encoding?: string;
  had_encoding_errors?: boolean;
  log_event_count?: number;
  trust_state?: string;
}

export interface FileChunk {
  path: string;
  offset: number;
  total_size: number;
  returned_bytes: number;
  next_offset: number;
  eof: boolean;
  is_binary: boolean;
  encoding: string;
  had_encoding_errors: boolean;
  text: string;
  hex_preview: string;
  sha256?: string;
}

export interface FormattedFile {
  path: string;
  format: string;
  content: string;
}

export interface SearchHit {
  path: string;
  line: number;
  column: number;
  byte_offset: number;
  line_text: string;
  match_start: number;
  match_end: number;
  context_before: string[];
  context_after: string[];
}

export interface SearchResult {
  query: string;
  hits: SearchHit[];
  truncated: boolean;
  files_scanned: number;
  files_skipped_binary: number;
  files_skipped_filter: number;
}

export interface PathMatch {
  path: string;
  kind: string;
  size: number;
}

export interface EvidenceRef {
  source_path: string;
  line?: number;
  column?: number;
  byte_offset?: number;
  note?: string;
}

export interface DiagnosticEvent {
  id: string;
  timestamp_utc?: string;
  timestamp_raw?: string;
  timezone: "utc" | "offset" | "unspecified" | string;
  tz_offset_minutes?: number;
  timestamp_precision: string;
  kind: string;
  severity: string;
  message: string;
  component?: string;
  fields: Record<string, string>;
  evidence: EvidenceRef;
  trust_state: string;
}

export interface TimelineSourceSummary {
  path: string;
  dated_events: number;
  undated_events: number;
  error_events: number;
}

export interface Timeline {
  entries: DiagnosticEvent[];
  undated: DiagnosticEvent[];
  matched_dated: number;
  matched_undated: number;
  truncated: boolean;
  undated_excluded_by_range: boolean;
  counts_by_kind: Record<string, number>;
  counts_by_severity: Record<string, number>;
  sources: TimelineSourceSummary[];
}

export interface ContextWindow {
  center: DiagnosticEvent;
  before: DiagnosticEvent[];
  after: DiagnosticEvent[];
}

export interface DiagnosticFinding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: string;
  category: string;
  trust_state: string;
  evidence: EvidenceRef[];
  recommendation?: string;
}

export interface BundleMetadata {
  bundle_id: string;
  title: string;
  collected_at?: string;
  imported_at: string;
  parsed_at: string;
  adapter_id: string;
  adapter_name: string;
  adapter_version: string;
  schema_version: string;
  format: string;
  parse_status: string;
  trust_state: string;
  source_file_name: string;
  source_sha256?: string;
  entry_count: number;
  total_uncompressed_bytes: number;
  warnings: string[];
  limitations: string[];
}

export interface SourceInfo {
  kind: string;
  archive_format: string;
  detected_version?: string;
  authenticity: string;
  root_prefix?: string;
  manifest_path?: string;
  notes: string[];
}

export interface FileRecord {
  path: string;
  size: number;
  compressed_size?: number;
  category: string;
  parse_status: string;
  trust_state: string;
  sha256?: string;
  modified?: string;
  modified_raw?: string;
}

export interface LogSource {
  path: string;
  category: string;
  encoding: string;
  had_encoding_errors: boolean;
  line_count?: number;
  event_count: number;
  parse_status: string;
  evidence: EvidenceRef;
}

export interface DiagnosticBundle {
  schema_version: string;
  metadata: BundleMetadata;
  source: SourceInfo;
  host: {
    hostname: { state: string; value?: string };
    boot_time?: string;
    timezone: { state: string; value?: string };
    uptime_seconds: { state: string; value?: number };
  };
  operating_system: {
    name: { state: string; value?: string };
    version: { state: string; value?: string };
    id: { state: string; value?: string };
    kernel_version: { state: string; value?: string };
    architecture: { state: string; value?: string };
    pretty_name: { state: string; value?: string };
  };
  hardware: {
    cpu_model: { state: string; value?: string };
    cpu_count: { state: string; value?: number };
    memory_bytes: { state: string; value?: number };
    architecture: { state: string; value?: string };
  };
  runtime: Array<{ name: string; kind: string; version: { state: string; value?: string }; evidence?: EvidenceRef }>;
  packages: Array<{ name: string; version: { state: string; value?: string }; architecture?: string; manager: string; evidence: EvidenceRef }>;
  services: Array<{ name: string; state: unknown; enabled?: boolean; description?: string; evidence: EvidenceRef }>;
  containers: Array<{ name: string; image?: string; state: { state: string; value?: string }; runtime?: string; namespace?: string; evidence: EvidenceRef }>;
  processes: Array<Record<string, unknown>>;
  network: {
    hostname: { state: string; value?: string };
    interfaces: Array<Record<string, unknown>>;
    dns_servers: string[];
    listening_ports: Array<Record<string, unknown>>;
  };
  files: FileRecord[];
  logs: LogSource[];
  events: DiagnosticEvent[];
  findings: DiagnosticFinding[];
  evidence: Array<{ id: string; path: string; kind: string; size: number; adapter_id: string; trust_state: string; note?: string }>;
}

export interface DiffSummary {
  files_added: number;
  files_removed: number;
  files_modified: number;
  files_unchanged: number;
  files_unknown: number;
  packages_added: number;
  packages_removed: number;
  packages_modified: number;
  services_changed: number;
  containers_changed: number;
  runtime_changed: number;
  network_changed: number;
  system_changed: number;
  text_files_diffed: number;
  line_additions: number;
  line_deletions: number;
}

export type DiffType = "added" | "removed" | "modified" | "unchanged" | "unknown";

export interface FieldChange {
  field: string;
  before?: string;
  after?: string;
  change: DiffType;
}

export interface PackageDiff {
  manager: string;
  name: string;
  before_version?: string;
  after_version?: string;
  change: DiffType;
}

export interface RuntimeDiff {
  name: string;
  kind: string;
  before_version?: string;
  after_version?: string;
  change: DiffType;
}

export interface ServiceDiff {
  name: string;
  before_state?: string;
  after_state?: string;
  before_enabled?: boolean;
  after_enabled?: boolean;
  change: DiffType;
}

export interface ContainerDiff {
  name: string;
  before_state?: string;
  after_state?: string;
  before_image?: string;
  after_image?: string;
  change: DiffType;
}

export interface FileDiff {
  path: string;
  change: DiffType;
  before_size?: number;
  after_size?: number;
  before_sha256?: string;
  after_sha256?: string;
  before_category?: string;
  after_category?: string;
  binary?: boolean;
  note?: string;
}

export interface LineDiff {
  op: "equal" | "insert" | "delete";
  before_line?: number;
  after_line?: number;
  text: string;
}

export interface TextDiff {
  path: string;
  before_sha256?: string;
  after_sha256?: string;
  lines: LineDiff[];
  additions: number;
  deletions: number;
  truncated: boolean;
}

export interface CountChange {
  before: number;
  after: number;
  delta: number;
}

export interface SourceEventDiff {
  source: string;
  before: number;
  after: number;
  delta: number;
}

export interface BundleDiff {
  before_id: string;
  after_id: string;
  before_title: string;
  after_title: string;
  generated_at: string;
  summary: DiffSummary;
  system: FieldChange[];
  runtime: RuntimeDiff[];
  packages: PackageDiff[];
  services: ServiceDiff[];
  containers: ContainerDiff[];
  network: { fields: FieldChange[] };
  files: FileDiff[];
  text_diffs: TextDiff[];
  text_diffs_truncated: boolean;
  event_counts: CountChange;
  error_counts: CountChange;
  warning_counts: CountChange;
  critical_counts: CountChange;
  event_counts_by_source: SourceEventDiff[];
  log_files: FileDiff[];
}

export interface FileCheck {
  path: string;
  kind: string;
  declared_size: number;
  actual_size?: number;
  declared_sha256: string;
  actual_sha256?: string;
  status: "ok" | "mismatch" | "missing" | "unexpected" | "unreadable";
  detail?: string;
}

export interface BundleFieldCheck {
  field: string;
  expected: string;
  actual: string;
  status: string;
}

export interface SignatureCheck {
  status: "valid" | "invalid" | "key_mismatch" | "malformed" | string;
  algorithm: string;
  key_id?: string;
  public_key?: string;
  trusted_key_match?: boolean;
  manifest_sha256_matches: boolean;
  detail?: string;
  statement: string;
}

export interface VerificationReport {
  manifest_schema_valid: boolean;
  manifest_schema_errors: string[];
  integrity_verified: boolean;
  authenticity: string;
  authenticity_statement: string;
  verified_at: string;
  summary: {
    files_total: number;
    files_ok: number;
    files_mismatched: number;
    files_missing: number;
    files_unexpected: number;
    files_unreadable: number;
    bundle_fields_checked: number;
    bundle_fields_mismatched: number;
  };
  files: FileCheck[];
  bundle_checks: BundleFieldCheck[];
  unexpected_entries: string[];
  notes: string[];
  signature?: SignatureCheck;
}

export interface ManifestFile {
  path: string;
  kind: string;
  size: number;
  sha256: string;
}

export interface EvidenceManifest {
  schema_version: string;
  manifest_type: string;
  generated_at: string;
  generator: { name: string; version: string };
  bundle: {
    bundle_id: string;
    title: string;
    adapter_id: string;
    adapter_version: string;
    schema_version: string;
    format: string;
    source_file_name: string;
    source_sha256?: string;
    entry_count: number;
    total_uncompressed_bytes: number;
    archive_format: string;
  };
  files: ManifestFile[];
  parser_versions: Record<string, string>;
  authenticity: { status: string; statement: string };
}

export interface ManifestSignature {
  schema_version: string;
  signature_type: string;
  algorithm: string;
  created_at: string;
  key_id: string;
  public_key: string;
  manifest_sha256: string;
  signature: string;
  statement: string;
}

export interface SigningKeySummary {
  key_id: string;
  public_key: string;
  key_file: string;
  encrypted: boolean;
  warning: string;
}

export interface TrustedKey {
  public_key: string;
  key_id: string;
  label: string;
}

export interface RedactionMatch {
  rule_id: string;
  category: string;
  start: number;
  end: number;
  line: number;
  column: number;
  before: string;
  after: string;
}

export interface RedactionResult {
  text: string;
  matches: RedactionMatch[];
  matches_truncated: boolean;
  total_redactions: number;
  counts_by_category: Record<string, number>;
  input_sha256: string;
  output_sha256: string;
}

export interface CustomRule {
  id: string;
  name: string;
  pattern: string;
  replacement?: string;
}

export interface RedactionConfigDto {
  enabledCategories: string[];
  customRules: CustomRule[];
  whitelist: string[];
}

export interface ReportRecord {
  id: string;
  kind: string;
  title: string;
  bundle_ids: string[];
  created_at: string;
  file_path?: string;
  redaction_applied: boolean;
  content?: string;
}

export interface ExportResult {
  record: ReportRecord;
  content?: string;
}

export interface RedactionCategoryInfo {
  id: string;
  label: string;
}

export const REDACTION_CATEGORIES: RedactionCategoryInfo[] = [
  { id: "api_key", label: "API keys" },
  { id: "access_token", label: "Access tokens" },
  { id: "password", label: "Passwords" },
  { id: "jwt", label: "JWT" },
  { id: "bearer", label: "Bearer tokens" },
  { id: "private_key", label: "Private keys" },
  { id: "database_url", label: "Database URLs" },
  { id: "email", label: "Email addresses" },
  { id: "ip_address", label: "IP addresses" },
  { id: "phone_number", label: "Phone numbers" },
  { id: "sensitive_env_var", label: "Sensitive env vars" },
];

export const EVENT_KINDS = [
  "error",
  "warning",
  "info",
  "debug",
  "system",
  "network",
  "security",
  "process",
  "service",
] as const;

export const SEVERITIES = ["critical", "error", "warning", "info", "debug", "unknown"] as const;

// --- nested archives -------------------------------------------------------

export interface NestedCandidate {
  path: string;
  kind: string;
  size: number;
}

export interface NestedEntry {
  path: string;
  kind: string;
  size: number;
  compressed_size?: number;
  is_nested_archive: boolean;
}

export interface NestedLimits {
  max_nested_depth: number;
  max_total_uncompressed: number;
  max_entry_size: number;
}

export interface NestedFilePreview {
  path: string;
  size: number;
  returned_bytes: number;
  truncated: boolean;
  valid_utf8: boolean;
  text: string;
}

export interface NestedArchiveView {
  entry_path: string;
  format: string;
  depth: number;
  entry_count: number;
  total_uncompressed_bytes: number;
  entries: NestedEntry[];
  limits: NestedLimits;
  file?: NestedFilePreview;
  note: string;
}

// --- merge / cross-host correlation ---------------------------------------

export interface MergedEvent {
  bundle_id: string;
  host: string;
  event: DiagnosticEvent;
}

export interface MergedFinding {
  bundle_id: string;
  host: string;
  finding: DiagnosticFinding;
}

export interface HostSummary {
  label: string;
  bundle_id: string;
  title: string;
  adapter_id: string;
  hostname?: string;
  os?: string;
  source_file_name: string;
  collected_at?: string;
  event_count: number;
  dated_event_count: number;
  undated_event_count: number;
  finding_count: number;
  critical_finding_count: number;
  earliest_event?: string;
  latest_event?: string;
}

export interface CorrelationCluster {
  start: string;
  end: string;
  hosts: string[];
  bundles: string[];
  event_count: number;
  error_count: number;
  warning_count: number;
  sample_events: MergedEvent[];
  cross_host: boolean;
}

export interface MergedTimeline {
  options: { window_seconds: number; max_events: number };
  hosts: HostSummary[];
  entries: MergedEvent[];
  undated: MergedEvent[];
  matched_dated: number;
  matched_undated: number;
  truncated: boolean;
  findings: MergedFinding[];
  clusters: CorrelationCluster[];
  clusters_truncated: boolean;
  notes: string[];
}

// --- notebooks -------------------------------------------------------------

export interface NotebookSearch {
  query: string;
  regex?: boolean;
  case_sensitive?: boolean;
  path_filter?: string;
  extensions?: string[];
}

export interface NotebookTimeline {
  kinds?: string[];
  severities?: string[];
  text?: string;
  source?: string;
}

export interface NotebookFindings {
  min_severity?: string;
  category?: string;
}

export interface NotebookQuery {
  search?: NotebookSearch;
  timeline?: NotebookTimeline;
  findings?: NotebookFindings;
}

export interface NotebookRecord {
  id: string;
  name: string;
  description: string;
  query: NotebookQuery;
  created_at: string;
  updated_at: string;
}

export interface NotebookResult {
  notebook_id: string;
  notebook_name: string;
  bundle_id: string;
  bundle_title: string;
  query: NotebookQuery;
  search?: SearchResult;
  timeline?: Timeline;
  findings?: DiagnosticFinding[];
  notes: string[];
}
