import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { open as openDialog, save as saveDialog } from "@tauri-apps/plugin-dialog";
import type {
  AdapterDto,
  AppInfo,
  BundleDiff,
  BundleSummary,
  ContextWindow,
  CustomRule,
  DashboardStats,
  DiagnosticBundle,
  EvidenceManifest,
  ExplorerEntry,
  ExportResult,
  FileChunk,
  FormattedFile,
  ImportProgressEvent,
  ManifestSignature,
  MergedTimeline,
  NestedArchiveView,
  NestedCandidate,
  NotebookQuery,
  NotebookRecord,
  NotebookResult,
  PathMatch,
  RedactionConfigDto,
  RedactionResult,
  ReportRecord,
  SearchResult,
  SigningKeySummary,
  SourceCheck,
  StoredBundle,
  Timeline,
  TrustedKey,
  VerificationReport,
} from "../types";

export class ApiError extends Error {
  code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.code = code;
  }
}

export function toApiError(err: unknown): ApiError {
  if (err instanceof ApiError) return err;
  if (typeof err === "object" && err !== null) {
    const record = err as Record<string, unknown>;
    if (typeof record.code === "string" && typeof record.message === "string") {
      return new ApiError(record.code, record.message);
    }
    if (typeof record.message === "string") {
      return new ApiError("E_UNKNOWN", record.message);
    }
  }
  if (typeof err === "string") {
    try {
      const parsed: unknown = JSON.parse(err);
      return toApiError(parsed);
    } catch {
      return new ApiError("E_UNKNOWN", err);
    }
  }
  return new ApiError("E_UNKNOWN", "Unexpected backend error");
}

async function call<T>(command: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(command, args);
  } catch (err) {
    throw toApiError(err);
  }
}

export function errorMessage(err: unknown): string {
  const e = toApiError(err);
  return `${e.message} [${e.code}]`;
}

// --- application -----------------------------------------------------------

export const getAppInfo = () => call<AppInfo>("get_app_info");
export const setBackendLanguage = (language: string) => call<void>("set_language", { language });
export const listAdapters = () => call<AdapterDto[]>("list_adapters");
export const loadPlugin = (path: string, signaturePath?: string | null, publicKey?: string | null) =>
  call<AdapterDto>("load_plugin", {
    path,
    signaturePath: signaturePath || null,
    publicKey: publicKey || null,
  });
export const removePlugin = (pluginId: string) => call<boolean>("remove_plugin", { pluginId });
export const getDashboard = () => call<DashboardStats>("get_dashboard");

// --- import ----------------------------------------------------------------

export const importBundle = (
  path: string,
  jobId: string,
  replaceBundleId?: string | null,
  passphrase?: string | null,
) =>
  call<BundleSummary>("import_bundle", {
    path,
    jobId,
    replaceBundleId: replaceBundleId ?? null,
    passphrase: passphrase && passphrase.length > 0 ? passphrase : null,
  });

export const checkBundleUpdates = () => call<SourceCheck[]>("check_bundle_updates");

export const cancelImport = (jobId: string) => call<boolean>("cancel_import", { jobId });

export function onImportProgress(handler: (event: ImportProgressEvent) => void): Promise<UnlistenFn> {
  return listen<ImportProgressEvent>("import-progress", (event) => handler(event.payload));
}

export async function pickBundlePath(): Promise<string | null> {
  const result = await openDialog({
    title: "Select a support bundle (ZIP, 7z, TAR, TAR.GZ, TAR.XZ or a folder)",
    multiple: false,
    directory: false,
    filters: [
      { name: "Support bundles", extensions: ["zip", "tar", "gz", "tgz", "xz", "txz"] },
      { name: "All files", extensions: ["*"] },
    ],
  });
  return normalizeDialogPath(result);
}

export async function pickDirectoryPath(title: string): Promise<string | null> {
  const result = await openDialog({ title, multiple: false, directory: true });
  return normalizeDialogPath(result);
}

export async function pickManifestPath(): Promise<string | null> {
  const result = await openDialog({
    title: "Select a SHA-256 manifest (JSON)",
    multiple: false,
    directory: false,
    filters: [{ name: "Manifest JSON", extensions: ["json"] }],
  });
  return normalizeDialogPath(result);
}

export async function pickPluginPath(): Promise<string | null> {
  const result = await openDialog({
    title: "Select a WebAssembly adapter plugin (.wasm)",
    multiple: false,
    directory: false,
    filters: [{ name: "WebAssembly plugin", extensions: ["wasm"] }],
  });
  return normalizeDialogPath(result);
}

export async function pickSignaturePath(): Promise<string | null> {
  const result = await openDialog({
    title: "Select a detached manifest signature (JSON)",
    multiple: false,
    directory: false,
    filters: [{ name: "Signature JSON", extensions: ["json"] }],
  });
  return normalizeDialogPath(result);
}

export async function pickPublicKeyPath(): Promise<string | null> {
  const result = await openDialog({
    title: "Select a public key or signing key file (JSON)",
    multiple: false,
    directory: false,
    filters: [{ name: "Key JSON", extensions: ["json"] }],
  });
  return normalizeDialogPath(result);
}

export async function pickSigningKeyPath(): Promise<string | null> {
  const result = await openDialog({
    title: "Select a DiagHarbor signing key file (JSON)",
    multiple: false,
    directory: false,
    filters: [{ name: "Signing key JSON", extensions: ["json"] }],
  });
  return normalizeDialogPath(result);
}

export async function pickSavePath(title: string, defaultPath: string): Promise<string | null> {
  const result = await saveDialog({ title, defaultPath });
  return typeof result === "string" ? result : null;
}

function normalizeDialogPath(result: string | string[] | null): string | null {
  if (Array.isArray(result)) return result[0] ?? null;
  return result;
}

// --- bundles ---------------------------------------------------------------

export const listBundles = () => call<StoredBundle[]>("list_bundles");
export const getBundle = (bundleId: string) => call<DiagnosticBundle>("get_bundle", { bundleId });
export const deleteBundle = (bundleId: string) => call<boolean>("delete_bundle", { bundleId });

// --- explorer --------------------------------------------------------------

export const listEntries = (bundleId: string) => call<ExplorerEntry[]>("list_entries", { bundleId });

export const fileChunk = (bundleId: string, path: string, offset?: number, length?: number) =>
  call<FileChunk>("file_chunk", { bundleId, path, offset, length });

export const formatFile = (bundleId: string, path: string, formatHint: string) =>
  call<FormattedFile>("format_file", { bundleId, path, formatHint });

export interface SearchRequest {
  query: string;
  regex?: boolean;
  caseSensitive?: boolean;
  contextLines?: number;
  maxHits?: number;
  pathFilter?: string | null;
  extensions?: string[];
}

export const searchBundle = (bundleId: string, request: SearchRequest) =>
  call<SearchResult>("search_bundle", { bundleId, request });

export const searchPaths = (bundleId: string, query: string, caseSensitive = false) =>
  call<PathMatch[]>("search_paths", { bundleId, query, caseSensitive, maxResults: 300 });

// --- nested archives -------------------------------------------------------

export const listNestedArchives = (bundleId: string) =>
  call<NestedCandidate[]>("list_nested_archives", { bundleId });

export interface NestedInspectRequest {
  bundleId: string;
  entryPath: string;
  file?: string | null;
  maxBytes?: number | null;
  maxDepth?: number | null;
  maxTotalBytes?: number | null;
}

export const inspectNestedArchive = (request: NestedInspectRequest) =>
  call<NestedArchiveView>("inspect_nested_archive", { request });

// --- timeline --------------------------------------------------------------

export interface TimelineRequest {
  from?: string | null;
  to?: string | null;
  kinds?: string[];
  severities?: string[];
  sourceFilter?: string | null;
  textFilter?: string | null;
  maxEvents?: number;
}

export const getTimeline = (bundleId: string, request: TimelineRequest) =>
  call<Timeline>("get_timeline", { bundleId, request });

export const eventContext = (bundleId: string, eventId: string, before = 3, after = 3) =>
  call<ContextWindow | null>("event_context", { bundleId, eventId, before, after });

// --- compare ---------------------------------------------------------------

export const compareBundles = (beforeId: string, afterId: string, noText = false) =>
  call<BundleDiff>("compare_bundles", { beforeId, afterId, noText });

// --- merge / cross-host correlation ---------------------------------------

export interface MergeRequest {
  bundleIds: string[];
  labels?: string[];
  window?: string | null;
  limit?: number | null;
}

export const mergeBundles = (request: MergeRequest) =>
  call<MergedTimeline>("merge_bundles", { request });

// --- evidence --------------------------------------------------------------

export const generateManifest = (bundleId: string) =>
  call<EvidenceManifest>("generate_manifest", { bundleId });

export const writeManifestFile = (bundleId: string, outputPath: string) =>
  call<string>("write_manifest_file", { bundleId, outputPath });

export const verifyBundle = (
  bundleId: string,
  manifestPath: string,
  signaturePath?: string | null,
  publicKey?: string | null,
) =>
  call<VerificationReport>("verify_bundle", {
    bundleId,
    manifestPath,
    signaturePath: signaturePath ?? null,
    publicKey: publicKey ?? null,
  });

export const generateSigningKey = (outputPath: string, passphrase?: string | null) =>
  call<SigningKeySummary>("generate_signing_key", {
    outputPath,
    passphrase: passphrase && passphrase.length > 0 ? passphrase : null,
  });

export interface SignManifestRequest {
  manifestPath: string;
  keyPath: string;
  passphrase?: string | null;
  signaturePath?: string | null;
}

export const signManifestFile = (request: SignManifestRequest) =>
  call<ManifestSignature>("sign_manifest_file", {
    request: {
      ...request,
      passphrase: request.passphrase && request.passphrase.length > 0 ? request.passphrase : null,
      signaturePath: request.signaturePath && request.signaturePath.length > 0 ? request.signaturePath : null,
    },
  });

export const listTrustedKeys = () => call<TrustedKey[]>("list_trusted_keys");
export const saveTrustedKey = (publicKey: string, label: string) =>
  call<TrustedKey>("save_trusted_key", { publicKey, label });
export const deleteTrustedKey = (publicKey: string) =>
  call<boolean>("delete_trusted_key", { publicKey });

// --- notebooks -------------------------------------------------------------

export const listNotebooks = () => call<NotebookRecord[]>("list_notebooks");

export interface SaveNotebookRequest {
  id?: string | null;
  name: string;
  description?: string | null;
  query: NotebookQuery;
}

export const saveNotebook = (request: SaveNotebookRequest) =>
  call<NotebookRecord>("save_notebook", { request });

export const deleteNotebook = (notebookId: string) =>
  call<boolean>("delete_notebook", { notebookId });

export interface RunNotebookRequest {
  notebook: string;
  bundleId: string;
  maxHits?: number | null;
  maxEvents?: number | null;
}

export const runNotebook = (request: RunNotebookRequest) =>
  call<NotebookResult>("run_notebook", { request });

// --- redaction & reports ---------------------------------------------------

export const previewRedaction = (text: string, config: RedactionConfigDto) =>
  call<RedactionResult>("preview_redaction", { request: { text, config } });

export interface ExportReportRequest {
  bundleId: string;
  format: "html" | "markdown" | "json";
  title?: string | null;
  redaction?: RedactionConfigDto;
  diffWith?: string | null;
  manifestPath?: string | null;
  outputPath?: string | null;
  force?: boolean;
  template?: "standard" | "executive" | "minimal" | null;
  organization?: string | null;
  footer?: string | null;
  accentColor?: string | null;
}

export const exportReport = (request: ExportReportRequest) =>
  call<ExportResult>("export_report", { request });

export const listReports = () => call<ReportRecord[]>("list_reports");
export const getReport = (reportId: string) => call<ReportRecord>("get_report", { reportId });
export const deleteReport = (reportId: string) => call<boolean>("delete_report", { reportId });

// --- settings --------------------------------------------------------------

export const getSettings = () => call<Record<string, string>>("get_settings");
export const setSetting = (key: string, value: string) =>
  call<void>("set_setting", { key, value });
export const deleteSetting = (key: string) => call<boolean>("delete_setting", { key });

export function defaultRedactionConfig(): RedactionConfigDto {
  return {
    enabledCategories: [
      "api_key",
      "access_token",
      "password",
      "jwt",
      "bearer",
      "private_key",
      "database_url",
      "email",
      "ip_address",
      "phone_number",
      "sensitive_env_var",
    ],
    customRules: [] as CustomRule[],
    whitelist: [],
  };
}
