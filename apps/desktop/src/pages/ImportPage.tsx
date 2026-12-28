import { useCallback, useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Clock3,
  FileArchive,
  FolderOpen,
  FolderTree,
  PackagePlus,
  ShieldAlert,
  ShieldCheck,
  Square,
  XCircle,
} from "lucide-react";
import type { PageProps } from "../App";
import {
  cancelImport,
  errorMessage,
  importBundle,
  listAdapters,
  onImportProgress,
  pickBundlePath,
  pickDirectoryPath,
} from "../lib/api";
import { basename, formatBytes, formatDateTime, formatNumber } from "../lib/format";
import type { AdapterDto, BundleSummary, ImportProgressEvent } from "../types";
import { AdapterBadge, AuthenticityBadge, ParseStatusBadge } from "../components/badges";
import { Badge, Banner, Button, EmptyState, Field, Input, Panel, PanelHeader } from "../components/ui";

interface ProgressState {
  stage: string;
  percent: number;
  message: string;
}

export default function ImportPage({ refreshBundles, navigate, setActiveBundleId }: PageProps) {
  const [path, setPath] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [adapters, setAdapters] = useState<AdapterDto[]>([]);
  const [importing, setImporting] = useState(false);
  const [jobId, setJobId] = useState<string | null>(null);
  const [progress, setProgress] = useState<ProgressState | null>(null);
  const [stages, setStages] = useState<string[]>([]);
  const [result, setResult] = useState<BundleSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [cancelling, setCancelling] = useState(false);
  const activeJob = useRef<string | null>(null);

  useEffect(() => {
    listAdapters()
      .then(setAdapters)
      .catch((err: unknown) => setError(errorMessage(err)));
  }, []);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    onImportProgress((event: ImportProgressEvent) => {
      if (disposed || event.job_id !== activeJob.current) return;
      setProgress({ stage: event.stage, percent: event.percent, message: event.message });
      setStages((prev) => (prev[prev.length - 1] === event.stage ? prev : [...prev, event.stage]));
    })
      .then((fn) => {
        if (disposed) fn();
        else unlisten = fn;
      })
      .catch(() => {
        // Progress events are best-effort; import still reports its final result.
      });
    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, []);

  const browseFile = async () => {
    try {
      const picked = await pickBundlePath();
      if (picked) setPath(picked);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const browseFolder = async () => {
    try {
      const picked = await pickDirectoryPath("Select a bundle directory (folder)");
      if (picked) setPath(picked);
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const startImport = useCallback(async () => {
    const target = path.trim();
    if (!target) {
      setError("Enter or browse to a bundle path first.");
      return;
    }
    const id = typeof crypto !== "undefined" && "randomUUID" in crypto ? crypto.randomUUID() : `job-${Date.now()}`;
    activeJob.current = id;
    setJobId(id);
    setImporting(true);
    setCancelling(false);
    setResult(null);
    setError(null);
    setProgress({ stage: "starting", percent: 0, message: "Opening bundle…" });
    setStages(["starting"]);
    try {
      const summary = await importBundle(target, id, null, passphrase || null);
      setResult(summary);
      setPassphrase("");
      setActiveBundleId(summary.bundle_id);
      await refreshBundles();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setImporting(false);
      activeJob.current = null;
    }
  }, [path, passphrase, refreshBundles, setActiveBundleId]);

  const requestCancel = async () => {
    if (!jobId) return;
    setCancelling(true);
    try {
      await cancelImport(jobId);
    } catch (err) {
      setError(errorMessage(err));
      setCancelling(false);
    }
  };

  return (
    <div className="h-full overflow-y-auto p-5">
      <div className="mx-auto grid max-w-[1400px] gap-4 xl:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <div className="space-y-4">
          <Panel>
            <PanelHeader
              title="Import a support bundle"
              subtitle="ZIP · 7z · TAR · TAR.GZ · TAR.XZ · directory — never extracted, never executed"
              icon={<PackagePlus className="h-4 w-4" />}
            />
            <div className="space-y-4 p-4">
              <Field
                label="Bundle path"
                hint="Archives are read in streaming mode with size, entry-count and compression-ratio limits. Symlinks and special files are never followed."
              >
                <div className="flex flex-wrap gap-2">
                  <Input
                    className="min-w-[260px] flex-1 font-mono"
                    placeholder="C:\bundles\sosreport-host-2026.tar.xz"
                    value={path}
                    spellCheck={false}
                    disabled={importing}
                    onChange={(e) => setPath(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" && !importing) void startImport();
                    }}
                  />
                  <Button variant="outline" onClick={() => void browseFile()} disabled={importing}>
                    <FileArchive className="h-4 w-4" /> Browse file
                  </Button>
                  <Button variant="outline" onClick={() => void browseFolder()} disabled={importing}>
                    <FolderOpen className="h-4 w-4" /> Folder
                  </Button>
                </div>
              </Field>

              <Field
                label="Archive passphrase (only for AES-encrypted ZIP or 7z bundles)"
                hint="Held in memory for this app session so file previews and search can reopen the source. ZipCrypto is not supported. Re-import with the passphrase after restarting the app."
              >
                <Input
                  type="password"
                  autoComplete="off"
                  className="font-mono"
                  placeholder="Leave empty for unencrypted bundles"
                  value={passphrase}
                  disabled={importing}
                  onChange={(e) => setPassphrase(e.target.value)}
                />
              </Field>

              <div className="flex flex-wrap items-center gap-2">
                <Button variant="primary" onClick={() => void startImport()} loading={importing} disabled={!path.trim() || importing}>
                  <PackagePlus className="h-4 w-4" /> {importing ? "Importing…" : "Import bundle"}
                </Button>
                {importing ? (
                  <Button variant="danger" onClick={() => void requestCancel()} loading={cancelling} disabled={cancelling}>
                    <Square className="h-3.5 w-3.5" /> Cancel import
                  </Button>
                ) : null}
                <span className="ml-auto text-[11.5px] text-slate-500">
                  Parsing runs locally. The original file is opened read-only and is never modified.
                </span>
              </div>

              {error ? (
                <Banner tone="error" title="Import failed">
                  {error}
                </Banner>
              ) : null}

              {importing || (progress && !result && !error) ? (
                <div className="rounded-xl border border-ink-700/70 bg-ink-950/60 p-4">
                  <div className="flex items-center justify-between gap-3">
                    <div className="flex min-w-0 items-center gap-2">
                      <Activity className="h-4 w-4 shrink-0 text-harbor" />
                      <span className="truncate text-[12.5px] font-medium text-slate-200">
                        {progress?.message || "Working…"}
                      </span>
                    </div>
                    <span className="font-mono text-[12px] text-harbor">{progress?.percent ?? 0}%</span>
                  </div>
                  <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-ink-800">
                    <div
                      className="h-full rounded-full bg-gradient-to-r from-harbor to-emerald-400 transition-[width] duration-200"
                      style={{ width: `${Math.max(2, Math.min(100, progress?.percent ?? 0))}%` }}
                    />
                  </div>
                  <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
                    {stages.map((stage, i) => (
                      <Badge key={`${stage}-${i}`} tone={i === stages.length - 1 ? "info" : "neutral"}>
                        {stage}
                      </Badge>
                    ))}
                  </div>
                  {cancelling ? (
                    <div className="mt-2 text-[11.5px] text-amber-300/90">
                      Cancellation requested — the reader stops at the next safe checkpoint.
                    </div>
                  ) : null}
                </div>
              ) : null}

              {result ? (
                <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/[0.06] p-4">
                  <div className="flex items-start gap-3">
                    <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-300" />
                    <div className="min-w-0 flex-1">
                      <div className="text-[13.5px] font-semibold text-emerald-100">
                        Imported “{result.title}”
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        <AdapterBadge id={result.adapter_id} />
                        <Badge tone="outline">adapter v{result.adapter_version}</Badge>
                        <Badge tone="outline">{result.format}</Badge>
                        <ParseStatusBadge status={result.parse_status} />
                        <AuthenticityBadge status={result.authenticity} />
                      </div>
                      <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-[12px] sm:grid-cols-4">
                        <div>
                          <dt className="label">Files</dt>
                          <dd className="font-mono text-slate-200">{formatNumber(result.file_count)}</dd>
                        </div>
                        <div>
                          <dt className="label">Uncompressed</dt>
                          <dd className="font-mono text-slate-200">{formatBytes(result.total_uncompressed_bytes)}</dd>
                        </div>
                        <div>
                          <dt className="label">Events</dt>
                          <dd className="font-mono text-slate-200">
                            {formatNumber(result.event_count)}
                            {result.error_count > 0 ? (
                              <span className="ml-1 text-rose-300">({result.error_count} err)</span>
                            ) : null}
                          </dd>
                        </div>
                        <div>
                          <dt className="label">Findings</dt>
                          <dd className="font-mono text-slate-200">
                            {formatNumber(result.finding_count)}
                            {result.critical_finding_count > 0 ? (
                              <span className="ml-1 text-rose-300">({result.critical_finding_count} crit)</span>
                            ) : null}
                          </dd>
                        </div>
                      </dl>
                      <div className="mt-3 grid gap-1 text-[11.5px] text-slate-400 sm:grid-cols-2">
                        <div>
                          <span className="label mr-1.5">Host</span>
                          {result.hostname ?? "Unknown (not established by evidence)"}
                        </div>
                        <div>
                          <span className="label mr-1.5">OS</span>
                          {result.os ?? "Unknown (not established by evidence)"}
                        </div>
                        <div className="sm:col-span-2 break-all font-mono text-[11px]">
                          <span className="label mr-1.5 font-sans">SHA-256</span>
                          {result.source_sha256 ?? "—"}
                        </div>
                      </div>
                      {result.warnings > 0 ? (
                        <Banner tone="warning" className="mt-3" title={`${result.warnings} parser warning(s)`}>
                          Some fields could not be fully parsed. See bundle metadata in Explorer for details.
                        </Banner>
                      ) : null}
                      {result.limitations.length > 0 ? (
                        <div className="mt-3 rounded-lg border border-ink-700/60 bg-ink-900/50 p-2.5">
                          <div className="label mb-1">Known limitations</div>
                          <ul className="list-disc space-y-0.5 pl-4 text-[11.5px] text-slate-400">
                            {result.limitations.map((lim, i) => (
                              <li key={i}>{lim}</li>
                            ))}
                          </ul>
                        </div>
                      ) : null}
                      <div className="mt-3.5 flex flex-wrap gap-2">
                        <Button variant="primary" size="sm" onClick={() => navigate("explorer", { bundleId: result.bundle_id })}>
                          <FolderTree className="h-3.5 w-3.5" /> Open Explorer
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => navigate("timeline", { bundleId: result.bundle_id })}>
                          <Clock3 className="h-3.5 w-3.5" /> Timeline
                        </Button>
                        <Button variant="outline" size="sm" onClick={() => navigate("findings", { bundleId: result.bundle_id })}>
                          <ShieldAlert className="h-3.5 w-3.5" /> Findings ({result.finding_count})
                        </Button>
                      </div>
                    </div>
                  </div>
                </div>
              ) : null}
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="How detection works"
              subtitle="Adapters are tried in order; the first whose evidence matches claims the bundle"
              icon={<ShieldCheck className="h-4 w-4" />}
            />
            <div className="grid gap-3 p-4 text-[12px] text-slate-400 sm:grid-cols-3">
              <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-3">
                <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-200">
                  <span className="flex h-5 w-5 items-center justify-center rounded-md bg-harbor/15 font-mono text-[11px] text-harbor">1</span>
                  Content-based detection
                </div>
                Format is decided from magic bytes and archive structure — never from the file extension. Adapters match
                on upstream manifests, markers and data layout, not filenames alone.
              </div>
              <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-3">
                <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-200">
                  <span className="flex h-5 w-5 items-center justify-center rounded-md bg-harbor/15 font-mono text-[11px] text-harbor">2</span>
                  Explicit version checks
                </div>
                An adapter that recognises a bundle but does not support its declared version rejects it with
                <code className="mono mx-1 rounded bg-ink-800 px-1 text-slate-300">E_UNSUPPORTED_FORMAT</code>
                instead of guessing fields.
              </div>
              <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-3">
                <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-200">
                  <span className="flex h-5 w-5 items-center justify-center rounded-md bg-harbor/15 font-mono text-[11px] text-harbor">3</span>
                  Generic fallback
                </div>
                Unrecognised bundles are parsed by the Generic Archive adapter: full file tree, text/JSON/YAML/TOML/ENV
                parsing and log extraction, with no invented system fields.
              </div>
            </div>
          </Panel>
        </div>

        <div className="space-y-4">
          <Panel>
            <PanelHeader title="Adapter registry" subtitle={`${adapters.length} adapters registered in this build`} />
            {adapters.length === 0 ? (
              <EmptyState icon={<FileArchive className="h-5 w-5" />} title="Loading adapters…" />
            ) : (
              <div className="divide-y divide-ink-700/40">
                {adapters.map((a) => (
                  <div key={a.id} className="px-4 py-3">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <AdapterBadge id={a.id} />
                        <span className="text-[12.5px] font-medium text-slate-200">{a.name}</span>
                      </div>
                      <Badge tone={a.status === "stable" ? "success" : a.status === "beta" ? "warning" : "outline"}>
                        {a.status}
                      </Badge>
                    </div>
                    <div className="mt-1.5 text-[11.5px] text-slate-400">
                      <span className="label mr-1.5">Versions</span>
                      {a.supported_versions.join(", ")}
                    </div>
                    <div className="mt-1 text-[11px] text-slate-500">{a.source_reference}</div>
                  </div>
                ))}
              </div>
            )}
          </Panel>

          <Panel>
            <PanelHeader title="Safety guarantees on import" icon={<ShieldCheck className="h-4 w-4" />} />
            <ul className="space-y-2 p-4 text-[12px] text-slate-400">
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                Archives are never extracted to disk; entries are read on demand.
              </li>
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                Path traversal, absolute paths, symlinks, hardlinks, devices and FIFOs are rejected or listed without
                ever being followed.
              </li>
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                Entry count, per-entry size, total size and compression ratio are capped to stop compression bombs.
              </li>
              <li className="flex gap-2">
                <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                Files inside bundles are treated as untrusted text. Scripts are never executed and HTML/JS is never
                rendered as active content.
              </li>
              <li className="flex gap-2">
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400/80" />
                No network calls are made and nothing is uploaded.
              </li>
            </ul>
          </Panel>

          {result ? (
            <Panel>
              <PanelHeader title="Imported at" icon={<Clock3 className="h-4 w-4" />} />
              <div className="space-y-1.5 p-4 text-[12px] text-slate-400">
                <div>
                  <span className="label mr-1.5">Source file</span>
                  <span className="font-mono text-slate-300">{basename(result.source_file_name)}</span>
                </div>
                <div>
                  <span className="label mr-1.5">Imported</span>
                  {formatDateTime(result.imported_at)}
                </div>
                <div>
                  <span className="label mr-1.5">Undated events</span>
                  {formatNumber(result.undated_event_count)} (kept off the UTC axis)
                </div>
                {result.warnings > 0 ? (
                  <div className="flex items-center gap-1.5 text-amber-300/90">
                    <AlertTriangle className="h-3.5 w-3.5" /> {result.warnings} warning(s) recorded during parsing
                  </div>
                ) : null}
              </div>
            </Panel>
          ) : null}
        </div>
      </div>
    </div>
  );
}
