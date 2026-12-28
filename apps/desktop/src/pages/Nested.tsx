import { useCallback, useEffect, useState } from "react";
import { Archive, Eye, FileArchive, FolderOpen } from "lucide-react";
import type { PageProps } from "../App";
import { errorMessage, inspectNestedArchive, listNestedArchives } from "../lib/api";
import { cn, formatBytes } from "../lib/format";
import type { NestedArchiveView, NestedCandidate } from "../types";
import { CodeView } from "../components/CodeView";
import { Badge, Banner, Button, EmptyState, Field, Input, Panel, PanelHeader, Spinner } from "../components/ui";

export default function Nested({ activeBundleId, bundles, navigate }: PageProps) {
  const bundleMeta = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;
  const [candidates, setCandidates] = useState<NestedCandidate[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedEntry, setSelectedEntry] = useState<string | null>(null);
  const [view, setView] = useState<NestedArchiveView | null>(null);
  const [viewLoading, setViewLoading] = useState(false);
  const [maxDepth, setMaxDepth] = useState("2");
  const [maxTotalMiB, setMaxTotalMiB] = useState("256");
  const [filePath, setFilePath] = useState("");
  const [maxBytes, setMaxBytes] = useState("65536");
  const [previewLoading, setPreviewLoading] = useState(false);

  const loadCandidates = useCallback(async (bundleId: string) => {
    setLoading(true);
    setError(null);
    try {
      const list = await listNestedArchives(bundleId);
      setCandidates(list);
      setSelectedEntry(list[0]?.path ?? null);
    } catch (err) {
      setError(errorMessage(err));
      setCandidates([]);
      setSelectedEntry(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setView(null);
    setFilePath("");
    setError(null);
    if (activeBundleId) void loadCandidates(activeBundleId);
    else {
      setCandidates([]);
      setSelectedEntry(null);
    }
  }, [activeBundleId, loadCandidates]);

  const depthValue = Math.min(4, Math.max(1, Number.parseInt(maxDepth, 10) || 2));
  const totalBytesValue = Math.min(2048, Math.max(1, Number.parseInt(maxTotalMiB, 10) || 256)) * 1024 * 1024;

  const inspect = async (entryPath: string, previewFile?: string) => {
    if (!activeBundleId) return;
    const parsing = previewFile !== undefined;
    if (parsing) setPreviewLoading(true);
    else {
      setViewLoading(true);
      setView(null);
      setError(null);
    }
    try {
      const result = await inspectNestedArchive({
        bundleId: activeBundleId,
        entryPath,
        file: previewFile ?? null,
        maxBytes: Math.min(4 * 1024 * 1024, Math.max(1, Number.parseInt(maxBytes, 10) || 65536)),
        maxDepth: depthValue,
        maxTotalBytes: totalBytesValue,
      });
      setView(result);
      setSelectedEntry(entryPath);
    } catch (err) {
      if (parsing) setError(errorMessage(err));
      else {
        setError(errorMessage(err));
        setView(null);
      }
    } finally {
      if (parsing) setPreviewLoading(false);
      else setViewLoading(false);
    }
  };

  if (!bundleMeta) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<FileArchive className="h-5 w-5" />}
            title="No bundle selected"
            description="Import a bundle to find nested archives. Nested archives are listed by name only and are never expanded automatically."
            action={
              <Button variant="primary" onClick={() => navigate("import")}>
                Import a bundle
              </Button>
            }
          />
        </Panel>
      </div>
    );
  }

  const fileEntries = view?.entries.filter((e) => e.kind === "file") ?? [];

  return (
    <div className="flex h-full min-h-0 gap-4 p-4">
      <div className="flex w-[330px] shrink-0 flex-col gap-3">
        <Panel className="flex min-h-0 flex-1 flex-col">
          <PanelHeader
            title="Nested archives"
            subtitle={`${bundleMeta.summary.title} · ${candidates.length} candidate(s)`}
            icon={<Archive className="h-4 w-4" />}
          />
          <div className="min-h-0 flex-1 overflow-auto p-2">
            {loading ? (
              <Spinner label="Scanning entries…" />
            ) : candidates.length === 0 ? (
              <EmptyState
                icon={<FolderOpen className="h-5 w-5" />}
                title="No nested archive candidates"
                description="No entry in this bundle looks like a nested ZIP, 7z, TAR, TAR.GZ or TAR.XZ archive."
              />
            ) : (
              <ul className="space-y-1">
                {candidates.map((c) => (
                  <li key={c.path}>
                    <button
                      type="button"
                      onClick={() => void inspect(c.path)}
                      className={cn(
                        "focus-ring flex w-full items-center gap-2 rounded-lg px-2.5 py-2 text-left text-[12px] transition-colors",
                        selectedEntry === c.path
                          ? "bg-harbor/10 text-sky-200 shadow-[inset_2px_0_0_0_#38bdf8]"
                          : "text-slate-300 hover:bg-ink-800/70",
                      )}
                    >
                      <FileArchive className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                      <span className="mono min-w-0 flex-1 truncate" title={c.path}>
                        {c.path}
                      </span>
                      <span className="shrink-0 font-mono text-[10.5px] text-slate-500">{formatBytes(c.size)}</span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Panel>

        <Panel className="p-3">
          <div className="label mb-2">Inspection budgets</div>
          <div className="grid grid-cols-2 gap-2.5">
            <Field label="Max depth (1–4)">
              <Input value={maxDepth} onChange={(e) => setMaxDepth(e.target.value)} inputMode="numeric" />
            </Field>
            <Field label="Max total (MiB, ≤2048)">
              <Input value={maxTotalMiB} onChange={(e) => setMaxTotalMiB(e.target.value)} inputMode="numeric" />
            </Field>
          </div>
          <p className="mt-2.5 text-[11.5px] text-slate-500">
            Applied when an entry is opened. The nested archive is parsed in memory only; nothing is extracted to
            disk, and the same name, symlink, size and compression-ratio checks as the top-level reader apply.
          </p>
        </Panel>
      </div>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3">
        {error ? <Banner tone="error" title="Nested archive error">{error}</Banner> : null}
        {viewLoading ? (
          <Panel className="flex-1">
            <Spinner label="Opening nested archive in memory…" />
          </Panel>
        ) : !view ? (
          <Panel className="flex-1">
            <EmptyState
              className="h-full"
              icon={<Eye className="h-5 w-5" />}
              title="Select a nested archive"
              description="Choose a candidate on the left to list its entries in memory. Nested archives are never auto-expanded during import."
            />
          </Panel>
        ) : (
          <>
            <Panel className="shrink-0">
              <PanelHeader
                title={view.entry_path}
                subtitle={`${view.format} · depth ${view.depth} · ${view.entry_count} entries · ${formatBytes(view.total_uncompressed_bytes)} uncompressed`}
                icon={<FileArchive className="h-4 w-4" />}
                actions={
                  <Badge tone="info" title="Limits applied while reading">
                    depth ≤ {view.limits.max_nested_depth} · total ≤ {formatBytes(view.limits.max_total_uncompressed)}
                  </Badge>
                }
              />
              <div className="border-b border-ink-700/50 px-4 py-2 text-[11.5px] text-slate-500">{view.note}</div>
              <div className="flex flex-wrap items-center gap-2 p-3">
                <span className="label shrink-0">Preview file</span>
                <select
                  aria-label="Nested file to preview"
                  className="focus-ring h-8 min-w-0 flex-1 rounded-lg border border-ink-600/70 bg-ink-950/80 px-2 text-[12px] text-slate-100"
                  value={filePath}
                  onChange={(e) => setFilePath(e.target.value)}
                >
                  <option value="">Select a regular file…</option>
                  {fileEntries.map((e) => (
                    <option key={e.path} value={e.path}>
                      {e.path} ({formatBytes(e.size)})
                    </option>
                  ))}
                </select>
                <Input
                  className="w-[110px] font-mono text-[11.5px]"
                  aria-label="Maximum bytes to preview"
                  value={maxBytes}
                  onChange={(e) => setMaxBytes(e.target.value)}
                  inputMode="numeric"
                />
                <Button
                  variant="primary"
                  size="sm"
                  loading={previewLoading}
                  disabled={!filePath}
                  onClick={() => void inspect(view.entry_path, filePath)}
                >
                  Preview (≤4 MiB)
                </Button>
              </div>
            </Panel>

            <div className="grid min-h-0 flex-1 grid-cols-1 gap-3 xl:grid-cols-2">
              <Panel className="flex min-h-0 flex-col">
                <PanelHeader title="Entries" subtitle={`${view.entries.length} listed`} />
                <div className="min-h-0 flex-1 overflow-auto">
                  <table className="w-full text-[12px]">
                    <thead className="sticky top-0 bg-ink-900/95 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">Path</th>
                        <th className="px-3 py-2 font-medium">Kind</th>
                        <th className="px-3 py-2 text-right font-medium">Size</th>
                      </tr>
                    </thead>
                    <tbody>
                      {view.entries.map((e) => (
                        <tr
                          key={e.path}
                          className={cn(
                            "border-t border-ink-800/70",
                            e.kind === "file" ? "cursor-pointer hover:bg-ink-800/50" : "",
                          )}
                          onClick={() => {
                            if (e.kind === "file") setFilePath(e.path);
                          }}
                        >
                          <td className="mono break-all px-3 py-1.5 text-slate-200">
                            {e.path}
                            {e.is_nested_archive ? (
                              <Badge tone="warning" className="ml-1.5">
                                nested
                              </Badge>
                            ) : null}
                          </td>
                          <td className="px-3 py-1.5 text-slate-400">{e.kind}</td>
                          <td className="px-3 py-1.5 text-right font-mono text-[11.5px] text-slate-400">
                            {formatBytes(e.size)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>

              <Panel className="flex min-h-0 flex-col">
                <PanelHeader
                  title="File preview"
                  subtitle={
                    view.file
                      ? `${view.file.path} · ${view.file.returned_bytes} of ${formatBytes(view.file.size)}${view.file.truncated ? " (truncated)" : ""}${view.file.valid_utf8 ? "" : " · invalid UTF-8 (lossy)"}`
                      : "Select a file entry to preview"
                  }
                />
                <div className="min-h-0 flex-1 overflow-auto">
                  {view.file ? (
                    <CodeView text={view.file.text} wrap maxLines={5000} />
                  ) : (
                    <EmptyState
                      icon={<Eye className="h-5 w-5" />}
                      title="No file preview"
                      description="Choose a regular file above or click a file row, then press Preview. Content is read in memory, bounded by the byte limit."
                    />
                  )}
                </div>
              </Panel>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
