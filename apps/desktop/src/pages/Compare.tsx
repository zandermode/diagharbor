import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ArrowLeftRight,
  Boxes,
  FileCode2,
  FileDiff,
  GitCompareArrows,
  Layers,
  ListTree,
  Network,
  Package,
  Server,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import type { PageProps } from "../App";
import { compareBundles, errorMessage } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { cn, deltaLabel, formatBytes, formatDateTime, formatNumber, formatUtc, shortenHash } from "../lib/format";
import type { BundleDiff, FileDiff as FileDiffType, TextDiff } from "../types";
import { ChangeBadge } from "../components/badges";
import { DiffLineView } from "../components/CodeView";
import { Badge, Banner, Button, Checkbox, EmptyState, Field, Panel, Select, Spinner } from "../components/ui";

type DiffTab = "files" | "text" | "system" | "packages" | "services" | "containers" | "runtime" | "network" | "events" | "logs";

function DeltaTile({ label, before, after, delta }: { label: string; before: number; after: number; delta: number }) {
  const tone = delta > 0 ? "text-emerald-300" : delta < 0 ? "text-rose-300" : "text-slate-400";
  return (
    <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
      <div className="label">{label}</div>
      <div className="mt-1 flex items-baseline gap-2 font-mono text-[15px] font-semibold text-slate-100">
        {formatNumber(before)}
        <span className="text-slate-600">→</span>
        {formatNumber(after)}
        <span className={cn("text-[12px]", tone)}>({deltaLabel(delta)})</span>
      </div>
    </div>
  );
}

function StatCard({ label, value, tone = "neutral" }: { label: string; value: number | string; tone?: "neutral" | "good" | "warn" | "bad" }) {
  const color =
    tone === "good" ? "text-emerald-300" : tone === "warn" ? "text-amber-300" : tone === "bad" ? "text-rose-300" : "text-slate-100";
  return (
    <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
      <div className="label">{label}</div>
      <div className={cn("mt-1 font-mono text-[17px] font-semibold", color)}>{typeof value === "number" ? formatNumber(value) : value}</div>
    </div>
  );
}

function FileChangeRow({ file, selected, onSelect }: { file: FileDiffType; selected?: boolean; onSelect?: () => void }) {
  const { t } = useI18n();
  return (
    <button
      type="button"
      onClick={onSelect}
      disabled={!onSelect}
      className={cn(
        "flex w-full items-start gap-2 border-b border-ink-800/60 px-3 py-2 text-left",
        onSelect && "hover:bg-ink-800/50",
        selected && "bg-harbor/10 shadow-[inset_2px_0_0_0_#38bdf8]",
      )}
    >
      <ChangeBadge change={file.change} />
      <div className="min-w-0 min-w-0 flex-1">
        <div className="break-all font-mono text-[11.5px] text-slate-200">{file.path}</div>
        <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10.5px] text-slate-500">
          {file.before_size !== undefined ? <span>{t("before {size}", { size: formatBytes(file.before_size) })}</span> : null}
          {file.after_size !== undefined ? <span>{t("after {size}", { size: formatBytes(file.after_size) })}</span> : null}
          {file.before_sha256 && file.after_sha256 && file.before_sha256 !== file.after_sha256 ? (
            <span className="font-mono">
              {shortenHash(file.before_sha256, 6)} → {shortenHash(file.after_sha256, 6)}
            </span>
          ) : null}
          {file.binary ? <Badge tone="outline">{t("binary")}</Badge> : null}
          {file.note ? <span className="text-amber-300/80">{file.note}</span> : null}
        </div>
      </div>
    </button>
  );
}

export default function Compare({ bundles, activeBundleId, navigate }: PageProps) {
  const { t } = useI18n();
  const [beforeId, setBeforeId] = useState<string>("");
  const [afterId, setAfterId] = useState<string>("");
  const [noText, setNoText] = useState(false);
  const [diff, setDiff] = useState<BundleDiff | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<DiffTab>("files");
  const [fileFilter, setFileFilter] = useState<"all" | "changed" | "added" | "removed" | "modified" | "unknown">("changed");
  const [selectedText, setSelectedText] = useState<string | null>(null);

  const ids = useMemo(() => bundles.map((b) => b.summary.bundle_id), [bundles]);

  // Keep selections valid when bundles change.
  useEffect(() => {
    setBeforeId((prev) => {
      if (prev && ids.includes(prev)) return prev;
      if (activeBundleId && ids.includes(activeBundleId)) return activeBundleId;
      return ids[0] ?? "";
    });
    setAfterId((prev) => {
      if (prev && ids.includes(prev)) return prev;
      const preferred = activeBundleId && ids.includes(activeBundleId) ? activeBundleId : ids[0];
      return ids.find((id) => id !== preferred) ?? "";
    });
  }, [ids, activeBundleId]);

  const runCompare = useCallback(
    async (b: string, a: string, skipText: boolean) => {
      if (!b || !a) return;
      if (b === a) {
        setError(t("Select two different bundles to compare."));
        return;
      }
      setLoading(true);
      setError(null);
      try {
        const result = await compareBundles(b, a, skipText);
        setDiff(result);
        setSelectedText(result.text_diffs[0]?.path ?? null);
        // Jump to text diffs when files changed and text is available, otherwise stay on files.
        setTab(result.text_diffs.length > 0 ? "text" : "files");
      } catch (err) {
        setError(errorMessage(err));
        setDiff(null);
      } finally {
        setLoading(false);
      }
    },
    [t],
  );

  // Auto-run when two bundles are selected for the first time (and on explicit request).
  const autoKey = `${beforeId}|${afterId}`;
  const lastAutoRef = useRef({ key: "" });
  useEffect(() => {
    if (!beforeId || !afterId || beforeId === afterId) return;
    if (lastAutoRef.current.key === autoKey) return;
    lastAutoRef.current.key = autoKey;
    void runCompare(beforeId, afterId, noText);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [autoKey]);

  const swap = () => {
    setBeforeId(afterId);
    setAfterId(beforeId);
    setDiff(null);
  };

  const textDiffsByPath = useMemo(() => {
    const map = new Map<string, TextDiff>();
    for (const td of diff?.text_diffs ?? []) map.set(td.path, td);
    return map;
  }, [diff]);

  const filteredFiles = useMemo(() => {
    if (!diff) return [];
    return diff.files.filter((f) => {
      if (fileFilter === "all") return true;
      if (fileFilter === "changed") return f.change !== "unchanged";
      return f.change === fileFilter;
    });
  }, [diff, fileFilter]);

  const selectedTextDiff = selectedText ? (textDiffsByPath.get(selectedText) ?? null) : null;

  if (bundles.length < 2) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<GitCompareArrows className="h-5 w-5" />}
            title={t("Two bundles are needed to compare")}
            description={t("Import a before bundle and an after bundle (for example, two sosreports or two Replicated Troubleshoot bundles). Files are matched by normalized path only — renames appear as removed + added.")}
            action={
              <Button variant="primary" onClick={() => navigate("import")}>
                {t("Import a bundle")}
              </Button>
            }
          />
        </Panel>
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col">
      {/* Selector bar */}
      <div className="shrink-0 border-b border-ink-700/60 bg-ink-900/40 px-4 py-3">
        <div className="flex flex-wrap items-end gap-3">
          <Field label={t("Before (baseline)")} className="min-w-[220px] flex-1">
            <Select value={beforeId} onChange={(e) => setBeforeId(e.target.value)} aria-label={t("Before bundle")}>
              {bundles.map((b) => (
                <option key={b.summary.bundle_id} value={b.summary.bundle_id}>
                  {b.summary.title} · {b.summary.adapter_id} · {formatDateTime(b.summary.imported_at)}
                </option>
              ))}
            </Select>
          </Field>
          <Button variant="outline" size="icon" onClick={swap} title={t("Swap before and after")} className="mb-0.5">
            <ArrowLeftRight className="h-4 w-4" />
          </Button>
          <Field label={t("After (changed)")} className="min-w-[220px] flex-1">
            <Select value={afterId} onChange={(e) => setAfterId(e.target.value)} aria-label={t("After bundle")}>
              {bundles.map((b) => (
                <option key={b.summary.bundle_id} value={b.summary.bundle_id}>
                  {b.summary.title} · {b.summary.adapter_id} · {formatDateTime(b.summary.imported_at)}
                </option>
              ))}
            </Select>
          </Field>
          <div className="mb-1">
            <Checkbox checked={noText} onChange={setNoText} label={t("Skip text line diffs")} />
          </div>
          <Button
            variant="primary"
            loading={loading}
            disabled={!beforeId || !afterId || beforeId === afterId}
            onClick={() => {
              lastAutoRef.current.key = autoKey;
              void runCompare(beforeId, afterId, noText);
            }}
            className="mb-0.5"
          >
            <GitCompareArrows className="h-4 w-4" /> {t("Compare")}
          </Button>
        </div>
        {beforeId === afterId ? (
          <div className="mt-2 text-[11.5px] text-amber-300/90">{t("Choose two different bundles.")}</div>
        ) : null}
      </div>

      {error ? (
        <div className="shrink-0 p-3">
          <Banner tone="error" title={t("Comparison failed")}>
            {error}
          </Banner>
        </div>
      ) : null}

      {loading && !diff ? (
        <Spinner label={t("Diffing bundles…")} />
      ) : !diff ? (
        <EmptyState
          icon={<GitCompareArrows className="h-5 w-5" />}
          title={t("No comparison yet")}
          description={t("Pick a before and an after bundle, then press Compare.")}
        />
      ) : (
        <>
          {/* Summary */}
          <div className="shrink-0 space-y-2 border-b border-ink-700/60 bg-ink-950/30 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2 text-[12px] text-slate-400">
              <Badge tone="info">{t("before")}</Badge>
              <span className="truncate font-medium text-slate-200" title={diff.before_title}>{diff.before_title}</span>
              <GitCompareArrows className="h-3.5 w-3.5 text-slate-600" />
              <Badge tone="purple">{t("after")}</Badge>
              <span className="truncate font-medium text-slate-200" title={diff.after_title}>{diff.after_title}</span>
              <span className="ml-auto text-[11px] text-slate-600">{t("generated {time}", { time: formatUtc(diff.generated_at) })}</span>
            </div>
            <div className="grid grid-cols-3 gap-2 sm:grid-cols-5 xl:grid-cols-9">
              <StatCard label={t("Files added")} value={diff.summary.files_added} tone={diff.summary.files_added ? "good" : "neutral"} />
              <StatCard label={t("Files removed")} value={diff.summary.files_removed} tone={diff.summary.files_removed ? "bad" : "neutral"} />
              <StatCard label={t("Files modified")} value={diff.summary.files_modified} tone={diff.summary.files_modified ? "warn" : "neutral"} />
              <StatCard label={t("Unchanged")} value={diff.summary.files_unchanged} />
              <StatCard label={t("Unknown")} value={diff.summary.files_unknown} />
              <StatCard label={t("Packages ±")} value={`${diff.summary.packages_added}/${diff.summary.packages_removed}`} />
              <StatCard label={t("Services changed")} value={diff.summary.services_changed} />
              <StatCard label={t("Containers changed")} value={diff.summary.containers_changed} />
              <StatCard label={t("System fields changed")} value={diff.summary.system_changed} />
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <DeltaTile label={t("Events")} before={diff.event_counts.before} after={diff.event_counts.after} delta={diff.event_counts.delta} />
              <DeltaTile label={t("Errors")} before={diff.error_counts.before} after={diff.error_counts.after} delta={diff.error_counts.delta} />
              <DeltaTile label={t("Warnings")} before={diff.warning_counts.before} after={diff.warning_counts.after} delta={diff.warning_counts.delta} />
              <DeltaTile label={t("Critical findings")} before={diff.critical_counts.before} after={diff.critical_counts.after} delta={diff.critical_counts.delta} />
            </div>
          </div>

          {/* Tabs */}
          <div className="flex shrink-0 flex-wrap items-center gap-1 border-b border-ink-700/60 bg-ink-900/30 px-3 py-1.5">
            {(
              [
                ["files", t("Files ({count} changed)", { count: diff.summary.files_added + diff.summary.files_removed + diff.summary.files_modified }), FileDiff],
                ["text", t("Text diffs ({count})", { count: diff.text_diffs.length }), FileCode2],
                ["system", t("System"), Server],
                ["packages", t("Packages ({count})", { count: diff.packages.length }), Package],
                ["services", t("Services ({count})", { count: diff.services.length }), Layers],
                ["containers", t("Containers ({count})", { count: diff.containers.length }), Boxes],
                ["runtime", t("Runtime ({count})", { count: diff.runtime.length }), Terminal],
                ["network", t("Network"), Network],
                ["events", t("Events"), ListTree],
                ["logs", t("Logs ({count})", { count: diff.log_files.length }), ShieldAlert],
              ] as Array<[DiffTab, string, typeof FileDiff]>
            ).map(([id, label, Icon]) => (
              <button
                key={id}
                type="button"
                onClick={() => setTab(id)}
                className={cn(
                  "flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11.5px] font-medium transition-colors",
                  tab === id ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
                )}
              >
                <Icon className="h-3.5 w-3.5" /> {label}
              </button>
            ))}
          </div>

          {/* Body */}
          <div className="min-h-0 flex-1 overflow-hidden">
            {tab === "files" ? (
              <div className="flex h-full flex-col">
                <div className="flex shrink-0 items-center gap-1.5 border-b border-ink-700/50 px-3 py-2">
                  {(["changed", "all", "added", "removed", "modified", "unknown"] as const).map((f) => (
                    <button
                      key={f}
                      type="button"
                      onClick={() => setFileFilter(f)}
                      className={cn(
                        "rounded-md px-2 py-0.5 text-[11px] font-medium capitalize transition-colors",
                        fileFilter === f ? "bg-harbor/15 text-sky-200" : "text-slate-500 hover:bg-ink-800 hover:text-slate-300",
                      )}
                    >
                      {t(f)}
                    </button>
                  ))}
                  <span className="ml-auto pl-2 text-[11px] text-slate-500">
                    {t("{shown} of {total} · matched by normalized path only", { shown: filteredFiles.length, total: diff.files.length })}
                  </span>
                </div>
                <div className="min-h-0 flex-1 overflow-auto">
                  {filteredFiles.length === 0 ? (
                    <EmptyState title={t("No files in this view")} description={t("Change the filter or compare different bundles.")} />
                  ) : (
                    filteredFiles.map((f) => (
                      <FileChangeRow
                        key={f.path}
                        file={f}
                        onSelect={
                          textDiffsByPath.has(f.path)
                            ? () => {
                                setSelectedText(f.path);
                                setTab("text");
                              }
                            : undefined
                        }
                      />
                    ))
                  )}
                </div>
              </div>
            ) : null}

            {tab === "text" ? (
              diff.text_diffs.length === 0 ? (
                <EmptyState
                  icon={<FileCode2 className="h-5 w-5" />}
                  title={t("No line-level text diffs")}
                  description={
                    noText
                      ? t("Text line diffs were skipped for this comparison. Uncheck “Skip text line diffs” and compare again.")
                      : diff.text_diffs_truncated
                        ? t("The number of text diffs exceeded the backend limit.")
                        : t("No readable text files changed between these bundles, or changed files are binary / too large.")
                  }
                />
              ) : (
                <div className="flex h-full">
                  <div className="w-[300px] shrink-0 overflow-auto border-r border-ink-700/60">
                    {diff.text_diffs.map((td) => (
                      <button
                        key={td.path}
                        type="button"
                        onClick={() => setSelectedText(td.path)}
                        className={cn(
                          "block w-full border-b border-ink-800/60 px-3 py-2 text-left hover:bg-ink-800/50",
                          selectedText === td.path && "bg-harbor/10 shadow-[inset_2px_0_0_0_#38bdf8]",
                        )}
                      >
                        <div className="break-all font-mono text-[11.5px] text-slate-200">{td.path}</div>
                        <div className="mt-0.5 flex items-center gap-2 font-mono text-[10.5px]">
                          <span className="text-emerald-300">+{formatNumber(td.additions)}</span>
                          <span className="text-rose-300">−{formatNumber(td.deletions)}</span>
                          {td.truncated ? <Badge tone="warning">{t("truncated")}</Badge> : null}
                        </div>
                      </button>
                    ))}
                    {diff.text_diffs_truncated ? (
                      <div className="p-3 text-[11px] text-amber-300/80">
                        {t("More text diffs existed than the backend limit allows; only the first set is shown.")}
                      </div>
                    ) : null}
                  </div>
                  <div className="min-w-0 flex-1 overflow-auto">
                    {selectedTextDiff ? (
                      <>
                        <div className="flex flex-wrap items-center gap-2 border-b border-ink-700/50 bg-ink-900/40 px-3 py-2">
                          <FileCode2 className="h-3.5 w-3.5 text-harbor text-harbor" />
                          <span className="break-all font-mono text-[12px] text-slate-200">{selectedTextDiff.path}</span>
                          <span className="ml-auto flex items-center gap-2 font-mono text-[11px]">
                            <span className="text-emerald-300">+{formatNumber(selectedTextDiff.additions)}</span>
                            <span className="text-rose-300">−{formatNumber(selectedTextDiff.deletions)}</span>
                          </span>
                        </div>
                        <div className="flex flex-wrap gap-x-4 gap-y-1 px-3 py-1.5 font-mono text-[10.5px] text-slate-500">
                          <span>{t("before {hash}", { hash: selectedTextDiff.before_sha256 ? shortenHash(selectedTextDiff.before_sha256, 8) : "—" })}</span>
                          <span>{t("after {hash}", { hash: selectedTextDiff.after_sha256 ? shortenHash(selectedTextDiff.after_sha256, 8) : "—" })}</span>
                        </div>
                        <DiffLineView lines={selectedTextDiff.lines} truncated={selectedTextDiff.truncated} />
                      </>
                    ) : (
                      <EmptyState title={t("Select a file")} description={t("Choose a changed text file on the left to view its line diff.")} />
                    )}
                  </div>
                </div>
              )
            ) : null}

            {tab === "system" ? (
              <div className="h-full overflow-auto p-3">
                <Panel>
                  <table className="w-full text-left text-[12px]">
                    <thead>
                      <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                        <th className="px-3 py-2 font-medium">{t("Field")}</th>
                        <th className="px-3 py-2 font-medium">{t("Before")}</th>
                        <th className="px-3 py-2 font-medium">{t("After")}</th>
                        <th className="px-3 py-2 font-medium">{t("Change")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {diff.system.map((f) => (
                        <tr key={f.field} className="border-b border-ink-800/60 align-top">
                          <td className="px-3 py-2 font-mono text-[11.5px] text-slate-400">{f.field}</td>
                          <td className="break-all px-3 py-2 font-mono text-[11.5px] text-slate-300">{f.before ?? "—"}</td>
                          <td className="break-all px-3 py-2 font-mono text-[11.5px] text-slate-200">{f.after ?? "—"}</td>
                          <td className="px-3 py-2">
                            <ChangeBadge change={f.change} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </Panel>
                {diff.network.fields.length > 0 ? (
                  <div className="mt-3 text-[11.5px] text-slate-500">
                    {t("{count} network field change(s) — see the Network tab.", { count: diff.network.fields.length })}
                  </div>
                ) : null}
              </div>
            ) : null}

            {tab === "packages" ? (
              <div className="h-full overflow-auto p-3">
                {diff.packages.length === 0 ? (
                  <EmptyState icon={<Package className="h-5 w-5" />} title={t("No package differences")} />
                ) : (
                  <Panel>
                    <table className="w-full text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                          <th className="px-3 py-2 font-medium">{t("Change")}</th>
                          <th className="px-3 py-2 font-medium">{t("Manager")}</th>
                          <th className="px-3 py-2 font-medium">{t("Package")}</th>
                          <th className="px-3 py-2 font-medium">{t("Before")}</th>
                          <th className="px-3 py-2 font-medium">{t("After")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.packages.map((p) => (
                          <tr key={`${p.manager}:${p.name}`} className="border-b border-ink-800/60">
                            <td className="px-3 py-1.5"><ChangeBadge change={p.change} /></td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-500">{p.manager}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{p.name}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-400">{p.before_version ?? "—"}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{p.after_version ?? "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </Panel>
                )}
              </div>
            ) : null}

            {tab === "services" ? (
              <div className="h-full overflow-auto p-3">
                {diff.services.length === 0 ? (
                  <EmptyState icon={<Layers className="h-5 w-5" />} title={t("No service differences")} />
                ) : (
                  <Panel>
                    <table className="w-full text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                          <th className="px-3 py-2 font-medium">{t("Change")}</th>
                          <th className="px-3 py-2 font-medium">{t("Service")}</th>
                          <th className="px-3 py-2 font-medium">{t("Before state")}</th>
                          <th className="px-3 py-2 font-medium">{t("After state")}</th>
                          <th className="px-3 py-2 font-medium">{t("Enabled")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.services.map((s) => (
                          <tr key={s.name} className="border-b border-ink-800/60">
                            <td className="px-3 py-1.5"><ChangeBadge change={s.change} /></td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{s.name}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-400">{s.before_state ?? "—"}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{s.after_state ?? "—"}</td>
                            <td className="px-3 py-1.5 font-mono text-[11px] text-slate-500">
                              {s.before_enabled === undefined ? "—" : String(s.before_enabled)} →{" "}
                              {s.after_enabled === undefined ? "—" : String(s.after_enabled)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </Panel>
                )}
              </div>
            ) : null}

            {tab === "containers" ? (
              <div className="h-full overflow-auto p-3">
                {diff.containers.length === 0 ? (
                  <EmptyState icon={<Boxes className="h-5 w-5" />} title={t("No container differences")} />
                ) : (
                  <Panel>
                    <table className="w-full text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                          <th className="px-3 py-2 font-medium">{t("Change")}</th>
                          <th className="px-3 py-2 font-medium">{t("Container")}</th>
                          <th className="px-3 py-2 font-medium">{t("Before state")}</th>
                          <th className="px-3 py-2 font-medium">{t("After state")}</th>
                          <th className="px-3 py-2 font-medium">{t("Image")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.containers.map((c) => (
                          <tr key={c.name} className="border-b border-ink-800/60">
                            <td className="px-3 py-1.5"><ChangeBadge change={c.change} /></td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{c.name}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-400">{c.before_state ?? "—"}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{c.after_state ?? "—"}</td>
                            <td className="break-all px-3 py-1.5 font-mono text-[11px] text-slate-400">
                              {c.before_image ?? "—"} → {c.after_image ?? "—"}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </Panel>
                )}
              </div>
            ) : null}

            {tab === "runtime" ? (
              <div className="h-full overflow-auto p-3">
                {diff.runtime.length === 0 ? (
                  <EmptyState icon={<Terminal className="h-5 w-5" />} title={t("No runtime differences")} />
                ) : (
                  <Panel>
                    <table className="w-full text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                          <th className="px-3 py-2 font-medium">{t("Change")}</th>
                          <th className="px-3 py-2 font-medium">{t("Runtime")}</th>
                          <th className="px-3 py-2 font-medium">{t("Kind")}</th>
                          <th className="px-3 py-2 font-medium">{t("Before")}</th>
                          <th className="px-3 py-2 font-medium">{t("After")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.runtime.map((r) => (
                          <tr key={`${r.kind}:${r.name}`} className="border-b border-ink-800/60">
                            <td className="px-3 py-1.5"><ChangeBadge change={r.change} /></td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{r.name}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-500">{r.kind}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-400">{r.before_version ?? "—"}</td>
                            <td className="px-3 py-1.5 font-mono text-[11.5px] text-slate-200">{r.after_version ?? "—"}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </Panel>
                )}
              </div>
            ) : null}

            {tab === "network" ? (
              <div className="h-full overflow-auto p-3">
                {diff.network.fields.length === 0 ? (
                  <EmptyState icon={<Network className="h-5 w-5" />} title={t("No network field differences")} />
                ) : (
                  <Panel>
                    <table className="w-full text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                          <th className="px-3 py-2 font-medium">{t("Field")}</th>
                          <th className="px-3 py-2 font-medium">{t("Before")}</th>
                          <th className="px-3 py-2 font-medium">{t("After")}</th>
                          <th className="px-3 py-2 font-medium">{t("Change")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.network.fields.map((f) => (
                          <tr key={f.field} className="border-b border-ink-800/60 align-top">
                            <td className="px-3 py-2 font-mono text-[11.5px] text-slate-400">{f.field}</td>
                            <td className="break-all px-3 py-2 font-mono text-[11.5px] text-slate-300">{f.before ?? "—"}</td>
                            <td className="break-all px-3 py-2 font-mono text-[11.5px] text-slate-200">{f.after ?? "—"}</td>
                            <td className="px-3 py-2"><ChangeBadge change={f.change} /></td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </Panel>
                )}
              </div>
            ) : null}

            {tab === "events" ? (
              <div className="h-full overflow-auto p-3">
                <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
                  <DeltaTile label={t("All events")} before={diff.event_counts.before} after={diff.event_counts.after} delta={diff.event_counts.delta} />
                  <DeltaTile label={t("Errors")} before={diff.error_counts.before} after={diff.error_counts.after} delta={diff.error_counts.delta} />
                  <DeltaTile label={t("Warnings")} before={diff.warning_counts.before} after={diff.warning_counts.after} delta={diff.warning_counts.delta} />
                  <DeltaTile label={t("Critical findings")} before={diff.critical_counts.before} after={diff.critical_counts.after} delta={diff.critical_counts.delta} />
                </div>
                <Panel className="mt-3">
                  <div className="border-b border-ink-700/60 px-3 py-2 text-[12px] font-semibold text-slate-200">{t("Event counts by source")}</div>
                  {diff.event_counts_by_source.length === 0 ? (
                    <div className="px-3 py-4 text-[12px] text-slate-500">{t("No per-source event counts.")}</div>
                  ) : (
                    <table className="w-full text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-ink-700/50 text-[10.5px] uppercase tracking-wider text-slate-500">
                          <th className="px-3 py-1.5 font-medium">{t("Source")}</th>
                          <th className="px-3 py-1.5 text-right font-medium">{t("Before")}</th>
                          <th className="px-3 py-1.5 text-right font-medium">{t("After")}</th>
                          <th className="px-3 py-1.5 text-right font-medium">{t("Delta")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {diff.event_counts_by_source.map((s) => (
                          <tr key={s.source} className="border-b border-ink-800/60">
                            <td className="break-all px-3 py-1.5 font-mono text-[11.5px] text-slate-300">{s.source}</td>
                            <td className="px-3 py-1.5 text-right font-mono text-slate-400">{formatNumber(s.before)}</td>
                            <td className="px-3 py-1.5 text-right font-mono text-slate-200">{formatNumber(s.after)}</td>
                            <td
                              className={cn(
                                "px-3 py-1.5 text-right font-mono",
                                s.delta > 0 ? "text-emerald-300" : s.delta < 0 ? "text-rose-300" : "text-slate-500",
                              )}
                            >
                              {deltaLabel(s.delta)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </Panel>
              </div>
            ) : null}

            {tab === "logs" ? (
              <div className="h-full overflow-auto">
                {diff.log_files.length === 0 ? (
                  <EmptyState icon={<ShieldAlert className="h-5 w-5" />} title={t("No log file differences")} />
                ) : (
                  diff.log_files.map((f) => <FileChangeRow key={f.path} file={f} />)
                )}
              </div>
            ) : null}
          </div>
        </>
      )}
    </div>
  );
}
