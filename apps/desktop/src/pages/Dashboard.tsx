import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Database,
  FileStack,
  FolderTree,
  GitCompareArrows,
  PackagePlus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Trash2,
} from "lucide-react";
import type { PageProps } from "../App";
import { checkBundleUpdates, deleteBundle, errorMessage, getDashboard, importBundle, listAdapters } from "../lib/api";
import { basename, formatBytes, formatDateTime, formatNumber, timeAgo } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { AdapterDto, DashboardStats, SourceCheck } from "../types";
import { AdapterBadge, AuthenticityBadge, ParseStatusBadge } from "../components/badges";
import { Badge, Banner, Button, EmptyState, Panel, PanelHeader, Spinner, StatTile } from "../components/ui";

function newImportJobId(): string {
  return typeof crypto !== "undefined" && "randomUUID" in crypto
    ? crypto.randomUUID()
    : `reimport-${Date.now()}`;
}

export default function Dashboard({ bundles, activeBundleId, setActiveBundleId, refreshBundles, navigate }: PageProps) {
  const { t } = useI18n();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [adapters, setAdapters] = useState<AdapterDto[]>([]);
  const [sourceChecks, setSourceChecks] = useState<SourceCheck[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [reimportingId, setReimportingId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const [dashboard, adapterList, checks] = await Promise.all([
        getDashboard(),
        listAdapters(),
        checkBundleUpdates(),
      ]);
      setStats(dashboard);
      setAdapters(adapterList);
      setSourceChecks(checks);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  const handleReimport = async (check: SourceCheck) => {
    const jobId = newImportJobId();
    setReimportingId(check.bundle_id);
    setError(null);
    try {
      const summary = await importBundle(check.source_path, jobId, check.bundle_id);
      await refreshBundles();
      setActiveBundleId(summary.bundle_id);
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setReimportingId(null);
    }
  };

  useEffect(() => {
    void load();
  }, [load, bundles.length]);

  const handleDelete = async (bundleId: string, title: string) => {
    const ok = window.confirm(
      t(
        'Remove "{title}" from the DiagHarbor library?\n\nOnly the database record is removed. The original bundle file on disk is never modified or deleted.',
        { title },
      ),
    );
    if (!ok) return;
    setBusyId(bundleId);
    setError(null);
    try {
      await deleteBundle(bundleId);
      await refreshBundles();
      await load();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusyId(null);
    }
  };

  if (loading && !stats) return <Spinner label={t("Loading workspace overview…")} />;

  return (
    <div className="h-full overflow-y-auto p-5">
      <div className="mx-auto max-w-[1400px] space-y-4">
        {error ? <Banner tone="error" title={t("Dashboard error")}>{error}</Banner> : null}

        {/* Hero */}
        <div className="panel grid-bg relative overflow-hidden p-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="label text-harbor/80">{t("Universal Support Bundle Workbench")}</div>
              <h2 className="mt-1.5 text-[22px] font-bold tracking-tight text-slate-50">
                {t("Every Diagnostic. One Workbench.")}
              </h2>
              <p className="mt-1.5 max-w-2xl text-[12.5px] text-slate-400">
                {t(
                  "Import ZIP, 7z, TAR, TAR.GZ, TAR.XZ or directory bundles; detect the source format; browse, search, correlate, compare, verify and redact evidence — all locally.",
                )}
              </p>
            </div>
            <div className="flex items-center gap-2">
              <Button variant="primary" onClick={() => navigate("import")}>
                <PackagePlus className="h-4 w-4" /> {t("Import bundle")}
              </Button>
              <Button variant="outline" onClick={() => navigate("explorer")} disabled={!activeBundleId}>
                <FolderTree className="h-4 w-4" /> {t("Open Explorer")}
              </Button>
              <Button variant="ghost" size="icon" title={t("Refresh")} onClick={() => void load()}>
                <RefreshCw className="h-4 w-4" />
              </Button>
            </div>
          </div>
        </div>

        {/* Source changes since import */}
        {(() => {
          const changed = sourceChecks.filter((c) => c.status === "changed");
          const missing = sourceChecks.filter((c) => c.status === "missing");
          if (changed.length === 0 && missing.length === 0) return null;
          return (
            <Panel>
              <PanelHeader
                title={t("Source changes detected")}
                subtitle={t("Recorded size / modification time no longer matches the file on disk")}
                icon={<AlertTriangle className="h-4 w-4 text-amber-300" />}
              />
              <div className="divide-y divide-ink-700/40">
                {changed.map((c) => (
                  <div key={c.bundle_id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                    <div className="min-w-0">
                      <div className="truncate text-[12.5px] font-medium text-slate-200">{c.title}</div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500" title={c.source_path}>
                        {c.source_path}
                      </div>
                      <div className="mt-0.5 text-[11.5px] text-amber-300/90">{c.detail ?? t("source changed")}</div>
                    </div>
                    <Button
                      size="sm"
                      variant="outline"
                      loading={reimportingId === c.bundle_id}
                      onClick={() => void handleReimport(c)}
                    >
                      <RefreshCw className="h-3.5 w-3.5" /> {t("Re-import")}
                    </Button>
                  </div>
                ))}
                {missing.map((c) => (
                  <div key={c.bundle_id} className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
                    <div className="min-w-0">
                      <div className="truncate text-[12.5px] font-medium text-slate-200">{c.title}</div>
                      <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500" title={c.source_path}>
                        {c.source_path}
                      </div>
                      <div className="mt-0.5 text-[11.5px] text-rose-300/90">
                        {t("{detail} — stored analysis is unchanged; remove it from the library if no longer needed.", {
                          detail: c.detail ?? t("source file is missing"),
                        })}
                      </div>
                    </div>
                    <Badge tone="danger">{t("source missing")}</Badge>
                  </div>
                ))}
              </div>
              <div className="border-t border-ink-700/50 px-4 py-2.5 text-[11px] leading-relaxed text-slate-500">
                {t(
                  "Re-import replaces the library record for the same source path with a fresh analysis; the original file is only read. Change detection compares file size and modification time — a same-size edit that preserves the modification time is not detected.",
                )}
              </div>
            </Panel>
          );
        })()}

        {/* Stats */}
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <StatTile
            label={t("Imported bundles")}
            value={formatNumber(stats?.bundle_count ?? 0)}
            hint={
              stats?.latest_import_at
                ? t("Latest {time}", { time: timeAgo(stats.latest_import_at) })
                : t("No imports yet")
            }
            icon={<FileStack className="h-4 w-4" />}
            tone="info"
          />
          <StatTile
            label={t("Events indexed")}
            value={formatNumber(stats?.total_events ?? 0)}
            hint={t("{count} warnings", { count: formatNumber(stats?.total_warnings ?? 0) })}
            icon={<Activity className="h-4 w-4" />}
          />
          <StatTile
            label={t("Error events")}
            value={formatNumber(stats?.total_errors ?? 0)}
            hint={t("Error + critical severity")}
            icon={<AlertTriangle className="h-4 w-4" />}
            tone={(stats?.total_errors ?? 0) > 0 ? "warning" : "success"}
          />
          <StatTile
            label={t("Findings")}
            value={formatNumber(stats?.total_findings ?? 0)}
            hint={t("{count} critical · all Inferred", {
              count: formatNumber(stats?.total_critical_findings ?? 0),
            })}
            icon={<ShieldAlert className="h-4 w-4" />}
            tone={(stats?.total_critical_findings ?? 0) > 0 ? "danger" : "neutral"}
          />
          <StatTile
            label={t("Files / raw evidence")}
            value={formatNumber(stats?.total_files ?? 0)}
            hint={formatBytes(stats?.total_size_bytes ?? 0)}
            icon={<FolderTree className="h-4 w-4" />}
          />
          <StatTile
            label={t("Reports")}
            value={formatNumber(stats?.report_count ?? 0)}
            hint={t("Local DB {size}", { size: formatBytes(stats?.storage_bytes ?? 0) })}
            icon={<Database className="h-4 w-4" />}
            tone="purple"
          />
        </div>

        <div className="grid gap-4 xl:grid-cols-[minmax(0,1.7fr)_minmax(0,1fr)]">
          {/* Recent bundles */}
          <Panel className="min-w-0">
            <PanelHeader
              title={t("Imported bundles")}
              subtitle={t("Stored locally in SQLite. Originals are never modified.")}
              icon={<FileStack className="h-4 w-4" />}
              actions={
                <Button size="sm" variant="outline" onClick={() => navigate("import")}>
                  <PackagePlus className="h-3.5 w-3.5" /> {t("Import")}
                </Button>
              }
            />
            {bundles.length === 0 ? (
              <EmptyState
                icon={<PackagePlus className="h-5 w-5" />}
                title={t("No bundles imported yet")}
                description={t(
                  "Import an sosreport, SUSE supportconfig, Replicated Troubleshoot bundle, DevDiag capsule, ReproPack or any generic archive to start exploring evidence.",
                )}
                action={
                  <Button variant="primary" onClick={() => navigate("import")}>
                    {t("Import your first bundle")} <ArrowRight className="h-3.5 w-3.5" />
                  </Button>
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-[12px]">
                  <thead>
                    <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                      <th className="px-4 py-2 font-medium">{t("Bundle")}</th>
                      <th className="px-3 py-2 font-medium">{t("Adapter")}</th>
                      <th className="px-3 py-2 font-medium">{t("Status")}</th>
                      <th className="whitespace-nowrap px-3 py-2 text-right font-medium">{t("Events")}</th>
                      <th className="whitespace-nowrap px-3 py-2 text-right font-medium">{t("Findings")}</th>
                      <th className="whitespace-nowrap px-3 py-2 text-right font-medium">{t("Files")}</th>
                      <th className="whitespace-nowrap px-3 py-2 font-medium">{t("Imported")}</th>
                      <th className="px-4 py-2 text-right font-medium">{t("Actions")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {bundles.map((b) => {
                      const s = b.summary;
                      const active = s.bundle_id === activeBundleId;
                      return (
                        <tr
                          key={s.bundle_id}
                          className={`border-b border-ink-700/40 align-middle transition-colors hover:bg-ink-800/40 ${
                            active ? "bg-harbor/[0.04]" : ""
                          }`}
                        >
                          <td className="max-w-[300px] px-4 py-2.5">
                            <button
                              type="button"
                              className="focus-ring block max-w-full truncate text-left font-medium text-slate-100 hover:text-harbor"
                              title={s.title}
                              onClick={() => setActiveBundleId(s.bundle_id)}
                            >
                              {s.title}
                            </button>
                            <div className="mt-0.5 flex items-center gap-2 text-[11px] text-slate-500">
                              <span className="truncate" title={b.source_path}>{basename(b.source_path)}</span>
                              <span>·</span>
                              <span className="uppercase">{s.format}</span>
                              {active ? <Badge tone="info" className="!py-0">{t("active")}</Badge> : null}
                            </div>
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex flex-col gap-1">
                              <AdapterBadge id={s.adapter_id} />
                              <span className="text-[10.5px] text-slate-500">v{s.adapter_version}</span>
                            </div>
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex flex-col items-start gap-1">
                              <ParseStatusBadge status={s.parse_status} />
                              <AuthenticityBadge status={s.authenticity} />
                            </div>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-slate-300">
                            {formatNumber(s.event_count)}
                            {s.error_count > 0 ? (
                              <div className="text-[10.5px] text-rose-300/90">
                                {t("{count} errors", { count: s.error_count })}
                              </div>
                            ) : null}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-slate-300">
                            {formatNumber(s.finding_count)}
                            {s.critical_finding_count > 0 ? (
                              <div className="text-[10.5px] text-rose-300/90">
                                {t("{count} critical", { count: s.critical_finding_count })}
                              </div>
                            ) : null}
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-right font-mono text-slate-300">
                            {formatNumber(s.file_count)}
                            <div className="text-[10.5px] text-slate-500">{formatBytes(s.total_uncompressed_bytes)}</div>
                          </td>
                          <td className="whitespace-nowrap px-3 py-2.5 text-slate-400" title={formatDateTime(s.imported_at)}>
                            {timeAgo(s.imported_at)}
                          </td>
                          <td className="px-4 py-2.5">
                            <div className="flex items-center justify-end gap-1">
                              <Button
                                size="sm"
                                variant="ghost"
                                title={t("Open in Explorer")}
                                onClick={() => navigate("explorer", { bundleId: s.bundle_id })}
                              >
                                <FolderTree className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                title={t("Open timeline")}
                                onClick={() => navigate("timeline", { bundleId: s.bundle_id })}
                              >
                                <Activity className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                title={t("Compare with another bundle")}
                                onClick={() => navigate("compare", { bundleId: s.bundle_id })}
                              >
                                <GitCompareArrows className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="sm"
                                variant="ghost"
                                title={t("Remove from library (original file is not touched)")}
                                loading={busyId === s.bundle_id}
                                onClick={() => void handleDelete(s.bundle_id, s.title)}
                              >
                                <Trash2 className="h-3.5 w-3.5 text-rose-300/80" />
                              </Button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>

          {/* Adapters & privacy */}
          <div className="space-y-4">
            <Panel>
              <PanelHeader
                title={t("Adapter registry")}
                subtitle={t("Specific adapters first; generic archive is the fallback")}
                icon={<ShieldCheck className="h-4 w-4" />}
              />
              <div className="divide-y divide-ink-700/40">
                {adapters.map((a) => (
                  <div key={a.id} className="px-4 py-2.5">
                    <div className="flex items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <AdapterBadge id={a.id} />
                        <span className="text-[12.5px] text-slate-200">{a.name}</span>
                      </div>
                      <Badge tone={a.status === "stable" ? "success" : a.status === "beta" ? "warning" : "outline"}>
                        {t(a.status)}
                      </Badge>
                    </div>
                    <div className="mt-1 text-[11.5px] text-slate-500">{a.supported_versions.join(" · ")}</div>
                  </div>
                ))}
              </div>
            </Panel>

            <Panel>
              <PanelHeader
                title={t("Epistemic contract")}
                subtitle={t("How DiagHarbor labels knowledge")}
                icon={<ShieldCheck className="h-4 w-4" />}
              />
              <div className="space-y-2.5 px-4 py-3.5 text-[12px] text-slate-400">
                <div className="flex items-start gap-2">
                  <Badge tone="success">{t("observed")}</Badge>
                  <span>{t("Read directly from bundle content; provenance points to path and line.")}</span>
                </div>
                <div className="flex items-start gap-2">
                  <Badge tone="info">{t("inferred")}</Badge>
                  <span>
                    {t("Derived by deterministic parsers or rules. Findings are always Inferred, never proven root cause.")}
                  </span>
                </div>
                <div className="flex items-start gap-2">
                  <Badge tone="outline">{t("unknown")}</Badge>
                  <span>{t("Not established by evidence. Unknown fields are never coerced into known values.")}</span>
                </div>
                <div className="mt-3 rounded-lg border border-ink-700/60 bg-ink-900/60 px-3 py-2 text-[11.5px] text-slate-500">
                  {t(
                    "SHA-256 integrity verification shows internal consistency only — it never authenticates the bundle origin. Nothing is uploaded to any server.",
                  )}
                </div>
              </div>
            </Panel>
          </div>
        </div>
      </div>
    </div>
  );
}
