import { useMemo, useState } from "react";
import { GitMerge, Network, ShieldAlert, Timer } from "lucide-react";
import type { PageProps } from "../App";
import { errorMessage, mergeBundles } from "../lib/api";
import { cn, formatNumber, formatUtc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type { MergedEvent, MergedTimeline } from "../types";
import { SeverityBadge } from "../components/badges";
import { Badge, Banner, Button, Checkbox, EmptyState, Field, Input, Panel, PanelHeader, Spinner } from "../components/ui";

const TIMELINE_PAGE = 500;
const UNDATED_PAGE = 200;

function eventLocation(item: MergedEvent): string {
  const line = item.event.evidence.line;
  return line ? `${item.event.evidence.source_path}:${line}` : item.event.evidence.source_path;
}

export default function Merge({ bundles, navigate }: PageProps) {
  const { t } = useI18n();
  const [selected, setSelected] = useState<Record<string, boolean>>({});
  const [labels, setLabels] = useState<Record<string, string>>({});
  const [window, setWindow] = useState("5m");
  const [limit, setLimit] = useState("5000");
  const [result, setResult] = useState<MergedTimeline | null>(null);
  const [timelineLimit, setTimelineLimit] = useState(TIMELINE_PAGE);
  const [undatedLimit, setUndatedLimit] = useState(UNDATED_PAGE);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const chosen = useMemo(() => bundles.filter((b) => selected[b.summary.bundle_id]), [bundles, selected]);

  const toggle = (id: string, checked: boolean) => {
    setSelected((prev) => ({ ...prev, [id]: checked }));
  };

  const run = async () => {
    if (chosen.length === 0) {
      setError(t("Select at least one bundle to merge."));
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const parsedLimit = Number.parseInt(limit, 10);
      const merged = await mergeBundles({
        bundleIds: chosen.map((b) => b.summary.bundle_id),
        labels: chosen.map((b) => (labels[b.summary.bundle_id] ?? "").trim()),
        window: window.trim() || "5m",
        limit: Number.isFinite(parsedLimit) ? Math.min(100_000, Math.max(1, parsedLimit)) : 5000,
      });
      setResult(merged);
      setTimelineLimit(TIMELINE_PAGE);
      setUndatedLimit(UNDATED_PAGE);
    } catch (err) {
      setError(errorMessage(err));
      setResult(null);
    } finally {
      setLoading(false);
    }
  };

  if (bundles.length === 0) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<GitMerge className="h-5 w-5" />}
            title={t("No bundles imported")}
            description={t("Import two or more bundles to build a merged UTC timeline and cross-host correlation clusters.")}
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
    <div className="flex h-full min-h-0 gap-4 p-4">
      <div className="flex w-[340px] shrink-0 flex-col gap-3">
        <Panel className="flex min-h-0 flex-1 flex-col">
          <PanelHeader
            title={t("Bundles to merge")}
            subtitle={t("{selected} of {total} selected", { selected: chosen.length, total: bundles.length })}
            icon={<GitMerge className="h-4 w-4" />}
          />
          <div className="min-h-0 flex-1 space-y-1.5 overflow-auto p-2.5">
            {bundles.map((b) => {
              const id = b.summary.bundle_id;
              const checked = Boolean(selected[id]);
              return (
                <div
                  key={id}
                  className={cn(
                    "rounded-lg border px-2.5 py-2 transition-colors",
                    checked ? "border-harbor/40 bg-harbor/[0.06]" : "border-ink-700/60 bg-ink-900/40",
                  )}
                >
                  <Checkbox
                    checked={checked}
                    onChange={(value) => toggle(id, value)}
                    label={<span className="font-medium text-slate-200">{b.summary.title}</span>}
                    description={t("{adapter} · {events} events · {file}", {
                      adapter: b.summary.adapter_id,
                      events: formatNumber(b.summary.event_count),
                      file: b.summary.source_file_name,
                    })}
                  />
                  {checked ? (
                    <div className="mt-1.5 pl-6">
                      <Input
                        aria-label={t("Label for {title}", { title: b.summary.title })}
                        placeholder={t("Host label (optional — defaults to hostname/title)")}
                        value={labels[id] ?? ""}
                        onChange={(e) => setLabels((prev) => ({ ...prev, [id]: e.target.value }))}
                      />
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>
        </Panel>

        <Panel className="p-3">
          <div className="grid grid-cols-2 gap-2.5">
            <Field label={t("Cluster window")} hint={t("e.g. 30s, 5m, 1h, 0s to disable")}>
              <Input value={window} onChange={(e) => setWindow(e.target.value)} />
            </Field>
            <Field label={t("Max events (1–100000)")}>
              <Input value={limit} onChange={(e) => setLimit(e.target.value)} inputMode="numeric" />
            </Field>
          </div>
          <Button variant="primary" className="mt-3 w-full" loading={loading} disabled={chosen.length === 0} onClick={() => void run()}>
            <GitMerge className="h-4 w-4" /> {t("Merge selected bundles")}
          </Button>
          <p className="mt-2.5 text-[11.5px] text-slate-500">
            {t(
              "Cross-host ordering assumes host clocks are roughly synchronized; clock skew cannot be detected from bundle contents. Undated events are kept separate and never placed on the UTC axis.",
            )}
          </p>
        </Panel>
      </div>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-auto">
        {error ? <Banner tone="error" title={t("Merge failed")}>{error}</Banner> : null}
        {loading ? (
          <Panel className="flex-1">
            <Spinner label={t("Merging bundles…")} />
          </Panel>
        ) : !result ? (
          <Panel className="flex-1">
            <EmptyState
              className="h-full"
              icon={<Network className="h-5 w-5" />}
              title={t("Nothing merged yet")}
              description={t(
                "Select bundles on the left, optionally give each a host label, then merge. Results are computed on demand and nothing is uploaded.",
              )}
            />
          </Panel>
        ) : (
          <>
            {result.notes.length > 0 ? (
              <Banner tone="info" title={t("Notes")}>
                <ul className="list-disc space-y-0.5 pl-4">
                  {result.notes.map((n, i) => (
                    <li key={i}>{n}</li>
                  ))}
                </ul>
              </Banner>
            ) : null}

            <div className="grid shrink-0 grid-cols-1 gap-3 2xl:grid-cols-2">
              <Panel>
                <PanelHeader
                  title={t("Hosts")}
                  subtitle={t("{bundles} bundle(s) · {events} dated event(s) matched", {
                    bundles: result.hosts.length,
                    events: formatNumber(result.matched_dated),
                  })}
                  icon={<Network className="h-4 w-4" />}
                />
                <div className="overflow-auto">
                  <table className="w-full text-[12px]">
                    <thead className="bg-ink-900/70 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-1.5 font-medium">{t("Label")}</th>
                        <th className="px-3 py-1.5 font-medium">{t("Adapter")}</th>
                        <th className="px-3 py-1.5 text-right font-medium">{t("Events")}</th>
                        <th className="px-3 py-1.5 text-right font-medium">{t("Undated")}</th>
                        <th className="px-3 py-1.5 text-right font-medium">{t("Findings")}</th>
                        <th className="px-3 py-1.5 font-medium">{t("Range (UTC)")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.hosts.map((h) => (
                        <tr key={h.bundle_id} className="border-t border-ink-800/70">
                          <td className="px-3 py-1.5">
                            <div className="font-medium text-slate-200">{h.label}</div>
                            <div className="text-[11px] text-slate-500">{h.os ?? h.source_file_name}</div>
                          </td>
                          <td className="px-3 py-1.5 text-slate-400">{h.adapter_id}</td>
                          <td className="px-3 py-1.5 text-right font-mono text-[11.5px] text-slate-300">
                            {formatNumber(h.event_count)}
                          </td>
                          <td className="px-3 py-1.5 text-right font-mono text-[11.5px] text-slate-400">
                            {formatNumber(h.undated_event_count)}
                          </td>
                          <td className="px-3 py-1.5 text-right font-mono text-[11.5px]">
                            <span className={h.critical_finding_count > 0 ? "text-rose-300" : "text-slate-300"}>
                              {formatNumber(h.finding_count)}
                            </span>
                          </td>
                          <td className="px-3 py-1.5 font-mono text-[11px] text-slate-500">
                            {h.earliest_event ? `${formatUtc(h.earliest_event)} → ${formatUtc(h.latest_event)}` : t("no dated events")}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>

              <Panel>
                <PanelHeader
                  title={t("Correlation clusters")}
                  subtitle={
                    result.clusters_truncated
                      ? t("{count} cluster(s) (truncated) · window {window}s", {
                          count: result.clusters.length,
                          window: result.options.window_seconds,
                        })
                      : t("{count} cluster(s) · window {window}s", {
                          count: result.clusters.length,
                          window: result.options.window_seconds,
                        })
                  }
                  icon={<Timer className="h-4 w-4" />}
                />
                <div className="max-h-[320px] overflow-auto p-2.5">
                  {result.clusters.length === 0 ? (
                    <EmptyState
                      icon={<Timer className="h-5 w-5" />}
                      title={t("No clusters")}
                      description={t("No two dated events fell within the configured window, or clustering was disabled (0s).")}
                    />
                  ) : (
                    <div className="space-y-2">
                      {result.clusters.map((c, idx) => (
                        <div key={idx} className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {c.cross_host ? <Badge tone="warning">{t("cross-host")}</Badge> : <Badge tone="neutral">{t("single host")}</Badge>}
                            <span className="mono text-[11.5px] text-slate-300">
                              {formatUtc(c.start)} → {formatUtc(c.end)}
                            </span>
                            <span className="ml-auto font-mono text-[11px] text-slate-500">
                              {t("{events} events · {errors} err · {warnings} warn", {
                                events: c.event_count,
                                errors: c.error_count,
                                warnings: c.warning_count,
                              })}
                            </span>
                          </div>
                          <div className="mt-1.5 flex flex-wrap gap-1.5">
                            {c.hosts.map((host) => (
                              <Badge key={host} tone="info">{host}</Badge>
                            ))}
                          </div>
                          <ul className="mt-1.5 space-y-0.5">
                            {c.sample_events.map((item) => (
                              <li key={`${item.bundle_id}:${item.event.id}`} className="flex items-start gap-1.5 text-[11.5px] text-slate-400">
                                <SeverityBadge severity={item.event.severity} />
                                <span className="min-w-0 break-words">
                                  <span className="text-slate-300">[{item.host}]</span> {item.event.message}
                                </span>
                              </li>
                            ))}
                          </ul>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </Panel>
            </div>

            <Panel className="flex min-h-[260px] shrink-0 flex-col">
              <PanelHeader
                title={t("Merged timeline (UTC)")}
                subtitle={
                  result.truncated
                    ? t("{shown} of {total} shown · truncated", {
                        shown: result.entries.length,
                        total: formatNumber(result.matched_dated),
                      })
                    : t("{shown} of {total} shown", {
                        shown: result.entries.length,
                        total: formatNumber(result.matched_dated),
                      })
                }
              />
              <div className="min-h-0 flex-1 overflow-auto">
                {result.entries.length === 0 ? (
                  <EmptyState
                    icon={<Timer className="h-5 w-5" />}
                    title={t("No dated events")}
                    description={t("None of the merged bundles contain events with an explicit UTC or numeric-offset timestamp.")}
                  />
                ) : (
                  <table className="w-full text-[12px]">
                    <thead className="sticky top-0 bg-ink-900/95 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">{t("UTC time")}</th>
                        <th className="px-3 py-2 font-medium">{t("Host")}</th>
                        <th className="px-3 py-2 font-medium">{t("Severity")}</th>
                        <th className="px-3 py-2 font-medium">{t("Message")}</th>
                        <th className="px-3 py-2 font-medium">{t("Source")}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {result.entries.slice(0, timelineLimit).map((item) => (
                        <tr key={`${item.bundle_id}:${item.event.id}`} className="border-t border-ink-800/70 align-top hover:bg-ink-800/40">
                          <td className="mono whitespace-nowrap px-3 py-1.5 text-[11.5px] text-slate-400">{formatUtc(item.event.timestamp_utc)}</td>
                          <td className="px-3 py-1.5 text-slate-300">{item.host}</td>
                          <td className="px-3 py-1.5"><SeverityBadge severity={item.event.severity} /></td>
                          <td className="break-words px-3 py-1.5 text-slate-200">{item.event.message}</td>
                          <td className="mono break-all px-3 py-1.5 text-[11px] text-slate-500">{eventLocation(item)}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
                {result.entries.length > timelineLimit ? (
                  <div className="flex items-center justify-between gap-2 border-t border-ink-700/60 bg-ink-900/70 px-3 py-2 text-[11.5px] text-slate-500">
                    <span>
                      {t("Showing {shown} of {total} merged events.", {
                        shown: formatNumber(timelineLimit),
                        total: formatNumber(result.entries.length),
                      })}
                    </span>
                    <span className="flex gap-1.5">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setTimelineLimit((n) => Math.min(result.entries.length, n + TIMELINE_PAGE))}
                      >
                        {t("Show {count} more", { count: formatNumber(Math.min(TIMELINE_PAGE, result.entries.length - timelineLimit)) })}
                      </Button>
                      <Button variant="ghost" size="sm" onClick={() => setTimelineLimit(result.entries.length)}>
                        {t("Show all")}
                      </Button>
                    </span>
                  </div>
                ) : null}
              </div>
            </Panel>

            <div className="grid shrink-0 grid-cols-1 gap-3 2xl:grid-cols-2">
              <Panel>
                <PanelHeader
                  title={t("Undated events")}
                  subtitle={t("{shown} of {total} · never placed on the UTC axis", {
                    shown: result.undated.length,
                    total: formatNumber(result.matched_undated),
                  })}
                />
                <div className="max-h-[260px] overflow-auto p-2.5">
                  {result.undated.length === 0 ? (
                    <div className="px-2 py-4 text-[12px] text-slate-500">{t("No undated events.")}</div>
                  ) : (
                    <ul className="space-y-1.5">
                      {result.undated.slice(0, undatedLimit).map((item) => (
                        <li key={`${item.bundle_id}:${item.event.id}`} className="flex items-start gap-1.5 text-[11.5px] text-slate-400">
                          <SeverityBadge severity={item.event.severity} />
                          <span className="min-w-0 break-words">
                            <span className="text-slate-300">[{item.host}]</span> {item.event.message}
                            {item.event.timestamp_raw ? (
                              <span className="mono ml-1 text-[10.5px] text-slate-600">{t("raw: {raw}", { raw: item.event.timestamp_raw })}</span>
                            ) : null}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {result.undated.length > undatedLimit ? (
                    <div className="mt-2 flex items-center justify-between gap-2 text-[11.5px] text-slate-500">
                      <span>
                        {t("Showing {shown} of {total} undated events.", {
                          shown: formatNumber(undatedLimit),
                          total: formatNumber(result.undated.length),
                        })}
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setUndatedLimit((n) => Math.min(result.undated.length, n + UNDATED_PAGE))}
                      >
                        {t("Show more")}
                      </Button>
                    </div>
                  ) : null}
                </div>
              </Panel>

              <Panel>
                <PanelHeader
                  title={t("Findings across hosts")}
                  subtitle={t("{count} finding(s)", { count: result.findings.length })}
                  icon={<ShieldAlert className="h-4 w-4" />}
                />
                <div className="max-h-[260px] overflow-auto p-2.5">
                  {result.findings.length === 0 ? (
                    <div className="px-2 py-4 text-[12px] text-slate-500">{t("No findings in the merged bundles.")}</div>
                  ) : (
                    <ul className="space-y-1.5">
                      {result.findings.map((item) => (
                        <li key={`${item.bundle_id}:${item.finding.id}`} className="flex items-start gap-2 text-[12px]">
                          <SeverityBadge severity={item.finding.severity} />
                          <span className="min-w-0">
                            <span className="text-slate-200">{item.finding.title}</span>
                            <span className="ml-1.5 text-slate-500"> · {item.host} · {item.finding.category}</span>
                            <div className="text-[11px] text-slate-500">
                              {t("{rule} · inferred signal, verify against evidence", { rule: item.finding.rule_id })}
                            </div>
                          </span>
                        </li>
                      ))}
                    </ul>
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
