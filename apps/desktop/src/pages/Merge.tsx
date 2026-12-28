import { useMemo, useState } from "react";
import { GitMerge, Network, ShieldAlert, Timer } from "lucide-react";
import type { PageProps } from "../App";
import { errorMessage, mergeBundles } from "../lib/api";
import { cn, formatNumber, formatUtc } from "../lib/format";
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
      setError("Select at least one bundle to merge.");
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
            title="No bundles imported"
            description="Import two or more bundles to build a merged UTC timeline and cross-host correlation clusters."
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

  return (
    <div className="flex h-full min-h-0 gap-4 p-4">
      <div className="flex w-[340px] shrink-0 flex-col gap-3">
        <Panel className="flex min-h-0 flex-1 flex-col">
          <PanelHeader
            title="Bundles to merge"
            subtitle={`${chosen.length} of ${bundles.length} selected`}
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
                    description={`${b.summary.adapter_id} · ${formatNumber(b.summary.event_count)} events · ${b.summary.source_file_name}`}
                  />
                  {checked ? (
                    <div className="mt-1.5 pl-6">
                      <Input
                        aria-label={`Label for ${b.summary.title}`}
                        placeholder="Host label (optional — defaults to hostname/title)"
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
            <Field label="Cluster window" hint="e.g. 30s, 5m, 1h, 0s to disable">
              <Input value={window} onChange={(e) => setWindow(e.target.value)} />
            </Field>
            <Field label="Max events (1–100000)">
              <Input value={limit} onChange={(e) => setLimit(e.target.value)} inputMode="numeric" />
            </Field>
          </div>
          <Button variant="primary" className="mt-3 w-full" loading={loading} disabled={chosen.length === 0} onClick={() => void run()}>
            <GitMerge className="h-4 w-4" /> Merge selected bundles
          </Button>
          <p className="mt-2.5 text-[11.5px] text-slate-500">
            Cross-host ordering assumes host clocks are roughly synchronized; clock skew cannot be detected from
            bundle contents. Undated events are kept separate and never placed on the UTC axis.
          </p>
        </Panel>
      </div>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-auto">
        {error ? <Banner tone="error" title="Merge failed">{error}</Banner> : null}
        {loading ? (
          <Panel className="flex-1">
            <Spinner label="Merging bundles…" />
          </Panel>
        ) : !result ? (
          <Panel className="flex-1">
            <EmptyState
              className="h-full"
              icon={<Network className="h-5 w-5" />}
              title="Nothing merged yet"
              description="Select bundles on the left, optionally give each a host label, then merge. Results are computed on demand and nothing is uploaded."
            />
          </Panel>
        ) : (
          <>
            {result.notes.length > 0 ? (
              <Banner tone="info" title="Notes">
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
                  title="Hosts"
                  subtitle={`${result.hosts.length} bundle(s) · ${formatNumber(result.matched_dated)} dated event(s) matched`}
                  icon={<Network className="h-4 w-4" />}
                />
                <div className="overflow-auto">
                  <table className="w-full text-[12px]">
                    <thead className="bg-ink-900/70 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-1.5 font-medium">Label</th>
                        <th className="px-3 py-1.5 font-medium">Adapter</th>
                        <th className="px-3 py-1.5 text-right font-medium">Events</th>
                        <th className="px-3 py-1.5 text-right font-medium">Undated</th>
                        <th className="px-3 py-1.5 text-right font-medium">Findings</th>
                        <th className="px-3 py-1.5 font-medium">Range (UTC)</th>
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
                            {h.earliest_event ? `${formatUtc(h.earliest_event)} → ${formatUtc(h.latest_event)}` : "no dated events"}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </Panel>

              <Panel>
                <PanelHeader
                  title="Correlation clusters"
                  subtitle={`${result.clusters.length} cluster(s)${result.clusters_truncated ? " (truncated)" : ""} · window ${result.options.window_seconds}s`}
                  icon={<Timer className="h-4 w-4" />}
                />
                <div className="max-h-[320px] overflow-auto p-2.5">
                  {result.clusters.length === 0 ? (
                    <EmptyState
                      icon={<Timer className="h-5 w-5" />}
                      title="No clusters"
                      description="No two dated events fell within the configured window, or clustering was disabled (0s)."
                    />
                  ) : (
                    <div className="space-y-2">
                      {result.clusters.map((c, idx) => (
                        <div key={idx} className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-2.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {c.cross_host ? <Badge tone="warning">cross-host</Badge> : <Badge tone="neutral">single host</Badge>}
                            <span className="mono text-[11.5px] text-slate-300">
                              {formatUtc(c.start)} → {formatUtc(c.end)}
                            </span>
                            <span className="ml-auto font-mono text-[11px] text-slate-500">
                              {c.event_count} events · {c.error_count} err · {c.warning_count} warn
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
                title="Merged timeline (UTC)"
                subtitle={`${result.entries.length} of ${formatNumber(result.matched_dated)} shown${result.truncated ? " · truncated" : ""}`}
              />
              <div className="min-h-0 flex-1 overflow-auto">
                {result.entries.length === 0 ? (
                  <EmptyState icon={<Timer className="h-5 w-5" />} title="No dated events" description="None of the merged bundles contain events with an explicit UTC or numeric-offset timestamp." />
                ) : (
                  <table className="w-full text-[12px]">
                    <thead className="sticky top-0 bg-ink-900/95 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                      <tr>
                        <th className="px-3 py-2 font-medium">UTC time</th>
                        <th className="px-3 py-2 font-medium">Host</th>
                        <th className="px-3 py-2 font-medium">Severity</th>
                        <th className="px-3 py-2 font-medium">Message</th>
                        <th className="px-3 py-2 font-medium">Source</th>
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
                      Showing {formatNumber(timelineLimit)} of {formatNumber(result.entries.length)} merged events.
                    </span>
                    <span className="flex gap-1.5">
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setTimelineLimit((n) => Math.min(result.entries.length, n + TIMELINE_PAGE))}
                      >
                        Show {formatNumber(Math.min(TIMELINE_PAGE, result.entries.length - timelineLimit))} more
                      </Button>
                      <Button variant="ghost" size="sm" onClick={() => setTimelineLimit(result.entries.length)}>
                        Show all
                      </Button>
                    </span>
                  </div>
                ) : null}
              </div>
            </Panel>

            <div className="grid shrink-0 grid-cols-1 gap-3 2xl:grid-cols-2">
              <Panel>
                <PanelHeader
                  title="Undated events"
                  subtitle={`${result.undated.length} of ${formatNumber(result.matched_undated)} · never placed on the UTC axis`}
                />
                <div className="max-h-[260px] overflow-auto p-2.5">
                  {result.undated.length === 0 ? (
                    <div className="px-2 py-4 text-[12px] text-slate-500">No undated events.</div>
                  ) : (
                    <ul className="space-y-1.5">
                      {result.undated.slice(0, undatedLimit).map((item) => (
                        <li key={`${item.bundle_id}:${item.event.id}`} className="flex items-start gap-1.5 text-[11.5px] text-slate-400">
                          <SeverityBadge severity={item.event.severity} />
                          <span className="min-w-0 break-words">
                            <span className="text-slate-300">[{item.host}]</span> {item.event.message}
                            {item.event.timestamp_raw ? (
                              <span className="mono ml-1 text-[10.5px] text-slate-600">raw: {item.event.timestamp_raw}</span>
                            ) : null}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                  {result.undated.length > undatedLimit ? (
                    <div className="mt-2 flex items-center justify-between gap-2 text-[11.5px] text-slate-500">
                      <span>
                        Showing {formatNumber(undatedLimit)} of {formatNumber(result.undated.length)} undated events.
                      </span>
                      <Button
                        variant="outline"
                        size="sm"
                        onClick={() => setUndatedLimit((n) => Math.min(result.undated.length, n + UNDATED_PAGE))}
                      >
                        Show more
                      </Button>
                    </div>
                  ) : null}
                </div>
              </Panel>

              <Panel>
                <PanelHeader
                  title="Findings across hosts"
                  subtitle={`${result.findings.length} finding(s)`}
                  icon={<ShieldAlert className="h-4 w-4" />}
                />
                <div className="max-h-[260px] overflow-auto p-2.5">
                  {result.findings.length === 0 ? (
                    <div className="px-2 py-4 text-[12px] text-slate-500">No findings in the merged bundles.</div>
                  ) : (
                    <ul className="space-y-1.5">
                      {result.findings.map((item) => (
                        <li key={`${item.bundle_id}:${item.finding.id}`} className="flex items-start gap-2 text-[12px]">
                          <SeverityBadge severity={item.finding.severity} />
                          <span className="min-w-0">
                            <span className="text-slate-200">{item.finding.title}</span>
                            <span className="ml-1.5 text-slate-500"> · {item.host} · {item.finding.category}</span>
                            <div className="text-[11px] text-slate-500">{item.finding.rule_id} · inferred signal, verify against evidence</div>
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
