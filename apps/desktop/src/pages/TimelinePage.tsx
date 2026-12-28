import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CalendarClock,
  Clock3,
  ExternalLink,
  FileText,
  Filter,
  Layers,
  RotateCcw,
  Search,
} from "lucide-react";
import type { PageProps } from "../App";
import { errorMessage, eventContext, getSettings, getTimeline } from "../lib/api";
import { cn, formatNumber, formatUtc } from "../lib/format";
import { useI18n } from "../lib/i18n";
import { EVENT_KINDS, SEVERITIES } from "../types";
import type { ContextWindow, DiagnosticEvent, Timeline } from "../types";
import { KindBadge, SeverityBadge, TrustBadge } from "../components/badges";
import { Badge, Banner, Button, EmptyState, Field, Input, Panel, Spinner } from "../components/ui";

type Tab = "dated" | "undated" | "sources";

function localInputToUtc(value: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return null;
  return date.toISOString();
}

function toggle(list: string[], value: string): string[] {
  return list.includes(value) ? list.filter((v) => v !== value) : [...list, value];
}

function EventRow({
  event,
  active,
  onSelect,
}: {
  event: DiagnosticEvent;
  active: boolean;
  onSelect: () => void;
}) {
  const { t } = useI18n();
  return (
    <button
      type="button"
      onClick={onSelect}
      className={cn(
        "block w-full border-b border-ink-800/60 px-3 py-2 text-left transition-colors",
        active ? "bg-harbor/10 shadow-[inset_2px_0_0_0_#38bdf8]" : "hover:bg-ink-800/50",
      )}
    >
      <div className="flex items-center gap-2">
        <span className="w-[150px] shrink-0 font-mono text-[11px] text-slate-400">
          {event.timestamp_utc ? formatUtc(event.timestamp_utc) : t("undated")}
        </span>
        <SeverityBadge severity={event.severity} />
        <KindBadge kind={event.kind} />
        {event.component ? (
          <span className="truncate rounded bg-ink-800 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-400">
            {event.component}
          </span>
        ) : null}
        <span className="ml-auto shrink-0 truncate pl-2 font-mono text-[10.5px] text-slate-600" title={event.evidence.source_path}>
          {event.evidence.source_path}
          {event.evidence.line ? `:${event.evidence.line}` : ""}
        </span>
      </div>
      <div className="mt-1 line-clamp-2 pl-0 font-mono text-[12px] text-slate-200">{event.message}</div>
    </button>
  );
}

function EventDetail({
  event,
  contextWindow: ctx,
  loading,
  onOpenEvidence,
}: {
  event: DiagnosticEvent;
  contextWindow: ContextWindow | null;
  loading: boolean;
  onOpenEvidence: (ev: DiagnosticEvent) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="space-y-3.5 p-3.5">
      <div>
        <div className="mb-1.5 flex flex-wrap items-center gap-1.5">
          <SeverityBadge severity={event.severity} />
          <KindBadge kind={event.kind} />
          <TrustBadge trust={event.trust_state} />
          <Badge tone="outline">{event.timestamp_precision}</Badge>
        </div>
        <div className="break-words font-mono text-[12px] leading-relaxed text-slate-100">{event.message}</div>
      </div>

      <dl className="space-y-2 rounded-lg border border-ink-700/60 bg-ink-950/50 p-2.5 text-[11.5px]">
        <div>
          <dt className="label">{t("Timestamp (UTC)")}</dt>
          <dd className="mt-0.5 font-mono text-slate-200">
            {event.timestamp_utc ? formatUtc(event.timestamp_utc) : t("Unknown — not placed on the UTC axis")}
          </dd>
        </div>
        <div>
          <dt className="label">{t("Original timestamp")}</dt>
          <dd className="mt-0.5 break-all font-mono text-[11px] text-slate-400">{event.timestamp_raw ?? "—"}</dd>
        </div>
        <div className="flex flex-wrap gap-x-4 gap-y-1">
          <div>
            <dt className="label">{t("Timezone")}</dt>
            <dd className="mt-0.5 font-mono text-slate-300">
              {event.timezone}
              {event.tz_offset_minutes !== undefined ? ` (${event.tz_offset_minutes >= 0 ? "+" : ""}${event.tz_offset_minutes} min)` : ""}
            </dd>
          </div>
          {event.component ? (
            <div>
              <dt className="label">{t("Component")}</dt>
              <dd className="mt-0.5 font-mono text-slate-300">{event.component}</dd>
            </div>
          ) : null}
        </div>
      </dl>

      {Object.keys(event.fields).length > 0 ? (
        <div>
          <div className="label mb-1">{t("Parsed fields")}</div>
          <div className="space-y-1 rounded-lg border border-ink-700/60 bg-ink-950/50 p-2.5">
            {Object.entries(event.fields).map(([k, v]) => (
              <div key={k} className="flex gap-2 font-mono text-[11px]">
                <span className="shrink-0 text-slate-500">{k}:</span>
                <span className="min-w-0 break-all text-slate-300">{v}</span>
              </div>
            ))}
          </div>
        </div>
      ) : null}

      <div>
        <div className="label mb-1">{t("Evidence location")}</div>
        <div className="flex items-center justify-between gap-2 rounded-lg border border-ink-700/60 bg-ink-950/50 p-2.5">
          <div className="min-w-0 break-all font-mono text-[11px] text-slate-300">
            {event.evidence.source_path}
            {event.evidence.line ? `:${event.evidence.line}` : ""}
            {event.evidence.column ? `:${event.evidence.column}` : ""}
            {event.evidence.note ? <div className="mt-1 font-sans text-[10.5px] text-slate-500">{event.evidence.note}</div> : null}
          </div>
          <Button size="sm" variant="outline" onClick={() => onOpenEvidence(event)} title={t("Open the raw line in Explorer")}>
            <ExternalLink className="h-3.5 w-3.5" /> {t("Open")}
          </Button>
        </div>
      </div>

      <div>
        <div className="label mb-1.5 flex items-center gap-1.5">
          <Layers className="h-3 w-3" /> {t("Surrounding events")}
        </div>
        {loading ? (
          <Spinner label={t("Loading context…")} className="py-4" />
        ) : ctx ? (
          <div className="space-y-1">
            {ctx.before.map((ev) => (
              <ContextLine key={ev.id} event={ev} />
            ))}
            <div className="rounded-md border border-harbor/40 bg-harbor/[0.08] p-1.5">
              <ContextLine event={ctx.center} emphasize />
            </div>
            {ctx.after.map((ev) => (
              <ContextLine key={ev.id} event={ev} />
            ))}
          </div>
        ) : (
          <div className="text-[11.5px] text-slate-500">{t("No context available.")}</div>
        )}
      </div>
    </div>
  );
}

function ContextLine({ event, emphasize }: { event: DiagnosticEvent; emphasize?: boolean }) {
  const { t } = useI18n();
  return (
    <div className={cn("flex items-start gap-2 rounded px-1.5 py-1 font-mono text-[10.5px] leading-snug", emphasize ? "text-slate-100" : "text-slate-400")}>
      <span className="w-[128px] shrink-0 text-slate-600">{event.timestamp_utc ? formatUtc(event.timestamp_utc) : t("undated")}</span>
      <span
        className={cn(
          "w-[52px] shrink-0 uppercase",
          event.severity === "error" || event.severity === "critical"
            ? "text-rose-300"
            : event.severity === "warning"
              ? "text-amber-300"
              : "text-slate-500",
        )}
      >
        {event.severity}
      </span>
      <span className="min-w-0 break-words">{event.message}</span>
    </div>
  );
}

export default function TimelinePage({ activeBundleId, bundles, navigate }: PageProps) {
  const { t } = useI18n();
  const bundle = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;

  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [kinds, setKinds] = useState<string[]>([]);
  const [severities, setSeverities] = useState<string[]>([]);
  const [sourceFilter, setSourceFilter] = useState("");
  const [textFilter, setTextFilter] = useState("");
  const [maxEvents, setMaxEvents] = useState("5000");
  const [timeline, setTimeline] = useState<Timeline | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("dated");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [context, setContext] = useState<ContextWindow | null>(null);
  const [loadingContext, setLoadingContext] = useState(false);
  const contextReqRef = useRef(0);

  useEffect(() => {
    getSettings()
      .then((settings) => {
        const v = Number(settings.timeline_max_events ?? "");
        if (Number.isFinite(v) && v >= 50 && v <= 100000) setMaxEvents(String(Math.floor(v)));
      })
      .catch(() => {
        // default remains
      });
  }, []);

  const runTimeline = useCallback(
    async (bundleId: string) => {
      setLoading(true);
      setError(null);
      try {
        const result = await getTimeline(bundleId, {
          from: localInputToUtc(from),
          to: localInputToUtc(to),
          kinds,
          severities,
          sourceFilter: sourceFilter.trim() || null,
          textFilter: textFilter.trim() || null,
          maxEvents: Math.max(1, Math.min(100000, Number.parseInt(maxEvents, 10) || 5000)),
        });
        setTimeline(result);
      } catch (err) {
        setError(errorMessage(err));
        setTimeline(null);
      } finally {
        setLoading(false);
      }
    },
    [from, to, kinds, severities, sourceFilter, textFilter, maxEvents],
  );

  // Load with current filters whenever the active bundle changes.
  useEffect(() => {
    setSelectedId(null);
    setContext(null);
    setTimeline(null);
    setError(null);
    if (!activeBundleId) return;
    void runTimeline(activeBundleId);
    // Deliberately only on bundle change; filters are applied with the Apply button.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeBundleId]);

  const resetFilters = () => {
    setFrom("");
    setTo("");
    setKinds([]);
    setSeverities([]);
    setSourceFilter("");
    setTextFilter("");
  };

  const selectEvent = async (event: DiagnosticEvent) => {
    if (!activeBundleId) return;
    setSelectedId(event.id);
    setContext(null);
    setLoadingContext(true);
    const req = contextReqRef.current + 1;
    contextReqRef.current = req;
    try {
      const ctx = await eventContext(activeBundleId, event.id, 4, 4);
      if (contextReqRef.current === req) setContext(ctx);
    } catch (err) {
      if (contextReqRef.current === req) setError(errorMessage(err));
    } finally {
      if (contextReqRef.current === req) setLoadingContext(false);
    }
  };

  const selectedEvent = useMemo(() => {
    if (!timeline || !selectedId) return null;
    return (
      timeline.entries.find((e) => e.id === selectedId) ??
      timeline.undated.find((e) => e.id === selectedId) ??
      null
    );
  }, [timeline, selectedId]);

  const openEvidence = (ev: DiagnosticEvent) => {
    navigate("explorer", { explorerPath: ev.evidence.source_path, explorerLine: ev.evidence.line });
  };

  const activeFilterCount =
    (from ? 1 : 0) + (to ? 1 : 0) + kinds.length + severities.length + (sourceFilter.trim() ? 1 : 0) + (textFilter.trim() ? 1 : 0);

  if (!bundle) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<Clock3 className="h-5 w-5" />}
            title={t("No bundle selected")}
            description={t("Import a bundle to build a UTC-normalized event timeline from its logs.")}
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
      {/* Filters */}
      <div className="shrink-0 border-b border-ink-700/60 bg-ink-900/40">
        <div className="flex flex-wrap items-end gap-2.5 px-4 py-2.5">
          <Field label={t("From (local → UTC)")} className="w-[188px]">
            <Input
              type="datetime-local"
              className="font-mono text-[11.5px] [color-scheme:dark]"
              value={from}
              onChange={(e) => setFrom(e.target.value)}
            />
          </Field>
          <Field label={t("To (local → UTC)")} className="w-[188px]">
            <Input
              type="datetime-local"
              className="font-mono text-[11.5px] [color-scheme:dark]"
              value={to}
              onChange={(e) => setTo(e.target.value)}
            />
          </Field>
          <Field label={t("Source path contains")} className="w-[180px]">
            <Input
              className="h-8 font-mono text-[11.5px]"
              placeholder="var/log"
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && activeBundleId) void runTimeline(activeBundleId);
              }}
            />
          </Field>
          <Field label={t("Message contains")} className="w-[200px]">
            <Input
              className="h-8 font-mono text-[11.5px]"
              placeholder="timeout"
              value={textFilter}
              onChange={(e) => setTextFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && activeBundleId) void runTimeline(activeBundleId);
              }}
            />
          </Field>
          <Field label={t("Max events")} className="w-[92px]">
            <Input
              className="h-8 font-mono text-[11.5px]"
              inputMode="numeric"
              value={maxEvents}
              onChange={(e) => setMaxEvents(e.target.value.replace(/[^0-9]/g, ""))}
            />
          </Field>
          <div className="flex items-center gap-2 pb-0.5">
            <Button variant="primary" loading={loading} onClick={() => activeBundleId && void runTimeline(activeBundleId)}>
              <Filter className="h-3.5 w-3.5" /> {t("Apply")}
            </Button>
            <Button variant="ghost" onClick={resetFilters} title={t("Reset filters")}>
              <RotateCcw className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 border-t border-ink-700/40 px-4 py-2">
          <div className="flex flex-wrap items-center gap-1">
            <span className="label mr-1">{t("Kind")}</span>
            {EVENT_KINDS.map((k) => {
              const on = kinds.includes(k);
              return (
                <button
                  key={k}
                  type="button"
                  onClick={() => setKinds((prev) => toggle(prev, k))}
                  className={cn(
                    "focus-ring rounded-md border px-1.5 py-0.5 text-[10.5px] font-medium uppercase tracking-[0.04em] transition-colors",
                    on
                      ? "border-harbor/50 bg-harbor/15 text-sky-200"
                      : "border-ink-700/70 text-slate-500 hover:border-ink-600 hover:text-slate-300",
                  )}
                >
                  {k}
                </button>
              );
            })}
          </div>
          <div className="flex flex-wrap items-center gap-1">
            <span className="label mr-1">{t("Severity")}</span>
            {SEVERITIES.map((s) => {
              const on = severities.includes(s);
              return (
                <button
                  key={s}
                  type="button"
                  onClick={() => setSeverities((prev) => toggle(prev, s))}
                  className={cn(
                    "focus-ring rounded-md border px-1.5 py-0.5 text-[10.5px] font-medium uppercase tracking-[0.04em] transition-colors",
                    on
                      ? "border-harbor/50 bg-harbor/15 text-sky-200"
                      : "border-ink-700/70 text-slate-500 hover:border-ink-600 hover:text-slate-300",
                  )}
                >
                  {s}
                </button>
              );
            })}
          </div>
          {activeFilterCount > 0 ? <Badge tone="info">{t("{count} filter(s) active", { count: activeFilterCount })}</Badge> : null}
        </div>
      </div>

      {error ? (
        <div className="shrink-0 p-3">
          <Banner tone="error" title={t("Timeline error")}>
            {error}
          </Banner>
        </div>
      ) : null}

      <div className="flex min-h-0 flex-1">
        {/* Main list */}
        <div className="flex min-w-0 flex-1 flex-col">
          <div className="flex shrink-0 items-center gap-1 border-b border-ink-700/60 bg-ink-900/30 px-3 py-1.5">
            <button
              type="button"
              className={cn(
                "rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors",
                tab === "dated" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
              )}
              onClick={() => setTab("dated")}
            >
              {t("Dated")} <span className="ml-1 font-mono text-[11px] opacity-80">{timeline ? formatNumber(timeline.entries.length) : "—"}</span>
            </button>
            <button
              type="button"
              className={cn(
                "rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors",
                tab === "undated" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
              )}
              onClick={() => setTab("undated")}
            >
              {t("Undated")} <span className="ml-1 font-mono text-[11px] opacity-80">{timeline ? formatNumber(timeline.undated.length) : "—"}</span>
            </button>
            <button
              type="button"
              className={cn(
                "rounded-md px-2.5 py-1 text-[12px] font-medium transition-colors",
                tab === "sources" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
              )}
              onClick={() => setTab("sources")}
            >
              {t("Sources")} <span className="ml-1 font-mono text-[11px] opacity-80">{timeline ? timeline.sources.length : "—"}</span>
            </button>
            <div className="ml-auto flex items-center gap-2 text-[11px] text-slate-500">
              {timeline ? (
                <>
                  <span>{t("{count} dated match(es)", { count: formatNumber(timeline.matched_dated) })}</span>
                  {timeline.truncated ? <Badge tone="warning">{t("truncated")}</Badge> : null}
                </>
              ) : null}
            </div>
          </div>

          {loading && !timeline ? (
            <Spinner label={t("Building timeline…")} />
          ) : !timeline ? (
            <EmptyState icon={<Clock3 className="h-5 w-5" />} title={t("No timeline loaded")} />
          ) : tab === "dated" ? (
            <div className="min-h-0 flex-1 overflow-auto">
              {timeline.undated_excluded_by_range ? (
                <div className="p-3 pb-0">
                  <Banner tone="info" title={t("Undated events excluded by the time range")}>
                    {t("Events without an explicit timezone are never treated as UTC, so they cannot match a UTC range filter. Clear the range to see them in the Undated tab.")}
                  </Banner>
                </div>
              ) : null}
              {timeline.entries.length === 0 ? (
                <EmptyState
                  icon={<CalendarClock className="h-5 w-5" />}
                  title={t("No dated events match")}
                  description={t("Try clearing filters or widening the UTC range. Events with unspecified timezones are listed separately under Undated.")}
                />
              ) : (
                timeline.entries.map((ev) => (
                  <EventRow key={ev.id} event={ev} active={selectedId === ev.id} onSelect={() => void selectEvent(ev)} />
                ))
              )}
            </div>
          ) : tab === "undated" ? (
            <div className="min-h-0 flex-1 overflow-auto">
              <div className="p-3 pb-0">
                <Banner tone="warning" title={t("These events are NOT on the UTC axis")}>
                  {t("Their source lines carry no timezone (naive timestamps, syslog without year/zone, or an explicit unknown offset such as -00:00). DiagHarbor preserves the raw timestamp and never assumes UTC.")}
                </Banner>
              </div>
              {timeline.undated.length === 0 ? (
                <EmptyState
                  icon={<AlertTriangle className="h-5 w-5" />}
                  title={t("No undated events")}
                  description={t("Every parsed event in this selection carried an explicit timezone.")}
                />
              ) : (
                <div className="mt-2">
                  {timeline.undated.map((ev) => (
                    <EventRow key={ev.id} event={ev} active={selectedId === ev.id} onSelect={() => void selectEvent(ev)} />
                  ))}
                </div>
              )}
            </div>
          ) : (
            <div className="min-h-0 flex-1 overflow-auto p-3">
              <div className="grid gap-3 lg:grid-cols-2">
                <Panel>
                  <div className="border-b border-ink-700/60 px-3 py-2 text-[12px] font-semibold text-slate-200">{t("Counts by kind")}</div>
                  <div className="space-y-1.5 p-3">
                    {Object.entries(timeline.counts_by_kind).length === 0 ? (
                      <div className="text-[11.5px] text-slate-500">{t("No dated events.")}</div>
                    ) : (
                      Object.entries(timeline.counts_by_kind)
                        .sort((a, b) => b[1] - a[1])
                        .map(([k, n]) => (
                          <div key={k} className="flex items-center gap-2 text-[11.5px]">
                            <KindBadge kind={k} />
                            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-ink-800">
                              <div
                                className="h-full rounded-full bg-harbor/70"
                                style={{ width: `${Math.max(2, (n / Math.max(1, timeline.matched_dated)) * 100)}%` }}
                              />
                            </div>
                            <span className="w-10 text-right font-mono text-slate-300">{formatNumber(n)}</span>
                          </div>
                        ))
                    )}
                  </div>
                </Panel>
                <Panel>
                  <div className="border-b border-ink-700/60 px-3 py-2 text-[12px] font-semibold text-slate-200">{t("Counts by severity")}</div>
                  <div className="space-y-1.5 p-3">
                    {Object.entries(timeline.counts_by_severity).length === 0 ? (
                      <div className="text-[11.5px] text-slate-500">{t("No dated events.")}</div>
                    ) : (
                      Object.entries(timeline.counts_by_severity)
                        .sort((a, b) => b[1] - a[1])
                        .map(([s, n]) => (
                          <div key={s} className="flex items-center gap-2 text-[11.5px]">
                            <span className="w-[70px]">
                              <SeverityBadge severity={s} />
                            </span>
                            <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-ink-800">
                              <div
                                className="h-full rounded-full bg-amber-400/70"
                                style={{ width: `${Math.max(2, (n / Math.max(1, timeline.matched_dated)) * 100)}%` }}
                              />
                            </div>
                            <span className="w-10 text-right font-mono text-slate-300">{formatNumber(n)}</span>
                          </div>
                        ))
                    )}
                  </div>
                </Panel>
              </div>
              <Panel className="mt-3">
                <div className="border-b border-ink-700/60 px-3 py-2 text-[12px] font-semibold text-slate-200">{t("Event sources")}</div>
                <table className="w-full text-left text-[11.5px]">
                  <thead>
                    <tr className="border-b border-ink-700/50 text-[10.5px] uppercase tracking-wider text-slate-500">
                      <th className="px-3 py-1.5 font-medium">{t("Path")}</th>
                      <th className="px-3 py-1.5 text-right font-medium">{t("Dated")}</th>
                      <th className="px-3 py-1.5 text-right font-medium">{t("Undated")}</th>
                      <th className="px-3 py-1.5 text-right font-medium">{t("Errors")}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {timeline.sources.map((s) => (
                      <tr key={s.path} className="border-b border-ink-800/60">
                        <td className="px-3 py-1.5 font-mono text-slate-300">{s.path}</td>
                        <td className="px-3 py-1.5 text-right font-mono text-slate-300">{formatNumber(s.dated_events)}</td>
                        <td className="px-3 py-1.5 text-right font-mono text-slate-400">{formatNumber(s.undated_events)}</td>
                        <td className={cn("px-3 py-1.5 text-right font-mono", s.error_events > 0 ? "text-rose-300" : "text-slate-500")}>
                          {formatNumber(s.error_events)}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </Panel>
            </div>
          )}
        </div>

        {/* Detail panel */}
        <aside className="flex w-[390px] shrink-0 flex-col overflow-y-auto border-l border-ink-700/60 bg-ink-900/40">
          {selectedEvent ? (
            <EventDetail
              key={selectedEvent.id}
              event={selectedEvent}
              contextWindow={context}
              loading={loadingContext}
              onOpenEvidence={openEvidence}
            />
          ) : (
            <div className="flex h-full flex-col items-center justify-center p-6 text-center">
              <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-ink-700/70 bg-ink-800/60 text-slate-500">
                <Search className="h-5 w-5" />
              </div>
              <div className="text-[13px] font-semibold text-slate-200">{t("Select an event")}</div>
              <div className="mt-1 max-w-[260px] text-[12px] text-slate-500">
                {t("Inspect the original timestamp, timezone, parsed fields, evidence location and surrounding events.")}
              </div>
              <div className="mt-4 w-full rounded-lg border border-ink-700/60 bg-ink-950/40 p-3 text-left text-[11.5px] leading-relaxed text-slate-500">
                <div className="mb-1 flex items-center gap-1.5 font-semibold text-slate-400">
                  <FileText className="h-3.5 w-3.5" /> {t("Timezone policy")}
                </div>
                {t("Only timestamps with an explicit UTC or numeric offset are converted to UTC. Naive timestamps and syslog lines without a timezone stay undated with their raw text preserved.")}
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
