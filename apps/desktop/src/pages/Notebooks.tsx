import { useCallback, useEffect, useMemo, useState } from "react";
import { BookOpen, Play, Plus, Save, Trash2 } from "lucide-react";
import type { PageProps } from "../App";
import { deleteNotebook, errorMessage, listNotebooks, runNotebook, saveNotebook } from "../lib/api";
import { formatNumber, formatUtc } from "../lib/format";
import { useI18n, type Translate } from "../lib/i18n";
import {
  EVENT_KINDS,
  SEVERITIES,
  type NotebookQuery,
  type NotebookRecord,
  type NotebookResult,
} from "../types";
import { KindBadge, SeverityBadge } from "../components/badges";
import {
  Badge,
  Banner,
  Button,
  Checkbox,
  EmptyState,
  Field,
  Input,
  Panel,
  PanelHeader,
  Select,
  Spinner,
} from "../components/ui";

interface FormState {
  id: string | null;
  name: string;
  description: string;
  searchEnabled: boolean;
  searchQuery: string;
  regex: boolean;
  caseSensitive: boolean;
  pathFilter: string;
  extensions: string;
  timelineEnabled: boolean;
  kinds: string;
  severities: string;
  text: string;
  source: string;
  findingsEnabled: boolean;
  minSeverity: string;
  category: string;
}

function emptyForm(): FormState {
  return {
    id: null,
    name: "",
    description: "",
    searchEnabled: true,
    searchQuery: "",
    regex: false,
    caseSensitive: false,
    pathFilter: "",
    extensions: "",
    timelineEnabled: false,
    kinds: "",
    severities: "",
    text: "",
    source: "",
    findingsEnabled: false,
    minSeverity: "",
    category: "",
  };
}

function splitList(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function formFromRecord(record: NotebookRecord): FormState {
  const q = record.query;
  return {
    id: record.id,
    name: record.name,
    description: record.description,
    searchEnabled: Boolean(q.search),
    searchQuery: q.search?.query ?? "",
    regex: Boolean(q.search?.regex),
    caseSensitive: Boolean(q.search?.case_sensitive),
    pathFilter: q.search?.path_filter ?? "",
    extensions: (q.search?.extensions ?? []).join(", "),
    timelineEnabled: Boolean(q.timeline),
    kinds: (q.timeline?.kinds ?? []).join(", "),
    severities: (q.timeline?.severities ?? []).join(", "),
    text: q.timeline?.text ?? "",
    source: q.timeline?.source ?? "",
    findingsEnabled: Boolean(q.findings),
    minSeverity: q.findings?.min_severity ?? "",
    category: q.findings?.category ?? "",
  };
}

function buildQuery(form: FormState): NotebookQuery {
  const query: NotebookQuery = {};
  if (form.searchEnabled) {
    query.search = {
      query: form.searchQuery,
      regex: form.regex,
      case_sensitive: form.caseSensitive,
      path_filter: form.pathFilter.trim() || undefined,
      extensions: splitList(form.extensions).map((e) => (e.startsWith(".") ? e : `.${e}`)),
    };
  }
  if (form.timelineEnabled) {
    const timeline: NonNullable<NotebookQuery["timeline"]> = {};
    const kinds = splitList(form.kinds).map((k) => k.toLowerCase());
    const severities = splitList(form.severities).map((s) => s.toLowerCase());
    if (kinds.length > 0) timeline.kinds = kinds;
    if (severities.length > 0) timeline.severities = severities;
    if (form.text.trim()) timeline.text = form.text.trim();
    if (form.source.trim()) timeline.source = form.source.trim();
    query.timeline = timeline;
  }
  if (form.findingsEnabled) {
    const findings: NonNullable<NotebookQuery["findings"]> = {};
    if (form.minSeverity) findings.min_severity = form.minSeverity;
    if (form.category.trim()) findings.category = form.category.trim();
    query.findings = findings;
  }
  return query;
}

function describeQuery(query: NotebookQuery, t: Translate): string {
  const parts: string[] = [];
  if (query.search) {
    parts.push(
      query.search.regex
        ? t('search "{query}" (regex)', { query: query.search.query })
        : t('search "{query}"', { query: query.search.query }),
    );
  }
  if (query.timeline) parts.push(t("timeline filter"));
  if (query.findings) parts.push(t("findings filter"));
  return parts.join(" · ");
}

export default function Notebooks({ activeBundleId, bundles, navigate }: PageProps) {
  const { t } = useI18n();
  const bundleMeta = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;
  const [notebooks, setNotebooks] = useState<NotebookRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(() => emptyForm());
  const [saving, setSaving] = useState(false);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [result, setResult] = useState<NotebookResult | null>(null);
  const [maxHits, setMaxHits] = useState("200");
  const [maxEvents, setMaxEvents] = useState("500");

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setNotebooks(await listNotebooks());
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    setResult(null);
  }, [activeBundleId]);

  const update = <K extends keyof FormState>(key: K, value: FormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      const saved = await saveNotebook({
        id: form.id,
        name: form.name,
        description: form.description,
        query: buildQuery(form),
      });
      await refresh();
      setForm(formFromRecord(saved));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (record: NotebookRecord) => {
    setError(null);
    try {
      await deleteNotebook(record.id);
      if (form.id === record.id) setForm(emptyForm());
      if (result?.notebook_id === record.id) setResult(null);
      await refresh();
    } catch (err) {
      setError(errorMessage(err));
    }
  };

  const run = async (record: NotebookRecord) => {
    if (!activeBundleId) return;
    setRunningId(record.id);
    setError(null);
    setResult(null);
    try {
      const parsedHits = Number.parseInt(maxHits, 10);
      const parsedEvents = Number.parseInt(maxEvents, 10);
      const res = await runNotebook({
        notebook: record.id,
        bundleId: activeBundleId,
        maxHits: Number.isFinite(parsedHits) ? parsedHits : 200,
        maxEvents: Number.isFinite(parsedEvents) ? parsedEvents : 500,
      });
      setResult(res);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setRunningId(null);
    }
  };

  const selectedNotebook = useMemo(
    () => notebooks.find((n) => n.id === form.id) ?? null,
    [notebooks, form.id],
  );

  return (
    <div className="flex h-full min-h-0 gap-4 p-4">
      <div className="flex w-[320px] shrink-0 flex-col gap-3">
        <Panel className="flex min-h-0 flex-1 flex-col">
          <PanelHeader
            title={t("Saved notebooks")}
            subtitle={t("{count} declarative queries · stored locally", { count: notebooks.length })}
            icon={<BookOpen className="h-4 w-4" />}
            actions={
              <Button variant="outline" size="sm" onClick={() => setForm(emptyForm())}>
                <Plus className="h-3.5 w-3.5" /> {t("New")}
              </Button>
            }
          />
          <div className="min-h-0 flex-1 overflow-auto p-2">
            {loading ? (
              <Spinner label={t("Loading notebooks…")} />
            ) : notebooks.length === 0 ? (
              <EmptyState
                icon={<BookOpen className="h-5 w-5" />}
                title={t("No notebooks yet")}
                description={t(
                  "Create a declarative query (search, timeline and/or findings filters). Notebooks run deterministically; no scripts are executed.",
                )}
              />
            ) : (
              <ul className="space-y-1.5">
                {notebooks.map((n) => (
                  <li key={n.id} className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-2.5">
                    <button
                      type="button"
                      className="focus-ring block w-full text-left"
                      onClick={() => setForm(formFromRecord(n))}
                    >
                      <div className="flex items-center gap-2">
                        <span className="min-w-0 flex-1 truncate text-[12.5px] font-medium text-slate-200">{n.name}</span>
                        {form.id === n.id ? <Badge tone="info">{t("editing")}</Badge> : null}
                      </div>
                      {n.description ? (
                        <div className="mt-0.5 truncate text-[11.5px] text-slate-500">{n.description}</div>
                      ) : null}
                      <div className="mt-1 truncate text-[11px] text-slate-500">{describeQuery(n.query, t)}</div>
                    </button>
                    <div className="mt-2 flex items-center gap-1.5">
                      <Button
                        variant="primary"
                        size="sm"
                        loading={runningId === n.id}
                        disabled={!activeBundleId}
                        title={activeBundleId ? t("Run against the active bundle") : t("Select an active bundle first")}
                        onClick={() => void run(n)}
                      >
                        <Play className="h-3.5 w-3.5" /> {t("Run")}
                      </Button>
                      <Button variant="ghost" size="sm" className="ml-auto text-rose-300" onClick={() => void remove(n)}>
                        <Trash2 className="h-3.5 w-3.5" /> {t("Delete")}
                      </Button>
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </Panel>

        <Panel className="p-3">
          <div className="grid grid-cols-2 gap-2.5">
            <Field label={t("Max search hits")}>
              <Input value={maxHits} onChange={(e) => setMaxHits(e.target.value)} inputMode="numeric" />
            </Field>
            <Field label={t("Max timeline events")}>
              <Input value={maxEvents} onChange={(e) => setMaxEvents(e.target.value)} inputMode="numeric" />
            </Field>
          </div>
          <p className="mt-2 text-[11.5px] text-slate-500">
            {bundleMeta
              ? t("Runs against the active bundle: {title}.", { title: bundleMeta.summary.title })
              : t("Select an active bundle in the header to run notebooks.")}
          </p>
        </Panel>
      </div>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col gap-3 overflow-auto">
        {error ? <Banner tone="error" title={t("Notebook error")}>{error}</Banner> : null}

        <Panel className="shrink-0">
          <PanelHeader
            title={
              form.id
                ? selectedNotebook
                  ? t("Edit notebook: {name}", { name: selectedNotebook.name })
                  : t("Edit notebook")
                : t("New notebook")
            }
            subtitle={t("Declarative sections only — no scripts, no network, no uploads")}
            actions={
              <Button variant="primary" size="sm" loading={saving} onClick={() => void save()}>
                <Save className="h-3.5 w-3.5" /> {form.id ? t("Save changes") : t("Create notebook")}
              </Button>
            }
          />
          <div className="space-y-3 p-4">
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <Field label={t("Name (unique, ≤120 chars)")}>
                <Input value={form.name} onChange={(e) => update("name", e.target.value)} placeholder="errors-in-logs" />
              </Field>
              <Field label={t("Description (optional, ≤500 chars)")}>
                <Input
                  value={form.description}
                  onChange={(e) => update("description", e.target.value)}
                  placeholder={t("What this notebook looks for")}
                />
              </Field>
            </div>

            <div className="rounded-lg border border-ink-700/60 p-3">
              <Checkbox
                checked={form.searchEnabled}
                onChange={(v) => update("searchEnabled", v)}
                label={t("Content search")}
                description={t("Literal or regex search across archive entries (streaming, binary files skipped).")}
              />
              {form.searchEnabled ? (
                <div className="mt-2 space-y-2.5 pl-2">
                  <Field label={t("Query")}>
                    <Input value={form.searchQuery} onChange={(e) => update("searchQuery", e.target.value)} placeholder="connection refused" />
                  </Field>
                  <div className="flex flex-wrap gap-4">
                    <Checkbox checked={form.regex} onChange={(v) => update("regex", v)} label={t("Regular expression")} />
                    <Checkbox checked={form.caseSensitive} onChange={(v) => update("caseSensitive", v)} label={t("Case sensitive")} />
                  </div>
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <Field label={t("Path filter (optional)")}>
                      <Input value={form.pathFilter} onChange={(e) => update("pathFilter", e.target.value)} placeholder="var/log" />
                    </Field>
                    <Field label={t("Extensions (comma-separated, optional)")}>
                      <Input value={form.extensions} onChange={(e) => update("extensions", e.target.value)} placeholder=".log, .conf" />
                    </Field>
                  </div>
                </div>
              ) : null}
            </div>

            <div className="rounded-lg border border-ink-700/60 p-3">
              <Checkbox
                checked={form.timelineEnabled}
                onChange={(v) => update("timelineEnabled", v)}
                label={t("Timeline filter")}
                description={t("Events are filtered by kind, severity, text and/or source; undated events stay separate.")}
              />
              {form.timelineEnabled ? (
                <div className="mt-2 grid grid-cols-1 gap-3 pl-2 md:grid-cols-2">
                  <Field label={t("Kinds (comma-separated)")} hint={t("Allowed: {values}", { values: EVENT_KINDS.join(", ") })}>
                    <Input value={form.kinds} onChange={(e) => update("kinds", e.target.value)} placeholder="error, warning" />
                  </Field>
                  <Field label={t("Severities (comma-separated)")} hint={t("Allowed: {values}", { values: SEVERITIES.join(", ") })}>
                    <Input value={form.severities} onChange={(e) => update("severities", e.target.value)} placeholder="error, critical" />
                  </Field>
                  <Field label={t("Message/component text contains")}>
                    <Input value={form.text} onChange={(e) => update("text", e.target.value)} placeholder="timeout" />
                  </Field>
                  <Field label={t("Source path contains")}>
                    <Input value={form.source} onChange={(e) => update("source", e.target.value)} placeholder="var/log" />
                  </Field>
                </div>
              ) : null}
            </div>

            <div className="rounded-lg border border-ink-700/60 p-3">
              <Checkbox
                checked={form.findingsEnabled}
                onChange={(v) => update("findingsEnabled", v)}
                label={t("Findings filter")}
                description={t("Rule findings filtered by minimum severity and/or exact category.")}
              />
              {form.findingsEnabled ? (
                <div className="mt-2 grid grid-cols-1 gap-3 pl-2 md:grid-cols-2">
                  <Field label={t("Minimum severity")} hint={t("Keeps findings at least this severe (critical is most severe).")}>
                    <Select value={form.minSeverity} onChange={(e) => update("minSeverity", e.target.value)}>
                      <option value="">{t("Any severity")}</option>
                      {SEVERITIES.map((s) => (
                        <option key={s} value={s}>{s}</option>
                      ))}
                    </Select>
                  </Field>
                  <Field label={t("Category (exact, case-insensitive)")}>
                    <Input value={form.category} onChange={(e) => update("category", e.target.value)} placeholder="network" />
                  </Field>
                </div>
              ) : null}
            </div>
          </div>
        </Panel>

        {runningId ? (
          <Panel>
            <Spinner label={t("Running notebook against the active bundle…")} />
          </Panel>
        ) : null}

        {result ? (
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

            {result.search ? (
              <Panel>
                <PanelHeader
                  title={t("Search hits")}
                  subtitle={
                    result.search.truncated
                      ? t("{hits} hit(s) · {files} files scanned · truncated", {
                          hits: result.search.hits.length,
                          files: formatNumber(result.search.files_scanned),
                        })
                      : t("{hits} hit(s) · {files} files scanned", {
                          hits: result.search.hits.length,
                          files: formatNumber(result.search.files_scanned),
                        })
                  }
                />
                <div className="max-h-[300px] overflow-auto">
                  {result.search.hits.length === 0 ? (
                    <div className="px-3 py-4 text-[12px] text-slate-500">{t("No matching lines.")}</div>
                  ) : (
                    <table className="w-full text-[12px]">
                      <thead className="sticky top-0 bg-ink-900/95 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                        <tr>
                          <th className="px-3 py-2 font-medium">{t("Location")}</th>
                          <th className="px-3 py-2 font-medium">{t("Line")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.search.hits.map((h, i) => (
                          <tr key={`${h.path}:${h.line}:${i}`} className="border-t border-ink-800/70 align-top">
                            <td className="mono whitespace-nowrap px-3 py-1.5 text-[11.5px] text-slate-400">
                              {h.path}:{h.line}
                            </td>
                            <td className="mono break-all px-3 py-1.5 text-slate-200">{h.line_text}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              </Panel>
            ) : null}

            {result.timeline ? (
              <Panel>
                <PanelHeader
                  title={t("Timeline events")}
                  subtitle={
                    result.timeline.truncated
                      ? t("{shown} dated of {matched} matched · {undated} undated · truncated", {
                          shown: result.timeline.entries.length,
                          matched: formatNumber(result.timeline.matched_dated),
                          undated: result.timeline.undated.length,
                        })
                      : t("{shown} dated of {matched} matched · {undated} undated", {
                          shown: result.timeline.entries.length,
                          matched: formatNumber(result.timeline.matched_dated),
                          undated: result.timeline.undated.length,
                        })
                  }
                />
                <div className="max-h-[300px] overflow-auto">
                  {result.timeline.entries.length === 0 ? (
                    <div className="px-3 py-4 text-[12px] text-slate-500">{t("No dated events match this filter.")}</div>
                  ) : (
                    <table className="w-full text-[12px]">
                      <thead className="sticky top-0 bg-ink-900/95 text-left text-[10.5px] uppercase tracking-wide text-slate-500">
                        <tr>
                          <th className="px-3 py-2 font-medium">{t("UTC time")}</th>
                          <th className="px-3 py-2 font-medium">{t("Kind")}</th>
                          <th className="px-3 py-2 font-medium">{t("Severity")}</th>
                          <th className="px-3 py-2 font-medium">{t("Message")}</th>
                          <th className="px-3 py-2 font-medium">{t("Source")}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {result.timeline.entries.map((e) => (
                          <tr key={e.id} className="border-t border-ink-800/70 align-top">
                            <td className="mono whitespace-nowrap px-3 py-1.5 text-[11.5px] text-slate-400">{formatUtc(e.timestamp_utc)}</td>
                            <td className="px-3 py-1.5"><KindBadge kind={e.kind} /></td>
                            <td className="px-3 py-1.5"><SeverityBadge severity={e.severity} /></td>
                            <td className="break-words px-3 py-1.5 text-slate-200">{e.message}</td>
                            <td className="mono break-all px-3 py-1.5 text-[11px] text-slate-500">
                              {e.evidence.source_path}
                              {e.evidence.line ? `:${e.evidence.line}` : ""}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
                {result.timeline.undated.length > 0 ? (
                  <div className="border-t border-ink-700/60 px-3 py-2 text-[11.5px] text-slate-500">
                    {t("{count} undated event(s) matched and are kept separate from the UTC axis.", {
                      count: result.timeline.undated.length,
                    })}
                  </div>
                ) : null}
              </Panel>
            ) : null}

            {result.findings ? (
              <Panel>
                <PanelHeader
                  title={t("Findings")}
                  subtitle={t("{count} match(es) · all findings are Inferred signals — verify against evidence", {
                    count: result.findings.length,
                  })}
                />
                <div className="max-h-[300px] overflow-auto p-2.5">
                  {result.findings.length === 0 ? (
                    <div className="px-2 py-4 text-[12px] text-slate-500">{t("No findings match this filter.")}</div>
                  ) : (
                    <ul className="space-y-1.5">
                      {result.findings.map((f) => (
                        <li key={f.id} className="flex items-start gap-2 text-[12px]">
                          <SeverityBadge severity={f.severity} />
                          <span className="min-w-0">
                            <span className="text-slate-200">{f.title}</span>
                            <span className="ml-1.5 text-slate-500">· {f.category} · {f.rule_id}</span>
                            <div className="text-[11px] text-slate-500">{f.description}</div>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </Panel>
            ) : null}

            <div className="text-[11.5px] text-slate-500">
              {t("Notebook “{notebook}” ran against {bundle} — deterministic, local only.", {
                notebook: result.notebook_name,
                bundle: result.bundle_title,
              })}{" "}
              {!bundleMeta ? (
                <Button variant="ghost" size="sm" onClick={() => navigate("import")}>
                  {t("Import a bundle")}
                </Button>
              ) : null}
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}
