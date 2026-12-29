import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ChevronRight,
  ExternalLink,
  FileSearch,
  Filter,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import type { PageProps } from "../App";
import { errorMessage, getBundle } from "../lib/api";
import { useI18n } from "../lib/i18n";
import { cn, formatNumber } from "../lib/format";
import type { DiagnosticBundle, DiagnosticFinding } from "../types";
import { SeverityBadge, TrustBadge } from "../components/badges";
import { Badge, Banner, Button, EmptyState, Input, Panel, Select, Spinner } from "../components/ui";

const SEVERITY_ORDER: Record<string, number> = { critical: 0, error: 1, warning: 2, info: 3, debug: 4, unknown: 5 };

function severityRank(s: string): number {
  return SEVERITY_ORDER[s] ?? 9;
}

export default function Findings({ activeBundleId, bundles, navigate }: PageProps) {
  const { t } = useI18n();
  const bundleMeta = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;
  const [bundle, setBundle] = useState<DiagnosticBundle | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [severityFilter, setSeverityFilter] = useState("all");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [textFilter, setTextFilter] = useState("");

  const load = useCallback(async (bundleId: string) => {
    setLoading(true);
    setError(null);
    try {
      const data = await getBundle(bundleId);
      setBundle(data);
      const sorted = [...data.findings].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
      setSelectedId(sorted[0]?.id ?? null);
    } catch (err) {
      setError(errorMessage(err));
      setBundle(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setBundle(null);
    setSelectedId(null);
    setSeverityFilter("all");
    setCategoryFilter("all");
    setTextFilter("");
    if (activeBundleId) void load(activeBundleId);
  }, [activeBundleId, load]);

  const findings = useMemo(() => {
    const list = bundle?.findings ?? [];
    return [...list].sort((a, b) => {
      const s = severityRank(a.severity) - severityRank(b.severity);
      if (s !== 0) return s;
      return a.title.localeCompare(b.title);
    });
  }, [bundle]);

  const categories = useMemo(() => Array.from(new Set(findings.map((f) => f.category))).sort(), [findings]);
  const severities = useMemo(
    () => Array.from(new Set(findings.map((f) => f.severity))).sort((a, b) => severityRank(a) - severityRank(b)),
    [findings],
  );

  const filtered = useMemo(() => {
    const q = textFilter.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (categoryFilter !== "all" && f.category !== categoryFilter) return false;
      if (q) {
        const hay = `${f.id} ${f.rule_id} ${f.title} ${f.description} ${f.category} ${f.recommendation ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [findings, severityFilter, categoryFilter, textFilter]);

  const selected: DiagnosticFinding | null = useMemo(
    () => filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? null,
    [filtered, selectedId],
  );

  const openEvidence = (path: string, line?: number) => {
    navigate("explorer", { explorerPath: path, explorerLine: line });
  };

  if (!bundleMeta) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<ShieldAlert className="h-5 w-5" />}
            title={t("No bundle selected")}
            description={t("Import a bundle to see deterministic rule findings derived from its evidence.")}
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

  const counts = {
    critical: findings.filter((f) => f.severity === "critical").length,
    error: findings.filter((f) => f.severity === "error").length,
    warning: findings.filter((f) => f.severity === "warning").length,
    info: findings.filter((f) => f.severity === "info").length,
  };

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="shrink-0 border-b border-ink-700/60 bg-ink-900/40 px-4 py-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[200px] flex-1">
            <Filter className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
            <Input
              className="h-8 pl-8 text-[12px]"
              placeholder={t("Filter findings by rule, title, description…")}
              value={textFilter}
              onChange={(e) => setTextFilter(e.target.value)}
            />
          </div>
          <Select className="h-8 w-[150px]" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} aria-label={t("Severity filter")}>
            <option value="all">{t("All severities")}</option>
            {severities.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </Select>
          <Select className="h-8 w-[170px]" value={categoryFilter} onChange={(e) => setCategoryFilter(e.target.value)} aria-label={t("Category filter")}>
            <option value="all">{t("All categories")}</option>
            {categories.map((c) => (
              <option key={c} value={c}>
                {t(c)}
              </option>
            ))}
          </Select>
          <div className="ml-auto flex items-center gap-1.5">
            <Badge tone="danger">{t("{count} critical", { count: counts.critical })}</Badge>
            <Badge tone="danger">{t("{count} error", { count: counts.error })}</Badge>
            <Badge tone="warning">{t("{count} warning", { count: counts.warning })}</Badge>
            <Badge tone="info">{t("{count} info", { count: counts.info })}</Badge>
          </div>
        </div>
      </div>

      {error ? (
        <div className="p-3">
          <Banner tone="error" title={t("Could not load findings")}>
            {error}
          </Banner>
        </div>
      ) : null}

      {loading && !bundle ? (
        <Spinner label={t("Loading findings…")} />
      ) : !bundle ? (
        <EmptyState icon={<ShieldAlert className="h-5 w-5" />} title={t("Nothing loaded")} />
      ) : (
        <div className="flex min-h-0 flex-1">
          {/* List */}
          <div className="flex w-[400px] shrink-0 flex-col border-r border-ink-700/60">
            <div className="shrink-0 border-b border-ink-700/50 px-3 py-2 text-[11.5px] text-slate-500">
              {t("{shown} of {total} finding(s) · {adapter} v{version}", {
                shown: filtered.length,
                total: findings.length,
                adapter: bundle.metadata.adapter_id,
                version: bundle.metadata.adapter_version,
              })}
            </div>
            <div className="min-h-0 flex-1 overflow-auto">
              {filtered.length === 0 ? (
                <EmptyState
                  icon={<ShieldCheck className="h-5 w-5" />}
                  title={findings.length === 0 ? t("No findings triggered") : t("No findings match the filter")}
                  description={
                    findings.length === 0
                      ? t("None of the deterministic rules fired for this bundle. Absence of findings is not proof of health — review the timeline and explorer for context.")
                      : t("Adjust the severity, category or text filter.")
                  }
                />
              ) : (
                filtered.map((f) => {
                  const active = selected?.id === f.id;
                  return (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setSelectedId(f.id)}
                      className={cn(
                        "block w-full border-b border-ink-800/60 px-3 py-2.5 text-left transition-colors",
                        active ? "bg-harbor/10 shadow-[inset_2px_0_0_0_#38bdf8]" : "hover:bg-ink-800/50",
                      )}
                    >
                      <div className="flex items-center gap-2">
                        <SeverityBadge severity={f.severity} />
                        <Badge tone="neutral">{t(f.category)}</Badge>
                        <TrustBadge trust={f.trust_state} />
                        <ChevronRight className="ml-auto h-3.5 w-3.5 shrink-0 text-slate-600" />
                      </div>
                      <div className="mt-1.5 mt-1.5 text-[12.5px] font-medium leading-snug text-slate-100">{f.title}</div>
                      <div className="mt-0.5 truncate font-mono text-[10.5px] text-slate-500">
                        {f.rule_id} · {f.id}
                      </div>
                    </button>
                  );
                })
              )}
            </div>
            {bundle.source.notes.length > 0 || bundle.metadata.limitations.length > 0 ? (
              <div className="max-h-[32%] shrink-0 overflow-auto border-t border-ink-700/60 bg-ink-950/40 p-3 text-[11px] text-slate-500">
                <div className="label mb-1">{t("Adapter notes & limitations")}</div>
                <ul className="list-disc space-y-1 pl-4">
                  {bundle.source.notes.map((n, i) => (
                    <li key={`n-${i}`}>{n}</li>
                  ))}
                  {bundle.metadata.limitations.map((n, i) => (
                    <li key={`l-${i}`}>{n}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>

          {/* Detail */}
          <div className="min-w-0 flex-1 overflow-y-auto">
            {selected ? (
              <div className="mx-auto max-w-3xl space-y-4 p-5">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={selected.severity} />
                    <Badge tone="neutral">{t(selected.category)}</Badge>
                    <TrustBadge trust={selected.trust_state} />
                    <span className="font-mono text-[11px] text-slate-500">{selected.id}</span>
                  </div>
                  <h2 className="mt-2 text-[19px] font-semibold tracking-tight text-slate-50">{selected.title}</h2>
                  <div className="mt-1 font-mono text-[11.5px] text-slate-500">{t("rule: {ruleId}", { ruleId: selected.rule_id })}</div>
                </div>

                <Banner tone="info" title={t("Inferred signal — not proven root cause")}>
                  {t("Findings are produced by deterministic rules over parsed evidence. They are always marked ")}
                  <strong>{t("Inferred")}</strong>
                  {t(" and must be verified against the raw evidence locations below before acting.")}
                </Banner>

                <Panel className="p-4">
                  <div className="label mb-2">{t("Description")}</div>
                  <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-slate-200">{selected.description}</p>
                </Panel>

                {selected.recommendation ? (
                  <Panel className="p-4">
                    <div className="label mb-2 flex items-center gap-1.5">
                      <Wrench className="h-3.5 w-3.5 text-harbor" /> {t("Recommended next step")}
                    </div>
                    <p className="whitespace-pre-wrap text-[13px] leading-relaxed text-slate-200">{selected.recommendation}</p>
                  </Panel>
                ) : null}

                <Panel>
                  <div className="flex items-center gap-2 border-b border-ink-700/60 px-4 py-2.5 text-[12.5px] font-semibold text-slate-200">
                    <FileSearch className="h-3.5 w-3.5 text-harbor" /> {t("Evidence ({count})", { count: selected.evidence.length })}
                  </div>
                  {selected.evidence.length === 0 ? (
                    <div className="px-4 py-3 text-[12px] text-slate-500">{t("No evidence references recorded for this finding.")}</div>
                  ) : (
                    <div className="divide-y divide-ink-700/40">
                      {selected.evidence.map((ev, i) => (
                        <div key={`${ev.source_path}:${ev.line ?? 0}:${i}`} className="flex items-start justify-between gap-3 px-4 py-2.5">
                          <div className="min-w-0">
                            <div className="break-all font-mono text-[12px] text-slate-200">
                              {ev.source_path}
                              {ev.line !== undefined ? <span className="text-harbor">:{ev.line}</span> : null}
                              {ev.column !== undefined ? <span className="text-slate-500">:{ev.column}</span> : null}
                            </div>
                            {ev.byte_offset !== undefined ? (
                              <div className="mt-0.5 font-mono text-[10.5px] text-slate-500">{t("byte offset {offset}", { offset: formatNumber(ev.byte_offset) })}</div>
                            ) : null}
                            {ev.note ? <div className="mt-0.5 text-[11.5px] text-slate-400">{ev.note}</div> : null}
                          </div>
                          <Button size="sm" variant="outline" onClick={() => openEvidence(ev.source_path, ev.line)}>
                            <ExternalLink className="h-3.5 w-3.5" /> {t("View evidence")}
                          </Button>
                        </div>
                      ))}
                    </div>
                  )}
                </Panel>

                <div className="flex items-start gap-2 rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2.5 text-[11.5px] text-slate-500">
                  <AlertTriangle className="mt-0.5 mt-0.5 h-3.5 w-3.5 shrink-0 text-slate-500" />
                  {t("Recommendations are static guidance from the rule definition. DiagHarbor never runs remediation commands or modifies the affected system.")}
                </div>
              </div>
            ) : (
              <EmptyState
                className="h-full"
                icon={<ShieldCheck className="h-5 w-5" />}
                title={t("Select a finding")}
                description={t("Choose a finding on the left to read its description, recommendation and evidence locations.")}
              />
            )}
          </div>
        </div>
      )}
    </div>
  );
}
