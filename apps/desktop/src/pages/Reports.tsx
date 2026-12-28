import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Code2,
  Download,
  Eye,
  FileCode2,
  FileText,
  History,
  Plus,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import type { PageProps } from "../App";
import {
  defaultRedactionConfig,
  deleteReport,
  errorMessage,
  exportReport,
  getReport,
  getSettings,
  listReports,
  pickManifestPath,
  pickSavePath,
  previewRedaction,
} from "../lib/api";
import { cn, formatDateTime, formatNumber } from "../lib/format";
import { REDACTION_CATEGORIES } from "../types";
import type { ExportResult, RedactionConfigDto, RedactionResult, ReportRecord } from "../types";
import { Badge, Banner, Button, Checkbox, EmptyState, Field, Input, Panel, PanelHeader, Select, Spinner, Textarea } from "../components/ui";

const SAMPLE_TEXT = `2026-01-15T08:00:01Z INFO  auth login succeeded user=alice@example.com ip=203.0.113.42
2026-01-15T08:00:02Z ERROR db connect postgres://app:S3cr3tPass@db.internal:5432/prod failed
2026-01-15T08:00:03Z WARN  outbound request Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123signature
2026-01-15T08:00:04Z DEBUG OPENAI_API_KEY=sk-proj-EXAMPLEKEYNOTREAL000000
phone=+1-555-010-0199  api_key=example-key-value-1234567890`;

type ReportFormat = "html" | "markdown" | "json";
type ReportTemplate = "standard" | "executive" | "minimal";

function ReportPreview({ record }: { record: ReportRecord }) {
  const content = record.content ?? "";
  if (record.kind === "html") {
    return (
      <iframe
        title="Report preview"
        sandbox=""
        srcDoc={content}
        className="h-[560px] w-full rounded-lg border border-ink-700/70 bg-white"
      />
    );
  }
  return (
    <pre className="code-surface max-h-[560px] overflow-auto p-3 font-mono text-[11.5px] leading-relaxed text-slate-300">
      {content || "(no content stored)"}
    </pre>
  );
}

export default function Reports({ bundles, activeBundleId, navigate }: PageProps) {
  const bundle = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;

  const [format, setFormat] = useState<ReportFormat>("html");
  const [title, setTitle] = useState("");
  const [template, setTemplate] = useState<ReportTemplate>("standard");
  const [organization, setOrganization] = useState("");
  const [footer, setFooter] = useState("");
  const [accentColor, setAccentColor] = useState("");
  const [applyRedaction, setApplyRedaction] = useState(true);
  const [config, setConfig] = useState<RedactionConfigDto>(() => defaultRedactionConfig());
  const [whitelistText, setWhitelistText] = useState("");
  const [ruleId, setRuleId] = useState("");
  const [ruleName, setRuleName] = useState("");
  const [rulePattern, setRulePattern] = useState("");
  const [ruleReplacement, setRuleReplacement] = useState("");
  const [ruleError, setRuleError] = useState<string | null>(null);

  const [sampleText, setSampleText] = useState(SAMPLE_TEXT);
  const [preview, setPreview] = useState<RedactionResult | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [previewing, setPreviewing] = useState(false);

  const [diffWith, setDiffWith] = useState("");
  const [manifestPath, setManifestPath] = useState("");
  const [saveToFile, setSaveToFile] = useState(false);
  const [force, setForce] = useState(false);

  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  const [exported, setExported] = useState<ExportResult | null>(null);

  const [reports, setReports] = useState<ReportRecord[]>([]);
  const [viewing, setViewing] = useState<ReportRecord | null>(null);
  const [viewingLoading, setViewingLoading] = useState(false);
  const [historyError, setHistoryError] = useState<string | null>(null);

  const effectiveConfig = useMemo<RedactionConfigDto>(() => {
    const whitelist = whitelistText
      .split("\n")
      .map((s) => s.trim())
      .filter(Boolean);
    return applyRedaction
      ? { enabledCategories: config.enabledCategories, customRules: config.customRules, whitelist }
      : { enabledCategories: [], customRules: [], whitelist: [] };
  }, [applyRedaction, config, whitelistText]);

  const refreshReports = useCallback(async () => {
    try {
      setReports(await listReports());
      setHistoryError(null);
    } catch (err) {
      setHistoryError(errorMessage(err));
    }
  }, []);

  useEffect(() => {
    void refreshReports();
  }, [refreshReports]);

  // Apply saved preferences (default redaction toggle and default format).
  useEffect(() => {
    getSettings()
      .then((settings) => {
        if (settings.default_redaction === "false") setApplyRedaction(false);
        const preferred = settings.report_default_format;
        if (preferred === "html" || preferred === "markdown" || preferred === "json") setFormat(preferred);
      })
      .catch(() => {
        // Defaults remain: redaction on, HTML format.
      });
  }, []);

  useEffect(() => {
    setExported(null);
    setExportError(null);
    setDiffWith("");
    setManifestPath("");
  }, [activeBundleId]);

  const toggleCategory = (id: string, checked: boolean) => {
    setConfig((prev) => ({
      ...prev,
      enabledCategories: checked
        ? Array.from(new Set([...prev.enabledCategories, id]))
        : prev.enabledCategories.filter((c) => c !== id),
    }));
    setPreview(null);
  };

  const addRule = () => {
    const id = ruleId.trim();
    const name = ruleName.trim();
    const pattern = rulePattern.trim();
    if (!id || !name || !pattern) {
      setRuleError("Rule id, name and pattern are all required.");
      return;
    }
    if (config.customRules.some((r) => r.id === id)) {
      setRuleError(`A custom rule with id "${id}" already exists.`);
      return;
    }
    setConfig((prev) => ({
      ...prev,
      customRules: [
        ...prev.customRules,
        {
          id,
          name,
          pattern,
          replacement: ruleReplacement.trim() || undefined,
        },
      ],
    }));
    setRuleId("");
    setRuleName("");
    setRulePattern("");
    setRuleReplacement("");
    setRuleError(null);
    setPreview(null);
  };

  const removeRule = (id: string) => {
    setConfig((prev) => ({ ...prev, customRules: prev.customRules.filter((r) => r.id !== id) }));
    setPreview(null);
  };

  const runPreview = async () => {
    setPreviewing(true);
    setPreviewError(null);
    try {
      const result = await previewRedaction(sampleText, effectiveConfig);
      setPreview(result);
    } catch (err) {
      setPreview(null);
      setPreviewError(errorMessage(err));
    } finally {
      setPreviewing(false);
    }
  };

  const browseManifest = async () => {
    try {
      const picked = await pickManifestPath();
      if (picked) setManifestPath(picked);
    } catch (err) {
      setExportError(errorMessage(err));
    }
  };

  const runExport = async (toFile: boolean) => {
    if (!bundle) return;
    setExportError(null);
    let outputPath: string | null = null;
    if (toFile) {
      const defaultName = `diagharbor-report-${bundle.summary.bundle_id.slice(0, 8)}.${format === "markdown" ? "md" : format}`;
      const picked = await pickSavePath("Save report", defaultName);
      if (!picked) return;
      outputPath = picked;
    }
    setExporting(true);
    try {
      const result = await exportReport({
        bundleId: bundle.summary.bundle_id,
        format,
        title: title.trim() || null,
        redaction: effectiveConfig,
        diffWith: diffWith || null,
        manifestPath: manifestPath.trim() || null,
        outputPath,
        force,
        template,
        organization: organization.trim() || null,
        footer: footer.trim() || null,
        accentColor: accentColor.trim() || null,
      });
      setExported(result);
      setViewing(null);
      await refreshReports();
    } catch (err) {
      setExportError(errorMessage(err));
    } finally {
      setExporting(false);
    }
  };

  const openReport = async (id: string) => {
    setViewingLoading(true);
    setHistoryError(null);
    try {
      const record = await getReport(id);
      setViewing(record);
    } catch (err) {
      setHistoryError(errorMessage(err));
    } finally {
      setViewingLoading(false);
    }
  };

  const removeReport = async (id: string) => {
    if (!window.confirm("Delete this stored report from the local database? Files already exported to disk are not touched.")) return;
    try {
      await deleteReport(id);
      if (viewing?.id === id) setViewing(null);
      if (exported?.record.id === id) setExported(null);
      await refreshReports();
    } catch (err) {
      setHistoryError(errorMessage(err));
    }
  };

  if (!bundle) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<FileText className="h-5 w-5" />}
            title="No bundle selected"
            description="Import a bundle to generate redacted, standalone offline reports."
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

  const otherBundles = bundles.filter((b) => b.summary.bundle_id !== bundle.summary.bundle_id);

  return (
    <div className="h-full overflow-y-auto p-4">
      <div className="mx-auto grid max-w-[1500px] gap-4 xl:grid-cols-[430px_minmax(0,1fr)]">
        {/* ------------ Left column: configuration ------------ */}
        <div className="space-y-4">
          <Panel>
            <PanelHeader title="Export settings" subtitle="Standalone HTML, Markdown summary or JSON" icon={<FileText className="h-4 w-4" />} />
            <div className="space-y-3 space-y-3 p-4">
              <div className="grid grid-cols-2 gap-3">
                <Field label="Format">
                  <Select value={format} onChange={(e) => setFormat(e.target.value as ReportFormat)}>
                    <option value="html">HTML (offline, inline CSS)</option>
                    <option value="markdown">Markdown summary</option>
                    <option value="json">JSON</option>
                  </Select>
                </Field>
                <Field label="Report title" hint="Optional — a default title is generated.">
                  <Input
                    placeholder={`Diagnostic Report — ${bundle.summary.title}`}
                    value={title}
                    onChange={(e) => setTitle(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <Field label="Template" hint="Executive and minimal omit detailed sections; integrity and limitations always stay.">
                  <Select value={template} onChange={(e) => setTemplate(e.target.value as ReportTemplate)}>
                    <option value="standard">Standard (all sections)</option>
                    <option value="executive">Executive summary</option>
                    <option value="minimal">Minimal</option>
                  </Select>
                </Field>
                <Field label="Accent colour" hint="HTML only — #rrggbb. Invalid values are ignored.">
                  <Input
                    className="font-mono text-[11.5px]"
                    placeholder="#0ea6b8"
                    value={accentColor}
                    onChange={(e) => setAccentColor(e.target.value)}
                  />
                </Field>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <Field label="Organization (optional)" hint="Shown in the header and footer; redacted and escaped like any other text.">
                  <Input placeholder="Acme Support" value={organization} onChange={(e) => setOrganization(e.target.value)} />
                </Field>
                <Field label="Footer note (optional)" hint="Extra line in the report footer.">
                  <Input placeholder="Internal use only" value={footer} onChange={(e) => setFooter(e.target.value)} />
                </Field>
              </div>

              <Field label="Compare with (optional)" hint="The exported bundle is treated as “before”; this bundle is “after”.">
                <Select value={diffWith} onChange={(e) => setDiffWith(e.target.value)}>
                  <option value="">No comparison section</option>
                  {otherBundles.map((b) => (
                    <option key={b.summary.bundle_id} value={b.summary.bundle_id}>
                      {b.summary.title} · {b.summary.adapter_id}
                    </option>
                  ))}
                </Select>
              </Field>

              <Field label="Verification manifest (optional)" hint="If provided, the bundle is verified against this SHA-256 manifest and the result is included.">
                <div className="flex gap-2">
                  <Input
                    className="flex-1 font-mono text-[11.5px]"
                    placeholder="C:\evidence\manifest.json"
                    value={manifestPath}
                    onChange={(e) => setManifestPath(e.target.value)}
                  />
                  <Button variant="outline" onClick={() => void browseManifest()}>
                    Browse
                  </Button>
                </div>
              </Field>

              <div className="flex flex-wrap items-center gap-4">
                <Checkbox checked={saveToFile} onChange={setSaveToFile} label="Also save to a file…" />
                {saveToFile ? (
                  <Checkbox
                    checked={force}
                    onChange={setForce}
                    label="Overwrite existing output"
                    description="Input bundles and the manifest are never overwritten, even with this enabled."
                  />
                ) : null}
              </div>

              {exportError ? (
                <Banner tone="error" title="Export failed">
                  {exportError}
                </Banner>
              ) : null}

              <div className="flex flex-wrap gap-2">
                <Button variant="primary" loading={exporting} onClick={() => void runExport(saveToFile)}>
                  {saveToFile ? <Download className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  {saveToFile ? "Export & save report" : "Generate report preview"}
                </Button>
                <Button variant="outline" disabled={exporting} onClick={() => void runExport(false)}>
                  <Eye className="h-3.5 w-3.5" /> Preview only
                </Button>
              </div>
              <p className="text-[11px] leading-relaxed text-slate-500">
                Reports are generated locally and stored in the local SQLite database. Nothing is uploaded. HTML reports
                contain inline CSS only, no scripts, no external links and a strict Content-Security-Policy.
              </p>
            </div>
          </Panel>

          <Panel>
            <PanelHeader
              title="Redaction rules"
              subtitle="Applied before export — originals are never modified"
              icon={<ShieldCheck className="h-4 w-4" />}
            />
            <div className="space-y-3 p-4">
              <Checkbox
                checked={applyRedaction}
                onChange={(v) => {
                  setApplyRedaction(v);
                  setPreview(null);
                }}
                label="Apply redaction before export"
                description={
                  applyRedaction
                    ? "Matches are replaced with [REDACTED:<category>] placeholders."
                    : "Redaction is OFF — exported content will contain raw sensitive values. Only use for trusted destinations."
                }
              />
              {!applyRedaction ? (
                <Banner tone="warning" title="Redaction disabled">
                  The exported report may contain credentials, tokens, emails and IP addresses exactly as found in the
                  bundle.
                </Banner>
              ) : null}

              <div className={cn(!applyRedaction && "pointer-events-none opacity-40")}>
                <div className="label mb-1.5">Built-in categories</div>
                <div className="grid grid-cols-2 gap-x-2 gap-y-0.5">
                  {REDACTION_CATEGORIES.map((c) => (
                    <Checkbox
                      key={c.id}
                      checked={config.enabledCategories.includes(c.id)}
                      onChange={(checked) => toggleCategory(c.id, checked)}
                      label={c.label}
                    />
                  ))}
                </div>
              </div>

              <div className={cn("space-y-2.5", !applyRedaction && "pointer-events-none opacity-40")}>
                <div className="label">Custom rules</div>
                {config.customRules.length === 0 ? (
                  <div className="text-[11.5px] text-slate-500">No custom rules. Add a regex rule below.</div>
                ) : (
                  <div className="space-y-1.5">
                    {config.customRules.map((r) => (
                      <div key={r.id} className="flex items-start gap-2 rounded-lg border border-ink-700/60 bg-ink-950/50 px-2.5 py-2">
                        <div className="min-w-0 flex-1">
                          <div className="text-[12px] text-slate-200">
                            {r.name} <span className="font-mono text-[10.5px] text-slate-500">({r.id})</span>
                          </div>
                          <div className="mt-0.5 break-all font-mono text-[10.5px] text-slate-400">{r.pattern}</div>
                          {r.replacement ? (
                            <div className="mt-0.5 font-mono text-[10.5px] text-slate-500">→ {r.replacement}</div>
                          ) : null}
                        </div>
                        <button
                          type="button"
                          className="focus-ring rounded p-1 text-slate-500 hover:bg-ink-800 hover:text-rose-300"
                          onClick={() => removeRule(r.id)}
                          title="Remove rule"
                        >
                          <X className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
                <div className="grid grid-cols-2 gap-2">
                  <Input placeholder="id (e.g. ticket_id)" className="font-mono text-[11.5px]" value={ruleId} onChange={(e) => setRuleId(e.target.value)} />
                  <Input placeholder="Name" value={ruleName} onChange={(e) => setRuleName(e.target.value)} />
                </div>
                <Input
                  placeholder="Regex pattern (e.g. TICKET-[0-9]{6})"
                  className="font-mono text-[11.5px]"
                  value={rulePattern}
                  onChange={(e) => setRulePattern(e.target.value)}
                />
                <Input
                  placeholder="Replacement (optional, default [REDACTED:<id>])"
                  className="font-mono text-[11.5px]"
                  value={ruleReplacement}
                  onChange={(e) => setRuleReplacement(e.target.value)}
                />
                {ruleError ? <div className="text-[11.5px] text-rose-300">{ruleError}</div> : null}
                <Button size="sm" variant="outline" onClick={addRule}>
                  <Plus className="h-3.5 w-3.5" /> Add custom rule
                </Button>

                <Field label="Whitelist" hint="One literal string per line. Matching values are left untouched by all rules.">
                  <Textarea
                    rows={2}
                    className="text-[11.5px]"
                    placeholder={"alice@example.com\n127.0.0.1"}
                    value={whitelistText}
                    onChange={(e) => {
                      setWhitelistText(e.target.value);
                      setPreview(null);
                    }}
                  />
                </Field>
              </div>
            </div>
          </Panel>

          <Panel>
            <PanelHeader title="Redaction preview" subtitle="Test rules on sample text before exporting" icon={<Eye className="h-4 w-4" />} />
            <div className="space-y-3 p-4">
              <Field label="Sample text (synthetic example — edit freely)">
                <Textarea rows={7} value={sampleText} spellCheck={false} onChange={(e) => setSampleText(e.target.value)} />
              </Field>
              <div className="flex items-center gap-2">
                <Button variant="secondary" loading={previewing} onClick={() => void runPreview()}>
                  <Eye className="h-3.5 w-3.5" /> Preview redaction
                </Button>
                {preview ? (
                  <span className="text-[11.5px] text-slate-500">
                    {formatNumber(preview.total_redactions)} replacement(s)
                    {preview.matches_truncated ? " (match list truncated)" : ""}
                  </span>
                ) : null}
              </div>
              {previewError ? (
                <Banner tone="error" title="Preview failed">
                  {previewError}
                </Banner>
              ) : null}
              {preview ? (
                <div className="space-y-3">
                  <div className="flex flex-wrap gap-1.5">
                    {Object.entries(preview.counts_by_category).map(([cat, n]) => (
                      <Badge key={cat} tone="info">
                        {cat}: {n}
                      </Badge>
                    ))}
                    {Object.keys(preview.counts_by_category).length === 0 ? <Badge tone="outline">no matches</Badge> : null}
                  </div>
                  <div>
                    <div className="label mb-1">After redaction</div>
                    <pre className="code-surface max-h-[260px] overflow-auto whitespace-pre-wrap break-all p-2.5 font-mono text-[11.5px] leading-relaxed text-slate-200">
                      {preview.text}
                    </pre>
                  </div>
                  {preview.matches.length > 0 ? (
                    <div>
                      <div className="label mb-1">Before → After ({preview.matches.length} shown)</div>
                      <div className="max-h-[220px] space-y-auto overflow-auto rounded-lg border border-ink-700/60">
                        <table className="w-full text-left text-[11px]">
                          <thead className="sticky top-0 bg-ink-900 text-[10px] uppercase tracking-wider text-slate-500">
                            <tr>
                              <th className="px-2 py-1.5 font-medium">Location</th>
                              <th className="px-2 py-1.5 font-medium">Category</th>
                              <th className="px-2 py-1.5 font-medium">Before</th>
                              <th className="px-2 py-1.5 font-medium">After</th>
                            </tr>
                          </thead>
                          <tbody>
                            {preview.matches.map((m, i) => (
                              <tr key={`${m.rule_id}-${m.start}-${i}`} className="border-t border-ink-800/70 align-top">
                                <td className="whitespace-nowrap px-2 py-1 font-mono text-slate-500">
                                  {m.line}:{m.column}
                                </td>
                                <td className="whitespace-nowrap px-2 py-1 text-slate-300">{m.category}</td>
                                <td className="max-w-[160px] break-all px-2 py-1 font-mono text-rose-300/90">{m.before}</td>
                                <td className="break-all px-2 py-1 font-mono text-emerald-300/90">{m.after}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  ) : null}
                  <div className="break-all font-mono text-[10px] text-slate-600">
                    input sha256 {preview.input_sha256}
                    <br />
                    output sha256 {preview.output_sha256}
                  </div>
                </div>
              ) : null}
            </div>
          </Panel>
        </div>

        {/* ------------ Right column: output & history ------------ */}
        <div className="space-y-4">
          <Panel>
            <PanelHeader
              title="Report output"
              subtitle={exported ? `${exported.record.kind.toUpperCase()} · ${exported.record.title}` : "Generate a report to preview it here"}
              icon={<FileCode2 className="h-4 w-4" />}
              actions={
                exported ? (
                  <div className="flex items-center gap-1.5">
                    <Badge tone={exported.record.redaction_applied ? "success" : "warning"}>
                      {exported.record.redaction_applied ? "redaction applied" : "no redaction"}
                    </Badge>
                    {exported.record.file_path ? <Badge tone="info">saved to disk</Badge> : null}
                  </div>
                ) : null
              }
            />
            {exported ? (
              <div className="space-y-2.5 p-4">
                {exported.record.file_path ? (
                  <div className="break-all rounded-lg border border-ink-700/60 bg-ink-950/50 px-3 py-2 font-mono text-[11px] text-slate-400">
                    Saved: <span className="text-slate-200">{exported.record.file_path}</span>
                  </div>
                ) : null}
                <ReportPreview record={exported.record} />
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[10.5px] text-slate-600">
                  <span>report id {exported.record.id}</span>
                  <span>created {formatDateTime(exported.record.created_at)}</span>
                  <span>{exported.record.content ? `${formatNumber(exported.record.content.length)} characters` : ""}</span>
                </div>
              </div>
            ) : (
              <EmptyState
                icon={<FileCode2 className="h-5 w-5" />}
                title="No report generated yet"
                description="Configure redaction and export settings on the left, then generate a preview. HTML output is shown in a sandboxed frame with scripts disabled."
              />
            )}
          </Panel>

          <Panel>
            <PanelHeader
              title="Report history"
              subtitle="Stored locally in SQLite"
              icon={<History className="h-4 w-4" />}
              actions={
                <Button size="sm" variant="ghost" onClick={() => void refreshReports()}>
                  Refresh
                </Button>
              }
            />
            {historyError ? (
              <div className="p-3">
                <Banner tone="error">{historyError}</Banner>
              </div>
            ) : null}
            {viewingLoading ? (
              <Spinner label="Loading report…" />
            ) : viewing ? (
              <div className="space-y-2.5 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <Badge tone="purple">{viewing.kind}</Badge>
                    <span className="truncate text-[12.5px] font-medium text-slate-100">{viewing.title}</span>
                    <Badge tone={viewing.redaction_applied ? "success" : "warning"}>
                      {viewing.redaction_applied ? "redacted" : "unredacted"}
                    </Badge>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <Button size="sm" variant="outline" onClick={() => setExported({ record: viewing })}>
                      <Code2 className="h-3.5 w-3.5" /> Show in output
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => setViewing(null)}>
                      <X className="h-3.5 w-3.5" />
                    </Button>
                  </div>
                </div>
                <ReportPreview record={viewing} />
              </div>
            ) : null}
            {reports.length === 0 ? (
              <EmptyState icon={<History className="h-5 w-5" />} title="No reports yet" description="Generated reports are kept in the local database for quick re-opening." />
            ) : (
              <div className={cn("divide-y divide-ink-700/40", viewing && "border-t border-ink-700/50")}>
                {reports.map((r) => (
                  <div key={r.id} className="flex items-center gap-2 px-4 py-2.5">
                    <Badge tone={r.kind === "html" ? "info" : r.kind === "json" ? "purple" : "neutral"}>{r.kind}</Badge>
                    <button
                      type="button"
                      onClick={() => void openReport(r.id)}
                      className="focus-ring min-w-0 flex-1 truncate text-left text-[12.5px] text-slate-200 hover:text-harbor"
                      title={r.title}
                    >
                      {r.title}
                    </button>
                    {r.redaction_applied ? (
                      <Badge tone="success">redacted</Badge>
                    ) : (
                      <Badge tone="warning">unredacted</Badge>
                    )}
                    <span className="hidden whitespace-nowrap text-[10.5px] text-slate-500 md:inline">{formatDateTime(r.created_at)}</span>
                    <Button size="sm" variant="ghost" onClick={() => void openReport(r.id)} title="Open report">
                      <Eye className="h-3.5 w-3.5" />
                    </Button>
                    <Button size="sm" variant="ghost" onClick={() => void removeReport(r.id)} title="Delete stored report">
                      <Trash2 className="h-3.5 w-3.5 text-rose-300/80" />
                    </Button>
                  </div>
                ))}
              </div>
            )}
          </Panel>
        </div>
      </div>
    </div>
  );
}
