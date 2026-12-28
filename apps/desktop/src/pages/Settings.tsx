import { useCallback, useEffect, useState } from "react";
import {
  Anchor,
  CheckCircle2,
  Database,
  FileCode2,
  FolderCog,
  Lock,
  Plug,
  RotateCcw,
  Save,
  Settings as SettingsIcon,
  ShieldCheck,
  Trash2,
  XCircle,
} from "lucide-react";
import type { PageProps } from "../App";
import {
  deleteSetting,
  errorMessage,
  getSettings,
  listAdapters,
  loadPlugin,
  pickPluginPath,
  pickPublicKeyPath,
  pickSignaturePath,
  removePlugin,
  setSetting,
} from "../lib/api";
import { formatDateTime } from "../lib/format";
import { LANGUAGES, useI18n, type Language } from "../lib/i18n";
import type { AdapterDto } from "../types";
import { AdapterBadge } from "../components/badges";
import { Badge, Banner, Button, Checkbox, Field, Input, Panel, PanelHeader, Select, Spinner } from "../components/ui";

interface Prefs {
  default_redaction: string;
  search_context_lines: string;
  timeline_max_events: string;
  explorer_chunk_kb: string;
  report_default_format: string;
}

const DEFAULTS: Prefs = {
  default_redaction: "true",
  search_context_lines: "2",
  timeline_max_events: "5000",
  explorer_chunk_kb: "256",
  report_default_format: "html",
};

const SETTING_KEYS: Array<keyof Prefs> = [
  "default_redaction",
  "search_context_lines",
  "timeline_max_events",
  "explorer_chunk_kb",
  "report_default_format",
];

function validate(key: keyof Prefs, value: string): string | null {
  switch (key) {
    case "default_redaction":
      return value === "true" || value === "false" ? null : "must be true or false";
    case "search_context_lines": {
      const n = Number(value);
      return Number.isInteger(n) && n >= 0 && n <= 50 ? null : "must be an integer between 0 and 50";
    }
    case "timeline_max_events": {
      const n = Number(value);
      return Number.isInteger(n) && n >= 50 && n <= 100000 ? null : "must be an integer between 50 and 100000";
    }
    case "explorer_chunk_kb": {
      const n = Number(value);
      return Number.isInteger(n) && n >= 16 && n <= 256 ? null : "must be an integer between 16 and 256";
    }
    case "report_default_format":
      return ["html", "markdown", "json"].includes(value) ? null : "must be html, markdown or json";
    default:
      return null;
  }
}

export default function Settings({ appInfo }: PageProps) {
  const { language, setLanguage, t } = useI18n();
  const [prefs, setPrefs] = useState<Prefs>(DEFAULTS);
  const [saved, setSaved] = useState<Prefs>(DEFAULTS);
  const [adapters, setAdapters] = useState<AdapterDto[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [resetting, setResetting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [pluginBusy, setPluginBusy] = useState<string | null>(null);
  const [pluginSignaturePath, setPluginSignaturePath] = useState("");
  const [pluginPublicKey, setPluginPublicKey] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [settings, adapterList] = await Promise.all([getSettings(), listAdapters()]);
      const next: Prefs = { ...DEFAULTS };
      for (const key of SETTING_KEYS) {
        const value = settings[key];
        if (value !== undefined && validate(key, value) === null) next[key] = value;
      }
      setPrefs(next);
      setSaved(next);
      setAdapters(adapterList);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const dirtyKeys = SETTING_KEYS.filter((k) => prefs[k] !== saved[k]);

  const save = async () => {
    setError(null);
    setNotice(null);
    for (const key of dirtyKeys) {
      const problem = validate(key, prefs[key]);
      if (problem) {
        setError(t('Setting "{key}" {problem}.', { key, problem: t(problem) }));
        return;
      }
    }
    setSaving(true);
    try {
      for (const key of dirtyKeys) {
        await setSetting(key, prefs[key]);
      }
      setSaved(prefs);
      setNotice(
        dirtyKeys.length === 0
          ? t("Nothing to save — preferences already match the stored values.")
          : t("Saved {count} preference(s). Some take effect the next time the relevant view is opened.", {
              count: dirtyKeys.length,
            }),
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const resetAll = async () => {
    if (!window.confirm(t("Reset all DiagHarbor preferences to their defaults?"))) return;
    setResetting(true);
    setError(null);
    setNotice(null);
    try {
      for (const key of SETTING_KEYS) {
        await deleteSetting(key);
      }
      setPrefs(DEFAULTS);
      setSaved(DEFAULTS);
      setNotice(t("Preferences were reset to defaults."));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setResetting(false);
    }
  };

  const loadPluginFromDialog = async () => {
    setError(null);
    setNotice(null);
    const signature = pluginSignaturePath.trim();
    const publicKey = pluginPublicKey.trim();
    if ((signature.length > 0) !== (publicKey.length > 0)) {
      setError(t("To verify a signed plugin, provide both a signature file and the expected public key (or neither)."));
      return;
    }
    try {
      const path = await pickPluginPath();
      if (!path) return;
      setPluginBusy("load");
      const plugin = await loadPlugin(path, signature || null, publicKey || null);
      setAdapters(await listAdapters());
      setNotice(
        signature
          ? t(
              'Loaded signed WASM plugin "{name}" ({id} v{version}); its detached signature was verified against the supplied public key.',
              { name: plugin.name, id: plugin.id, version: plugin.version },
            )
          : t(
              'Loaded WASM plugin "{name}" ({id} v{version}). No signature was verified — only load plugin files you trust.',
              { name: plugin.name, id: plugin.id, version: plugin.version },
            ),
      );
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setPluginBusy(null);
    }
  };

  const removeLoadedPlugin = async (plugin: AdapterDto) => {
    if (
      !window.confirm(
        t('Unload WASM plugin "{name}" ({id})?\n\nBundles already imported are not affected.', {
          name: plugin.name,
          id: plugin.id,
        }),
      )
    ) {
      return;
    }
    setError(null);
    setNotice(null);
    setPluginBusy(plugin.id);
    try {
      await removePlugin(plugin.id);
      setAdapters(await listAdapters());
      setNotice(t("Unloaded plugin {id}.", { id: plugin.id }));
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setPluginBusy(null);
    }
  };

  if (loading) return <Spinner label={t("Loading settings…")} />;

  return (
    <div className="h-full overflow-y-auto p-5">
      <div className="mx-auto max-w-[1400px] space-y-4">
        {error ? (
          <Banner tone="error" title={t("Settings error")}>
            {error}
          </Banner>
        ) : null}
        {notice ? <Banner tone="success">{notice}</Banner> : null}

        <div className="grid gap-4 xl:grid-cols-2">
          {/* Preferences */}
          <Panel>
            <PanelHeader
              title={t("Preferences")}
              subtitle={t("Stored in the local SQLite database")}
              icon={<SettingsIcon className="h-4 w-4" />}
              actions={
                <Button size="sm" variant="primary" loading={saving} disabled={dirtyKeys.length === 0} onClick={() => void save()}>
                  <Save className="h-3.5 w-3.5" /> {t("Save")} {dirtyKeys.length > 0 ? `(${dirtyKeys.length})` : ""}
                </Button>
              }
            />
            <div className="space-y-4 p-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("Language")} hint={t("Interface language. Takes effect immediately and is stored locally.")}>
                  <Select value={language} onChange={(e) => setLanguage(e.target.value as Language)}>
                    {LANGUAGES.map((item) => (
                      <option key={item.id} value={item.id}>
                        {item.label}
                      </option>
                    ))}
                  </Select>
                </Field>
              </div>
              <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 p-1">
                <Checkbox
                  checked={prefs.default_redaction === "true"}
                  onChange={(v) => setPrefs((p) => ({ ...p, default_redaction: v ? "true" : "false" }))}
                  label={t("Enable redaction by default in Reports")}
                  description={t("When on, the Reports page starts with all built-in redaction categories enabled.")}
                />
              </div>

              <div className="grid gap-3 sm:grid-cols-2">
                <Field label={t("Report default format")} hint={t("Preselected export format on the Reports page.")}>
                  <Select
                    value={prefs.report_default_format}
                    onChange={(e) => setPrefs((p) => ({ ...p, report_default_format: e.target.value }))}
                  >
                    <option value="html">{t("HTML (offline)")}</option>
                    <option value="markdown">Markdown</option>
                    <option value="json">JSON</option>
                  </Select>
                </Field>
                <Field label={t("Explorer chunk size (KiB)")} hint={t("16–256. Larger chunks mean fewer reads per page.")}>
                  <Input
                    className="font-mono"
                    inputMode="numeric"
                    value={prefs.explorer_chunk_kb}
                    onChange={(e) => setPrefs((p) => ({ ...p, explorer_chunk_kb: e.target.value.replace(/[^0-9]/g, "") }))}
                  />
                </Field>
                <Field label={t("Timeline max events")} hint={t("50–100000. Upper bound applied to timeline queries.")}>
                  <Input
                    className="font-mono"
                    inputMode="numeric"
                    value={prefs.timeline_max_events}
                    onChange={(e) => setPrefs((p) => ({ ...p, timeline_max_events: e.target.value.replace(/[^0-9]/g, "") }))}
                  />
                </Field>
                <Field label={t("Search context lines")} hint={t("0–50. Lines shown before and after each search hit.")}>
                  <Input
                    className="font-mono"
                    inputMode="numeric"
                    value={prefs.search_context_lines}
                    onChange={(e) => setPrefs((p) => ({ ...p, search_context_lines: e.target.value.replace(/[^0-9]/g, "") }))}
                  />
                </Field>
              </div>

              <div className="flex items-center justify-between gap-3 border-t border-ink-700/50 pt-3">
                <span className="text-[11.5px] text-slate-500">
                  {dirtyKeys.length > 0
                    ? t("{count} unsaved change(s)", { count: dirtyKeys.length })
                    : t("All preferences saved")}
                </span>
                <Button variant="ghost" size="sm" loading={resetting} onClick={() => void resetAll()}>
                  <RotateCcw className="h-3.5 w-3.5" /> {t("Reset to defaults")}
                </Button>
              </div>
            </div>
          </Panel>

          {/* Local data locations */}
          <Panel>
            <PanelHeader title={t("Local data")} subtitle={t("Everything stays on this machine")} icon={<Database className="h-4 w-4" />} />
            <div className="space-y-3 p-4 text-[12px]">
              {appInfo ? (
                <>
                  <div className="flex items-start gap-2.5">
                    <FolderCog className="mt-0.5 h-4 w-4 shrink-0 text-harbor" />
                    <div className="min-w-0">
                      <div className="label">{t("Application data directory")}</div>
                      <div className="mt-0.5 break-all font-mono text-[11.5px] text-slate-300">{appInfo.data_dir}</div>
                    </div>
                  </div>
                  <div className="flex items-start gap-2.5">
                    <FolderCog className="mt-0.5 h-4 w-4 shrink-0 text-harbor" />
                    <div className="min-w-0 min-w-0">
                      <div className="label">{t("Reports directory")}</div>
                      <div className="mt-0.5 break-all font-mono text-[11.5px] text-slate-300">{appInfo.reports_dir}</div>
                    </div>
                  </div>
                  <div className="flex items-start gap-2.5">
                    <Database className="mt-0.5 h-4 w-4 shrink-0 text-harbor" />
                    <div className="min-w-0">
                      <div className="label">{t("SQLite database")}</div>
                      <div className="mt-0.5 break-all font-mono text-[11.5px] text-slate-300">{appInfo.db_path}</div>
                      <div className="mt-1 text-[11px] text-slate-500">
                        {t("Stores bundle summaries, parsed IR, cached reports and preferences. Removing a bundle from the library deletes only its database record; source files on disk are never modified or deleted.")}
                      </div>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
                      <div className="label">{t("Version")}</div>
                      <div className="mt-0.5 font-mono text-slate-200">{appInfo.version}</div>
                    </div>
                    <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
                      <div className="label">{t("Platform")}</div>
                      <div className="mt-0.5 font-mono text-slate-200">{appInfo.platform}</div>
                    </div>
                  </div>
                </>
              ) : (
                <div className="text-slate-500">{t("Application info is unavailable.")}</div>
              )}
              <div className="flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/[0.06] px-3 py-2 text-[11.5px] text-emerald-200">
                <ShieldCheck className="h-4 w-4 shrink-0" />
                {appInfo?.offline ? t("Offline mode: no network features are enabled.") : t("Local-only processing.")}{" "}
                {t("No telemetry, no analytics, no automatic uploads.")}
              </div>
            </div>
          </Panel>
        </div>

        {/* Adapters */}
        <Panel>
          <PanelHeader
            title={t("Adapter registry")}
            subtitle={t("Each adapter is independent and may be enabled or extended without modifying the others")}
            icon={<Plug className="h-4 w-4" />}
            actions={
              <Button size="sm" variant="outline" loading={pluginBusy === "load"} onClick={() => void loadPluginFromDialog()}>
                <FileCode2 className="h-3.5 w-3.5" /> {t("Load .wasm plugin")}
              </Button>
            }
          />
          <div className="grid gap-3 border-b border-ink-700/50 px-4 py-3 md:grid-cols-2">
            <Field
              label={t("Plugin signature (optional)")}
              hint={t("Detached signature JSON (created with `diagharbor plugin-sign`). Must be paired with the expected public key.")}
            >
              <div className="flex gap-2">
                <Input
                  className="font-mono"
                  placeholder="C:\path\to\plugin.wasm.sig.json"
                  value={pluginSignaturePath}
                  onChange={(e) => setPluginSignaturePath(e.target.value)}
                />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    void pickSignaturePath().then((p) => {
                      if (p) setPluginSignaturePath(p);
                    });
                  }}
                >
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
            <Field
              label={t("Expected public key (optional)")}
              hint={t("64-hex Ed25519 public key, or a path to a key/signature JSON containing `public_key`.")}
            >
              <div className="flex gap-2">
                <Input
                  className="font-mono"
                  placeholder={t("hex public key or key file path")}
                  value={pluginPublicKey}
                  onChange={(e) => setPluginPublicKey(e.target.value)}
                />
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => {
                    void pickPublicKeyPath().then((p) => {
                      if (p) setPluginPublicKey(p);
                    });
                  }}
                >
                  {t("Browse…")}
                </Button>
              </div>
            </Field>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[12px]">
              <thead>
                <tr className="border-b border-ink-700/60 text-[10.5px] uppercase tracking-wider text-slate-500">
                  <th className="px-4 py-2 font-medium">{t("Adapter")}</th>
                  <th className="px-3 py-2 font-medium">{t("Name")}</th>
                  <th className="px-3 py-2 font-medium">{t("Version")}</th>
                  <th className="px-3 py-2 font-medium">{t("Status")}</th>
                  <th className="px-3 py-2 font-medium">{t("Supported upstream versions")}</th>
                  <th className="px-3 py-2 font-medium">{t("Source reference")}</th>
                  <th className="px-3 py-2 font-medium">{t("Origin")}</th>
                  <th className="px-4 py-2 text-right font-medium">{t("Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {adapters.map((a) => (
                  <tr key={a.id} className="border-b border-ink-800/60 align-top">
                    <td className="px-4 py-2.5">
                      <AdapterBadge id={a.id} />
                    </td>
                    <td className="px-3 py-2.5 text-slate-200">{a.name}</td>
                    <td className="px-3 py-2.5 font-mono text-[11.5px] text-slate-400">{a.version}</td>
                    <td className="px-3 py-2.5">
                      <Badge tone={a.status === "stable" ? "success" : a.status === "beta" ? "warning" : "outline"}>{t(a.status)}</Badge>
                    </td>
                    <td className="px-3 py-2.5 font-mono text-[11.5px] text-slate-300">{a.supported_versions.join(", ")}</td>
                    <td className="max-w-[380px] px-3 py-2.5 text-[11.5px] text-slate-400">{a.source_reference}</td>
                    <td className="px-3 py-2.5">
                      {a.source === "wasm" ? (
                        <div className="space-y-1">
                          <Badge tone="purple">{t("wasm plugin")}</Badge>
                          <div className="max-w-[180px] break-all font-mono text-[10.5px] text-slate-500" title={a.sha256}>
                            sha256 {a.sha256 ? `${a.sha256.slice(0, 16)}…` : t("unknown")}
                          </div>
                        </div>
                      ) : (
                        <Badge tone="neutral">{t("built-in")}</Badge>
                      )}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {a.source === "wasm" ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          title={t("Unload this plugin")}
                          loading={pluginBusy === a.id}
                          onClick={() => void removeLoadedPlugin(a)}
                        >
                          <Trash2 className="h-3.5 w-3.5 text-rose-300/80" />
                        </Button>
                      ) : (
                        <span className="text-[11px] text-slate-600">—</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="space-y-1.5 border-t border-ink-700/50 px-4 py-2.5 text-[11px] leading-relaxed text-slate-500">
            <p>
              {t("Adapters recognise bundles from content (upstream manifests, markers and data layout) — never from filenames alone. An adapter that recognises a bundle but not its declared version rejects it explicitly; otherwise the Generic Archive fallback handles the bundle without inventing system fields.")}
            </p>
            <p>
              {t("WebAssembly plugins run in a")}{" "}
              <code className="mono rounded bg-ink-800 px-1 text-slate-400">wasmi</code>{" "}
              {t("sandbox with zero host imports, a fresh store per call, a memory ceiling, a fuel budget and host-side IR sanitisation (findings are always forced to")}{" "}
              <em>{t("Inferred")}</em>
              {t(", authenticity to")} <em>{t("not verified")}</em>
              {t("). Loaded plugins are remembered across restarts: on startup DiagHarbor re-reads the file, requires its SHA-256 to match the recorded value, and re-verifies the detached signature when one was supplied (a changed or unverifiable plugin is skipped, never loaded). Unsigned plugins are still accepted but are marked as unverified — only load")}{" "}
              <code className="mono rounded bg-ink-800 px-1 text-slate-400">.wasm</code>{" "}
              {t("files you trust. The call timeout is a soft wall-clock deadline backed by the fuel budget.")}
            </p>
          </div>
        </Panel>

        {/* Security posture */}
        <div className="grid gap-4 lg:grid-cols-2">
          <Panel>
            <PanelHeader title={t("Security posture")} subtitle={t("What DiagHarbor enforces")} icon={<Lock className="h-4 w-4" />} />
            <ul className="space-y-2 p-4 text-[12px] text-slate-400">
              {[
                "Bundles are read-only, streamed and never extracted to disk.",
                "Symlinks, hardlinks, FIFOs and devices inside archives are listed but never followed or opened.",
                "Path traversal, absolute paths, Windows ADS and reserved device names are rejected.",
                "Entry count, entry size, total size, nested depth and compression ratio are bounded to resist archive bombs.",
                "Imported file content is rendered as inert text — scripts, HTML and JavaScript are never executed.",
                "Exported HTML reports use inline CSS only, escape all bundle-derived data and carry a default-src 'none' CSP.",
                "Original bundles and manifests are protected from being overwritten by report output, even with overwrite enabled.",
                "No network calls, no telemetry and no automatic upload of diagnostic data.",
              ].map((line, i) => (
                <li key={i} className="flex gap-2">
                  <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-emerald-400" />
                  {t(line)}
                </li>
              ))}
              <li className="flex gap-2">
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400/80" />
                {t("Integrity verification (SHA-256) proves internal consistency only — it is not proof of authenticity or origin.")}
              </li>
            </ul>
          </Panel>

          <Panel>
            <PanelHeader title={t("About DiagHarbor")} icon={<Anchor className="h-4 w-4" />} />
            <div className="space-y-3 p-4 text-[12px] leading-relaxed text-slate-400">
              <div className="text-[15px] font-bold tracking-tight text-slate-100">DiagHarbor</div>
              <div className="text-[12px] text-harbor/90">{t("Every Diagnostic. One Workbench.")}</div>
              <p>
                {t("A universal, format-agnostic, privacy-first support bundle workbench. Import diagnostic bundles from many sources, normalise them into one epistemic Intermediate Representation, then explore, search, correlate, compare, verify, redact and report — entirely on your machine.")}
              </p>
              <div className="grid grid-cols-2 gap-2 pt-1 text-[11.5px]">
                <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
                  <div className="label">{t("Observed")}</div>
                  <div className="mt-0.5 text-slate-400">{t("Read directly from evidence with provenance.")}</div>
                </div>
                <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
                  <div className="label">{t("Inferred")}</div>
                  <div className="mt-0.5 text-slate-400">{t("Derived by deterministic parsers or rules.")}</div>
                </div>
                <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
                  <div className="label">{t("Unknown")}</div>
                  <div className="mt-0.5 text-slate-400">{t("Not established; never coerced to a known value.")}</div>
                </div>
                <div className="rounded-lg border border-ink-700/60 bg-ink-900/40 px-3 py-2">
                  <div className="label">{t("Loaded")}</div>
                  <div className="mt-0.5 text-slate-400">{formatDateTime(new Date().toISOString())}</div>
                </div>
              </div>
            </div>
          </Panel>
        </div>
      </div>
    </div>
  );
}
