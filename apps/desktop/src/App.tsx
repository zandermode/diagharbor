import { lazy, Suspense, useCallback, useEffect, useMemo, useState } from "react";
import {
  Anchor,
  Archive,
  BookOpen,
  Clock3,
  FileText,
  FolderTree,
  GitCompareArrows,
  GitMerge,
  LayoutDashboard,
  PackagePlus,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  WifiOff,
} from "lucide-react";
import { errorMessage, getAppInfo, listBundles } from "./lib/api";
import { cn } from "./lib/format";
import { LANGUAGES, useI18n, type Language } from "./lib/i18n";
import type { AppInfo, PageId, StoredBundle } from "./types";
import { Badge, Banner, Button, Select, Spinner } from "./components/ui";

// Pages are code-split so the initial window only loads the dashboard and shell.
const Dashboard = lazy(() => import("./pages/Dashboard"));
const ImportPage = lazy(() => import("./pages/ImportPage"));
const Explorer = lazy(() => import("./pages/Explorer"));
const TimelinePage = lazy(() => import("./pages/TimelinePage"));
const Compare = lazy(() => import("./pages/Compare"));
const Findings = lazy(() => import("./pages/Findings"));
const Nested = lazy(() => import("./pages/Nested"));
const Merge = lazy(() => import("./pages/Merge"));
const Notebooks = lazy(() => import("./pages/Notebooks"));
const Reports = lazy(() => import("./pages/Reports"));
const Evidence = lazy(() => import("./pages/Evidence"));
const Settings = lazy(() => import("./pages/Settings"));

export interface ExplorerTarget {
  path: string;
  line?: number;
  nonce: number;
}

export interface PageProps {
  bundles: StoredBundle[];
  activeBundleId: string | null;
  setActiveBundleId: (id: string | null) => void;
  refreshBundles: () => Promise<void>;
  navigate: (page: PageId, opts?: { explorerPath?: string; explorerLine?: number; bundleId?: string }) => void;
  explorerTarget: ExplorerTarget | null;
  appInfo: AppInfo | null;
}

const NAV: Array<{ id: PageId; label: string; icon: typeof LayoutDashboard; hint: string }> = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard, hint: "Workspace overview" },
  { id: "import", label: "Import", icon: PackagePlus, hint: "Import a support bundle" },
  { id: "explorer", label: "Explorer", icon: FolderTree, hint: "Browse files and search" },
  { id: "timeline", label: "Timeline", icon: Clock3, hint: "Merged event timeline" },
  { id: "compare", label: "Compare", icon: GitCompareArrows, hint: "Before / after bundle diff" },
  { id: "findings", label: "Findings", icon: ShieldAlert, hint: "Deterministic rule findings" },
  { id: "nested", label: "Nested", icon: Archive, hint: "Inspect nested archives in memory" },
  { id: "merge", label: "Merge", icon: GitMerge, hint: "Cross-host timeline correlation" },
  { id: "notebooks", label: "Notebooks", icon: BookOpen, hint: "Saved deterministic queries" },
  { id: "reports", label: "Reports", icon: FileText, hint: "Redact and export reports" },
  { id: "evidence", label: "Evidence", icon: ShieldCheck, hint: "Manifests and signed verification" },
  { id: "settings", label: "Settings", icon: SettingsIcon, hint: "Local data and preferences" },
];

const PAGE_META: Record<PageId, { title: string; subtitle: string }> = {
  dashboard: { title: "Dashboard", subtitle: "Local workspace overview and recent imports" },
  import: { title: "Import", subtitle: "Open a diagnostic bundle; parsing happens entirely on this machine" },
  explorer: { title: "Explorer", subtitle: "File tree, safe content viewer, metadata and search" },
  timeline: { title: "Timeline", subtitle: "UTC-normalized events with explicit-zone timestamps only" },
  compare: { title: "Compare", subtitle: "Structured and line-level diff between two imported bundles" },
  findings: { title: "Findings", subtitle: "Rule-based signals marked Inferred — verify against raw evidence" },
  nested: { title: "Nested archives", subtitle: "Open nested ZIP/7z/TAR/TAR.GZ/TAR.XZ entries in memory with explicit budgets" },
  merge: { title: "Merge", subtitle: "Merge bundles into one UTC timeline and correlate events across hosts" },
  notebooks: { title: "Notebooks", subtitle: "Saved declarative queries run deterministically against the active bundle" },
  reports: { title: "Reports", subtitle: "Redaction preview and standalone offline exports" },
  evidence: { title: "Evidence", subtitle: "SHA-256 manifests, verification and optional Ed25519 signatures" },
  settings: { title: "Settings", subtitle: "Local storage, adapters and privacy posture" },
};

const ACTIVE_KEY = "diagharbor.activeBundle";

export default function App() {
  const { language, setLanguage, t } = useI18n();
  const [page, setPage] = useState<PageId>("dashboard");
  const [bundles, setBundles] = useState<StoredBundle[]>([]);
  const [activeBundleId, setActiveBundleIdState] = useState<string | null>(() => {
    try {
      return window.localStorage.getItem(ACTIVE_KEY);
    } catch {
      return null;
    }
  });
  const [appInfo, setAppInfo] = useState<AppInfo | null>(null);
  const [loading, setLoading] = useState(true);
  const [bootError, setBootError] = useState<string | null>(null);
  const [explorerTarget, setExplorerTarget] = useState<ExplorerTarget | null>(null);

  const setActiveBundleId = useCallback((id: string | null) => {
    setActiveBundleIdState(id);
    try {
      if (id) window.localStorage.setItem(ACTIVE_KEY, id);
      else window.localStorage.removeItem(ACTIVE_KEY);
    } catch {
      // localStorage may be unavailable; selection still works for this session.
    }
  }, []);

  const refreshBundles = useCallback(async () => {
    const list = await listBundles();
    setBundles(list);
    setActiveBundleIdState((current) => {
      const valid = current && list.some((b) => b.summary.bundle_id === current);
      const next = valid ? current : (list[0]?.summary.bundle_id ?? null);
      try {
        if (next) window.localStorage.setItem(ACTIVE_KEY, next);
        else window.localStorage.removeItem(ACTIVE_KEY);
      } catch {
        // ignore storage errors
      }
      return next;
    });
  }, []);

  const boot = useCallback(async () => {
    setLoading(true);
    setBootError(null);
    try {
      const info = await getAppInfo();
      setAppInfo(info);
      await refreshBundles();
    } catch (err) {
      setBootError(errorMessage(err));
    } finally {
      setLoading(false);
    }
  }, [refreshBundles]);

  useEffect(() => {
    void boot();
  }, [boot]);

  const navigate = useCallback(
    (next: PageId, opts?: { explorerPath?: string; explorerLine?: number; bundleId?: string }) => {
      if (opts?.bundleId) setActiveBundleId(opts.bundleId);
      if (opts?.explorerPath) {
        setExplorerTarget({ path: opts.explorerPath, line: opts.explorerLine, nonce: Date.now() });
      }
      setPage(next);
    },
    [setActiveBundleId],
  );

  const activeBundle = useMemo(
    () => bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null,
    [bundles, activeBundleId],
  );

  const pageProps: PageProps = {
    bundles,
    activeBundleId,
    setActiveBundleId,
    refreshBundles,
    navigate,
    explorerTarget,
    appInfo,
  };

  if (loading) {
    return (
      <div className="flex h-full items-center justify-center">
        <Spinner label={t("Connecting to the local DiagHarbor backend…")} />
      </div>
    );
  }

  if (bootError) {
    return (
      <div className="flex h-full items-center justify-center p-8">
        <div className="panel w-full max-w-xl p-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-rose-500/40 bg-rose-500/10 text-rose-300">
              <WifiOff className="h-5 w-5" />
            </div>
            <div>
              <div className="text-[15px] font-semibold text-slate-100">{t("Desktop backend not connected")}</div>
              <div className="text-[12px] text-slate-500">
                {t("The UI has no mock data: every view reads from the local Rust backend.")}
              </div>
            </div>
          </div>
          <Banner tone="error" className="mt-4" title={t("Backend call failed")}>
            {bootError}
          </Banner>
          <p className="mt-4 text-[12.5px] text-slate-400">
            {t("Launch the desktop application with")} <code className="mono rounded bg-ink-800 px-1.5 py-0.5">npm run tauri dev</code>{" "}
            {t("(or the installed DiagHarbor app). Opening the Vite dev server in a plain browser has no Tauri IPC bridge.")}
          </p>
          <div className="mt-4">
            <Button variant="primary" onClick={() => void boot()}>
              {t("Retry connection")}
            </Button>
          </div>
        </div>
      </div>
    );
  }

  const meta = PAGE_META[page];

  return (
    <div className="flex h-full min-h-0">
      {/* Sidebar */}
      <aside className="flex w-[228px] shrink-0 flex-col border-r border-ink-700/60 bg-ink-900/80">
        <div className="flex items-center gap-3 border-b border-ink-700/60 px-4 py-4">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl bg-gradient-to-br from-harbor to-emerald-400 text-ink-950 shadow-[0_8px_24px_-10px_rgba(56,189,248,0.8)]">
            <Anchor className="h-5 w-5" strokeWidth={2.4} />
          </div>
          <div className="min-w-0">
            <div className="text-[14.5px] font-bold tracking-tight text-slate-50">DiagHarbor</div>
            <div className="truncate text-[10.5px] text-slate-500">{t("Every Diagnostic. One Workbench.")}</div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto p-2.5" aria-label={t("Primary")}>
          {NAV.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            const count =
              item.id === "dashboard"
                ? bundles.length
                : item.id === "findings" && activeBundle
                  ? activeBundle.summary.finding_count
                  : null;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setPage(item.id)}
                className={cn(
                  "focus-ring group flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[12.5px] transition-colors",
                  active
                    ? "bg-harbor/10 text-sky-200 shadow-[inset_2px_0_0_0_#38bdf8]"
                    : "text-slate-400 hover:bg-ink-800/70 hover:text-slate-200",
                )}
                aria-current={active ? "page" : undefined}
              >
                <Icon className={cn("h-4 w-4 shrink-0", active ? "text-harbor" : "text-slate-500 group-hover:text-slate-300")} />
                <span className="flex-1 font-medium" title={t(item.hint)}>{t(item.label)}</span>
                {count !== null ? (
                  <span className="rounded-md bg-ink-800 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-400">{count}</span>
                ) : null}
              </button>
            );
          })}
        </nav>

        <div className="space-y-2.5 border-t border-ink-700/60 p-3.5">
          <div className="flex items-center gap-2 rounded-lg border border-emerald-500/25 bg-emerald-500/[0.07] px-2.5 py-2">
            <ShieldCheck className="h-4 w-4 shrink-0 text-emerald-300" />
            <div className="min-w-0">
              <div className="text-[11.5px] font-semibold text-emerald-200">{t("Local only")}</div>
              <div className="text-[10.5px] text-emerald-200/60">{t("No uploads · no telemetry")}</div>
            </div>
          </div>
          <div className="flex items-center justify-between gap-2 px-1">
            <span className="text-[10.5px] text-slate-500">{t("Language")}</span>
            <Select
              aria-label={t("Language")}
              className="h-7 w-[122px] text-[11px]"
              value={language}
              onChange={(e) => setLanguage(e.target.value as Language)}
            >
              {LANGUAGES.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.label}
                </option>
              ))}
            </Select>
          </div>
          <div className="flex items-center justify-between px-1 text-[10.5px] text-slate-600">
            <span>{appInfo?.name ?? "DiagHarbor"} v{appInfo?.version ?? "0.1.0"}</span>
            <span className="font-mono">{appInfo?.platform ?? ""}</span>
          </div>
        </div>
      </aside>

      {/* Main */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex h-[58px] shrink-0 items-center justify-between gap-4 border-b border-ink-700/60 bg-ink-900/60 px-5 backdrop-blur">
          <div className="min-w-0">
            <h1 className="truncate text-[15px] font-semibold tracking-tight text-slate-100">{t(meta.title)}</h1>
            <p className="truncate text-[11.5px] text-slate-500">{t(meta.subtitle)}</p>
          </div>
          <div className="flex shrink-0 items-center gap-2.5">
            {bundles.length === 0 ? (
              <Badge tone="outline">{t("no bundles imported")}</Badge>
            ) : (
              <div className="flex items-center gap-2">
                <span className="label hidden xl:inline">{t("Active bundle")}</span>
                <Select
                  aria-label={t("Active bundle")}
                  className="h-8 w-[300px] text-[12px]"
                  value={activeBundleId ?? ""}
                  onChange={(e) => setActiveBundleId(e.target.value || null)}
                >
                  {bundles.map((b) => (
                    <option key={b.summary.bundle_id} value={b.summary.bundle_id}>
                      {t("{title} · {adapter} · {events} events", {
                        title: b.summary.title,
                        adapter: b.summary.adapter_id,
                        events: b.summary.event_count,
                      })}
                    </option>
                  ))}
                </Select>
              </div>
            )}
            {activeBundle ? <Badge tone="info" title={t("Adapter that parsed the active bundle")}>{activeBundle.summary.adapter_id}</Badge> : null}
          </div>
        </header>

        <main className="min-h-0 flex-1 overflow-hidden">
          <Suspense fallback={<Spinner label={t("Loading…")} />}>
            {page === "dashboard" ? <Dashboard {...pageProps} /> : null}
            {page === "import" ? <ImportPage {...pageProps} /> : null}
            {page === "explorer" ? <Explorer {...pageProps} /> : null}
            {page === "timeline" ? <TimelinePage {...pageProps} /> : null}
            {page === "compare" ? <Compare {...pageProps} /> : null}
            {page === "findings" ? <Findings {...pageProps} /> : null}
            {page === "nested" ? <Nested {...pageProps} /> : null}
            {page === "merge" ? <Merge {...pageProps} /> : null}
            {page === "notebooks" ? <Notebooks {...pageProps} /> : null}
            {page === "reports" ? <Reports {...pageProps} /> : null}
            {page === "evidence" ? <Evidence {...pageProps} /> : null}
            {page === "settings" ? <Settings {...pageProps} /> : null}
          </Suspense>
        </main>
      </div>
    </div>
  );
}
