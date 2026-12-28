import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  Braces,
  ChevronDown,
  ChevronRight,
  ChevronLeft,
  ChevronRight as ChevronRightIcon,
  Copy,
  File,
  FileCode2,
  FileJson,
  FileText,
  Folder,
  FolderOpen,
  FolderTree,
  Hash,
  Info,
  Link2,
  Search,
  ShieldAlert,
  X,
} from "lucide-react";
import type { PageProps } from "../App";
import {
  errorMessage,
  fileChunk,
  formatFile,
  getSettings,
  listEntries,
  searchBundle,
  searchPaths,
} from "../lib/api";
import { basename, cn, formatBytes, formatDateTime, formatNumber, formatUtc, shortenHash, titleCase } from "../lib/format";
import { useI18n } from "../lib/i18n";
import type {
  ExplorerEntry,
  FileChunk,
  FormattedFile,
  PathMatch,
  SearchHit,
  SearchResult,
} from "../types";
import { AdapterBadge, ParseStatusBadge, TrustBadge } from "../components/badges";
import { CodeView } from "../components/CodeView";
import { Badge, Banner, Button, EmptyState, Input, Panel, Select, Spinner } from "../components/ui";

// ---------------------------------------------------------------------------
// Tree model
// ---------------------------------------------------------------------------

interface TreeNode {
  name: string;
  path: string;
  kind: string;
  entry?: ExplorerEntry;
  children: TreeNode[];
}

function buildTree(entries: ExplorerEntry[]): TreeNode[] {
  const roots: TreeNode[] = [];
  const dirs = new Map<string, TreeNode>();

  const ensureDir = (path: string): TreeNode => {
    const existing = dirs.get(path);
    if (existing) return existing;
    const node: TreeNode = { name: basename(path), path, kind: "directory", children: [] };
    dirs.set(path, node);
    const idx = path.lastIndexOf("/");
    if (idx > 0) {
      ensureDir(path.slice(0, idx)).children.push(node);
    } else {
      roots.push(node);
    }
    return node;
  };

  for (const entry of entries) {
    const clean = entry.path.replace(/\/+$/, "");
    if (!clean) continue;
    if (entry.kind === "directory") {
      const node = ensureDir(clean);
      node.entry = entry;
    } else {
      const idx = clean.lastIndexOf("/");
      const node: TreeNode = { name: clean.slice(idx + 1), path: clean, kind: entry.kind, entry, children: [] };
      if (idx > 0) ensureDir(clean.slice(0, idx)).children.push(node);
      else roots.push(node);
    }
  }

  const sortNodes = (nodes: TreeNode[]) => {
    nodes.sort((a, b) => {
      const ad = a.kind === "directory" ? 0 : 1;
      const bd = b.kind === "directory" ? 0 : 1;
      if (ad !== bd) return ad - bd;
      return a.name.localeCompare(b.name);
    });
    for (const n of nodes) sortNodes(n.children);
  };
  sortNodes(roots);
  return roots;
}

function filterTree(nodes: TreeNode[], filter: string, category: string): TreeNode[] {
  const q = filter.trim().toLowerCase();
  const out: TreeNode[] = [];
  for (const node of nodes) {
    if (node.kind === "directory") {
      const children = filterTree(node.children, filter, category);
      if (children.length > 0) out.push({ ...node, children });
    } else if (node.entry) {
      const matchesText = q === "" || node.path.toLowerCase().includes(q);
      const matchesCategory = category === "all" || (node.entry.category ?? "") === category;
      if (matchesText && matchesCategory) out.push(node);
    }
  }
  return out;
}

function collectDirPaths(nodes: TreeNode[], acc: string[] = []): string[] {
  for (const n of nodes) {
    if (n.kind === "directory") {
      acc.push(n.path);
      collectDirPaths(n.children, acc);
    }
  }
  return acc;
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function HighlightedLine({ hit }: { hit: SearchHit }) {
  const parts = useMemo(() => {
    try {
      const encoder = new TextEncoder();
      const decoder = new TextDecoder();
      const bytes = encoder.encode(hit.line_text);
      const start = Math.max(0, Math.min(bytes.length, hit.match_start));
      const end = Math.max(start, Math.min(bytes.length, hit.match_end));
      return [
        decoder.decode(bytes.slice(0, start)),
        decoder.decode(bytes.slice(start, end)),
        decoder.decode(bytes.slice(end)),
      ];
    } catch {
      return [hit.line_text, "", ""];
    }
  }, [hit]);
  return (
    <span className="whitespace-pre-wrap break-all">
      {parts[0]}
      <mark className="rounded-sm bg-amber-400/30 px-0.5 text-amber-100">{parts[1]}</mark>
      {parts[2]}
    </span>
  );
}

function formatKindFor(path: string): "json" | "yaml" | "toml" | null {
  const lower = path.toLowerCase();
  if (lower.endsWith(".json")) return "json";
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) return "yaml";
  if (lower.endsWith(".toml")) return "toml";
  return null;
}

function countNewlines(text: string): number {
  let n = 0;
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) n += 1;
  }
  return n;
}

// ---------------------------------------------------------------------------
// Tree node component
// ---------------------------------------------------------------------------

function TreeRow({
  node,
  depth,
  expanded,
  onToggle,
  selectedPath,
  onSelect,
}: {
  node: TreeNode;
  depth: number;
  expanded: Set<string>;
  onToggle: (path: string) => void;
  selectedPath: string | null;
  onSelect: (path: string) => void;
}) {
  const { t } = useI18n();
  if (node.kind === "directory") {
    const open = expanded.has(node.path);
    return (
      <div>
        <button
          type="button"
          onClick={() => onToggle(node.path)}
          className="focus-ring flex w-full items-center gap-1 rounded-md py-[3px] pr-2 text-left text-[12px] text-slate-300 hover:bg-ink-800/70"
          style={{ paddingLeft: 6 + depth * 12 }}
        >
          {open ? (
            <ChevronDown className="h-3.5 w-3.5 shrink-0 text-slate-500" />
          ) : (
            <ChevronRight className="h-3.5 w-3.5 shrink-0 text-slate-500" />
          )}
          {open ? (
            <FolderOpen className="h-3.5 w-3.5 shrink-0 text-harbor/80" />
          ) : (
            <Folder className="h-3.5 w-3.5 shrink-0 text-harbor/70" />
          )}
          <span className="truncate">{node.name}</span>
          <span className="ml-auto pl-2 font-mono text-[10px] text-slate-600">{node.children.length}</span>
        </button>
        {open ? (
          <div>
            {node.children.map((child) => (
              <TreeRow
                key={child.path}
                node={child}
                depth={depth + 1}
                expanded={expanded}
                onToggle={onToggle}
                selectedPath={selectedPath}
                onSelect={onSelect}
              />
            ))}
          </div>
        ) : null}
      </div>
    );
  }
  const active = selectedPath === node.path;
  const Icon = node.kind === "symlink" ? Link2 : node.kind === "file" ? File : AlertTriangle;
  const size = node.entry?.size ?? 0;
  return (
    <button
      type="button"
      onClick={() => onSelect(node.path)}
      title={node.path}
      className={cn(
        "focus-ring flex w-full items-center gap-1.5 rounded-md py-[3px] pr-2 text-left text-[12px]",
        active ? "bg-harbor/12 text-sky-100" : "text-slate-400 hover:bg-ink-800/70 hover:text-slate-200",
        node.kind !== "file" && "italic",
      )}
      style={{ paddingLeft: 6 + depth * 12 + 16 }}
    >
      <Icon
        className={cn(
          "h-3.5 w-3.5 shrink-0",
          node.kind === "symlink" ? "text-amber-400/80" : active ? "text-harbor" : "text-slate-600",
        )}
      />
      <span className="truncate">{node.name}</span>
      {node.entry?.is_nested_archive ? (
        <span title={t("Nested archive — not extracted")} className="shrink-0 font-mono text-[9.5px] text-violet-300/80">
          ARC
        </span>
      ) : null}
      {node.kind === "file" ? (
        <span className="ml-auto shrink-0 pl-2 font-mono text-[10px] text-slate-600">{formatBytes(size)}</span>
      ) : null}
    </button>
  );
}

// ---------------------------------------------------------------------------
// Explorer page
// ---------------------------------------------------------------------------

export default function Explorer({ activeBundleId, bundles, explorerTarget, navigate }: PageProps) {
  const { t } = useI18n();
  const bundle = bundles.find((b) => b.summary.bundle_id === activeBundleId) ?? null;

  // Entries / tree
  const [entries, setEntries] = useState<ExplorerEntry[]>([]);
  const [loadingEntries, setLoadingEntries] = useState(false);
  const [treeFilter, setTreeFilter] = useState("");
  const [categoryFilter, setCategoryFilter] = useState("all");
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [collapsed, setCollapsed] = useState(false);

  // Viewer
  const [selectedPath, setSelectedPath] = useState<string | null>(null);
  const [chunk, setChunk] = useState<FileChunk | null>(null);
  const [chunkStartLine, setChunkStartLine] = useState(1);
  const [loadingChunk, setLoadingChunk] = useState(false);
  const [highlightLine, setHighlightLine] = useState<number | null>(null);
  const [historyDepth, setHistoryDepth] = useState(0);
  const [viewTab, setViewTab] = useState<"raw" | "formatted">("raw");
  const [formatted, setFormatted] = useState<FormattedFile | null>(null);
  const [formatError, setFormatError] = useState<string | null>(null);
  const [formatting, setFormatting] = useState(false);
  const [copied, setCopied] = useState(false);
  const historyRef = useRef<Array<{ offset: number; startLine: number }>>([]);
  const chunkKbRef = useRef(256);
  const selectedPathRef = useRef<string | null>(null);

  // Search
  const [searchMode, setSearchMode] = useState<"content" | "path">("content");
  const [query, setQuery] = useState("");
  const [regex, setRegex] = useState(false);
  const [caseSensitive, setCaseSensitive] = useState(false);
  const [contextLines, setContextLines] = useState("2");
  const [extFilter, setExtFilter] = useState("");
  const [pathFilter, setPathFilter] = useState("");
  const [searching, setSearching] = useState(false);
  const [searchResult, setSearchResult] = useState<SearchResult | null>(null);
  const [pathResults, setPathResults] = useState<PathMatch[] | null>(null);
  const [searchError, setSearchError] = useState<string | null>(null);
  const [resultsOpen, setResultsOpen] = useState(false);

  const [error, setError] = useState<string | null>(null);

  // Load user chunk-size preference once.
  useEffect(() => {
    getSettings()
      .then((settings) => {
        const kb = Number(settings.explorer_chunk_kb ?? "");
        if (Number.isFinite(kb) && kb >= 16 && kb <= 256) chunkKbRef.current = Math.floor(kb);
        const ctx = Number(settings.search_context_lines ?? "");
        if (Number.isInteger(ctx) && ctx >= 0 && ctx <= 50) setContextLines(String(ctx));
      })
      .catch(() => {
        // default 256 KiB remains in effect
      });
  }, []);

  // Reset when bundle changes / load entries.
  useEffect(() => {
    setSelectedPath(null);
    setChunk(null);
    setFormatted(null);
    setFormatError(null);
    setHighlightLine(null);
    setSearchResult(null);
    setPathResults(null);
    setResultsOpen(false);
    setSearchError(null);
    setError(null);
    historyRef.current = [];
    setHistoryDepth(0);
    selectedPathRef.current = null;
    if (!activeBundleId) {
      setEntries([]);
      return;
    }
    let cancelled = false;
    setLoadingEntries(true);
    listEntries(activeBundleId)
      .then((list) => {
        if (cancelled) return;
        setEntries(list);
        // Start with top-level directories expanded.
        const tree = buildTree(list);
        const top = tree.filter((n) => n.kind === "directory").map((n) => n.path);
        setExpanded(new Set(top));
      })
      .catch((err: unknown) => {
        if (!cancelled) setError(errorMessage(err));
      })
      .finally(() => {
        if (!cancelled) setLoadingEntries(false);
      });
    return () => {
      cancelled = true;
    };
  }, [activeBundleId]);

  const loadChunk = useCallback(
    async (path: string, offset: number, startLine: number, highlight: number | null) => {
      if (!activeBundleId) return;
      setLoadingChunk(true);
      setError(null);
      setHighlightLine(highlight);
      try {
        const result = await fileChunk(activeBundleId, path, offset, chunkKbRef.current * 1024);
        // Ignore stale responses if the user selected another file meanwhile.
        if (selectedPathRef.current !== path) return;
        setChunk(result);
        setChunkStartLine(startLine);
      } catch (err) {
        if (selectedPathRef.current === path) {
          setChunk(null);
          setError(errorMessage(err));
        }
      } finally {
        if (selectedPathRef.current === path) setLoadingChunk(false);
      }
    },
    [activeBundleId],
  );

  const selectFile = useCallback(
    (path: string, opts?: { offset?: number; line?: number }) => {
      selectedPathRef.current = path;
      setSelectedPath(path);
      setViewTab("raw");
      setFormatted(null);
      setFormatError(null);
      historyRef.current = [];
      setHistoryDepth(0);
      const offset = opts?.offset ?? 0;
      const line = opts?.line ?? (offset === 0 ? null : 1);
      void loadChunk(path, offset, opts?.line ?? 1, line);
      // Expand ancestors so the file is visible in the tree.
      const parts = path.split("/");
      setExpanded((prev) => {
        const next = new Set(prev);
        let acc = "";
        for (let i = 0; i < parts.length - 1; i += 1) {
          acc = acc ? `${acc}/${parts[i]}` : (parts[i] ?? "");
          if (acc) next.add(acc);
        }
        return next;
      });
    },
    [loadChunk],
  );

  // Jump target coming from Findings (or other pages).
  const lastNonceRef = useRef<number | null>(null);
  useEffect(() => {
    if (!explorerTarget || !activeBundleId) return;
    if (lastNonceRef.current === explorerTarget.nonce) return;
    lastNonceRef.current = explorerTarget.nonce;
    selectFile(explorerTarget.path, { line: explorerTarget.line });
  }, [explorerTarget, activeBundleId, selectFile]);

  const tree = useMemo(() => buildTree(entries), [entries]);
  const visibleTree = useMemo(() => filterTree(tree, treeFilter, categoryFilter), [tree, treeFilter, categoryFilter]);
  const filtering = treeFilter.trim() !== "" || categoryFilter !== "all";

  const effectiveExpanded = useMemo(() => {
    if (!filtering) return expanded;
    return new Set(collectDirPaths(visibleTree));
  }, [filtering, expanded, visibleTree]);

  const toggleDir = (path: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const categories = useMemo(() => {
    const set = new Set<string>();
    for (const e of entries) {
      if (e.kind === "file" && e.category) set.add(e.category);
    }
    return Array.from(set).sort();
  }, [entries]);

  const selectedEntry = useMemo(
    () => entries.find((e) => e.path === selectedPath) ?? null,
    [entries, selectedPath],
  );

  const selectedFormat = selectedPath ? formatKindFor(selectedPath) : null;

  const runFormat = useCallback(async () => {
    if (!activeBundleId || !selectedPath || !selectedFormat) return;
    setFormatting(true);
    setFormatError(null);
    try {
      const result = await formatFile(activeBundleId, selectedPath, selectedFormat);
      setFormatted(result);
    } catch (err) {
      setFormatted(null);
      setFormatError(errorMessage(err));
    } finally {
      setFormatting(false);
    }
  }, [activeBundleId, selectedPath, selectedFormat]);

  const switchTab = (tab: "raw" | "formatted") => {
    setViewTab(tab);
    if (tab === "formatted" && !formatted && selectedFormat) void runFormat();
  };

  const nextChunk = () => {
    if (!chunk || !selectedPath || chunk.eof) return;
    historyRef.current.push({ offset: chunk.offset, startLine: chunkStartLine });
    setHistoryDepth(historyRef.current.length);
    const nextStart = chunkStartLine + countNewlines(chunk.text);
    void loadChunk(selectedPath, chunk.next_offset, nextStart, null);
  };

  const prevChunk = () => {
    if (!selectedPath) return;
    const prev = historyRef.current.pop();
    setHistoryDepth(historyRef.current.length);
    if (!prev) return;
    void loadChunk(selectedPath, prev.offset, prev.startLine, null);
  };

  const copySha = async () => {
    const sha = chunk?.sha256 ?? selectedEntry?.sha256;
    if (!sha) return;
    try {
      await navigator.clipboard.writeText(sha);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // clipboard may be unavailable
    }
  };

  const runSearch = async () => {
    if (!activeBundleId) return;
    const q = query.trim();
    if (!q) {
      setSearchError(t("Enter a search query."));
      return;
    }
    setSearching(true);
    setSearchError(null);
    try {
      if (searchMode === "path") {
        const res = await searchPaths(activeBundleId, q, caseSensitive);
        setPathResults(res);
        setSearchResult(null);
      } else {
        const exts = extFilter
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean);
        const res = await searchBundle(activeBundleId, {
          query: q,
          regex,
          caseSensitive,
          contextLines: Math.max(0, Math.min(50, Number.parseInt(contextLines, 10) || 0)),
          maxHits: 500,
          pathFilter: pathFilter.trim() || null,
          extensions: exts,
        });
        setSearchResult(res);
        setPathResults(null);
      }
      setResultsOpen(true);
    } catch (err) {
      setSearchError(errorMessage(err));
    } finally {
      setSearching(false);
    }
  };

  const clearSearch = () => {
    setSearchResult(null);
    setPathResults(null);
    setSearchError(null);
    setResultsOpen(false);
  };

  const jumpToHit = (hit: SearchHit) => {
    selectFile(hit.path, { offset: hit.byte_offset, line: hit.line });
  };

  if (!bundle) {
    return (
      <div className="h-full p-5">
        <Panel className="h-full">
          <EmptyState
            className="h-full"
            icon={<FolderTree className="h-5 w-5" />}
            title={t("No bundle selected")}
            description={t("Import a support bundle to explore its files, logs and metadata. Nothing is loaded until you choose a bundle.")}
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

  const sha = chunk?.sha256 ?? selectedEntry?.sha256 ?? null;

  return (
    <div className="flex h-full min-h-0">
      {/* ---------------- Left: tree ---------------- */}
      <aside
        className={cn(
          "flex shrink-0 flex-col border-r border-ink-700/60 bg-ink-900/50",
          collapsed ? "w-9" : "w-[292px]",
        )}
      >
        {collapsed ? (
          <button
            type="button"
            className="focus-ring flex h-10 items-center justify-center text-slate-400 hover:text-harbor"
            title={t("Show file tree")}
            onClick={() => setCollapsed(false)}
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        ) : (
          <>
            <div className="flex items-center justify-between gap-2 border-b border-ink-700/60 px-3 py-2.5">
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-slate-200">
                  <FolderTree className="h-3.5 w-3.5 text-harbor" /> {t("Files")}
                  <span className="font-mono text-[11px] font-normal text-slate-500">({formatNumber(entries.length)})</span>
                </div>
                <div className="truncate text-[10.5px] text-slate-500" title={bundle.summary.title}>
                  {bundle.summary.title}
                </div>
              </div>
              <button
                type="button"
                className="focus-ring rounded-md p-1 text-slate-500 hover:bg-ink-800 hover:text-slate-200"
                title={t("Collapse tree")}
                onClick={() => setCollapsed(true)}
              >
                <ChevronLeft className="h-4 w-4" />
              </button>
            </div>
            <div className="space-y-2 border-b border-ink-700/60 p-2.5">
              <div className="relative">
                <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
                <Input
                  className="h-7 pl-7 text-[12px]"
                  placeholder={t("Filter paths…")}
                  value={treeFilter}
                  onChange={(e) => setTreeFilter(e.target.value)}
                />
              </div>
              <Select
                className="h-7 text-[11.5px]"
                value={categoryFilter}
                onChange={(e) => setCategoryFilter(e.target.value)}
                aria-label={t("Filter by category")}
              >
                <option value="all">{t("All categories")}</option>
                {categories.map((c) => (
                  <option key={c} value={c}>
                    {titleCase(c)}
                  </option>
                ))}
              </Select>
              <div className="flex items-center gap-1.5">
                <Badge tone="outline">{t("{count} files", { count: formatNumber(entries.filter((e) => e.kind === "file").length) })}</Badge>
                <Badge tone="outline">{formatBytes(bundle.summary.total_uncompressed_bytes)}</Badge>
                <AdapterBadge id={bundle.summary.adapter_id} />
              </div>
            </div>
            <div className="min-h-0 flex-1 overflow-auto py-1.5 pr-1">
              {loadingEntries ? (
                <Spinner label={t("Listing entries…")} />
              ) : visibleTree.length === 0 ? (
                <div className="px-4 py-6 text-center text-[12px] text-slate-500">
                  {entries.length === 0 ? t("This bundle has no entries.") : t("No paths match the filter.")}
                </div>
              ) : (
                visibleTree.map((node) => (
                  <TreeRow
                    key={node.path}
                    node={node}
                    depth={0}
                    expanded={effectiveExpanded}
                    onToggle={toggleDir}
                    selectedPath={selectedPath}
                    onSelect={(p) => selectFile(p)}
                  />
                ))
              )}
            </div>
            <div className="border-t border-ink-700/60 px-3 py-2 text-[10.5px] leading-relaxed text-slate-500">
              {t("Entries are read on demand from the archive. Nothing is extracted or executed.")}
            </div>
          </>
        )}
      </aside>

      {/* ---------------- Center: search + viewer ---------------- */}
      <section className="flex min-w-0 flex-1 flex-col">
        {/* Search bar */}
        <div className="shrink-0 space-y-2 border-b border-ink-700/60 bg-ink-900/40 px-3 py-2.5">
          <div className="flex flex-wrap items-center gap-2">
            <div className="flex overflow-hidden rounded-lg border border-ink-600/70">
              <button
                type="button"
                className={cn(
                  "px-2.5 py-1 text-[11.5px] font-medium transition-colors",
                  searchMode === "content" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
                )}
                onClick={() => setSearchMode("content")}
              >
                {t("Content & logs")}
              </button>
              <button
                type="button"
                className={cn(
                  "px-2.5 py-1 text-[11.5px] font-medium transition-colors",
                  searchMode === "path" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
                )}
                onClick={() => setSearchMode("path")}
              >
                {t("Paths")}
              </button>
            </div>
            <div className="relative min-w-[220px] flex-1">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500" />
              <Input
                className="h-8 pl-8 font-mono text-[12px]"
                placeholder={searchMode === "content" ? t("Search text across readable files…") : t("Search entry paths…")}
                value={query}
                spellCheck={false}
                onChange={(e) => setQuery(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") void runSearch();
                }}
              />
            </div>
            <Button variant="primary" size="sm" className="h-8" loading={searching} onClick={() => void runSearch()}>
              {t("Search")}
            </Button>
            {(searchResult || pathResults || searchError) && (
              <Button variant="ghost" size="sm" className="h-8" onClick={clearSearch} title={t("Clear results")}>
                <X className="h-3.5 w-3.5" />
              </Button>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[11.5px] text-slate-400">
            <label className="flex items-center gap-1.5">
              <input
                type="checkbox"
                className="h-3.5 w-3.5 accent-sky-400"
                checked={caseSensitive}
                onChange={(e) => setCaseSensitive(e.target.checked)}
              />
              {t("Case sensitive")}
            </label>
            {searchMode === "content" ? (
              <>
                <label className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 accent-sky-400"
                    checked={regex}
                    onChange={(e) => setRegex(e.target.checked)}
                  />
                  {t("Regex")}
                </label>
                <label className="flex items-center gap-1.5">
                  {t("Context")}
                  <Input
                    className="h-6 w-12 px-1.5 text-center font-mono text-[11px]"
                    value={contextLines}
                    inputMode="numeric"
                    onChange={(e) => setContextLines(e.target.value.replace(/[^0-9]/g, ""))}
                  />
                  {t("lines")}
                </label>
                <label className="flex items-center gap-1.5">
                  {t("Ext")}
                  <Input
                    className="h-6 w-24 px-1.5 font-mono text-[11px]"
                    placeholder="log,conf"
                    value={extFilter}
                    onChange={(e) => setExtFilter(e.target.value)}
                  />
                </label>
                <label className="flex items-center gap-1.5">
                  {t("Path contains")}
                  <Input
                    className="h-6 w-32 px-1.5 font-mono text-[11px]"
                    placeholder="var/log"
                    value={pathFilter}
                    onChange={(e) => setPathFilter(e.target.value)}
                  />
                </label>
              </>
            ) : null}
          </div>
          {searchError ? <Banner tone="error">{searchError}</Banner> : null}
        </div>

        {/* Search results */}
        {resultsOpen && (searchResult || pathResults) ? (
          <div className="max-h-[38%] shrink-0 overflow-auto border-b border-ink-700/60 bg-ink-950/50">
            <div className="sticky top-0 z-10 flex items-center justify-between gap-2 border-b border-ink-700/50 bg-ink-900/95 px-3 py-1.5 backdrop-blur">
              <div className="flex flex-wrap items-center gap-2 text-[11.5px] text-slate-400">
                {searchResult ? (
                  <>
                    <span className="font-semibold text-slate-200">{t("{count} hit(s)", { count: searchResult.hits.length })}</span>
                    <span>{t("for “{query}”", { query: searchResult.query })}</span>
                    <span>{t("· {count} files scanned", { count: formatNumber(searchResult.files_scanned) })}</span>
                    {searchResult.files_skipped_binary > 0 ? <span>{t("· {count} binary skipped", { count: searchResult.files_skipped_binary })}</span> : null}
                    {searchResult.truncated ? <Badge tone="warning">{t("truncated")}</Badge> : null}
                  </>
                ) : (
                  <>
                    <span className="font-semibold text-slate-200">{t("{count} path(s)", { count: pathResults?.length ?? 0 })}</span>
                    <span>{t("matching “{query}”", { query })}</span>
                  </>
                )}
              </div>
              <button
                type="button"
                className="focus-ring rounded p-1 text-slate-500 hover:bg-ink-800 hover:text-slate-200"
                onClick={() => setResultsOpen(false)}
                title={t("Hide results")}
              >
                <X className="h-3.5 w-3.5" />
              </button>
            </div>
            {searchResult ? (
              searchResult.hits.length === 0 ? (
                <div className="px-4 py-6 text-center text-[12px] text-slate-500">{t("No matches found.")}</div>
              ) : (
                <div className="divide-y divide-ink-800/70">
                  {searchResult.hits.map((hit, i) => (
                    <button
                      key={`${hit.path}:${hit.line}:${hit.byte_offset}:${i}`}
                      type="button"
                      onClick={() => jumpToHit(hit)}
                      className="block w-full px-3 py-2 text-left hover:bg-ink-800/50"
                    >
                      <div className="flex items-center gap-2 text-[11.5px]">
                        <FileText className="h-3.5 w-3.5 shrink-0 text-harbor/80" />
                        <span className="truncate font-mono text-slate-300">{hit.path}</span>
                        <span className="shrink-0 font-mono text-harbor">:{hit.line}</span>
                      </div>
                      <div className="mt-1 space-y-0.5 font-mono text-[11.5px]">
                        {hit.context_before.map((line, j) => (
                          <div key={`b-${j}`} className="truncate pl-5 text-slate-600">
                            {line || " "}
                          </div>
                        ))}
                        <div className="pl-5 text-slate-200">
                          <span className="mr-2 select-none text-slate-600">{hit.line}</span>
                          <HighlightedLine hit={hit} />
                        </div>
                        {hit.context_after.map((line, j) => (
                          <div key={`a-${j}`} className="truncate pl-5 text-slate-600">
                            {line || " "}
                          </div>
                        ))}
                      </div>
                    </button>
                  ))}
                </div>
              )
            ) : (
              <div className="divide-y divide-ink-800/70">
                {(pathResults ?? []).map((m) => (
                  <button
                    key={m.path}
                    type="button"
                    onClick={() => selectFile(m.path)}
                    className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-[12px] hover:bg-ink-800/50"
                  >
                    <FolderTree className="h-3.5 w-3.5 shrink-0 text-harbor/70" />
                    <span className="truncate font-mono text-slate-300">{m.path}</span>
                    <span className="ml-auto shrink-0 text-[10.5px] text-slate-500">
                      {m.kind} · {formatBytes(m.size)}
                    </span>
                  </button>
                ))}
              </div>
            )}
          </div>
        ) : null}

        {/* Viewer toolbar */}
        {selectedPath ? (
          <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-ink-700/60 bg-ink-900/30 px-3 py-2">
            <div className="flex min-w-0 flex-1 items-center gap-2">
              <FileCode2 className="h-4 w-4 shrink-0 shrink-0 text-harbor" />
              <span className="truncate font-mono text-[12px] text-slate-200" title={selectedPath}>
                {selectedPath}
              </span>
            </div>
            <div className="flex items-center overflow-hidden rounded-lg border border-ink-600/70 text-[11.5px]">
              <button
                type="button"
                className={cn(
                  "px-2.5 py-1 font-medium transition-colors",
                  viewTab === "raw" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
                )}
                onClick={() => switchTab("raw")}
              >
                {t("Raw")}
              </button>
              <button
                type="button"
                disabled={!selectedFormat}
                title={selectedFormat ? t("Pretty-print as {format}", { format: selectedFormat.toUpperCase() }) : t("Formatted view is available for JSON, YAML and TOML files")}
                className={cn(
                  "flex items-center gap-1 px-2.5 py-1 font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-40",
                  viewTab === "formatted" ? "bg-harbor/15 text-sky-200" : "text-slate-400 hover:bg-ink-800",
                )}
                onClick={() => switchTab("formatted")}
              >
                <Braces className="h-3 w-3" /> {t("Formatted")}
              </button>
            </div>
            {viewTab === "raw" && chunk && !chunk.is_binary ? (
              <div className="flex items-center gap-1">
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7"
                  disabled={historyDepth === 0 || loadingChunk}
                  onClick={prevChunk}
                  title={t("Previous chunk")}
                >
                  <ChevronLeft className="h-3.5 w-3.5" /> {t("Prev")}
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  className="h-7"
                  disabled={chunk.eof || loadingChunk}
                  onClick={nextChunk}
                  title={t("Next chunk")}
                >
                  {t("Next chunk")} <ChevronRightIcon className="h-3.5 w-3.5" />
                </Button>
              </div>
            ) : null}
            {highlightLine ? (
              <Badge tone="warning" title={t("Line focused from a finding or search result")}>
                {t("line {line}", { line: highlightLine })}
              </Badge>
            ) : null}
          </div>
        ) : null}

        {/* Viewer body */}
        <div className="min-h-0 flex-1 overflow-auto bg-ink-950/40">
          {error ? (
            <div className="p-4">
              <Banner tone="error" title={t("Cannot display entry")}>
                {error}
              </Banner>
            </div>
          ) : null}
          {!selectedPath ? (
            <EmptyState
              className="h-full"
              icon={<FileText className="h-5 w-5" />}
              title={t("Select a file to view its contents")}
              description={t("Use the tree on the left, or search across content and paths. Files are decoded as untrusted text and rendered without executing anything.")}
            />
          ) : loadingChunk && !chunk ? (
            <Spinner label={t("Reading entry…")} />
          ) : viewTab === "formatted" ? (
            <div className="flex h-full flex-col">
              {formatting ? (
                <Spinner label={t("Parsing and formatting document…")} />
              ) : formatError ? (
                <div className="p-4">
                  <Banner tone="warning" title={t("Document could not be formatted")}>
                    {formatError}
                    <div className="mt-1 text-[11.5px] opacity-80">
                      {t("The raw view remains available. Formatting is limited to 512 KiB and never guesses a schema.")}
                    </div>
                  </Banner>
                </div>
              ) : formatted ? (
                <>
                  <div className="flex shrink-0 items-center gap-2 border-b border-ink-700/50 px-3 py-1.5 text-[11px] text-slate-500">
                    <Badge tone="info">{formatted.format.toUpperCase()}</Badge>
                    <span>{t("Pretty-printed from parsed structure — comments and original ordering may differ from raw.")}</span>
                  </div>
                  <CodeView text={formatted.content} className="min-h-0 flex-1 font-mono text-[12px] leading-[1.55]" wrap />
                </>
              ) : null}
            </div>
          ) : chunk ? (
            <div className="flex h-full flex-col">
              {chunk.is_binary ? (
                <div className="p-3">
                  <Banner tone="info" title={t("Binary content")}>
                    {t("This entry is not valid text ({size}). A hexadecimal preview of the first bytes is shown; binary content is never interpreted or executed.", { size: formatBytes(chunk.total_size) })}
                  </Banner>
                  <pre className="code-surface mt-3 overflow-auto p-3 font-mono text-[11.5px] leading-[1.55] text-slate-300">
                    {chunk.hex_preview || t("(empty)")}
                  </pre>
                </div>
              ) : (
                <>
                  {chunk.had_encoding_errors ? (
                    <div className="shrink-0 p-2.5 pb-0">
                      <Banner tone="warning" title={t("Encoding errors in this chunk")}>
                        {t("Invalid byte sequences were replaced with U+FFFD (detected as {encoding}). The original bytes are unchanged.", { encoding: chunk.encoding })}
                      </Banner>
                    </div>
                  ) : null}
                  <div className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5 text-[11px] text-slate-500">
                    <span>
                      {t("Bytes")} <span className="font-mono text-slate-400">{formatNumber(chunk.offset)}</span>–
                      <span className="font-mono text-slate-400">{formatNumber(chunk.offset + chunk.returned_bytes)}</span> {t("of")}{" "}
                      <span className="font-mono text-slate-400">{formatNumber(chunk.total_size)}</span>
                    </span>
                    <span>· {chunk.encoding}</span>
                    {chunk.eof ? <Badge tone="outline">{t("end of file")}</Badge> : <Badge tone="info">{t("partial — more chunks available")}</Badge>}
                    {chunkStartLine !== 1 ? <span>{t("· lines shown from {line}", { line: formatNumber(chunkStartLine) })}</span> : null}
                    {highlightLine && chunkStartLine > 1 && highlightLine < chunkStartLine ? (
                      <span className="text-amber-300/80">{t("· highlight is outside this chunk")}</span>
                    ) : null}
                  </div>
                  <div className="min-h-0 flex-1 overflow-auto">
                    <CodeView
                      text={chunk.text}
                      startLine={chunkStartLine}
                      highlightLine={highlightLine}
                      className="font-mono text-[12px] leading-[1.55]"
                      wrap
                    />
                  </div>
                </>
              )}
            </div>
          ) : !error ? (
            <EmptyState
              icon={<FileText className="h-5 w-5" />}
              title={t("Nothing loaded")}
              description={t("Select a file or use search to inspect content.")}
            />
          ) : null}
        </div>
      </section>

      {/* ---------------- Right: metadata ---------------- */}
      <aside className="hidden w-[300px] shrink-0 flex-col overflow-y-auto border-l border-ink-700/60 bg-ink-900/50 lg:flex">
        <div className="border-b border-ink-700/60 px-3.5 py-2.5">
          <div className="flex items-center gap-1.5 text-[12.5px] font-semibold text-slate-200">
            <Info className="h-3.5 w-3.5 text-harbor" /> {t("Metadata")}
          </div>
          <div className="mt-0.5 text-[10.5px] text-slate-500">{t("From bundle IR and archive headers")}</div>
        </div>
        {selectedEntry ? (
          <div className="space-y-4 p-3.5">
            <div>
              <div className="label mb-1">{t("Path")}</div>
              <div className="break-all font-mono text-[11.5px] leading-relaxed text-slate-200">{selectedEntry.path}</div>
            </div>

            <div className="flex flex-wrap gap-1.5">
              <Badge tone={selectedEntry.kind === "file" ? "info" : "warning"}>{selectedEntry.kind}</Badge>
              {selectedEntry.category ? <Badge tone="neutral">{titleCase(selectedEntry.category)}</Badge> : null}
              {selectedEntry.parse_status ? <ParseStatusBadge status={selectedEntry.parse_status} /> : null}
              {selectedEntry.trust_state ? <TrustBadge trust={selectedEntry.trust_state} /> : null}
            </div>

            {selectedEntry.kind !== "file" ? (
              <Banner tone="warning" title={t("Not a regular file")}>
                {selectedEntry.kind === "symlink"
                  ? t("This entry is a symbolic link. DiagHarbor lists it but never follows or reads its target.")
                  : t("This entry is a special file (FIFO, device or other). It is listed but never opened.")}
              </Banner>
            ) : null}

            {selectedEntry.is_nested_archive ? (
              <Banner tone="info" title={t("Nested archive")}>
                {t("Archives inside the bundle are not extracted or recursed into. Download-free inspection stops at this entry to prevent archive bombs.")}
              </Banner>
            ) : null}

            <dl className="space-y-2.5 text-[11.5px]">
              <div className="flex justify-between gap-2">
                <dt className="text-slate-500">{t("Size")}</dt>
                <dd className="font-mono text-slate-200">{formatBytes(selectedEntry.size)}</dd>
              </div>
              {selectedEntry.compressed_size !== undefined ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">{t("Compressed")}</dt>
                  <dd className="font-mono text-slate-200">{formatBytes(selectedEntry.compressed_size)}</dd>
                </div>
              ) : null}
              {selectedEntry.modified ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">{t("Modified (UTC)")}</dt>
                  <dd className="text-right font-mono text-slate-200">{formatUtc(selectedEntry.modified)}</dd>
                </div>
              ) : null}
              {selectedEntry.modified_raw ? (
                <div>
                  <dt className="text-slate-500">{t("Raw modified value")}</dt>
                  <dd className="mt-0.5 break-all font-mono text-[11px] text-slate-400">{selectedEntry.modified_raw}</dd>
                </div>
              ) : null}
              {selectedEntry.encoding ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">{t("Encoding")}</dt>
                  <dd className="font-mono text-slate-200">{selectedEntry.encoding}</dd>
                </div>
              ) : null}
              {selectedEntry.log_event_count !== undefined ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-slate-500">{t("Parsed events")}</dt>
                  <dd className="font-mono text-slate-200">{formatNumber(selectedEntry.log_event_count)}</dd>
                </div>
              ) : null}
            </dl>

            {selectedEntry.had_encoding_errors ? (
              <div className="flex items-start gap-1.5 rounded-lg border border-amber-500/30 bg-amber-500/[0.07] p-2 text-[11.5px] text-amber-200">
                <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                {t("This file contained invalid byte sequences; they are shown as U+FFFD.")}
              </div>
            ) : null}

            <div>
              <div className="label mb-1 flex items-center gap-1">
                <Hash className="h-3 w-3" /> SHA-256
              </div>
              {sha ? (
                <div className="rounded-lg rounded-lg border border-ink-700/70 bg-ink-950/60 p-2">
                  <div className="break-all font-mono text-[10.5px] leading-relaxed text-slate-300">{sha}</div>
                  <div className="mt-1.5 flex items-center justify-between">
                    <span className="font-mono text-[10px] text-slate-600">{shortenHash(sha, 10)}</span>
                    <Button size="sm" variant="ghost" className="h-6 px-1.5" onClick={() => void copySha()}>
                      <Copy className="h-3 w-3" /> {copied ? t("Copied") : t("Copy")}
                    </Button>
                  </div>
                </div>
              ) : (
                <div className="text-[11.5px] text-slate-500">
                  {chunk && chunk.offset !== 0
                    ? t("Hashes are computed for the whole entry when the first chunk is loaded.")
                    : t("Not computed for this entry.")}
                </div>
              )}
            </div>

            {chunk ? (
              <dl className="space-y-1.5 rounded-lg border border-ink-700/60 bg-ink-900/50 p-2.5 text-[11px]">
                <div className="flex justify-between">
                  <dt className="text-slate-500">{t("Total size")}</dt>
                  <dd className="font-mono text-slate-300">{formatNumber(chunk.total_size)} B</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">{t("Chunk offset")}</dt>
                  <dd className="font-mono text-slate-300">{formatNumber(chunk.offset)} B</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">{t("Chunk bytes")}</dt>
                  <dd className="font-mono text-slate-300">{formatNumber(chunk.returned_bytes)} B</dd>
                </div>
                <div className="flex justify-between">
                  <dt className="text-slate-500">{t("Imported")}</dt>
                  <dd className="text-slate-300">{formatDateTime(bundle.summary.imported_at)}</dd>
                </div>
              </dl>
            ) : null}
          </div>
        ) : (
          <div className="flex-1 p-4">
            <div className="rounded-lg border border-dashed border-ink-700/70 p-4 text-[12px] leading-relaxed text-slate-500">
              {t("Select a file to see its size, category, parse status, encoding, trust state and SHA-256 hash.")}
            </div>
            <div className="mt-4 space-y-2 text-[11.5px] text-slate-500">
              <div className="flex items-start gap-2">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-400/80" />
                {t("Bundle content is untrusted. Scripts, HTML and JavaScript are never executed or rendered as active content.")}
              </div>
              <div className="flex items-start gap-2">
                <FileJson className="mt-0.5 h-3.5 w-3.5 shrink-0 text-harbor/80" />
                {t("JSON, YAML and TOML files can be viewed pretty-printed; raw bytes always remain one click away.")}
              </div>
            </div>
          </div>
        )}

        <div className="mt-auto border-t border-ink-700/60 px-3.5 py-2.5 text-[10.5px] leading-relaxed text-slate-500">
          <span className="text-slate-400">{t("Tip:")}</span>{" "}
          {t("click a line reference in Findings to jump straight to the raw evidence line.")}
        </div>
      </aside>
    </div>
  );
}
