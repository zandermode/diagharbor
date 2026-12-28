import { useMemo } from "react";
import { cn } from "../lib/format";
import { useI18n } from "../lib/i18n";

/**
 * Lightweight, injection-safe code/log viewer. Every line is rendered as a
 * React text node (never `dangerouslySetInnerHTML`), so bundle content cannot
 * execute scripts or load remote resources.
 */
export function CodeView({
  text,
  highlightLine,
  startLine = 1,
  className,
  maxLines = 20000,
  wrap = false,
}: {
  text: string;
  highlightLine?: number | null;
  /** Absolute 1-based line number of the first line (for chunked views). */
  startLine?: number;
  className?: string;
  maxLines?: number;
  wrap?: boolean;
}) {
  const { t } = useI18n();
  const lines = useMemo(() => {
    const all = text.split("\n");
    // Drop the trailing empty element produced by a final newline.
    if (all.length > 0 && all[all.length - 1] === "") all.pop();
    return all;
  }, [text]);

  const shown = lines.slice(0, maxLines);
  const hidden = lines.length - shown.length;

  if (lines.length === 0) {
    return (
      <div className={cn("code-surface p-4 text-slate-500", className)}>
        <span className="font-sans text-[12px]">{t("Empty file.")}</span>
      </div>
    );
  }

  return (
    <div className={cn("code-surface overflow-auto", className)}>
      <table className="w-full border-collapse">
        <tbody>
          {shown.map((line, index) => {
            const lineNo = startLine + index;
            const active = highlightLine === lineNo;
            return (
              <tr
                key={lineNo}
                className={cn(
                  "align-top",
                  active ? "bg-amber-400/10 outline outline-1 outline-amber-400/40" : "hover:bg-ink-800/40",
                )}
              >
                <td className="w-[1%] select-none border-r border-ink-700/50 px-2.5 py-0 text-right text-[11px] leading-[1.55] text-slate-600">
                  {lineNo}
                </td>
                <td
                  className={cn(
                    "px-3 py-0 text-slate-200",
                    wrap ? "whitespace-pre-wrap break-all" : "whitespace-pre",
                  )}
                >
                  {line.length > 0 ? line : " "}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {hidden > 0 ? (
        <div className="border-t border-ink-700/60 bg-ink-900/70 px-3 py-2 font-sans text-[11.5px] text-slate-500">
          {t("Rendering truncated: {count} additional lines are not displayed. Use the raw chunk controls or search to inspect the rest.", {
            count: hidden.toLocaleString(),
          })}
        </div>
      ) : null}
    </div>
  );
}

export function DiffLineView({
  lines,
  truncated,
}: {
  lines: Array<{ op: string; before_line?: number; after_line?: number; text: string }>;
  truncated?: boolean;
}) {
  const { t } = useI18n();
  return (
    <div className="code-surface overflow-auto">
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((line, i) => {
            const marker = line.op === "insert" ? "+" : line.op === "delete" ? "−" : " ";
            const cls =
              line.op === "insert"
                ? "bg-emerald-500/10 text-emerald-200"
                : line.op === "delete"
                  ? "bg-rose-500/10 text-rose-200"
                  : "text-slate-400";
            return (
              <tr key={i} className={cls}>
                <td className="w-[1%] select-none border-r border-ink-700/40 px-2 py-0 text-right text-[11px] text-slate-600">
                  {line.before_line ?? ""}
                </td>
                <td className="w-[1%] select-none border-r border-ink-700/40 px-2 py-0 text-right text-[11px] text-slate-600">
                  {line.after_line ?? ""}
                </td>
                <td className="w-[1%] select-none px-2 py-0 text-center font-semibold">{marker}</td>
                <td className="whitespace-pre px-2 py-0">{line.text.length > 0 ? line.text : " "}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {truncated ? (
        <div className="border-t border-ink-700/60 bg-ink-900/70 px-3 py-2 font-sans text-[11.5px] text-amber-300/90">
          {t("Line diff was truncated by the backend limit; the hashes above still show the file changed.")}
        </div>
      ) : null}
    </div>
  );
}
