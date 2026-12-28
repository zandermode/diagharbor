import type { ButtonHTMLAttributes, InputHTMLAttributes, ReactNode, SelectHTMLAttributes, TextareaHTMLAttributes } from "react";
import { AlertTriangle, CheckCircle2, Info, Loader2, XCircle } from "lucide-react";
import { cn } from "../lib/format";

// ---------------------------------------------------------------------------
// Button
// ---------------------------------------------------------------------------

type ButtonVariant = "primary" | "secondary" | "ghost" | "outline" | "danger";
type ButtonSize = "sm" | "md" | "icon";

const buttonVariants: Record<ButtonVariant, string> = {
  primary:
    "bg-harbor text-ink-950 hover:bg-harbor-soft active:bg-sky-400 font-semibold shadow-[0_0_0_1px_rgba(56,189,248,0.35),0_8px_24px_-12px_rgba(56,189,248,0.7)]",
  secondary: "bg-ink-750 text-slate-100 hover:bg-ink-700 border border-ink-600/70",
  ghost: "text-slate-300 hover:bg-ink-750/70 hover:text-slate-100",
  outline: "border border-ink-600/80 bg-transparent text-slate-200 hover:bg-ink-750/60 hover:border-ink-500",
  danger: "bg-rose-500/15 text-rose-300 border border-rose-500/40 hover:bg-rose-500/25",
};

const buttonSizes: Record<ButtonSize, string> = {
  sm: "h-7 px-2.5 text-[12px] gap-1.5 rounded-md",
  md: "h-9 px-3.5 text-[13px] gap-2 rounded-lg",
  icon: "h-8 w-8 rounded-lg justify-center",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  loading?: boolean;
}

export function Button({
  variant = "secondary",
  size = "md",
  loading = false,
  className,
  children,
  disabled,
  ...rest
}: ButtonProps) {
  return (
    <button
      type="button"
      className={cn(
        "focus-ring inline-flex select-none items-center justify-center whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-45",
        buttonVariants[variant],
        buttonSizes[size],
        className,
      )}
      disabled={disabled || loading}
      {...rest}
    >
      {loading ? <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden /> : null}
      {children}
    </button>
  );
}

// ---------------------------------------------------------------------------
// Panels
// ---------------------------------------------------------------------------

export function Panel({ className, children }: { className?: string; children: ReactNode }) {
  return <div className={cn("panel", className)}>{children}</div>;
}

export function PanelHeader({
  title,
  subtitle,
  icon,
  actions,
  className,
}: {
  title: ReactNode;
  subtitle?: ReactNode;
  icon?: ReactNode;
  actions?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("panel-header", className)}>
      <div className="flex min-w-0 items-center gap-2.5">
        {icon ? <span className="text-harbor">{icon}</span> : null}
        <div className="min-w-0">
          <div className="truncate text-[13px] font-semibold text-slate-100">{title}</div>
          {subtitle ? <div className="truncate text-[11.5px] text-slate-500">{subtitle}</div> : null}
        </div>
      </div>
      {actions ? <div className="flex shrink-0 items-center gap-2">{actions}</div> : null}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Badge
// ---------------------------------------------------------------------------

export type BadgeTone = "neutral" | "info" | "success" | "warning" | "danger" | "purple" | "outline";

const badgeTones: Record<BadgeTone, string> = {
  neutral: "bg-ink-700/70 text-slate-300 border-ink-600/70",
  info: "bg-sky-500/12 text-sky-300 border-sky-500/30",
  success: "bg-emerald-500/12 text-emerald-300 border-emerald-500/30",
  warning: "bg-amber-500/12 text-amber-300 border-amber-500/30",
  danger: "bg-rose-500/12 text-rose-300 border-rose-500/30",
  purple: "bg-violet-500/12 text-violet-300 border-violet-500/30",
  outline: "bg-transparent text-slate-400 border-ink-600/70",
};

export function Badge({
  tone = "neutral",
  className,
  children,
  title,
}: {
  tone?: BadgeTone;
  className?: string;
  children: ReactNode;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex items-center gap-1 whitespace-nowrap rounded-md border px-1.5 py-0.5 text-[10.5px] font-medium uppercase tracking-[0.04em]",
        badgeTones[tone],
        className,
      )}
    >
      {children}
    </span>
  );
}

// ---------------------------------------------------------------------------
// Form controls
// ---------------------------------------------------------------------------

export function Input({ className, ...rest }: InputHTMLAttributes<HTMLInputElement>) {
  return (
    <input
      className={cn(
        "focus-ring h-8 w-full rounded-lg border border-ink-600/70 bg-ink-950/70 px-2.5 text-[12.5px] text-slate-100 placeholder:text-slate-600 transition-colors hover:border-ink-500 focus:border-harbor/60 disabled:opacity-50",
        className,
      )}
      {...rest}
    />
  );
}

export function Textarea({ className, ...rest }: TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <textarea
      className={cn(
        "focus-ring w-full rounded-lg border border-ink-600/70 bg-ink-950/70 px-2.5 py-2 font-mono text-[12px] text-slate-100 placeholder:text-slate-600 transition-colors hover:border-ink-500 focus:border-harbor/60 disabled:opacity-50",
        className,
      )}
      {...rest}
    />
  );
}

export function Select({ className, children, ...rest }: SelectHTMLAttributes<HTMLSelectElement>) {
  return (
    <select
      className={cn(
        "focus-ring h-8 w-full rounded-lg border border-ink-600/70 bg-ink-950/80 px-2 text-[12.5px] text-slate-100 transition-colors hover:border-ink-500 focus:border-harbor/60 disabled:opacity-50",
        className,
      )}
      {...rest}
    >
      {children}
    </select>
  );
}

export function Checkbox({
  checked,
  onChange,
  label,
  description,
  disabled,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  label: ReactNode;
  description?: ReactNode;
  disabled?: boolean;
}) {
  return (
    <label
      className={cn(
        "group flex cursor-pointer items-start gap-2.5 rounded-lg border border-transparent px-2 py-1.5 transition-colors hover:border-ink-700/70 hover:bg-ink-800/40",
        disabled && "cursor-not-allowed opacity-50",
      )}
    >
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 h-3.5 w-3.5 shrink-0 cursor-pointer appearance-none rounded border border-ink-500 bg-ink-950 checked:border-harbor checked:bg-harbor focus-visible:outline focus-visible:outline-2 focus-visible:outline-harbor/50"
      />
      <span className="min-w-0">
        <span className="block text-[12.5px] text-slate-200">{label}</span>
        {description ? <span className="mt-0.5 block text-[11.5px] text-slate-500">{description}</span> : null}
      </span>
    </label>
  );
}

export function Field({
  label,
  hint,
  children,
  className,
}: {
  label: ReactNode;
  hint?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <label className={cn("block", className)}>
      <span className="label mb-1.5 block">{label}</span>
      {children}
      {hint ? <span className="mt-1 block text-[11.5px] text-slate-500">{hint}</span> : null}
    </label>
  );
}

// ---------------------------------------------------------------------------
// Feedback
// ---------------------------------------------------------------------------

const bannerTones = {
  error: { box: "border-rose-500/35 bg-rose-500/10 text-rose-200", Icon: XCircle },
  warning: { box: "border-amber-500/35 bg-amber-500/10 text-amber-200", Icon: AlertTriangle },
  info: { box: "border-sky-500/35 bg-sky-500/10 text-sky-200", Icon: Info },
  success: { box: "border-emerald-500/35 bg-emerald-500/10 text-emerald-200", Icon: CheckCircle2 },
} as const;

export function Banner({
  tone = "info",
  title,
  children,
  className,
  actions,
}: {
  tone?: keyof typeof bannerTones;
  title?: ReactNode;
  children?: ReactNode;
  className?: string;
  actions?: ReactNode;
}) {
  const { box, Icon } = bannerTones[tone];
  return (
    <div className={cn("flex items-start gap-2.5 rounded-lg border px-3 py-2.5 text-[12.5px]", box, className)} role="alert">
      <Icon className="mt-0.5 h-4 w-4 shrink-0" aria-hidden />
      <div className="min-w-0 flex-1">
        {title ? <div className="font-semibold">{title}</div> : null}
        {children ? <div className={cn("break-words", title && "mt-0.5 opacity-90")}>{children}</div> : null}
      </div>
      {actions ? <div className="shrink-0">{actions}</div> : null}
    </div>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
  className,
}: {
  icon?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-center justify-center px-6 py-12 text-center", className)}>
      {icon ? (
        <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl rounded-xl border border-ink-700/70 bg-ink-800/60 text-slate-500">
          {icon}
        </div>
      ) : null}
      <div className="text-[13.5px] font-semibold text-slate-200">{title}</div>
      {description ? <div className="mt-1 max-w-md text-[12px] text-slate-500">{description}</div> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function Spinner({ label, className }: { label?: string; className?: string }) {
  return (
    <div className={cn("flex items-center justify-center gap-2 py-8 text-[12px] text-slate-500", className)}>
      <Loader2 className="h-4 w-4 animate-spin text-harbor" aria-hidden />
      {label ?? "Loading…"}
    </div>
  );
}

export function StatTile({
  label,
  value,
  hint,
  icon,
  tone = "neutral",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  tone?: BadgeTone;
}) {
  const toneText: Record<BadgeTone, string> = {
    neutral: "text-slate-100",
    info: "text-sky-300",
    success: "text-emerald-300",
    warning: "text-amber-300",
    danger: "text-rose-300",
    purple: "text-violet-300",
    outline: "text-slate-300",
  };
  return (
    <div className="panel relative overflow-hidden p-4">
      <div className="flex items-start justify-between gap-3">
        <div className="label">{label}</div>
        {icon ? <span className="text-slate-500">{icon}</span> : null}
      </div>
      <div className={cn("mt-2 font-mono text-[24px] font-semibold leading-none tracking-tight", toneText[tone])}>
        {value}
      </div>
      {hint ? <div className="mt-2 text-[11.5px] text-slate-500">{hint}</div> : null}
    </div>
  );
}

export function Kbd({ children }: { children: ReactNode }) {
  return (
    <kbd className="rounded border border-ink-600/70 bg-ink-800 px-1.5 py-0.5 font-mono text-[10.5px] text-slate-400">
      {children}
    </kbd>
  );
}
