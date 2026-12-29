import { useI18n } from "../lib/i18n";
import { Badge, type BadgeTone } from "./ui";

const severityTone: Record<string, BadgeTone> = {
  critical: "danger",
  error: "danger",
  warning: "warning",
  info: "info",
  debug: "neutral",
  unknown: "outline",
};

export function SeverityBadge({ severity }: { severity: string }) {
  const { t } = useI18n();
  return <Badge tone={severityTone[severity] ?? "neutral"}>{t(severity)}</Badge>;
}

const kindTone: Record<string, BadgeTone> = {
  error: "danger",
  warning: "warning",
  info: "info",
  debug: "neutral",
  system: "purple",
  network: "info",
  security: "danger",
  process: "purple",
  service: "success",
};

export function KindBadge({ kind }: { kind: string }) {
  const { t } = useI18n();
  return <Badge tone={kindTone[kind] ?? "neutral"}>{t(kind)}</Badge>;
}

const changeTone: Record<string, BadgeTone> = {
  added: "success",
  removed: "danger",
  modified: "warning",
  unchanged: "neutral",
  unknown: "outline",
};

export function ChangeBadge({ change }: { change: string }) {
  const { t } = useI18n();
  return <Badge tone={changeTone[change] ?? "neutral"}>{t(change)}</Badge>;
}

const trustTone: Record<string, BadgeTone> = {
  observed: "success",
  inferred: "info",
  unknown: "outline",
};

export function TrustBadge({ trust }: { trust: string }) {
  const { t } = useI18n();
  return (
    <Badge
      tone={trustTone[trust] ?? "outline"}
      title={
        trust === "observed"
          ? t("Directly read from source evidence")
          : trust === "inferred"
            ? t("Derived by a deterministic rule or parser — not a direct observation")
            : t("Cannot be established from the available evidence")
      }
    >
      {t(trust)}
    </Badge>
  );
}

const parseTone: Record<string, BadgeTone> = {
  parsed: "success",
  partial: "warning",
  unparsed: "neutral",
  failed: "danger",
  pending: "outline",
};

export function ParseStatusBadge({ status }: { status?: string }) {
  const { t } = useI18n();
  if (!status) return <Badge tone="outline">{t("unknown")}</Badge>;
  return <Badge tone={parseTone[status] ?? "neutral"}>{t(status)}</Badge>;
}

export function AdapterBadge({ id }: { id: string }) {
  const tone: BadgeTone =
    id === "sosreport" || id === "supportconfig" || id === "replicated"
      ? "info"
      : id === "devdiag" || id === "repropack" || id === "diagharbor-collect"
        ? "purple"
        : "neutral";
  return <Badge tone={tone}>{id}</Badge>;
}

export function AuthenticityBadge({ status }: { status: string }) {
  const { t } = useI18n();
  return (
    <Badge tone={status === "not_verified" ? "outline" : "warning"} title={t("Integrity is not authenticity")}>
      {status === "not_verified" ? t("origin not verified") : t(status)}
    </Badge>
  );
}

export function CheckStatusBadge({ status }: { status: string }) {
  const { t } = useI18n();
  const tone: BadgeTone =
    status === "ok" ? "success" : status === "mismatch" || status === "unreadable" ? "danger" : "warning";
  return <Badge tone={tone}>{t(status)}</Badge>;
}
