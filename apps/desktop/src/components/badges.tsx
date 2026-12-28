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
  return <Badge tone={severityTone[severity] ?? "neutral"}>{severity}</Badge>;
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
  return <Badge tone={kindTone[kind] ?? "neutral"}>{kind}</Badge>;
}

const changeTone: Record<string, BadgeTone> = {
  added: "success",
  removed: "danger",
  modified: "warning",
  unchanged: "neutral",
  unknown: "outline",
};

export function ChangeBadge({ change }: { change: string }) {
  return <Badge tone={changeTone[change] ?? "neutral"}>{change}</Badge>;
}

const trustTone: Record<string, BadgeTone> = {
  observed: "success",
  inferred: "info",
  unknown: "outline",
};

export function TrustBadge({ trust }: { trust: string }) {
  return (
    <Badge
      tone={trustTone[trust] ?? "outline"}
      title={
        trust === "observed"
          ? "Directly read from source evidence"
          : trust === "inferred"
            ? "Derived by a deterministic rule or parser — not a direct observation"
            : "Cannot be established from the available evidence"
      }
    >
      {trust}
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
  if (!status) return <Badge tone="outline">unknown</Badge>;
  return <Badge tone={parseTone[status] ?? "neutral"}>{status}</Badge>;
}

export function AdapterBadge({ id }: { id: string }) {
  const tone: BadgeTone =
    id === "sosreport" || id === "supportconfig" || id === "replicated"
      ? "info"
      : id === "devdiag" || id === "repropack"
        ? "purple"
        : "neutral";
  return <Badge tone={tone}>{id}</Badge>;
}

export function AuthenticityBadge({ status }: { status: string }) {
  return (
    <Badge tone={status === "not_verified" ? "outline" : "warning"} title="Integrity is not authenticity">
      {status === "not_verified" ? "origin not verified" : status}
    </Badge>
  );
}

export function CheckStatusBadge({ status }: { status: string }) {
  const tone: BadgeTone =
    status === "ok" ? "success" : status === "mismatch" || status === "unreadable" ? "danger" : "warning";
  return <Badge tone={tone}>{status}</Badge>;
}
