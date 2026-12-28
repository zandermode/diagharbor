import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { BundleSummary, DiagnosticEvent, MergedEvent, MergedTimeline, StoredBundle } from "../types";

const api = vi.hoisted(() => ({
  mergeBundles: vi.fn(),
}));

vi.mock("../lib/api", () => ({
  ...api,
  errorMessage: (err: unknown) => String(err),
}));

import Merge from "./Merge";

function summary(id: string): BundleSummary {
  return {
    bundle_id: id,
    title: `Bundle ${id}`,
    adapter_id: "supportconfig",
    adapter_name: "SUSE supportconfig",
    adapter_version: "0.1.0",
    format: "tar.xz",
    source_file_name: `${id}.tar.xz`,
    imported_at: "2026-01-01T00:00:00Z",
    parse_status: "parsed",
    authenticity: "not_verified",
    file_count: 1,
    total_uncompressed_bytes: 10,
    log_count: 1,
    event_count: 950,
    error_count: 0,
    warning_count: 0,
    undated_event_count: 250,
    finding_count: 0,
    critical_finding_count: 0,
    package_count: 0,
    service_count: 0,
    container_count: 0,
    warnings: 0,
    limitations: [],
  };
}

function event(id: string, message: string, dated: boolean): DiagnosticEvent {
  return {
    id,
    timestamp_utc: dated ? "2026-01-01T00:00:00Z" : undefined,
    timestamp_raw: dated ? undefined : "no timestamp",
    timezone: dated ? "utc" : "unspecified",
    timestamp_precision: dated ? "seconds" : "none",
    kind: "log",
    severity: "error",
    message,
    fields: {},
    evidence: { source_path: "messages.txt", line: 1 },
    trust_state: "observed",
  };
}

function mergedResult(): MergedTimeline {
  const entries: MergedEvent[] = Array.from({ length: 700 }, (_, i) => ({
    bundle_id: "bnd_1",
    host: "host-a",
    event: event(`ev-d-${i}`, `dated-message-${i}`, true),
  }));
  const undated: MergedEvent[] = Array.from({ length: 250 }, (_, i) => ({
    bundle_id: "bnd_1",
    host: "host-a",
    event: event(`ev-u-${i}`, `undated-message-${i}`, false),
  }));
  return {
    options: { window_seconds: 300, max_events: 5000 },
    hosts: [],
    entries,
    undated,
    matched_dated: 700,
    matched_undated: 250,
    truncated: false,
    findings: [],
    clusters: [],
    clusters_truncated: false,
    notes: [],
  };
}

const bundle: StoredBundle = {
  summary: summary("bnd_1"),
  source_path: "C:\\bundles\\bnd_1.tar.xz",
  stored_at: "2026-01-01T00:00:00Z",
};

function renderMerge() {
  return render(
    <Merge
      bundles={[bundle]}
      activeBundleId={null}
      setActiveBundleId={vi.fn()}
      refreshBundles={vi.fn(async () => {})}
      navigate={vi.fn()}
      explorerTarget={null}
      appInfo={null}
    />,
  );
}

describe("Merge pagination", () => {
  afterEach(() => {
    cleanup();
  });

  it("pages the merged timeline and undated list instead of hard-capping them", async () => {
    api.mergeBundles.mockResolvedValue(mergedResult());
    renderMerge();

    fireEvent.click(screen.getByRole("checkbox"));
    fireEvent.click(screen.getByRole("button", { name: /merge selected bundles/i }));

    await screen.findByText("Showing 500 of 700 merged events.");
    expect(screen.queryByText("dated-message-499")).toBeTruthy();
    expect(screen.queryByText("dated-message-500")).toBeNull();
    expect(screen.queryByText("undated-message-199")).toBeTruthy();
    expect(screen.queryByText("undated-message-200")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Show 200 more" }));
    expect(await screen.findByText("dated-message-699")).toBeTruthy();
    expect(screen.queryByText("Showing 500 of 700 merged events.")).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Show more" }));
    await waitFor(() => expect(screen.queryByText("undated-message-249")).toBeTruthy());
    expect(screen.queryByText("Showing 200 of 250 undated events.")).toBeNull();
  });
});
