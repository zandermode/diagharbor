import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { AdapterDto } from "../types";

const api = vi.hoisted(() => ({
  deleteSetting: vi.fn(),
  getSettings: vi.fn(),
  listAdapters: vi.fn(),
  loadPlugin: vi.fn(),
  pickPluginPath: vi.fn(),
  pickPublicKeyPath: vi.fn(),
  pickSignaturePath: vi.fn(),
  removePlugin: vi.fn(),
  setSetting: vi.fn(),
}));

vi.mock("../lib/api", () => ({
  ...api,
  errorMessage: (err: unknown) =>
    err instanceof Error ? `${err.message} [E_UNKNOWN]` : `unexpected [E_UNKNOWN]`,
}));

import Settings from "./Settings";

const builtinAdapter: AdapterDto = {
  id: "generic",
  name: "Generic Archive",
  version: "0.1.0",
  status: "stable",
  supported_versions: ["any"],
  source_reference: "built-in",
  source: "builtin",
};

function renderSettings() {
  return render(
    <Settings
      bundles={[]}
      activeBundleId={null}
      setActiveBundleId={vi.fn()}
      refreshBundles={vi.fn(async () => {})}
      navigate={vi.fn()}
      explorerTarget={null}
      appInfo={null}
    />,
  );
}

describe("Settings WASM plugin loading", () => {
  beforeEach(() => {
    api.getSettings.mockResolvedValue({});
    api.listAdapters.mockResolvedValue([builtinAdapter]);
    api.pickPluginPath.mockResolvedValue("C:\\plugins\\acme.wasm");
    api.loadPlugin.mockResolvedValue({
      ...builtinAdapter,
      id: "acme-wasm",
      name: "Acme Plugin",
      source: "wasm",
    });
  });

  afterEach(() => {
    cleanup();
  });

  it("requires signature and public key to be supplied together", async () => {
    renderSettings();
    const button = await screen.findByRole("button", { name: /load \.wasm plugin/i });
    const sigInput = screen.getByPlaceholderText("C:\\path\\to\\plugin.wasm.sig.json");
    fireEvent.change(sigInput, { target: { value: "C:\\plugins\\acme.wasm.sig.json" } });
    fireEvent.click(button);

    expect(await screen.findByText(/provide both a signature file and the expected public key/i)).toBeTruthy();
    expect(api.pickPluginPath).not.toHaveBeenCalled();
    expect(api.loadPlugin).not.toHaveBeenCalled();
  });

  it("forwards the optional signature and expected public key to the backend", async () => {
    renderSettings();
    const button = await screen.findByRole("button", { name: /load \.wasm plugin/i });
    const sigInput = screen.getByPlaceholderText("C:\\path\\to\\plugin.wasm.sig.json");
    const keyInput = screen.getByPlaceholderText("hex public key or key file path");
    fireEvent.change(sigInput, { target: { value: " C:\\plugins\\acme.wasm.sig.json " } });
    fireEvent.change(keyInput, { target: { value: "ab".repeat(32) } });
    fireEvent.click(button);

    await waitFor(() =>
      expect(api.loadPlugin).toHaveBeenCalledWith(
        "C:\\plugins\\acme.wasm",
        "C:\\plugins\\acme.wasm.sig.json",
        "ab".repeat(32),
      ),
    );
    expect(await screen.findByText(/loaded signed wasm plugin/i)).toBeTruthy();
  });

  it("loads an unsigned plugin when no signature is provided", async () => {
    renderSettings();
    const button = await screen.findByRole("button", { name: /load \.wasm plugin/i });
    fireEvent.click(button);

    await waitFor(() =>
      expect(api.loadPlugin).toHaveBeenCalledWith("C:\\plugins\\acme.wasm", null, null),
    );
    expect(await screen.findByText(/no signature was verified/i)).toBeTruthy();
  });
});
