import { beforeEach, describe, expect, it, vi } from "vitest";

const invoke = vi.hoisted(() => vi.fn());

vi.mock("@tauri-apps/api/core", () => ({ invoke }));
vi.mock("@tauri-apps/api/event", () => ({ listen: vi.fn() }));
vi.mock("@tauri-apps/plugin-dialog", () => ({ open: vi.fn(), save: vi.fn() }));

import {
  ApiError,
  deleteTrustedKey,
  errorMessage,
  generateSigningKey,
  importBundle,
  loadPlugin,
  saveTrustedKey,
  signManifestFile,
  toApiError,
  verifyBundle,
} from "./api";

describe("api error mapping", () => {
  it("maps structured backend errors, JSON strings and plain strings", () => {
    expect(toApiError({ code: "E_SECURITY", message: "bad path" })).toMatchObject({
      code: "E_SECURITY",
      message: "bad path",
    });
    expect(toApiError('{"code":"E_PARSE","message":"broken"}')).toMatchObject({
      code: "E_PARSE",
      message: "broken",
    });
    expect(toApiError(new Error("boom"))).toMatchObject({ code: "E_UNKNOWN", message: "boom" });
    expect(toApiError(42)).toMatchObject({ code: "E_UNKNOWN" });
    expect(errorMessage(new ApiError("E_IO", "disk"))).toBe("disk [E_IO]");
  });
});

describe("api command arguments", () => {
  beforeEach(() => {
    invoke.mockReset();
    invoke.mockResolvedValue({});
  });

  it("forwards archive passphrases only when non-empty", async () => {
    await importBundle("C:\\bundle.zip", "job-1", null, "secret");
    expect(invoke).toHaveBeenLastCalledWith("import_bundle", {
      path: "C:\\bundle.zip",
      jobId: "job-1",
      replaceBundleId: null,
      passphrase: "secret",
    });

    await importBundle("C:\\bundle.zip", "job-2", "bnd_1");
    expect(invoke).toHaveBeenLastCalledWith("import_bundle", {
      path: "C:\\bundle.zip",
      jobId: "job-2",
      replaceBundleId: "bnd_1",
      passphrase: null,
    });
  });

  it("passes null signature/public key for unsigned plugins", async () => {
    await loadPlugin("C:\\plugin.wasm");
    expect(invoke).toHaveBeenLastCalledWith("load_plugin", {
      path: "C:\\plugin.wasm",
      signaturePath: null,
      publicKey: null,
    });

    await loadPlugin("C:\\plugin.wasm", "C:\\plugin.wasm.sig.json", "ab".repeat(32));
    expect(invoke).toHaveBeenLastCalledWith("load_plugin", {
      path: "C:\\plugin.wasm",
      signaturePath: "C:\\plugin.wasm.sig.json",
      publicKey: "ab".repeat(32),
    });
  });

  it("normalizes signing and verification request arguments", async () => {
    await generateSigningKey("C:\\key.json", "");
    expect(invoke).toHaveBeenLastCalledWith("generate_signing_key", {
      outputPath: "C:\\key.json",
      passphrase: null,
    });

    await signManifestFile({
      manifestPath: "C:\\manifest.json",
      keyPath: "C:\\key.json",
      passphrase: "pw",
      signaturePath: "",
    });
    expect(invoke).toHaveBeenLastCalledWith("sign_manifest_file", {
      request: {
        manifestPath: "C:\\manifest.json",
        keyPath: "C:\\key.json",
        passphrase: "pw",
        signaturePath: null,
      },
    });

    await verifyBundle("bnd_1", "C:\\manifest.json");
    expect(invoke).toHaveBeenLastCalledWith("verify_bundle", {
      bundleId: "bnd_1",
      manifestPath: "C:\\manifest.json",
      signaturePath: null,
      publicKey: null,
    });

    await saveTrustedKey("ab".repeat(32), "Release");
    expect(invoke).toHaveBeenLastCalledWith("save_trusted_key", {
      publicKey: "ab".repeat(32),
      label: "Release",
    });
    await deleteTrustedKey("ab".repeat(32));
    expect(invoke).toHaveBeenLastCalledWith("delete_trusted_key", {
      publicKey: "ab".repeat(32),
    });
  });

  it("wraps rejected invokes in ApiError", async () => {
    invoke.mockRejectedValueOnce({ code: "E_NOT_FOUND", message: "missing" });
    await expect(loadPlugin("x.wasm")).rejects.toMatchObject({
      name: "ApiError",
      code: "E_NOT_FOUND",
      message: "missing",
    });
  });
});
