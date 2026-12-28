import { describe, expect, it } from "vitest";
import { basename, deltaLabel, dirname, formatBytes, lineCount, shortenHash, titleCase } from "./format";

describe("format helpers", () => {
  it("formats byte sizes with binary units", () => {
    expect(formatBytes(-1)).toBe("—");
    expect(formatBytes(Number.NaN)).toBe("—");
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(1024)).toBe("1.00 KiB");
    expect(formatBytes(10 * 1024)).toBe("10.0 KiB");
    expect(formatBytes(200 * 1024)).toBe("200 KiB");
    expect(formatBytes(5 * 1024 * 1024)).toBe("5.00 MiB");
  });

  it("handles Windows and POSIX paths", () => {
    expect(basename("C:\\bundles\\host\\sos.tar.xz")).toBe("sos.tar.xz");
    expect(basename("var/log/messages")).toBe("messages");
    expect(dirname("C:\\bundles\\host\\sos.tar.xz")).toBe("C:/bundles/host");
    expect(dirname("file.txt")).toBe("");
  });

  it("shortens long hashes and keeps short ones", () => {
    const hash = "0123456789abcdef".repeat(4);
    expect(shortenHash(hash)).toBe("0123456789ab…456789abcdef");
    expect(shortenHash("deadbeef")).toBe("deadbeef");
    expect(shortenHash(null)).toBe("—");
  });

  it("formats labels and line counts", () => {
    expect(titleCase("crash_loop-back_off")).toBe("Crash Loop Back Off");
    expect(deltaLabel(3)).toBe("+3");
    expect(deltaLabel(-2)).toBe("-2");
    expect(lineCount("")).toBe(0);
    expect(lineCount("a\nb\n")).toBe(2);
    expect(lineCount("a\nb")).toBe(2);
  });
});
