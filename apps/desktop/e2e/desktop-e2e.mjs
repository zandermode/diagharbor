#!/usr/bin/env node
// End-to-end smoke test of the packaged Tauri desktop app over WebDriver.
//
// Requirements (not installed by npm):
//   - tauri-driver on PATH (cargo install tauri-driver --locked)
//   - Windows: msedgedriver.exe matching the installed WebView2/Edge version,
//     passed via MSEDGEDRIVER or available on PATH
//   - Linux: WebKitWebDriver (package webkit2gtk-driver) on PATH and an X
//     display, e.g. `xvfb-run -a node e2e/desktop-e2e.mjs`
//   - a built desktop binary, passed via DIAGHARBOR_APP (defaults to
//     src-tauri/target/release/diagharbor-desktop[.exe])
//
// Usage:
//   node e2e/desktop-e2e.mjs
//
// The test launches the real application with an isolated DIAGHARBOR_DATA_DIR,
// imports a synthetic directory bundle through the UI, and verifies the
// Dashboard, Findings, Explorer and Settings pages. It never touches user data.

import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const desktopRoot = path.resolve(here, "..");
const isWindows = process.platform === "win32";
const appPath = path.resolve(
  process.env.DIAGHARBOR_APP ??
    path.join(
      desktopRoot,
      "src-tauri",
      "target",
      "release",
      isWindows ? "diagharbor-desktop.exe" : "diagharbor-desktop",
    ),
);
const defaultLinuxDriver = "/usr/bin/WebKitWebDriver";
const edgeDriver =
  process.env.MSEDGEDRIVER ??
  (isWindows
    ? "msedgedriver"
    : existsSync(defaultLinuxDriver)
      ? defaultLinuxDriver
      : "WebKitWebDriver");
const tauriDriver = process.env.TAURI_DRIVER ?? "tauri-driver";
const port = Number(process.env.DIAGHARBOR_E2E_PORT ?? 4455);
const nativePort = port + 1000;

if (!existsSync(appPath)) {
  console.error(`desktop binary not found: ${appPath}`);
  process.exit(2);
}

const workDir = mkdtempSync(path.join(tmpdir(), "diagharbor-e2e-"));
const dataDir = path.join(workDir, "data");
const bundleDir = path.join(workDir, "bundle");
mkdirSync(path.join(bundleDir, "etc"), { recursive: true });
mkdirSync(path.join(bundleDir, "var", "log"), { recursive: true });
writeFileSync(
  path.join(bundleDir, "etc", "os-release"),
  'NAME="E2E Linux"\nID=e2e\nVERSION_ID="1"\nPRETTY_NAME="E2E Linux 1"\n',
);
writeFileSync(path.join(bundleDir, "etc", "hostname"), "e2e-host\n");
writeFileSync(
  path.join(bundleDir, "var", "log", "app.log"),
  "2025-01-01T00:00:01Z INFO starting\n2025-01-01T00:00:02Z ERROR database connection refused\n2025-01-01T00:00:03Z ERROR retry failed\n2025-01-01T00:00:04Z ERROR giving up\n",
);

let driver;
let driverLog = "";
let sessionId = null;
let passed = false;

function log(msg) {
  console.log(`[e2e] ${msg}`);
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function request(method, pathname, body) {
  const res = await fetch(`http://127.0.0.1:${port}${pathname}`, {
    method,
    headers: body === undefined ? undefined : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let json;
  try {
    json = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`${method} ${pathname}: non-JSON response (${res.status}): ${text.slice(0, 300)}`);
  }
  if (!res.ok) {
    const message = json?.value?.message ?? text.slice(0, 300);
    throw new Error(`${method} ${pathname}: HTTP ${res.status}: ${message}`);
  }
  return json.value;
}

async function waitForDriver() {
  const deadline = Date.now() + 20_000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/status`);
      if (res.ok) return;
    } catch {
      // not listening yet
    }
    await sleep(200);
  }
  throw new Error("tauri-driver did not start listening in time");
}

async function createSession() {
  const value = await request("POST", "/session", {
    capabilities: {
      alwaysMatch: {
        browserName: "wry",
        "tauri:options": { application: appPath },
      },
    },
  });
  if (!value?.sessionId) throw new Error(`session creation returned no sessionId: ${JSON.stringify(value)}`);
  return value.sessionId;
}

async function bodyText() {
  return request("POST", `/session/${sessionId}/execute/sync`, {
    script: "return document.body ? document.body.innerText : '';",
    args: [],
  });
}

async function waitForText(needle, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    try {
      last = await bodyText();
      if (last.includes(needle)) return last;
    } catch {
      // page may still be navigating/booting
    }
    await sleep(250);
  }
  throw new Error(`timed out waiting for text ${JSON.stringify(needle)}; last body text:\n${last.slice(0, 800)}`);
}

async function waitForAnyText(needles, timeoutMs = 30_000) {
  const deadline = Date.now() + timeoutMs;
  let last = "";
  while (Date.now() < deadline) {
    try {
      last = await bodyText();
      if (needles.some((needle) => last.includes(needle))) return last;
    } catch {
      // page may still be navigating/booting
    }
    await sleep(250);
  }
  throw new Error(`timed out waiting for any of ${JSON.stringify(needles)}; last body text:\n${last.slice(0, 800)}`);
}

async function setLanguage(code) {
  // The app picks its initial language from localStorage or navigator.language,
  // so on a zh-CN machine it boots in Chinese. Drive the sidebar <select> like a
  // user would so the rest of this English-keyed smoke test is deterministic.
  await request("POST", `/session/${sessionId}/execute/sync`, {
    script: `
      const select = document.querySelector("aside select");
      if (!select) return false;
      const setter = Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, "value").set;
      setter.call(select, arguments[0]);
      select.dispatchEvent(new Event("change", { bubbles: true }));
      return true;
    `,
    args: [code],
  });
}

async function findElement(using, value) {
  const element = await request("POST", `/session/${sessionId}/element`, { using, value });
  const key = "element-6066-11e4-a52e-4f735466cecf";
  const id = element?.[key] ?? element?.ELEMENT;
  if (!id) throw new Error(`element not found (${using} ${value}): ${JSON.stringify(element)}`);
  return id;
}

async function click(using, value) {
  const id = await findElement(using, value);
  await request("POST", `/session/${sessionId}/element/${id}/click`, {});
}

async function sendKeys(using, value, text) {
  const id = await findElement(using, value);
  await request("POST", `/session/${sessionId}/element/${id}/value`, {
    text,
    value: [...text],
  });
}

async function clickNav(label) {
  await click("xpath", `//nav//button[starts-with(normalize-space(.), '${label}')]`);
}

async function run() {
  log(`app: ${appPath}`);
  log(`data dir: ${dataDir}`);
  driver = spawn(
    tauriDriver,
    ["--port", String(port), "--native-port", String(nativePort), "--native-driver", edgeDriver],
    {
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, DIAGHARBOR_DATA_DIR: dataDir },
      windowsHide: true,
    },
  );
  driver.stdout.on("data", (d) => (driverLog += d.toString()));
  driver.stderr.on("data", (d) => (driverLog += d.toString()));
  driver.on("exit", (code) => {
    if (!passed && code !== null) log(`tauri-driver exited early with code ${code}`);
  });

  await waitForDriver();
  sessionId = await createSession();
  log(`session: ${sessionId}`);

  let boot = await waitForAnyText(["Dashboard", "仪表盘"], 30_000);
  if (boot.includes("Desktop backend not connected")) {
    throw new Error("desktop backend failed to connect during boot");
  }
  if (!boot.includes("Dashboard")) {
    await setLanguage("en");
    boot = await waitForText("Dashboard", 15_000);
    log("switched UI to English for the smoke test");
  }
  if (!boot.includes("Local only")) throw new Error("expected local-only privacy badge in sidebar");
  log("dashboard loaded");

  // Import a synthetic directory bundle through the real UI + Tauri backend.
  await clickNav("Import");
  await waitForText("Import a support bundle");
  await sendKeys("css selector", 'input[placeholder*="sosreport"]', bundleDir);
  await click("xpath", "//button[contains(normalize-space(.), 'Import bundle')]");
  const imported = await waitForText("Imported", 45_000);
  if (!imported.includes("generic")) throw new Error("expected generic adapter badge after import");
  if (!imported.includes("E2E Linux 1")) throw new Error("expected parsed OS name in import result");
  log("bundle imported via UI");

  await clickNav("Findings");
  const findings = await waitForText("ERR-001", 20_000);
  if (!findings.includes("Inferred")) throw new Error("findings must be labelled Inferred");
  log("findings page shows ERR-001 (Inferred)");

  await clickNav("Explorer");
  const explorer = await waitForText("hostname", 20_000);
  if (!explorer.includes("os-release")) throw new Error("explorer tree missing imported files");
  log("explorer lists imported files");

  await clickNav("Settings");
  const settings = await waitForText("Local only", 20_000);
  if (!settings.includes("No uploads")) throw new Error("settings privacy posture missing");
  log("settings page loaded");

  await clickNav("Evidence");
  const evidence = await waitForText("Evidence", 20_000);
  if (!evidence.toLowerCase().includes("manifest")) throw new Error("evidence page missing manifest controls");
  log("evidence page loaded");

  passed = true;
  log("PASS: desktop WebDriver E2E smoke test");
}

try {
  await run();
} catch (err) {
  console.error(`[e2e] FAIL: ${err?.stack ?? err}`);
  if (driver) console.error(`[e2e] driver output (tail):\n${driverLogTail()}`);
  process.exitCode = 1;
} finally {
  if (sessionId) {
    try {
      await request("DELETE", `/session/${sessionId}`);
    } catch {
      // session may already be gone
    }
  }
  if (driver && !driver.killed) {
    try {
      driver.kill();
    } catch {
      // ignore
    }
  }
  await sleep(300);
  try {
    rmSync(workDir, { recursive: true, force: true });
  } catch {
    // temp cleanup is best-effort
  }
}

function driverLogTail() {
  return driverLog.slice(-2000);
}
