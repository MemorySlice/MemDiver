/**
 * Helpers of the real-corpus suite (playwright.corpus.config.ts).
 *
 * Every spec drives the web UI the way an analyst does and checks the plugin's rows against the
 * capture's ground truth with tools/check_corpus_rows.py (the corpus gate's own checkers):
 *
 *   describeCaptures(registrySteps(["linux.dmcrypt"]));     // one describe per capture, image opened once
 *
 *   // or by hand: extra steps on a capture (smoke runs, sidecar-resolved args)
 *   const steps = registrySteps(["linux.keyring"]);
 *   steps.set("v2b", [...(steps.get("v2b") ?? []), smokeStep("memdiver.keyscan.KeyScan", ["--pid", "<ssh_tier_a[0].pid>"])]);
 *   describeCaptures(steps);
 *
 *   // or fully custom: openImage(page, stem) in beforeAll, then runPlugin / runStockPlugin, expectTruth
 *
 * - `registry()` is `check_corpus_rows.py --list`: check -> plugin -> stems -> plugin args. Specs
 *   iterate it instead of hard-coding captures. Args may name sidecar values as `<path>`
 *   (e.g. `--pid <ssh_tier_a[0].pid>`); `resolveArgs` fills them from `<stem>.secrets.json`.
 * - `openImage` opens a capture through the wizard with its explicit `.isf.json` (one 4 GB image
 *   per describe block: open it in `beforeAll`, never per test).
 * - `runPlugin` runs a subprocess plugin (MemDiver group, or a case plugin) on the kernel view as a
 *   job; `runStockPlugin` runs a stock plugin in process; `runMslPlugin` runs on an open `.msl`.
 *   Each returns the rows read from the job's own result (`/api/tasks/<id>/result`, raw text, so
 *   kernel addresses above 2^53 reach the checker exactly) and asserts the table shows them.
 * - `checkTruth` / `expectTruth` call the bridge on that raw result.
 * - Skips: `corpusSkipReason(stem)` names what is missing (env, image, ISF, `vol`, python).
 *
 * Env: MEMDIVER_SECRETS_CORPUS (captures + ssh-msl-corpus/ + wireguard-go-lifecycle/),
 * MEMDIVER_PYTHON (default `python`, the backend's interpreter), MEMDIVER_E2E_HOME (scratch output).
 */
import { expect, test, type Locator, type Page, type Response, type TestInfo } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import path from "node:path";

import { isTaskResult, ticketOf, taskResultPayload } from "../../fixtures/jobs";
import { disableFtueViaStorage, dismissFtueIfPresent, enterWorkspaceWithMsl } from "../../fixtures/workspace";

export { taskResultPayload };

export const CORPUS = process.env.MEMDIVER_SECRETS_CORPUS ?? "";
export const PYTHON = process.env.MEMDIVER_PYTHON ?? "python";
export const SCRATCH = process.env.MEMDIVER_E2E_HOME || "/tmp/memdiver-corpus-home";
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const BRIDGE = path.join(REPO_ROOT, "tools", "check_corpus_rows.py");

/** The vol job's own timeout (the server's maximum) and the margin the UI gets on top. */
export const JOB_TIMEOUT_S = 900;
const UI_MARGIN_MS = 180_000;

const CAPTURE = "ubuntu-24.04-secrets-x86-%s_6.8.0-136-generic";
let aliasCache: Record<string, string> | null = null;

/** The short-name -> stem-suffix table, owned by the bridge (`check_corpus_rows.py --stem-aliases`). */
function stemAliases(): Record<string, string> {
  if (aliasCache) return aliasCache;
  try {
    aliasCache = JSON.parse(execFileSync(PYTHON, [BRIDGE, "--stem-aliases"], { encoding: "utf8" })) as Record<string, string>;
  } catch {
    aliasCache = {};
  }
  return aliasCache;
}

/** A capture's file stem from a registry alias (`4level`, `v2b`, `la57-v2c` ...) or a full stem. */
export const fullStem = (stem: string) =>
  stem.startsWith("ubuntu-") ? stem : CAPTURE.replace("%s", stemAliases()[stem] ?? stem);

/** `<corpus>/<stem><ext>`, e.g. `corpusPath("v2b", ".lime")`. */
export const corpusPath = (stem: string, ext: string) => path.join(CORPUS, fullStem(stem) + ext);

export interface RegistryCheck {
  check: string;
  plugin: string;
  stems: string[];
  args: string[];
  corpus_subdir: string;
}

let registryCache: RegistryCheck[] | null = null;

/** `check_corpus_rows.py --list`; empty when python cannot run the bridge (specs then skip). */
export function registry(): RegistryCheck[] {
  if (registryCache) return registryCache;
  try {
    registryCache = JSON.parse(execFileSync(PYTHON, [BRIDGE, "--list"], { encoding: "utf8" })) as RegistryCheck[];
  } catch {
    registryCache = [];
  }
  return registryCache;
}

/** One plugin run on one capture and every registry check that reads its rows. */
export interface PlannedRun {
  plugin: string;
  args: string[];
  checks: string[];
  title: string;
}

/** The registry's checks of *plugins* on capture stems (not the `.msl` / wireguard-go sub-corpora),
 *  grouped per stem and then per (plugin, args): one run serves every check with the same args. */
export function registryRuns(plugins: readonly string[]): Map<string, PlannedRun[]> {
  const byStem = new Map<string, PlannedRun[]>();
  for (const entry of registry()) {
    if (!plugins.includes(entry.plugin) || entry.corpus_subdir) continue;
    for (const stem of entry.stems) {
      const runs = byStem.get(stem) ?? [];
      const same = runs.find((r) => r.plugin === entry.plugin && r.args.join(" ") === entry.args.join(" "));
      if (same) same.checks.push(entry.check);
      else runs.push({ plugin: entry.plugin, args: entry.args, checks: [entry.check],
        title: `${entry.plugin} ${entry.args.join(" ")}`.trim() });
      byStem.set(stem, runs);
    }
  }
  return byStem;
}

function commandWorks(command: string, args: string[]): boolean {
  try {
    execFileSync(command, args, { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

let volChecked: boolean | null = null;

/** Why *stem* cannot run here (no corpus env, image, ISF, sidecar, `vol`, bridge), or `null`. */
export function corpusSkipReason(stem: string): string | null {
  if (!CORPUS) return "set MEMDIVER_SECRETS_CORPUS to the decompressed published corpus";
  for (const ext of [".lime", ".isf.json", ".secrets.json"]) {
    if (!existsSync(corpusPath(stem, ext))) return `missing ${corpusPath(stem, ext)}`;
  }
  volChecked ??= commandWorks("vol", ["-h"]);
  if (!volChecked) return "`vol` (volatility3) is not on PATH";
  if (registry().length === 0) return `${PYTHON} cannot run ${BRIDGE} --list`;
  return null;
}

/** The capture's ground-truth sidecar. */
export const sidecar = (stem: string): Record<string, unknown> =>
  JSON.parse(readFileSync(corpusPath(stem, ".secrets.json"), "utf8")) as Record<string, unknown>;

/** The sidecar value at `a.b[0].c`. */
function sidecarValue(truth: unknown, dotted: string): unknown {
  return dotted.split(/\.|\[(\d+)\]/).filter((part) => part !== undefined && part !== "")
    .reduce<unknown>((node, key) => (node as Record<string, unknown> | undefined)?.[key], truth);
}

/** Registry args with `<path>` placeholders replaced by the stem's sidecar values. */
export function resolveArgs(args: readonly string[], stem: string): string[] {
  if (!args.some((a) => /^<.+>$/.test(a))) return [...args];
  const truth = sidecar(stem);
  return args.map((arg) => {
    const match = /^<(.+)>$/.exec(arg);
    if (!match) return arg;
    const value = sidecarValue(truth, match[1]);
    if (value === undefined || value === null) throw new Error(`${fullStem(stem)}.secrets.json has no ${match[1]}`);
    return String(value);
  });
}

/** Quote one argument for the UI's free-form args line (parsed by `shellSplit`). */
const shellQuote = (arg: string) => (/^[\w@%+=:,./-]+$/.test(arg) ? arg : `'${arg.replace(/'/g, `'\\''`)}'`);

/**
 * Open *stem* as a memory image: wizard -> "Memory image" -> explicit ISF -> profile Found ->
 * kernel view. Returns once the kernel view is the active breadcrumb (its profile in use).
 */
export async function openImage(page: Page, stem: string): Promise<void> {
  await openImageInCase(page, stem, `corpus-${stem}-${Date.now()}`);
}

/**
 * `openImage` into the named case (a bare name under the e2e home). Two captures opened into
 * one case share its registered plugins: a plugin synthesized and registered on one capture
 * shows in the other's picker (group "case").
 */
export async function openImageInCase(page: Page, stem: string, caseName: string): Promise<void> {
  await installSessionProbe(page);
  await disableFtueViaStorage(page);
  await page.goto("/");
  await dismissFtueIfPresent(page);
  await page.getByRole("button", { name: /New Session/i }).first().click();
  await page.getByPlaceholder("Enter path to file or directory").fill(realpathSync(corpusPath(stem, ".lime")));
  await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
  await page.getByRole("button", { name: /^Next$/ }).click();
  await page.getByPlaceholder("/path/to/kernel.json.xz").fill(corpusPath(stem, ".isf.json"));
  // Apply validates the explicit ISF and advances directly to the view step.
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  // A bare case NAME: the backend puts it under its (e2e) home. A path outside the read roots is a 403.
  await page.getByPlaceholder("optional, default ~/.memdiver/cases/<name>").fill(caseName);
  await page.getByRole("button", { name: /^Open kernel view$/ }).click();
  await waitWithSessionGuard(page, page.getByTestId("image-panel"), "the kernel view", 300_000);
  await dismissFtueIfPresent(page);
  const kernel = page.getByTestId("breadcrumb-kernel");
  await waitWithSessionGuard(page, hasAttribute(kernel, "aria-current", "page"), "the kernel breadcrumb", 300_000);
  await expect(kernel).toHaveAttribute("aria-current", "page");
}

/**
 * Open process *pid* as a sub-view of the open kernel view: Processes tab -> filter -> "Open process view".
 * Returns once the breadcrumb names the pid (the image session stays open, the vol3 tab scopes to it).
 */
export async function openProcessSubView(page: Page, pid: number | string): Promise<void> {
  await page.getByTestId("tab-processes").click();
  await page.getByRole("searchbox", { name: "Filter by pid or name" }).fill(String(pid));
  await page.getByRole("button", { name: `Open process view ${pid}`, exact: true }).click({ timeout: 120_000 });
  const crumb = page.getByTestId("breadcrumb-process");
  await waitWithSessionGuard(page, hasText(crumb, new RegExp(`^PID ${pid} `)), `the process view of ${pid}`, 300_000);
  await expect(crumb).toHaveText(new RegExp(`^PID ${pid} `));
}

/** Back from a process sub-view to the kernel view (its breadcrumb), so the next step starts there. */
export async function backToKernelView(page: Page): Promise<void> {
  await page.getByTestId("breadcrumb-kernel").click();
  await expect(page.getByTestId("breadcrumb-kernel")).toHaveAttribute("aria-current", "page", { timeout: 120_000 });
}

/** A finished run: its rows, the raw result document (for the bridge) and what the UI showed. */
export interface PluginRun {
  plugin: string;
  rows: Record<string, unknown>[];
  /** The task result (or inline answer) exactly as the server sent it. */
  rawJson: string;
  /** Files the plugin wrote (`--export`), when the runner reports them. */
  outputFiles: string[];
  /** The export files the vol3 tab offered for download, saved locally by file name (empty when none). */
  exportedFiles: Record<string, string>;
  /** The `vol` command line the UI showed for the run (a process sub-view adds `--pid`). */
  command?: string;
  elapsedS: number;
}

const escapeRegex = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** The picker option of *plugin* (`linux.dmcrypt` matches `linux.dmcrypt.DmCrypt`) inside *group*. */
async function pickPlugin(page: Page, group: string, plugin: string): Promise<void> {
  await page.getByTestId("tab-vol3").click();
  // The catalog is loaded once any group shows; the search box keeps the previous step's filter,
  // so the wanted group is looked for only after the search names this plugin.
  await expect(page.locator('[data-testid^="plugin-group-"]').first()).toBeVisible({ timeout: 120_000 });
  await page.getByTestId("plugin-picker").getByRole("textbox").first().fill(plugin);
  const groupBox = page.getByTestId(`plugin-group-${group}`);
  await expect(groupBox).toBeVisible();
  const name = new RegExp(`^${escapeRegex(plugin)}(\\.[A-Za-z0-9_]+)?$`);
  const option = groupBox.getByTestId("plugin-option").filter({ has: page.locator("span.font-mono", { hasText: name }) });
  await expect(option).toHaveCount(1);
  await option.click();
}

/*
 * Session guard. A long wait (a 20-min job) must fail at once, with evidence, when the session it
 * waits on is gone: the page reloaded (Vite's dev client reloads when its HMR socket drops,
 * "[vite] server connection lost") or the app went back to its landing screen without a reload
 * (`resetWizard`: "New session" or Ctrl/Cmd+N). Otherwise the wait burns its full timeout.
 *
 * `installSessionProbe` records navigations (with the JS stack that started them) and WebSocket
 * closes into sessionStorage, which survives a same-tab reload; `waitWithSessionGuard` attaches
 * that record and the browser's console lines to the failing test.
 */

const PROBE_KEY = "__corpusProbe";
const PROBE_CAP = 200;
const probedPages = new WeakSet<Page>();

/** Runs in the page (init script and current document): self-contained, idempotent per document. */
function sessionProbeScript({ key, cap }: { key: string; cap: number }): void {
  const w = window as unknown as Record<string, unknown> & { navigation?: EventTarget };
  if (w.__corpusProbeInstalled) return;
  w.__corpusProbeInstalled = true;
  const record = (entry: Record<string, unknown>) => {
    try {
      const list = JSON.parse(sessionStorage.getItem(key) ?? "[]") as unknown[];
      list.push({ at: new Date().toISOString(), ...entry });
      sessionStorage.setItem(key, JSON.stringify(list.slice(-cap)));
    } catch { /* storage unavailable (about:blank, quota): the probe stays silent */ }
  };
  record({ kind: "document", url: location.href });
  w.navigation?.addEventListener("navigate", (event) => {
    const e = event as Event & { navigationType?: string; destination?: { url: string; sameDocument: boolean } };
    record({ kind: "navigate", type: e.navigationType, url: e.destination?.url,
      sameDocument: e.destination?.sameDocument, stack: new Error().stack });
  });
  const Native = window.WebSocket;
  class ProbedWebSocket extends Native {   // a subclass: statics, instanceof and the API stay as they are
    constructor(...args: ConstructorParameters<typeof WebSocket>) {
      super(...args);
      this.addEventListener("close", (e) => record({ kind: "ws-close", url: this.url, code: e.code, reason: e.reason, wasClean: e.wasClean }));
    }
  }
  window.WebSocket = ProbedWebSocket;
}

/**
 * Record navigations and WebSocket closes of *page* (every later document, and the current one).
 * Call before `page.goto` so the app's and Vite's sockets are covered; repeated calls are no-ops.
 */
export async function installSessionProbe(page: Page): Promise<void> {
  const args = { key: PROBE_KEY, cap: PROBE_CAP };
  if (!probedPages.has(page)) {
    probedPages.add(page);
    await page.addInitScript(sessionProbeScript, args);
  }
  await page.evaluate(sessionProbeScript, args).catch(() => undefined);
}

/** What a guarded wait waits for: a locator to show, or a condition to hold. */
export type GuardTarget = Locator | (() => Promise<boolean>);

/** Guard conditions for waits on more than visibility (each read gives up after 1 s; the guard polls again). */
export const hasText = (target: Locator, pattern: RegExp) =>
  async () => pattern.test(((await target.textContent({ timeout: 1_000 })) ?? "").trim());
export const hasAttribute = (target: Locator, name: string, value: string) =>
  async () => (await target.getAttribute(name, { timeout: 1_000 })) === value;
export const hasCount = (target: Locator, count: number) => async () => (await target.count()) === count;

/** One armed guard: its window marker and what the page did since. */
interface SessionGuard {
  marker: string;
  navigations: string[];
  consoleLines: string[];
  dispose: () => void;
}

/** A lost session: how it was lost and the details seen test-side. */
interface SessionLoss {
  kind: "reloaded" | "in-app reset to landing";
  detail: string;
}

async function armSessionGuard(page: Page): Promise<SessionGuard> {
  await installSessionProbe(page);
  const guard: SessionGuard = { marker: `guard-${Date.now()}-${Math.random()}`, navigations: [], consoleLines: [], dispose: () => {} };
  const onNavigated = (frame: ReturnType<Page["mainFrame"]>) => {
    if (frame === page.mainFrame()) guard.navigations.push(`${new Date().toISOString()} navigated to ${frame.url()}`);
  };
  const onConsole = (msg: { text: () => string; type: () => string }) => {
    const text = msg.text();
    if (!text.startsWith("[vite]") && msg.type() !== "error") return;
    guard.consoleLines.push(`${new Date().toISOString()} [${msg.type()}] ${text}`);
    if (text.startsWith("[vite]")) console.log(`[corpus] browser console: ${text}`);
  };
  page.on("framenavigated", onNavigated);
  page.on("console", onConsole);
  guard.dispose = () => { page.off("framenavigated", onNavigated); page.off("console", onConsole); };
  await page.evaluate((marker) => {
    const w = window as unknown as { __corpusGuards?: string[] };
    (w.__corpusGuards ??= []).push(marker);
  }, guard.marker).catch(() => undefined);   // mid-navigation: the missing marker then reports the reload
  return guard;
}

/** Whether the session the guard was armed on is gone; null while it is intact (or undecidable). */
async function sessionLost(page: Page, guard: SessionGuard): Promise<SessionLoss | null> {
  if (guard.navigations.length > 0) return { kind: "reloaded", detail: guard.navigations.join("; ") };
  const marked = await page.evaluate((marker) =>
    ((window as unknown as { __corpusGuards?: string[] }).__corpusGuards ?? []).includes(marker), guard.marker)
    .catch(() => null);   // the context is mid-navigation: the next poll decides
  if (marked === false) return { kind: "reloaded", detail: "the guard's window marker is gone" };
  if (marked === null) return null;
  if (await page.getByTestId("session-landing").isVisible()) return { kind: "in-app reset to landing", detail: "the landing screen shows" };
  return null;
}

async function targetReached(target: GuardTarget): Promise<boolean> {
  try {
    return typeof target === "function" ? await target() : await target.isVisible();
  } catch {
    return false;
  }
}

/** Attach the probe record and console lines to the test, and throw naming the loss. */
async function failSessionLost(page: Page, guard: SessionGuard, loss: SessionLoss, what: string, testInfo: TestInfo): Promise<never> {
  const raw = await page.evaluate((key) => sessionStorage.getItem(key), PROBE_KEY).catch(() => null);
  const probe = JSON.parse(raw ?? "[]") as { kind: string; stack?: string }[];
  await testInfo.attach("session-probe.json", { body: JSON.stringify(probe, null, 2), contentType: "application/json" });
  await testInfo.attach("browser-console.txt", { body: guard.consoleLines.join("\n") || "(none)", contentType: "text/plain" });
  const lastNavigate = [...probe].reverse().find((entry) => entry.kind === "navigate" && entry.stack);
  throw new Error(`session ${loss.kind} while waiting for ${what} (${loss.detail})` +
    (lastNavigate ? `; last navigate started at:\n${lastNavigate.stack}` : "; no navigate recorded by the probe"));
}

/**
 * Wait up to *timeoutMs* for *target*, failing at once (with the probe's evidence attached) if the
 * page reloads or the app falls back to its landing screen meanwhile.
 */
export async function waitWithSessionGuard(page: Page, target: GuardTarget, what: string, timeoutMs: number,
  testInfo: TestInfo = test.info()): Promise<void> {
  const guard = await armSessionGuard(page);
  try {
    let loss = null as SessionLoss | null;
    await expect.poll(async () => (loss = await sessionLost(page, guard)) !== null || (await targetReached(target)),
      { timeout: timeoutMs, intervals: [2_000], message: `waiting for ${what}` }).toBe(true);
    if (loss) await failSessionLost(page, guard, loss, what, testInfo);
  } finally {
    guard.dispose();
  }
}

/** Wait for the job's own result fetch, failing early on the UI's error line. */
async function awaitJobResult(page: Page, submitted: Promise<Response>, errorTestId: string): Promise<string> {
  const timeout = JOB_TIMEOUT_S * 1000 + UI_MARGIN_MS;
  const results: Response[] = [];
  const collect = (r: Response) => { if (isTaskResult(r)) results.push(r); };
  page.on("response", collect);
  try {
    const taskId = await ticketOf(await submitted);
    const ours = (r: Response) => r.url().includes(`/api/tasks/${encodeURIComponent(taskId)}/result`);
    const error = page.getByTestId(errorTestId);
    await waitWithSessionGuard(page, async () => results.some(ours) || (await error.isVisible()), `job ${taskId}`, timeout);
    const response = results.find(ours);
    if (!response) throw new Error(`job ${taskId} failed in the UI: ${await error.innerText()}`);
    expect(response.ok(), `GET ${response.url()}`).toBe(true);
    return await response.text();
  } finally {
    page.off("response", collect);
  }
}

/** The run document inside a task-result envelope, for counts and file names (numbers may round). */
function runDocument(rawJson: string): Record<string, unknown> {
  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  return (parsed.payload && typeof parsed.payload === "object" ? parsed.payload : parsed) as Record<string, unknown>;
}

function toPluginRun(plugin: string, rawJson: string): PluginRun {
  const doc = runDocument(rawJson);
  return {
    plugin, rawJson, rows: (doc.rows ?? []) as Record<string, unknown>[],
    outputFiles: ((doc.output_files ?? doc.files ?? []) as string[]),
    exportedFiles: {},
    elapsedS: Number(doc.elapsed_s ?? 0),
  };
}

/** The table of a stock-`vol` run shows exactly the rows of its result. */
async function expectExecTable(page: Page, run: PluginRun, scope = page.locator("body")): Promise<void> {
  const summary = scope.getByTestId("synth-exec-summary");
  await expect(summary).toBeVisible();
  const doc = runDocument(run.rawJson);
  expect(doc.ok, `vol failed: ${String(doc.stderr_tail ?? "").slice(-800)}`).toBe(true);
  expect(doc.truncated, "rows truncated: raise max_rows").toBe(false);
  await expect(scope.getByTestId("synth-exec-row")).toHaveCount(run.rows.length);
}

/**
 * Download every file the run's export list offers by clicking its Download link in the vol3 tab,
 * and save it under the suite's scratch directory. Returns the saved paths by file name.
 */
async function downloadExports(form: Locator, run: PluginRun): Promise<Record<string, string>> {
  const doc = runDocument(run.rawJson);
  const listed = (doc.exports ?? []) as { name: string; size: number; download_url: string }[];
  const dir = path.join(SCRATCH, "downloads", `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`);
  mkdirSync(dir, { recursive: true });
  const saved: Record<string, string> = {};
  for (const file of listed) {
    const row = form.getByTestId("vol3-exec-view-export").filter({ hasText: file.name });
    await expect(row, `the export row of ${file.name}`).toBeVisible();
    const waiting = form.page().waitForEvent("download");
    await row.getByTestId("vol3-exec-view-export-download").click();
    const target = path.join(dir, file.name);
    await (await waiting).saveAs(target);
    expect(statSync(target).size, `${file.name} downloaded size`).toBe(file.size);
    saved[file.name] = target;
  }
  return saved;
}

/**
 * Run subprocess plugin *plugin* (`group` "memdiver" or "case") on the open view with *args*,
 * as a job, and return its rows. Asserts the run succeeded and the table shows every row.
 * A run with `--export` also downloads its export files through the UI (`PluginRun.exportedFiles`).
 */
export async function runPlugin(page: Page, plugin: string, args: readonly string[] = [],
  group: "memdiver" | "case" = "memdiver"): Promise<PluginRun> {
  await pickPlugin(page, group, plugin);
  const form = page.getByTestId("vol3-exec-view-form");
  await expect(form).toBeVisible();
  await form.getByTestId("vol3-exec-view-args").fill(args.map(shellQuote).join(" "));
  await form.getByTestId("vol3-exec-view-timeout").fill(String(JOB_TIMEOUT_S));
  await form.getByTestId("vol3-exec-view-async").check();
  const submitted = page.waitForResponse((r) => r.url().endsWith("/api/vol3/exec-view") && r.request().method() === "POST");
  await form.getByTestId("vol3-exec-view-run").click();
  const run = toPluginRun(plugin, await awaitJobResult(page, submitted, "vol3-exec-view-error"));
  // The image workspace puts output in the bottom pane. Image-only views show it inline.
  const output = page.locator("body");
  await expectExecTable(page, run, output);
  const details = output.locator("details").filter({ has: page.getByTestId("vol3-exec-view-command") });
  const opensDetails = await details.count() > 0 && !await details.evaluate((el) => (el as HTMLDetailsElement).open);
  if (opensDetails) await details.locator("summary").click();
  const command = output.getByTestId("vol3-exec-view-command");
  await expect(command).toContainText(plugin);
  run.command = await command.innerText();
  run.exportedFiles = await downloadExports(output, run);
  if (opensDetails) await details.locator("summary").click();
  return run;
}

/** Run stock plugin *plugin* in process on the open view (no arguments) and return its rows. */
export async function runStockPlugin(page: Page, plugin: string, rowLimit = 100_000): Promise<PluginRun> {
  await pickPlugin(page, "volatility3", plugin);
  await expect(page.getByTestId("vol3-run")).toBeEnabled({ timeout: 60_000 });
  await page.getByTestId("run-limit").fill(String(rowLimit));
  await page.getByTestId("run-timeout").fill(String(JOB_TIMEOUT_S));
  await page.getByTestId("run-async").check();
  const submitted = page.waitForResponse((r) => r.url().endsWith("/api/vol3/run") && r.request().method() === "POST");
  await page.getByTestId("vol3-run").click();
  const raw = await awaitJobResult(page, submitted, "vol3-error");
  const doc = runDocument(raw);
  const names = (doc.columns as { name: string }[]).map((c) => c.name);
  const rows = (doc.rows as { values: unknown[] }[]).map((r) => Object.fromEntries(names.map((n, i) => [n, r.values[i]])));
  expect(doc.truncated, `stopped early: ${String(doc.stop_reason)}`).toBe(false);
  await expect(page.getByTestId("run-summary")).toBeVisible();
  return { plugin, rows, rawJson: raw, outputFiles: (doc.files ?? []) as string[], exportedFiles: {}, elapsedS: Number(doc.elapsed_s ?? 0) };
}

/** Run *plugin* on the open `.msl` (the stock-`vol` form of an `.msl` workspace); synchronous. */
export async function runMslPlugin(page: Page, plugin: string, args: readonly string[] = []): Promise<PluginRun> {
  await page.getByTestId("tab-vol3").click();
  const form = page.getByTestId("vol3-exec-form");
  await expect(form).toBeVisible({ timeout: 60_000 });
  await form.getByTestId("vol3-exec-plugin").fill(plugin);
  await form.getByTestId("vol3-exec-args").fill(args.map(shellQuote).join(" "));
  const answered = page.waitForResponse((r) => r.url().endsWith("/api/vol3/exec") && r.request().method() === "POST",
    { timeout: JOB_TIMEOUT_S * 1000 });
  await form.getByTestId("vol3-exec-run").click();
  const response = await answered;
  const raw = await response.text();
  expect(response.ok(), `POST /api/vol3/exec: ${raw.slice(0, 500)}`).toBe(true);
  const run = toPluginRun(plugin, raw);
  await expectExecTable(page, run, form);
  return run;
}

export interface Verdict {
  check: string;
  stem: string;
  ok: boolean;
  detail: string;
}

/** Ground-truth verdict of *check* on a run (tools/check_corpus_rows.py on the raw result). */
export function checkTruth(check: string, stem: string, run: PluginRun, exportFile?: string): Verdict {
  const dir = path.join(SCRATCH, "rows");
  mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `${check}.${stem.replace(/[^\w.-]/g, "_")}.json`);
  writeFileSync(file, run.rawJson);
  try {
    const exportArgs = exportFile ? ["--export", exportFile] : [];
    return JSON.parse(execFileSync(PYTHON, [BRIDGE, check, CORPUS, stem, file, ...exportArgs],
      { encoding: "utf8" })) as Verdict;
  } catch (error) {
    const stdout = (error as { stdout?: string }).stdout ?? "";
    if (!stdout.trim()) throw error;
    return JSON.parse(stdout) as Verdict;
  }
}

/** Assert *check* passes on the run (the bridge's detail is the failure message). */
export function expectTruth(check: string, stem: string, run: PluginRun, exportFile?: string): Verdict {
  const verdict = checkTruth(check, stem, run, exportFile);
  expect(verdict.ok, `${check} on ${stem}: ${verdict.detail}`).toBe(true);
  console.log(`[corpus] PASS ${check} ${stem} (${run.elapsedS.toFixed(1)} s vol): ${verdict.detail}`);
  return verdict;
}

/** Log a smoke run (no ground-truth check): rows and elapsed time. */
export function logSmoke(stem: string, run: PluginRun): void {
  console.log(`[corpus] SMOKE ${run.plugin} ${stem}: ${run.rows.length} rows, ${run.elapsedS.toFixed(1)} s vol`);
}

/**
 * The file each registry `--export` writes, and the one the bridge reads (`--export <file>`): dmsetup
 * lines, `/proc/keys` text, transport JSON, a Wireshark key log. The run keeps them for download (`exportedFiles`).
 */
const EXPORT_FILES: Record<string, string> = {
  "linux.dmcrypt dmsetup": "dmcrypt_dmsetup.txt", "linux.wireguard json": "wireguard.json",
  "linux.keyring keyctl": "keyring.proc_keys.txt", "linux.fscrypt json": "fscrypt.json",
  "linux.ecryptfs json": "ecryptfs.json", "memdiver.ssh.SSHKeys wireshark": "ssh_keys.wireshark.log",
  "memdiver.wireguard_go.WireGuardGo keylog": "wireguard_go.wg-transport.json",
};

/** The export file a planned run must write, or `null`. */
export function exportFileOf(plugin: string, args: readonly string[]): string | null {
  const at = args.indexOf("--export");
  return at < 0 ? null : EXPORT_FILES[`${plugin} ${args[at + 1]}`] ?? null;
}

/** Registry plugins that are stock Volatility 3 (in-process form, no arguments). */
const STOCK_PLUGINS = new Set(["linux.pslist"]);

/** One test of a capture's describe block, run on its open kernel view. */
export interface CaptureStep {
  title: string;
  run: (page: Page, stem: string) => Promise<void>;
}

/** A registry run as a step: run the plugin, every check on its rows, its export file. */
export function registryStep(planned: PlannedRun): CaptureStep {
  return {
    title: `${planned.title} -> ${planned.checks.join(", ")}`,
    run: async (page, stem) => {
      const run = STOCK_PLUGINS.has(planned.plugin)
        ? await runStockPlugin(page, planned.plugin)
        : await runPlugin(page, planned.plugin, resolveArgs(planned.args, stem));
      const exported = exportFileOf(planned.plugin, planned.args);
      let exportFile: string | undefined;
      if (exported) {
        expect(run.outputFiles, `the ${planned.args.join(" ")} file`).toContain(exported);
        exportFile = run.exportedFiles[exported];
        expect(exportFile, `the downloaded ${exported}`).toBeDefined();
        expect(existsSync(exportFile), exportFile).toBe(true);
      }
      for (const check of planned.checks) expectTruth(check, stem, run, exportFile);
    },
  };
}

/** The registry runs of *plugins* as steps per capture (see `registryRuns`). */
export function registrySteps(plugins: readonly string[]): Map<string, CaptureStep[]> {
  return new Map([...registryRuns(plugins)].map(([stem, runs]) => [stem, runs.map(registryStep)]));
}

/** A smoke step: the plugin runs from the UI and returns rows (no ground-truth checker). */
export function smokeStep(plugin: string, args: readonly string[] = [], minRows = 1): CaptureStep {
  return {
    title: `${plugin} ${args.join(" ")} (smoke)`.replace(/ +/g, " "),
    run: async (page, stem) => {
      const run = await runPlugin(page, plugin, resolveArgs(args, stem));
      expect(run.rows.length, `${plugin} rows`).toBeGreaterThanOrEqual(minRows);
      logSmoke(stem, run);
    },
  };
}

/**
 * One describe block per capture: the image is opened ONCE (beforeAll) and every step runs on its
 * kernel view, in order. Not `serial`: a failed step must not skip the rest. Playwright then starts
 * a fresh worker, whose beforeAll opens the image again. A capture whose files (or `vol`) are
 * missing is skipped.
 */
export function describeCaptures(steps: Map<string, CaptureStep[]>): void {
  for (const [stem, stemSteps] of steps) {
    test.describe(fullStem(stem), () => {
      const skip = corpusSkipReason(stem);
      test.skip(skip !== null, skip ?? "");
      let page: Page;
      test.beforeAll(async ({ browser }) => {
        test.setTimeout(20 * 60_000);
        page = await browser.newPage();
        await installSessionProbe(page);
        await openImage(page, stem);
      });
      test.afterAll(async () => { await page?.close(); });
      for (const step of stemSteps) test(step.title, async () => step.run(page, stem));
    });
  }
}

/** An `.msl` a registry stem names, and what to delete once its test is done. */
export interface MslSource {
  path: string;
  cleanup?: () => void;
}

/** The ssh-msl-corpus slice of `<session>[:<role>]` (`S_paramiko:client` -> its `*client*.small.msl`). */
export function sshMslSlice(stem: string): MslSource {
  const [session, role = ""] = stem.split(":");
  const dir = path.join(CORPUS, "ssh-msl-corpus", session);
  const found = existsSync(dir)
    ? readdirSync(dir).filter((name) => name.endsWith(".small.msl") && (!role || name.includes(`_${role}_`))) : [];
  if (found.length !== 1) throw new Error(`${dir}: want one ${role || "any"} .small.msl, found ${found.join(", ") || "none"}`);
  return { path: path.join(dir, found[0]) };
}

/** The `post_active` dump of a wireguard-go `<run>:<role>`, converted to a scratch `.msl` by the bridge. */
export function wireguardGoSlice(stem: string): MslSource {
  const dir = path.join(SCRATCH, "msl");
  mkdirSync(dir, { recursive: true });
  const out = path.join(dir, `${stem.replace(/[^\w.-]/g, "_")}.msl`);
  execFileSync(PYTHON, [BRIDGE, "--make-msl", out, CORPUS, stem], { encoding: "utf8" });
  return { path: out, cleanup: () => rmSync(out, { force: true }) };
}

/**
 * One test per stem of registry check *check* whose subject is an `.msl`: open the slice in the
 * workspace, run the check's plugin through the `.msl` exec form, check the rows against ground truth.
 * *slice* resolves the stem to the file (and its cleanup); *extraArgs* follow the registry's own args.
 */
export function describeMslChecks(check: string, slice: (stem: string) => MslSource,
  extraArgs: (stem: string) => string[] = () => []): void {
  const entry = registry().find((candidate) => candidate.check === check);
  test.describe(`${check} on .msl slices`, () => {
    test.skip(!CORPUS || !entry, entry ? "set MEMDIVER_SECRETS_CORPUS" : `registry has no ${check}`);
    for (const stem of entry?.stems ?? []) {
      test(stem, async ({ page }) => {
        test.setTimeout(20 * 60_000);
        const source = slice(stem);
        try {
          await enterWorkspaceWithMsl(page, source.path);
          const run = await runMslPlugin(page, (entry as RegistryCheck).plugin,
            [...(entry as RegistryCheck).args, ...extraArgs(stem)]);
          expectTruth(check, stem, run);
        } finally {
          source.cleanup?.();
        }
      });
    }
  });
}

/** The job-result wait of the helpers above, for specs that submit their own jobs (discover, synthesize). */
export { awaitJobResult };

/**
 * Run *plugin* on the open `.msl` with extra `-p` *pluginDirs* (the `.msl` exec form's plugin-dirs box):
 * a plugin a discovery or synthesis wrote outside MemDiver's own plugin directory.
 */
export async function runMslPluginFrom(page: Page, plugin: string, pluginDirs: readonly string[],
  args: readonly string[] = []): Promise<PluginRun> {
  await page.getByTestId("tab-vol3").click();
  const form = page.getByTestId("vol3-exec-form");
  await expect(form).toBeVisible({ timeout: 60_000 });
  await form.getByTestId("vol3-exec-plugin-dirs").fill(pluginDirs.join("\n"));
  return runMslPlugin(page, plugin, args);
}

/** Add *paths* to the open workspace through the Dumps tab's server-path box, one at a time. */
export async function addDumpsByPath(page: Page, paths: readonly string[]): Promise<void> {
  await page.getByTestId("tab-dumps").first().click();
  const input = page.getByPlaceholder("Server path to dump file");
  await expect(input).toBeVisible({ timeout: 15_000 });
  for (const dumpPath of paths) {
    await input.fill(dumpPath);
    await input.press("Enter");
    // The box clears itself after an async path check: the next fill must wait for the row.
    await expect(page.locator(`[title="${dumpPath}"]`).first()).toBeVisible({ timeout: 60_000 });
  }
}

/** SHA-256 (hex) of a hex-encoded key. */
export const sha256OfHex = (hex: string) => createHash("sha256").update(Buffer.from(hex, "hex")).digest("hex");

/** First 16 hex digits of SHA-256 of a hex key: MemDiver's `key_id` and the corpus digests. */
export const keyIdOfHex = (hex: string) => sha256OfHex(hex).slice(0, 16);
