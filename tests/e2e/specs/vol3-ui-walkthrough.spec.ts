/**
 * Click-only walkthrough: from the two committed gocryptfs samples to the
 * self-proving Volatility 3 plugin the hunt emits, run under stock `vol`.
 *
 * Not only a conformance test: it is also the capture harness for the
 * walkthrough figures under vol3plugins/figures/ui_*.png. Every step is a
 * click or a typed path in the real UI (Vite dev + the real backend); nothing
 * is injected into a store and no endpoint is stubbed.
 *
 * Inputs (all committed under samples/):
 *   gocryptfs_aes.msl.gz, gocryptfs_xchacha.msl.gz  -> gunzipped into WORK_DIR/samples
 *   gocryptfs_aes.oracle, gocryptfs_xchacha.oracle  -> copied into WORK_DIR/samples
 *   samples.json                                    -> ground-truth keys
 * WORK_DIR (/tmp/memdiver-walkthrough) is removed afterwards; nothing is
 * written into the repo tree except the figures.
 *
 * The figures go into a public repo, so every path they show must be neutral.
 * Run it with the backend's home (and task store) under WORK_DIR too, starting
 * from an empty directory so the hunt-run list holds only this run:
 *
 *   rm -rf /tmp/memdiver-walkthrough
 *   CI=1 MEMDIVER_E2E_HOME=/tmp/memdiver-walkthrough/home npx playwright test vol3-ui-walkthrough
 *
 * Without that home the walkthrough still runs and asserts everything, but
 * writes no figures (they would show the developer's home path).
 *
 * Needs `vol` (Volatility 3) on PATH, or MEMDIVER_VOL3_BIN; skips otherwise.
 */
import path from "node:path";
import { spawnSync } from "node:child_process";
import { gunzipSync } from "node:zlib";
import { copyFileSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { test, expect } from "@playwright/test";
import type { Locator, Page } from "@playwright/test";
import { tab } from "../fixtures/selectors";
import { enterWorkspaceWithMsl, installErrorGuards } from "../fixtures/workspace";
import { REPO_ROOT, VIEWPORT_DEFAULT, injectStableStyles, primeAll } from "./screenshots-helpers";

const SAMPLES = path.join(REPO_ROOT, "samples");
const FIGURES = path.join(REPO_ROOT, "vol3plugins", "figures");
const WORK_DIR = "/tmp/memdiver-walkthrough";
const STAGED = path.join(WORK_DIR, "samples");
const AES_MSL = path.join(STAGED, "gocryptfs_aes.msl");
const XCHACHA_MSL = path.join(STAGED, "gocryptfs_xchacha.msl");
const AES_ORACLE = path.join(STAGED, "gocryptfs_aes.oracle");
const XCHACHA_ORACLE = path.join(STAGED, "gocryptfs_xchacha.oracle");
/** Figures only when the backend's home is neutral too (see the header). */
const NEUTRAL_HOME = (process.env.MEMDIVER_E2E_HOME ?? "").startsWith(`${WORK_DIR}/`);
const FACTS_FILE = process.env.WALKTHROUGH_FACTS_JSON;

const groundTruth = JSON.parse(readFileSync(path.join(SAMPLES, "samples.json"), "utf8")).slices as Record<
  string,
  { master_key_hex: string }
>;

function volAvailable(): boolean {
  const bin = process.env.MEMDIVER_VOL3_BIN || "vol";
  return spawnSync(bin, ["-h"], { stdio: "ignore", timeout: 60_000 }).status === 0;
}

async function shot(page: Page, slug: string, focus?: Locator): Promise<void> {
  if (!NEUTRAL_HOME) return;
  if (focus) await focus.scrollIntoViewIfNeeded();
  await injectStableStyles(page);
  mkdirSync(FIGURES, { recursive: true });
  await page.screenshot({ path: path.join(FIGURES, `${slug}.png`), animations: "disabled", caret: "hide" });
}

test.describe("Volatility 3 plugin from the gocryptfs samples, click by click", () => {
  test.skip(!volAvailable(), "Volatility 3 (`vol`) is not on PATH and MEMDIVER_VOL3_BIN is unset");

  test.beforeAll(() => {
    mkdirSync(STAGED, { recursive: true });
    for (const name of ["gocryptfs_aes.msl", "gocryptfs_xchacha.msl"]) {
      writeFileSync(path.join(STAGED, name), gunzipSync(readFileSync(path.join(SAMPLES, `${name}.gz`))));
    }
    for (const name of ["gocryptfs_aes.oracle", "gocryptfs_xchacha.oracle"]) {
      copyFileSync(path.join(SAMPLES, name), path.join(STAGED, name));
    }
  });
  test.afterAll(() => {
    rmSync(WORK_DIR, { recursive: true, force: true });
  });

  test("dumps -> format oracle -> run -> proven plugin -> run under vol", async ({ browser }) => {
    test.setTimeout(900_000);
    const started = Date.now();
    const facts: Record<string, unknown> = {};
    const context = await browser.newContext({ viewport: VIEWPORT_DEFAULT });
    const page = await context.newPage();
    const guards = installErrorGuards(page);
    await primeAll(page, { theme: "light", mode: "verification" });

    await enterWorkspaceWithMsl(page, AES_MSL, { autoAnalyze: false });
    await page.locator(tab("pipeline")).first().click();
    await page.getByRole("button", { name: /Start blank/i }).click();

    // 1. Dumps: the aes capture first (it is the reference the oracle covers).
    await page.locator('textarea[placeholder*="gdb_raw.bin"]').fill(`${AES_MSL}\n${XCHACHA_MSL}`);
    await page.getByRole("button", { name: "Add paths" }).click();
    await expect(page.getByText("2 dumps selected")).toBeVisible({ timeout: 15_000 });
    await shot(page, "ui_01_dumps_added", page.getByText("2 dumps selected"));
    await page.getByRole("button", { name: /Next: Oracle/i }).click();

    // 2. A built-in format oracle with the aes vault sample, then arm it.
    // A built-in format oracle runs no uploaded code, so it needs no
    // "Enable oracle uploads" consent (which also refuses a /tmp oracle dir).
    const formatForm = page.getByTestId("format-oracle-form");
    await expect(formatForm).toBeVisible({ timeout: 20_000 });
    await formatForm.getByTestId("format-oracle-kind").selectOption("gocryptfs-gcm");
    await formatForm.getByTestId("format-oracle-sample").fill(AES_ORACLE);
    await formatForm.getByRole("button", { name: "Add format oracle" }).click();
    await expect(formatForm.getByTestId("format-oracle-error")).toHaveCount(0);
    // Format entries are memory-only and appended last; a reused e2e home may
    // list earlier uploads above it, so scope to the newest format row.
    const formatRow = page.getByRole("button", { name: /^format:gocryptfs-gcm/ }).last();
    await expect(formatRow).toContainText("Unarmed", { timeout: 15_000 });
    await formatRow.getByRole("button", { name: "Arm oracle" }).click();
    await expect(formatRow).toContainText("Armed", { timeout: 30_000 });
    await expect(formatRow.getByRole("button", { name: "Arm oracle" })).toHaveCount(0);
    await expect(formatRow).toHaveAttribute("aria-selected", "true");
    await shot(page, "ui_02_format_oracle_armed", formatRow);

    // 3. The xchacha dump gets its own session's sample.
    const samples = page.getByTestId("oracle-samples-field");
    await expect(samples).toBeVisible();
    await samples.getByTestId("oracle-sample-1").fill(XCHACHA_ORACLE);
    await shot(page, "ui_03_oracle_samples", samples);
    await page.getByRole("button", { name: /Next: Thresholds/i }).click();

    // 4. Thresholds: opt into the plugin, then run.
    const emit = page.getByTestId("emit-enable");
    await expect(emit).toBeVisible();
    if (!(await emit.isChecked())) await emit.check();
    await expect(page.getByTestId("emit-name")).toBeVisible();
    await shot(page, "ui_04_thresholds_emit", page.getByTestId("emit-template"));
    const runStarted = Date.now();
    await page.getByRole("button", { name: /Run pipeline/i }).click();
    await expect(page.getByRole("button", { name: /New run/i })).toBeVisible({ timeout: 600_000 });
    facts.pipelineSeconds = (Date.now() - runStarted) / 1000;
    await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
    const hitRows = page.getByTestId("pipeline-hit-row");
    await expect(hitRows.first()).toBeVisible({ timeout: 15_000 });
    facts.hitRows = await hitRows.allInnerTexts();

    // 5. Plugin phase: the inline export form, one key and one oracle sample per dump.
    const phases = page.getByRole("navigation", { name: "Key hunt phases" });
    const pluginPhase = phases.getByRole("button", { name: "Plugin", exact: true });
    await pluginPhase.click();
    await expect(pluginPhase).toHaveAttribute("aria-pressed", "true");
    // The per-dump fields sit in a collapsed "N laboratory captures" disclosure.
    await page.getByText("2 laboratory captures").click();
    const dialogDumps = page.getByTestId("synth-dump");
    await expect(dialogDumps).toHaveCount(2, { timeout: 15_000 });
    await expect(page.getByText(/Suggested: /)).toBeVisible({ timeout: 15_000 });
    await expect(page.getByTestId("synth-per-dump-prefilled")).toBeVisible();
    const inputValues = (testId: string) =>
      page.getByTestId(testId).evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value));
    const keys = await inputValues("synth-dump-secret");
    facts.prefilledKeys = keys;
    expect(keys).toEqual([groundTruth.aes.master_key_hex, groundTruth.xchacha.master_key_hex]);
    facts.prefilledSamples = await inputValues("synth-dump-sample");
    // The server answers with resolved paths (/tmp is /private/tmp on macOS).
    expect((facts.prefilledSamples as string[]).map((p) => realpathSync(p)))
      .toEqual([realpathSync(AES_ORACLE), realpathSync(XCHACHA_ORACLE)]);
    await shot(page, "ui_05_plugin_phase_prefilled", page.getByTestId("synth-dumps"));

    // 6. The plugin the run already proved: its folder, vol name and proof.
    const panel = page.getByTestId("emitted-plugin-panel");
    await expect(panel).toBeVisible({ timeout: 15_000 });
    facts.pluginDir = await panel.getByTestId("emitted-plugin-dir").inputValue();
    expect(facts.pluginDir as string).toMatch(/emit_plugin$/);
    if (NEUTRAL_HOME) expect(realpathSync(facts.pluginDir as string)).toContain(realpathSync(WORK_DIR));
    else test.info().annotations.push({ type: "figures", description: "skipped: MEMDIVER_E2E_HOME is not under " + WORK_DIR });
    facts.proof = await panel.getByTestId("emitted-plugin-proof").innerText();
    await expect(panel.getByTestId("emitted-plugin-proof")).toContainText("Proven: yes");
    await shot(page, "ui_06_proven_plugin", panel);

    // 7. Run it under stock vol on each dump; the key must be that session's own.
    // The dump select lists the run's dumps in order: 0 = aes (reference), 1 = xchacha.
    const runOn = async (dumpIndex: number, dumpName: string, expectedKey: string) => {
      const picker = panel.getByTestId("emitted-plugin-dump");
      await picker.selectOption(String(dumpIndex));
      await expect(picker.locator("option:checked")).toContainText(dumpName);
      const startedAt = Date.now();
      const [response] = await Promise.all([
        page.waitForResponse((r) => r.url().includes("/api/vol3/exec") && r.request().method() === "POST",
          { timeout: 300_000 }),
        panel.getByTestId("emitted-plugin-run").click(),
      ]);
      expect(response.status(), await response.text()).toBe(200);
      const body = await response.json();
      const exec = panel.getByTestId("synth-exec-result");
      await expect(exec).toBeVisible({ timeout: 30_000 });
      const rows = body.rows as Array<Record<string, unknown>>;
      expect(body.ok).toBe(true);
      expect(rows.length).toBeGreaterThan(0);
      for (const row of rows) {
        expect(row.KeyHex).toBe(expectedKey);
        expect(String(row.Proven)).toMatch(/^oracle:/);
      }
      return {
        seconds: (Date.now() - startedAt) / 1000,
        option: await picker.locator("option:checked").innerText(),
        args: await panel.getByTestId("emitted-plugin-args").innerText(),
        summary: await exec.getByTestId("synth-exec-summary").innerText(),
        framework: await exec.getByTestId("synth-exec-framework").innerText().catch(() => null),
        volCommand: body.vol_command,
        rows: rows.map((r) => ({ ...r })),
        rowsOnScreen: await exec.getByTestId("synth-exec-row").allInnerTexts(),
      };
    };
    facts.volXchacha = await runOn(1, "gocryptfs_xchacha.msl", groundTruth.xchacha.master_key_hex);
    await shot(page, "ui_07_vol_output", panel.getByTestId("synth-exec-result"));
    facts.volAes = await runOn(0, "gocryptfs_aes.msl", groundTruth.aes.master_key_hex);

    facts.totalSeconds = (Date.now() - started) / 1000;
    if (FACTS_FILE) writeFileSync(FACTS_FILE, JSON.stringify(facts, null, 2));
    guards.assertClean();
    await context.close();
  });
});
