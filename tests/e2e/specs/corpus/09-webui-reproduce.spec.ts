/**
 * VALIDATION.md entry 9, "Reproduce with the Web UI", inside the real-corpus suite.
 *
 * The gocryptfs plugin synthesis of the bundled samples, click by click: two dumps, the built-in
 * `gocryptfs-gcm` format oracle, a pipeline run that emits and proves a Volatility 3 plugin, and
 * that plugin run under stock `vol` on each dump. The steps follow vol3plugins/VALIDATION.md 9 and
 * the precedent specs/vol3-ui-walkthrough.spec.ts, without its screenshots and figure writes.
 *
 * Inputs are the committed samples (samples/gocryptfs_*.msl.gz + .oracle, ground truth in
 * samples/samples.json), gunzipped into `<MEMDIVER_E2E_HOME>/webui-reproduce`, never into the repo.
 * Needs only `vol` on PATH (or MEMDIVER_VOL3_BIN); MEMDIVER_SECRETS_CORPUS is not used.
 */
import { expect, test, type Page } from "@playwright/test";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { gunzipSync } from "node:zlib";

import { tab } from "../../fixtures/selectors";
import { enterWorkspaceWithMsl, installErrorGuards } from "../../fixtures/workspace";
import { REPO_ROOT, VIEWPORT_DEFAULT, primeAll } from "../screenshots-helpers";
import { SCRATCH, installSessionProbe, waitWithSessionGuard } from "./corpus";

const SAMPLES = path.join(REPO_ROOT, "samples");
const STAGED = path.join(SCRATCH, "webui-reproduce");
const staged = (name: string) => path.join(STAGED, name);
const AES_MSL = staged("gocryptfs_aes.msl");
const XCHACHA_MSL = staged("gocryptfs_xchacha.msl");
const AES_ORACLE = staged("gocryptfs_aes.oracle");
const XCHACHA_ORACLE = staged("gocryptfs_xchacha.oracle");
const PROVING_ORACLE = "oracle:gocryptfs-gcm";

const groundTruth = JSON.parse(readFileSync(path.join(SAMPLES, "samples.json"), "utf8")).slices as Record<
  "aes" | "xchacha",
  { master_key_hex: string }
>;

function volAvailable(): boolean {
  const bin = process.env.MEMDIVER_VOL3_BIN || "vol";
  return spawnSync(bin, ["-h"], { stdio: "ignore", timeout: 60_000 }).status === 0;
}

function stageSamples(): void {
  mkdirSync(STAGED, { recursive: true });
  for (const name of ["gocryptfs_aes.msl", "gocryptfs_xchacha.msl"]) {
    writeFileSync(staged(name), gunzipSync(readFileSync(path.join(SAMPLES, `${name}.gz`))));
  }
  for (const name of ["gocryptfs_aes.oracle", "gocryptfs_xchacha.oracle"]) {
    copyFileSync(path.join(SAMPLES, name), staged(name));
  }
}

const seconds = (since: number) => ((Date.now() - since) / 1000).toFixed(1);

/** Steps 13/14: pick a dump in the proven-plugin panel, Run under vol, check the JSON rows. */
async function runUnderVol(page: Page, dumpIndex: number, dumpName: string, expectedKey: string): Promise<void> {
  const panel = page.getByTestId("emitted-plugin-panel");
  const picker = panel.getByTestId("emitted-plugin-dump");
  await picker.selectOption(String(dumpIndex));
  await expect(picker.locator("option:checked")).toContainText(`${dumpName} (2 proven hit(s))`);
  const startedAt = Date.now();
  const [response] = await Promise.all([
    page.waitForResponse((r) => r.url().includes("/api/vol3/exec") && r.request().method() === "POST",
      { timeout: 300_000 }),
    panel.getByTestId("emitted-plugin-run").click(),
  ]);
  expect(response.status(), await response.text()).toBe(200);
  const body = await response.json();
  await expect(panel.getByTestId("synth-exec-result")).toBeVisible({ timeout: 30_000 });
  console.log(`[corpus] 09-webui ${dumpName}: Run under vol ${seconds(startedAt)} s`);
  expect(body.ok).toBe(true);
  const rows = body.rows as Array<Record<string, unknown>>;
  expect(rows, "rows returned under vol").toHaveLength(2);
  for (const row of rows) {
    expect(String(row.Proven)).toBe(PROVING_ORACLE);
    // The UI masks KeyHex; the JSON response carries the full value.
    expect(row.KeyHex).toBe(expectedKey);
  }
  await expect(panel.getByTestId("synth-exec-row")).toHaveCount(2);
}

test.describe("09 Reproduce with the Web UI (gocryptfs samples)", () => {
  test.skip(!volAvailable(), "Volatility 3 (`vol`) is not on PATH and MEMDIVER_VOL3_BIN is unset");

  test.beforeAll(stageSamples);
  test.afterAll(() => rmSync(STAGED, { recursive: true, force: true }));

  test("dumps -> format oracle -> run -> proven plugin -> run under vol", async ({ browser }) => {
    test.setTimeout(900_000);
    const context = await browser.newContext({ viewport: VIEWPORT_DEFAULT });
    const page = await context.newPage();
    await installSessionProbe(page);
    const guards = installErrorGuards(page);
    await primeAll(page, { theme: "light", mode: "verification" });

    await test.step("1-2. New Session with gocryptfs_aes.msl, Inspect Only, Open Workspace", async () => {
      await enterWorkspaceWithMsl(page, AES_MSL, { autoAnalyze: false });
    });

    await test.step("3. Key hunt, recipe Start blank", async () => {
      await page.locator(tab("pipeline")).first().click();
      await page.getByRole("button", { name: /Start blank/i }).click();
    });

    await test.step("4-5. Add the two dumps; aes is the reference", async () => {
      await page.locator('textarea[placeholder*="gdb_raw.bin"]').fill(`${AES_MSL}\n${XCHACHA_MSL}`);
      await page.getByRole("button", { name: "Add paths" }).click();
      await expect(page.getByText("2 dumps selected")).toBeVisible({ timeout: 15_000 });
      const reference = page.locator("li").filter({ hasText: "gocryptfs_aes.msl" }).first();
      await expect(reference).toContainText(/reference/i);
      await page.getByRole("button", { name: /Next: Oracle/i }).click();
    });

    const formatForm = page.getByTestId("format-oracle-form");
    await test.step("6-7. Built-in format oracle gocryptfs-gcm with the aes vault sample", async () => {
      await expect(formatForm).toBeVisible({ timeout: 20_000 });
      await formatForm.getByTestId("format-oracle-kind").selectOption("gocryptfs-gcm");
      await formatForm.getByTestId("format-oracle-sample").fill(AES_ORACLE);
      await formatForm.getByRole("button", { name: "Add format oracle" }).click();
      await expect(formatForm.getByTestId("format-oracle-error")).toHaveCount(0);
    });

    await test.step("8. Row format:gocryptfs-gcm shows Shape 2 + Unarmed, Arm oracle -> Armed", async () => {
      const formatRow = page.getByRole("button", { name: /^format:gocryptfs-gcm/ }).last();
      await expect(formatRow).toContainText("Unarmed", { timeout: 15_000 });
      await expect(formatRow).toContainText(/Shape 2/i);
      await formatRow.getByRole("button", { name: "Arm oracle" }).click();
      await expect(formatRow).toContainText("Armed", { timeout: 30_000 });
      await expect(formatRow.getByRole("button", { name: "Arm oracle" })).toHaveCount(0);
      await expect(formatRow).toHaveAttribute("aria-selected", "true");
    });

    await test.step("9. Oracle sample for gocryptfs_xchacha.msl", async () => {
      const samples = page.getByTestId("oracle-samples-field");
      await expect(samples).toBeVisible();
      await samples.getByTestId("oracle-sample-1").fill(XCHACHA_ORACLE);
      await page.getByRole("button", { name: /Next: Thresholds/i }).click();
    });

    await test.step("10. Emit a Volatility 3 plugin, Run pipeline -> SUCCEEDED", async () => {
      const emit = page.getByTestId("emit-enable");
      await expect(emit).toBeVisible();
      await expect(emit, "the emit box is off by default").not.toBeChecked();
      await emit.check();
      await expect(page.getByTestId("emit-name")).toBeVisible();
      const runStarted = Date.now();
      await page.getByRole("button", { name: /Run pipeline/i }).click();
      await waitWithSessionGuard(page, page.getByRole("button", { name: /New run/i }), "the pipeline run", 600_000);
      console.log(`[corpus] 09-webui pipeline run: ${seconds(runStarted)} s`);
      await expect(page.getByText("succeeded", { exact: true })).toBeVisible();
    });

    const phases = page.getByRole("navigation", { name: "Key hunt phases" });
    await test.step("Result: Localize lists 2 hits, both verified via oracle", async () => {
      await phases.getByRole("button", { name: "Localize", exact: true }).click();
      const hitRows = page.getByTestId("pipeline-hit-row");
      await expect(hitRows).toHaveCount(2, { timeout: 15_000 });
      await expect(hitRows.getByTestId("verification-badge")).toHaveText(
        ["Verified via oracle script", "Verified via oracle script"]);
      const offsets = await hitRows.evaluateAll((rows) => rows.map((r) => r.getAttribute("data-hit-offset")));
      console.log(`[corpus] 09-webui Localize hits at offsets ${offsets.join(", ")}`);
      // 0x000bc220 and 0x000bc4a0 from the heap arena at 0xc000000000 (VALIDATION.md 9, Result).
      expect(offsets).toEqual([String(0xbc220), String(0xbc4a0)]);
    });

    await test.step("11. Plugin phase, 2 laboratory captures", async () => {
      const pluginPhase = phases.getByRole("button", { name: "Plugin", exact: true });
      await pluginPhase.click();
      await expect(pluginPhase).toHaveAttribute("aria-pressed", "true");
      await page.getByText("2 laboratory captures").click();
      await expect(page.getByTestId("synth-dump")).toHaveCount(2, { timeout: 15_000 });
    });

    await test.step("12. Plugin proven by this run: Proven yes, 4 proven hits", async () => {
      const panel = page.getByTestId("emitted-plugin-panel");
      await expect(panel).toBeVisible({ timeout: 15_000 });
      await expect(panel.getByTestId("emitted-plugin-dir")).toHaveValue(/emit_plugin$/);
      const proof = panel.getByTestId("emitted-plugin-proof");
      await expect(proof).toContainText("Proven: yes");
      await expect(proof).toContainText("4 proven hit(s)");
      await expect(proof).toContainText("gocryptfs-gcm");
    });

    await test.step("13. Run under vol on gocryptfs_xchacha.msl", async () => {
      await runUnderVol(page, 1, "gocryptfs_xchacha.msl", groundTruth.xchacha.master_key_hex);
    });

    await test.step("14. Run under vol on gocryptfs_aes.msl", async () => {
      await runUnderVol(page, 0, "gocryptfs_aes.msl", groundTruth.aes.master_key_hex);
    });

    guards.assertClean();
    await context.close();
  });
});
