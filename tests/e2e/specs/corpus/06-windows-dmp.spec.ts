import { expect, test, type Page, type Response } from "@playwright/test";
import path from "node:path";

import { syntheticMslPath } from "../../fixtures/dataset";
import { tab } from "../../fixtures/selectors";
import { enterWorkspaceWithMsl, switchToExplorationMode } from "../../fixtures/workspace";
import { awaitJobResult, hasCount, installSessionProbe, runMslPlugin, waitWithSessionGuard } from "./corpus";
import {
  HELD_OUT_PID, WIN_IMAGE, WIN_SYMBOLS, expectHeldOutRows, expectSshRows, winPins, winSkipReason, type WinDump,
} from "./windows";

/**
 * VALIDATION.md entry 6 (C-XOS2) through the web UI: the four ssh.exe minidumps of the Win10 x64
 * set imported as .msl (Import tab), `memdiver.ssh` on each (.msl exec form), blind discovery over the
 * four (Consensus -> "Verify with oracle", last: independent of the synthesis), a plugin synthesized from the three learners with one key
 * per dump and label (Export as Volatility 3 plugin), proven on the held-out .msl and on the full
 * image `--pid 5996`, and each proof re-run under vol ("Run under vol").
 *
 * Ground truth: the corpus gate's XOS2 pins (SHA-256 of each proven key, see windows.ts).
 * Env: MEMDIVER_WIN_CORPUS (the win10_x64 folder); the image steps also need win10_x64.raw + symbols/.
 */
const LEARNER_PIDS = [9212, 796, 6128];

test.describe.serial("C-XOS2: Windows minidumps -> .msl -> memdiver.ssh -> synthesize (entry 6)", () => {
  const skip = winSkipReason(false);
  test.skip(skip !== null, skip ?? "");
  test.use({ viewport: { width: 1600, height: 1000 } });

  let page: Page;
  /** pid -> imported .msl path. */
  const msl = new Map<number, string>();
  /** pid -> {direction: enc key hex} of the learners, read from memdiver.ssh's JSON (never shown). */
  const learnedKeys = new Map<number, Record<string, string>>();
  const dumpOf = (pid: number): WinDump => winPins().dumps.find((d) => d.pid === pid)!;

  test.beforeAll(async ({ browser }) => {
    page = await browser.newPage();
    await installSessionProbe(page);
    await enterWorkspaceWithMsl(page, syntheticMslPath);
  });
  test.afterAll(async () => { await page?.close(); });

  test("import the four .DMP minidumps as .msl (Import tab)", async () => {
    const started = Date.now();
    await page.locator(tab("import")).first().click();
    const [chooser] = await Promise.all([page.waitForEvent("filechooser"), page.getByTestId("upload-dropzone").click()]);
    await chooser.setFiles(winPins().dumps.map((d) => d.dmp));
    const done = page.locator('[data-testid="upload-queue-item"][data-status="done"]');
    await waitWithSessionGuard(page, hasCount(done, 4), "the four minidump imports", 600_000);
    await expect(done).toHaveCount(4);
    for (const output of await done.locator("span.font-mono[title]").evaluateAll((els) => els.map((e) => e.getAttribute("title") ?? ""))) {
      const pid = Number(/_pid(\d+)[^/]*\.msl$/.exec(output)?.[1]);
      expect(output, "an imported .msl").toMatch(/\.msl$/);
      msl.set(pid, output);
    }
    expect([...msl.keys()].sort()).toEqual(winPins().dumps.map((d) => d.pid).sort());
    console.log(`[corpus] PASS import 4 DMP -> .msl (${((Date.now() - started) / 1000).toFixed(1)} s): ${[...msl.values()].map((p) => path.basename(p)).join(" ")}`);
  });

  for (const pid of [...LEARNER_PIDS, HELD_OUT_PID]) {
    test(`memdiver.ssh on the .msl of pid ${pid}`, async () => {
      await focusDump(page, msl.get(pid)!);
      const run = await runMslPlugin(page, "memdiver.ssh.SSHKeys");
      const line = expectSshRows(run.rows, dumpOf(pid), `msl:${pid}`);
      learnedKeys.set(pid, Object.fromEntries(run.rows
        .filter((r) => String(r.Proven).startsWith("oracle:") && r.Kind === "key")
        .map((r) => [String(r.Direction), String(r.KeyHex)])));
      console.log(`[corpus] PASS memdiver.ssh pid ${pid} (${run.elapsedS.toFixed(1)} s vol): ${line}`);
    });
  }

  test("synthesize from three learners, prove on the held-out .msl and on the image --pid 5996", async () => {
    test.skip(winSkipReason(true) !== null, winSkipReason(true) ?? "");
    expect(learnedKeys.size, "the memdiver.ssh steps ran").toBe(4);
    await focusDump(page, msl.get(LEARNER_PIDS[0])!);
    await page.getByTestId("tab-vol3").click();
    await page.getByTestId("vol3-export-plugin").click();
    const dialog = page.getByTestId("synth-dialog");
    await expect(dialog).toBeVisible();
    await fillSynthDialog(page, LEARNER_PIDS.map((pid) => msl.get(pid)!), msl.get(HELD_OUT_PID)!,
      ["c2s", "s2c"].map((d) => ({ label: `enc_${d}`, keys: LEARNER_PIDS.map((pid) => learnedKeys.get(pid)![d]) })));
    const submitted = page.waitForResponse((r) => r.url().endsWith("/api/vol3/synthesize") && r.request().method() === "POST");
    await dialog.getByTestId("synth-submit").click();
    const doc = JSON.parse(await awaitJobResult(page, submitted, "synth-error")) as { payload?: unknown };
    const result = (doc.payload ?? doc) as { proven: boolean; proven_hits: number; elapsed_s?: number;
      verdicts: { target: string; dump_path: string; status: string; pid_honoured?: boolean | null }[] };
    console.log(`[corpus] synth verdicts: ${result.verdicts.map((v) => `${v.target}:${v.status}:${path.basename(v.dump_path)}`).join(" ")}`);
    await expect(dialog.getByTestId("synth-result")).toBeVisible();
    expect(result.verdicts.map((v) => v.status)).toEqual(result.verdicts.map(() => "proven"));
    expect(result.verdicts.some((v) => path.basename(v.dump_path) === path.basename(msl.get(HELD_OUT_PID)!))).toBe(true);
    const image = result.verdicts.find((v) => v.target === "full_image");
    expect(image?.pid_honoured, "the image verdict honours --pid").toBe(true);
    console.log(`[corpus] PASS synthesize: proven ${result.proven}, ${result.proven_hits} proven hits`);

    const held = dumpOf(HELD_OUT_PID);
    const onMsl = await runVerdictUnderVol(page, msl.get(HELD_OUT_PID)!);
    console.log(`[corpus] PASS synthesized plugin on held-out .msl: ${expectHeldOutRows(onMsl, held, `msl:${HELD_OUT_PID}`, ["enc_c2s", "enc_s2c"])}`);
    const onImage = await runVerdictUnderVol(page, WIN_IMAGE);
    console.log(`[corpus] PASS synthesized plugin on the image --pid ${HELD_OUT_PID}: ${expectHeldOutRows(onImage, held, `process:${HELD_OUT_PID}`, ["enc_c2s", "enc_s2c"])}`);
    await page.keyboard.press("Escape");
    await expect(page.getByTestId("synth-dialog-overlay")).toHaveCount(0);
  });

  test("blind discovery over the four .msl recovers all eight keys (Verify with oracle)", async () => {
    // The workspace was entered with a small synthetic .msl: select only the four imported slices.
    await page.locator(tab("dumps")).first().click();
    // An empty selection means "all dumps" (every box shows ticked): untick the rows that are not ours.
    const imported = [...msl.values()].map((p) => path.basename(p));
    for (const row of await page.getByTestId("dump-row").all()) {
      const box = row.locator('input[data-testid^="dump-select-"]');
      const text = (await row.textContent()) ?? "";
      if (imported.some((name) => text.includes(name))) await box.check();
      else await box.uncheck();
    }
    await expect(page.getByTestId("dump-selection-count")).toContainText(/^4 of \d+ selected/);
    await switchToExplorationMode(page);
    await page.locator(tab("consensus")).first().click();
    const submitted = page.waitForResponse((r) => r.url().endsWith("/api/vol3/discover") && r.request().method() === "POST");
    await page.getByTestId("candidate-verify-oracle").click();
    // This job's UI takes its result from the event stream (no /result fetch to observe): wait for the
    // verdict line, then read the job's stored result by the ticket's task id.
    const { task_id: taskId } = await (await submitted).json() as { task_id: string };
    await waitWithSessionGuard(page, page.getByTestId("candidate-oracle-verdict"), "the Verify with oracle verdict", 1_800_000);
    const answer = await page.request.get(`/api/tasks/${encodeURIComponent(taskId)}/result`);
    expect(answer.ok(), `GET result of ${taskId}`).toBe(true);
    const doc = await answer.json() as { payload?: unknown };
    const result = (doc.payload ?? doc) as { verdict: string; verdict_reason: string; seconds: number;
      members: { path: string; proven: { key_id: string; length: number; oracle: { kind: string } }[] }[] };
    await expect(page.getByTestId("candidate-oracle-verdict")).toHaveAttribute("data-verdict", result.verdict);
    const found = Object.fromEntries(result.members.map((m) => [Number(/_pid(\d+)/.exec(path.basename(m.path))?.[1]),
      m.proven.map((p) => `${p.key_id}/${p.length}/${p.oracle.kind}`).sort()]));
    const expected = Object.fromEntries(winPins().dumps.map((d) => [d.pid,
      [d.pins["c2s/key"], d.pins["s2c/key"]].map((s) => `${s.slice(0, 16)}/64/packet-residue`).sort()]));
    expect(result.verdict, result.verdict_reason).toBe("recovered");
    expect(found).toEqual(expected);
    console.log(`[corpus] PASS blind discover over 4 .msl: verdict ${result.verdict}, ${result.seconds.toFixed(1)} s`);
  });
});

/** Make *mslPath* the active dump (Dumps tab row). */
async function focusDump(page: Page, mslPath: string): Promise<void> {
  await page.locator(tab("dumps")).first().click();
  await page.getByTestId("dump-row").filter({ hasText: path.basename(mslPath) }).first().click();
}

/** The synthesize dialog: learners, ssh key set (one key per dump per label), held-out proof, image proof. */
async function fillSynthDialog(page: Page, learners: string[], heldOut: string,
  labels: { label: string; keys: string[] }[]): Promise<void> {
  const dialog = page.getByTestId("synth-dialog");
  for (let i = 1; i < learners.length; i++) await dialog.getByTestId("synth-dump-add").click();
  const paths = dialog.getByTestId("synth-dump-path");
  for (const [i, learner] of learners.entries()) await paths.nth(i).fill(learner);
  await dialog.getByTestId("synth-name").fill("win_ssh_heldout");
  await dialog.getByTestId("synth-keys-kind").selectOption("ssh");
  for (let i = 1; i < labels.length; i++) await dialog.getByTestId("synth-key-add").click();
  for (const [i, { label, keys }] of labels.entries()) {
    await dialog.getByTestId("synth-key-label").nth(i).fill(label);
    await dialog.getByTestId("synth-key-secret").nth(i).fill(keys.join(","));
  }
  await dialog.getByTestId("synth-full-image").locator("summary").click();
  await dialog.getByTestId("synth-full-image-path").fill(WIN_IMAGE);
  await dialog.getByTestId("synth-full-image-pid").fill(String(HELD_OUT_PID));
  await dialog.getByTestId("synth-symbol-dirs").fill(WIN_SYMBOLS);
  await dialog.getByTestId("synth-advanced").locator("summary").click();
  await dialog.getByTestId("synth-prove-paths").fill(heldOut);
}

/** "Run under vol" on the verdict of *dumpPath*; the rows of its `/api/vol3/exec` answer (keys unmasked there). */
async function runVerdictUnderVol(page: Page, dumpPath: string): Promise<Record<string, unknown>[]> {
  // The server may report the resolved path (the corpus files are symlinks): match the file name.
  const row = page.getByTestId("synth-verdict").filter({ has: page.locator(`td[title$="/${path.basename(dumpPath)}"]`) }).first();
  const answered = page.waitForResponse((r: Response) => r.url().endsWith("/api/vol3/exec") && r.request().method() === "POST",
    { timeout: 900_000 });
  await row.getByTestId("synth-run-under-vol").click();
  const response = await answered;
  const raw = await response.text();
  expect(response.ok(), raw.slice(0, 500)).toBe(true);
  const doc = JSON.parse(raw) as { ok: boolean; rows: Record<string, unknown>[]; stderr_tail?: string; elapsed_s?: number };
  expect(doc.ok, String(doc.stderr_tail ?? "").slice(-800)).toBe(true);
  await expect(page.getByTestId("synth-exec-row")).toHaveCount(doc.rows.length, { timeout: 60_000 });
  console.log(`[corpus] run under vol ${path.basename(dumpPath)}: ${doc.rows.length} rows, ${Number(doc.elapsed_s ?? 0).toFixed(1)} s`);
  return doc.rows;
}
