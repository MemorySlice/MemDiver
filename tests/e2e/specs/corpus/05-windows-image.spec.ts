import { expect, test, type Page } from "@playwright/test";

import { disableFtueViaStorage, dismissFtueIfPresent } from "../../fixtures/workspace";
import {
  JOB_TIMEOUT_S, awaitJobResult, hasText, installSessionProbe, runPlugin, taskResultPayload, waitWithSessionGuard,
} from "./corpus";
import { HELD_OUT_PID, WIN_IMAGE, expectHeldOutRows, expectSshRows, windowsIsf, winPins, winSkipReason } from "./windows";

/**
 * VALIDATION.md entry 5 (C-XOS3) through the web UI: open the Win10 x64 raw image with its Windows
 * ISF as an image view (MemDiver does not page a Windows kernel: every step runs a `vol` subprocess),
 * list its processes with windows.pslist, find the ssh.exe sibling processes, discover their keys,
 * synthesize a plugin from three and prove it on held-out pid 5996, then run that plugin, memdiver.ssh
 * and windows.pslist from the Vol3 picker. CLI equivalent: `memdiver vol3 discover --image ...
 * --comm ssh.exe --synthesize --hold-out 5996` (the corpus gate's C-XOS3 row).
 * Ground truth: the gate's XOS2 pins (windows.ts). Env: MEMDIVER_WIN_CORPUS (the win10_x64 folder).
 */
const SYNTH_NAME = `memdiver_ui_xos3_${Date.now()}`;

interface DiscoverDoc {
  verdict: string;
  verdict_reason: string;
  seconds: number;
  members: { pid: number; process_pid: number | null; proven: { key_id: string; length: number; oracle: { kind: string } }[] }[];
  synthesis: { status: string; held_out: number; learners: number[]; reason?: string;
    result?: { held_out_proven?: boolean | null; recipe?: { name: string; class_name: string } } } | null;
}

/** Run stock *plugin* (Stock group of the picker) on the image view as a `vol` job; its rows. */
async function runStockOnImage(page: Page, plugin: string): Promise<Record<string, unknown>[]> {
  await page.getByTestId("tab-vol3").click();
  await expect(page.locator('[data-testid^="plugin-group-"]').first()).toBeVisible({ timeout: 120_000 });
  await page.getByTestId("plugin-picker").getByRole("textbox").first().fill(plugin);
  await page.getByTestId("plugin-group-volatility3").getByTestId("plugin-option").filter({ hasText: plugin }).first().click();
  const form = page.getByTestId("vol3-exec-view-form");
  await form.getByTestId("vol3-exec-view-args").fill("");
  await form.getByTestId("vol3-exec-view-async").check();
  const submitted = page.waitForResponse((r) => r.url().endsWith("/api/vol3/exec-view") && r.request().method() === "POST");
  await form.getByTestId("vol3-exec-view-run").click();
  const raw = JSON.parse(await awaitJobResult(page, submitted, "vol3-exec-view-error")) as Record<string, unknown>;
  const doc = (raw.payload ?? raw) as { ok: boolean; rows: Record<string, unknown>[]; stderr_tail: string };
  expect(doc.ok, doc.stderr_tail.slice(-800)).toBe(true);
  await expect(form.getByTestId("synth-exec-row")).toHaveCount(doc.rows.length, { timeout: 60_000 });
  return doc.rows;
}

test.describe.serial("C-XOS3: Windows full image (entry 5)", () => {
  const skip = winSkipReason(true);
  test.skip(skip !== null, skip ?? "");
  test.use({ viewport: { width: 1600, height: 1000 } });

  let page: Page;
  let discovered: DiscoverDoc | null = null;
  const sshPids = () => winPins().dumps.map((d) => d.pid).sort((a, b) => a - b);
  const held = () => winPins().dumps.find((d) => d.pid === HELD_OUT_PID)!;

  test.beforeAll(async ({ browser }) => {
    page = await browser.newPage();
    await installSessionProbe(page);
  });
  test.afterAll(async () => { await page?.close(); });

  test("wizard: win10_x64.raw with the Windows ISF -> profile Found -> image view opened", async () => {
    const started = Date.now();
    await disableFtueViaStorage(page);
    await page.goto("/");
    await dismissFtueIfPresent(page);
    await page.getByRole("button", { name: /New Session/i }).first().click();
    await page.getByPlaceholder("Enter path to file or directory").fill(WIN_IMAGE);
    await page.getByRole("group", { name: "Treat as" }).getByRole("button", { name: "Memory image" }).click();
    await page.getByRole("button", { name: /^Next$/ }).click();
    await page.getByPlaceholder("/path/to/kernel.json.xz").fill(windowsIsf());
    await page.getByRole("button", { name: "Find or build profile" }).click();
    const profile = page.getByTestId("probe-profile");
    await waitWithSessionGuard(page, hasText(profile, /^Found /), "the Windows profile probe", 900_000);
    await expect(profile).toHaveText(/^Found /);
    await page.getByRole("button", { name: /^Next$/ }).click();
    await expect(page.getByTestId("wizard-image-only-note")).toBeVisible();
    await page.getByPlaceholder("optional, default ~/.memdiver/cases/<name>").fill(`corpus-win10-${Date.now()}`);
    await page.getByRole("button", { name: "Open image for Volatility 3" }).click();
    await waitWithSessionGuard(page, page.getByTestId("image-panel"), "the Windows image view", 900_000);
    await dismissFtueIfPresent(page);   // the workspace tour starts once the session opens
    await expect(page.getByTestId("image-only-main")).toBeVisible();
    await expect(page.getByRole("alert").filter({ hasText: /profile_os_mismatch|Linux kernels only/ })).toHaveCount(0);
    console.log(`[corpus] PASS image view of win10_x64.raw (${((Date.now() - started) / 1000).toFixed(1)} s)`);
  });

  test("Processes (windows.pslist) -> Find siblings lists the four ssh.exe processes", async () => {
    await page.getByTestId("tab-processes").click();
    const rows = page.getByTestId("image-only-process-row");
    await waitWithSessionGuard(page, rows.first(), "the windows.pslist rows", JOB_TIMEOUT_S * 1000);
    const ssh = await rows.filter({ has: page.locator("td", { hasText: /^ssh\.exe$/ }) }).evaluateAll(
      (els) => els.map((el) => Number((el as HTMLElement).dataset.pid)).sort((a, b) => a - b));
    expect(ssh).toEqual(sshPids());
    await page.getByTestId("image-only-find-siblings").click();
    const group = page.getByTestId("image-only-group").and(page.locator('[data-name="ssh.exe"]'));
    await expect(group).toBeVisible();
    await expect(group.getByTestId("image-only-group-pids")).toHaveText(sshPids().join(", "));
    console.log(`[corpus] PASS ${await rows.count()} processes, ssh.exe group ${ssh.join(", ")}`);
  });

  test("Find and prove keys on the ssh.exe group (blind discovery, 8 keys, packet-residue)", async () => {
    const group = page.getByTestId("image-only-group").and(page.locator('[data-name="ssh.exe"]'));
    await group.getByTestId("image-only-synthesize").check();
    await group.getByTestId("image-only-synth-name").fill(SYNTH_NAME);
    await group.getByTestId("image-only-hold-out").selectOption(String(HELD_OUT_PID));
    const submitted = page.waitForResponse((r) => r.url().endsWith("/api/vol3/discover") && r.request().method() === "POST");
    await group.getByTestId("image-only-discover").click();
    const { task_id: taskId } = await (await submitted).json() as { task_id: string };
    await waitWithSessionGuard(page, group.getByTestId("image-only-discover-verdict"), "the ssh.exe discovery verdict", 1_800_000);
    discovered = await taskResultPayload<DiscoverDoc>(page, taskId);
    await expect(group.getByTestId("image-only-discover-verdict")).toHaveAttribute("data-verdict", discovered.verdict);
    const found = Object.fromEntries(discovered.members.map((m) => [m.process_pid ?? m.pid,
      m.proven.map((p) => `${p.key_id}/${p.length}/${p.oracle.kind}`).sort()]));
    const expected = Object.fromEntries(winPins().dumps.map((d) => [d.pid,
      [d.pins["c2s/key"], d.pins["s2c/key"]].map((s) => `${s.slice(0, 16)}/64/packet-residue`).sort()]));
    expect(discovered.verdict, discovered.verdict_reason).toBe("recovered");
    expect(found).toEqual(expected);
    console.log(`[corpus] PASS blind discover over ssh.exe on the image: ${discovered.verdict}, ${discovered.seconds.toFixed(1)} s`);
  });

  test("synthesize from three ssh.exe processes, prove on held-out pid 5996 (2/2 keys)", async () => {
    const synthesis = discovered?.synthesis;
    expect(synthesis?.status, synthesis?.reason).toBe("done");
    expect(synthesis!.held_out).toBe(HELD_OUT_PID);
    expect([...synthesis!.learners].sort((a, b) => a - b)).toEqual(sshPids().filter((p) => p !== HELD_OUT_PID));
    expect(synthesis!.result?.held_out_proven).toBe(true);
    await expect(page.getByTestId("image-only-synthesis")).toHaveAttribute("data-held-out-proven", "true");
    console.log(`[corpus] PASS synthesized ${synthesis!.result?.recipe?.name} from ${synthesis!.learners.join(", ")}, held-out ${HELD_OUT_PID} proven`);
  });

  test("run the synthesized plugin on the image --pid 5996 from the Vol3 picker", async () => {
    await page.getByTestId("image-only-run-held-out").click();
    await expect(page.getByTestId("vol3-exec-view-args")).toHaveValue(`--pid ${HELD_OUT_PID}`, { timeout: 120_000 });
    const run = await runPlugin(page, SYNTH_NAME, ["--pid", String(HELD_OUT_PID)], "case");
    console.log(`[corpus] PASS synthesized plugin on the image --pid ${HELD_OUT_PID}: ${expectHeldOutRows(run.rows, held(), `process:${HELD_OUT_PID}`, ["enc_1", "enc_2"])}`);
  });

  test("windows.pslist and memdiver.ssh --pid smoke on the image view", async () => {
    const ssh = await runPlugin(page, "memdiver.ssh.SSHKeys", ["--pid", String(HELD_OUT_PID)]);
    console.log(`[corpus] PASS memdiver.ssh --pid ${HELD_OUT_PID}: ${expectSshRows(ssh.rows, held(), `process:${HELD_OUT_PID}`)}`);
    const pslist = await runStockOnImage(page, "windows.pslist.PsList");
    const names = pslist.filter((r) => r.ImageFileName === "ssh.exe").map((r) => Number(r.PID)).sort((a, b) => a - b);
    expect(names).toEqual(sshPids());
    console.log(`[corpus] PASS windows.pslist from the picker: ${pslist.length} rows`);
  });
});
