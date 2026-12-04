import { expect, test, type Page } from "@playwright/test";
import path from "node:path";

import {
  SCRATCH, corpusSkipReason, hasCount, keyIdOfHex, openImage, openImageInCase, runPlugin, sidecar, taskResultPayload,
  waitWithSessionGuard, type PluginRun,
} from "./corpus";

/**
 * VALIDATION 7: Linux full image, sibling processes and a second capture, from the web UI.
 *
 *   7a  The VALIDATION command itself from the Vol3 tab of v2b's kernel view:
 *       `memdiver.discover.Discover --comm sshd --synthesize-dir <dir> --synth-name memdiver_disc1_openssh`.
 *       Every one of the 16 OpenSSH session keys (4 sessions x enc/MAC x c2s/s2c) is proven, every other
 *       proven key is a keyscan (`ks:`) key, the verdict is `recovered`, and the plugin row says
 *       `written`, learned on 3 sessions, `held_out_proven True` on 11948.
 *   7b  The UI-native path: Processes -> Find siblings -> sshd "Find and prove keys" (blind, the
 *       process name is the only input) -> the same 16/16 -> "Export plugin" of ONE derived-state
 *       session-key slot (the one-label path: learned on the 3 learner sessions only, the held-out
 *       member removed from the dialog, then "Register proven plugin" into the case) -> test that slot on 11948 -> "Export one
 *       plugin with all keys" (the discovery re-run with `synthesize` into the case: ONE plugin with
 *       every proven label, one key per learner per label, as the CLI's `--synthesize` builds it),
 *       proven on the held-out 11948 -> from the Vol3 tab (group "case") the all-keys plugin proves
 *       11948's 4 keys -> v2c opened into the
 *       SAME case: the all-keys plugin proves the 16 keys of its 4 sessions.
 *
 * Ground truth (scoring only): the sidecar's `siblings[]` (group openssh, role session,
 * `ssh.session_keys`), compared by key_id = first 16 hex digits of SHA-256 of the key bytes.
 * Why the all-keys plugin: four one-label plugins (one per slot) prove only 13/16 v2c keys
 * (mac_s2c missed on 3 of 4 sessions, measured 2026-12-01), the one 4-label plugin 16/16.
 */

const V2B = "v2b";
const V2C = "v2c";
const SESSION_KEYS = ["enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c"] as const;
const DISCOVER_TIMEOUT_MS = 20 * 60_000;
/** The all-keys plugin "Export one plugin with all keys" stores in the case. */
const ALL_KEYS_PLUGIN = "memdiver_disc1_openssh_all";

/** Capture the current workbench only when a documentation run requests figures. */
async function captureFigure(page: Page, name: string) {
  const dir = process.env.MEMDIVER_CORPUS_FIGURES;
  if (dir) await page.screenshot({ path: path.join(dir, name + ".png"), animations: "disabled" });
}

const keyIdOf = keyIdOfHex;

interface SiblingTruth {
  pid: number;
  /** enc_c2s ... mac_s2c -> key_id */
  keys: Record<string, string>;
}

interface SshDirectionKeys { enc_key_hex: string; mac_key_hex: string }

/** The OpenSSH session members of *stem* with their 4 session key ids, by ascending pid. */
const opensshSessions = (stem: string): SiblingTruth[] => opensshMembers(stem, ["session"]);

/** The OpenSSH members of *stem* in *roles* that hold session keys (a privsep monitor holds its session's). */
function opensshMembers(stem: string, roles: readonly string[]): SiblingTruth[] {
  const members = sidecar(stem).siblings as {
    group: string; role: string; pid: number; ssh?: { session_keys: Record<"c2s" | "s2c", SshDirectionKeys> };
  }[];
  return members.filter((m) => m.group === "openssh" && roles.includes(m.role) && m.ssh)
    .map((m) => {
      const keys: Record<string, string> = {};
      for (const dir of ["c2s", "s2c"] as const) {
        keys[`enc_${dir}`] = keyIdOf(m.ssh!.session_keys[dir].enc_key_hex);
        keys[`mac_${dir}`] = keyIdOf(m.ssh!.session_keys[dir].mac_key_hex);
      }
      return { pid: m.pid, keys };
    })
    .sort((a, b) => a.pid - b.pid);
}

/** `pid -> key_id -> name` of the ground truth. */
const truthIndex = (sessions: SiblingTruth[]) =>
  new Map(sessions.map((s) => [s.pid, new Map(Object.entries(s.keys).map(([name, id]) => [id, name]))]));

interface ProvenKey { pid: number; keyId: string; chain: string }

/**
 * Every ground-truth session key is among *proven* (on its own pid), and every proven key outside
 * the ground truth is a keyscan key (`ks:`, a live AES key of unknown role, VALIDATION 7).
 * Returns a one-line summary.
 */
function expectSixteenOfSixteen(proven: ProvenKey[], sessions: SiblingTruth[], what: string,
  keyHolders: SiblingTruth[] = sessions): string {
  const truth = truthIndex(keyHolders);
  const found = new Set(proven.filter((k) => truth.get(k.pid)?.has(k.keyId)).map((k) => `${k.pid}:${k.keyId}`));
  const missing = sessions.flatMap((s) => SESSION_KEYS.filter((n) => !found.has(`${s.pid}:${s.keys[n]}`))
    .map((n) => `${s.pid} ${n}`));
  expect(missing, `${what}: session keys not proven`).toEqual([]);
  const others = proven.filter((k) => !truth.get(k.pid)?.has(k.keyId));
  const wrong = others.filter((k) => !k.chain.startsWith("ks:"));
  expect(wrong.map((k) => `${k.pid} ${k.keyId} ${k.chain}`), `${what}: proven keys outside the ground truth`)
    .toEqual([]);
  return `${found.size}/${sessions.length * SESSION_KEYS.length} session keys proven, ${others.length} further ks: key(s)`;
}

// --------------------------------------------------------------------------------------------- 7a

/** The key rows of a `memdiver.discover.Discover` run as proven keys (`Detail`: `... key_id=<id>`). */
function discoverPluginKeys(run: PluginRun): ProvenKey[] {
  return run.rows.filter((row) => row.Row === "key").map((row) => ({
    pid: Number(row.PID),
    keyId: /key_id=([0-9a-f]+)/.exec(String(row.Detail))?.[1] ?? "",
    chain: String(row.Label),
  }));
}

test.describe("VALIDATION 7a: memdiver.discover.Discover --comm sshd from the Vol3 tab (v2b)", () => {
  const skip = corpusSkipReason(V2B);
  test.skip(skip !== null, skip ?? "");
  test.use({ viewport: { width: 1600, height: 1000 } });

  test("blind discovery proves the 16 session keys and writes a plugin proven on held-out 11948", async ({ page }) => {
    test.setTimeout(45 * 60_000);
    await openImage(page, V2B);
    const sessions = opensshSessions(V2B);
    const heldOut = sessions[sessions.length - 1].pid;
    const synthDir = path.join(SCRATCH, `synth-disc1-${Date.now()}`);
    const run = await runPlugin(page, "memdiver.discover.Discover",
      ["--comm", "sshd", "--synthesize-dir", synthDir, "--synth-name", "memdiver_disc1_openssh"]);
    const summary = expectSixteenOfSixteen(discoverPluginKeys(run), sessions, "7a v2b");
    const verdict = run.rows.find((row) => row.Row === "verdict");
    expect(verdict?.Status, `verdict: ${String(verdict?.Detail)}`).toBe("recovered");
    const plugin = run.rows.find((row) => row.Row === "plugin");
    expect(plugin?.Status, `plugin row: ${String(plugin?.Detail)}`).toBe("written");
    expect(plugin?.Proven).toBe(true);
    expect(String(plugin?.Detail)).toContain(`held out ${heldOut}`);
    expect(String(plugin?.Detail)).toContain("held_out_proven True");
    console.log(`[corpus] PASS 7a v2b Discover --comm sshd (${run.elapsedS.toFixed(1)} s vol): ${summary}; ` +
      `plugin ${String(plugin?.Label)}: ${String(plugin?.Detail)}`);
  });
});

// --------------------------------------------------------------------------------------------- 7b

interface DiscoverPayload {
  verdict: string;
  verdict_reason: string;
  members: { pid: number; process_pid: number | null; path: string; proven: { key_id: string; chain: string; schedule_of: string | null }[] }[];
  key_slots: { slot: string; label?: string; pids: number[]; chains: string[] }[];
}

const memberPid = (m: DiscoverPayload["members"][number]) => m.process_pid ?? m.pid;

const discoveryKeys = (payload: DiscoverPayload): ProvenKey[] => payload.members.flatMap((m) =>
  m.proven.filter((k) => k.schedule_of === null).map((k) => ({ pid: memberPid(m), keyId: k.key_id, chain: k.chain })));

/**
 * The sshd sibling group card holding session *pid* after "Find siblings". The image has two sshd
 * groups (the test rig's own sshd and the OpenSSH sessions under test). The card lists the listener
 * and the privsep monitors too; its discovery compares the 4 sessions only, as `--comm sshd` does.
 */
async function sshdGroup(page: Page, pid: number) {
  await page.getByTestId("tab-processes").click();
  await page.getByTestId("siblings-find").click();
  const group = page.getByTestId("sibling-group")
    .filter({ has: page.getByTestId("sibling-group-title").filter({ hasText: /^sshd$/ }) })
    .filter({ has: page.getByTestId("sibling-member").getByRole("cell", { name: String(pid), exact: true }) });
  await waitWithSessionGuard(page, hasCount(group, 1), `the sshd sibling group of ${pid}`, 300_000);
  await expect(group).toHaveCount(1);
  return group;
}

/** Synthesize one exported slot from the learners only and register it; returns the plugin name. */
async function exportAndRegister(page: Page, group: ReturnType<Page["getByTestId"]>, slot: string,
  name: string, heldOutPath: string): Promise<void> {
  await group.locator(`[data-testid="sibling-export-plugin"][data-slot="${slot}"]`).click();
  const dialog = page.getByTestId("synth-dialog");
  await expect(dialog).toBeVisible({ timeout: 120_000 });
  const dumps = dialog.getByTestId("synth-dump");
  const paths = await dumps.getByTestId("synth-dump-path").evaluateAll((els) => els.map((e) => (e as HTMLInputElement).value));
  const held = paths.indexOf(heldOutPath);
  expect(held, `the held-out member's view among ${paths.join(", ")}`).toBeGreaterThanOrEqual(0);
  await dumps.nth(held).getByTestId("synth-dump-remove").click();
  await expect(dumps).toHaveCount(paths.length - 1);
  await dialog.getByTestId("synth-name").fill(name);
  await expect(dialog.getByTestId("synth-case")).not.toHaveValue("");
  await captureFigure(page, "ui_sibling_training");
  await dialog.getByTestId("synth-submit").click();
  const result = dialog.getByTestId("synth-result");
  const error = dialog.getByTestId("synth-error");
  await waitWithSessionGuard(page, result.or(error).first(), `the synthesis of ${slot}`, DISCOVER_TIMEOUT_MS);
  if (await error.isVisible()) throw new Error(`synthesis of ${slot}: ${await error.innerText()}`);
  console.log(`[corpus] 7b synthesized ${name} (${slot}): ${await dialog.getByTestId("synth-proven-count").innerText()}; ` +
    `${(await dialog.getByTestId("synth-self-test").allInnerTexts()).join(" ")}`);
  await dialog.getByRole("button", { name: "Register proven plugin" }).click();
  await expect(dialog.getByText(/^Registered version \d+/)).toBeVisible({ timeout: 60_000 });
  await captureFigure(page, "ui_sibling_registered");
  await dialog.getByTestId("synth-close").click();
  await expect(dialog).toHaveCount(0);
}

/** Proven rows of a synthesized plugin as proven keys (`Scope` `process:<pid>`, `KeyHex`). */
const synthesizedKeys = (run: PluginRun): ProvenKey[] => run.rows
  .filter((row) => String(row.Proven ?? "").startsWith("oracle:"))
  .map((row) => ({
    pid: Number(/process:(\d+)/.exec(String(row.Scope))?.[1] ?? NaN),
    keyId: keyIdOf(String(row.KeyHex)),
    chain: String(row.Proven),
  }));

/** The proven rows of every registered plugin *plugins* run on the *sessions* pids. */
async function provenByPlugins(page: Page, plugins: string[], sessions: SiblingTruth[]): Promise<{ proven: ProvenKey[]; seconds: number }> {
  const proven: ProvenKey[] = [];
  let seconds = 0;
  for (const plugin of plugins) {
    const run = await runPlugin(page, plugin, ["--pid", ...sessions.map((s) => String(s.pid))], "case");
    seconds += run.elapsedS;
    proven.push(...synthesizedKeys(run));
  }
  return { proven, seconds };
}

/** No proven row outside the ground truth of *sessions*; returns the found `pid:key_id` set. */
function expectInsideTruth(proven: ProvenKey[], sessions: SiblingTruth[], what: string): Set<string> {
  const truth = truthIndex(sessions);
  const outside = proven.filter((k) => !truth.get(k.pid)?.has(k.keyId));
  expect(outside.map((k) => `${k.pid} ${k.keyId} ${k.chain}`), `${what}: proven rows outside the ground truth`).toEqual([]);
  return new Set(proven.map((k) => `${k.pid}:${k.keyId}`));
}

/** Run every registered plugin on *pids* and assert they prove exactly the 4 session keys of each pid. */
async function expectPluginsProve(page: Page, plugins: string[], sessions: SiblingTruth[], what: string): Promise<void> {
  const { proven, seconds } = await provenByPlugins(page, plugins, sessions);
  const found = expectInsideTruth(proven, sessions, what);
  const missing = sessions.flatMap((s) => SESSION_KEYS.filter((n) => !found.has(`${s.pid}:${s.keys[n]}`)).map((n) => `${s.pid} ${n}`));
  expect(missing, `${what}: session keys not proven`).toEqual([]);
  console.log(`[corpus] PASS ${what}: ${found.size}/${sessions.length * 4} keys proven by ${plugins.length} plugin(s), ` +
    `0 outside the ground truth (${seconds.toFixed(1)} s vol)`);
}

/** Check that the selected mac_1 slot recovers the held-out server-to-client MAC key. */
async function expectOneLabelProves(page: Page, plugin: string, session: SiblingTruth, what: string): Promise<void> {
  const { proven, seconds } = await provenByPlugins(page, [plugin], [session]);
  const found = expectInsideTruth(proven, [session], what);
  expect([...found], `${what}: the server-to-client MAC key`).toEqual([`${session.pid}:${session.keys.mac_s2c}`]);
  console.log(`[corpus] PASS ${what}: ${found.size} key(s) proven by ${plugin}, 0 outside the ground truth (${seconds.toFixed(1)} s vol)`);
}

/**
 * "Export one plugin with all keys" on the sshd group: the discovery re-runs with `synthesize`
 * into the case; returns the re-run's payload and the plugin's synth name.
 */
async function exportAllKeys(page: Page, group: ReturnType<Page["getByTestId"]>, name: string)
  : Promise<{ payload: DiscoverPayload; synthesis: Record<string, string | null> }> {
  await group.getByTestId("sibling-synth-name").fill(name);
  const ticket = page.waitForResponse((r) => r.url().endsWith("/api/vol3/discover") && r.request().method() === "POST");
  await group.getByTestId("sibling-export-all").click();
  const response = await ticket;
  expect(response.ok(), `discover submit: ${await response.text()}`).toBe(true);
  expect(JSON.parse(response.request().postData() ?? "{}")).toMatchObject({ synthesize: true, synth_name: name });
  const taskId = ((await response.json()) as { task_id: string }).task_id;
  const summary = group.getByTestId("sibling-synthesis");
  const failed = group.getByRole("alert").filter({ hasNot: summary });
  await waitWithSessionGuard(page, summary.or(failed).first(), "the all-keys discovery", DISCOVER_TIMEOUT_MS);
  if (await failed.first().isVisible()) throw new Error(`the all-keys discovery failed: ${await failed.first().innerText()}`);
  const synthesis = await summary.evaluate((el) => ({
    status: el.getAttribute("data-status"), plugin: el.getAttribute("data-plugin"),
    heldOut: el.getAttribute("data-held-out"), heldOutProven: el.getAttribute("data-held-out-proven"),
    text: (el as HTMLElement).innerText,
  }));
  return { payload: await taskResultPayload<DiscoverPayload>(page, taskId), synthesis };
}

test.describe("VALIDATION 7b: siblings UI -> synthesize -> held-out -> second capture", () => {
  test.describe.configure({ mode: "serial" });
  const skip = corpusSkipReason(V2B);
  test.skip(skip !== null, skip ?? "");

  const caseName = `corpus-siblings-${Date.now()}`;
  let page: Page;
  let payload: DiscoverPayload;
  const v2bSessions = () => opensshSessions(V2B);

  test.beforeAll(async ({ browser }) => {
    test.setTimeout(20 * 60_000);
    page = await browser.newPage({ viewport: { width: 1600, height: 1000 } });
    await openImageInCase(page, V2B, caseName);
  });
  test.afterAll(async () => { await page?.close(); });

  test("Find and prove keys on the sshd siblings: 16/16 session keys", async () => {
    test.setTimeout(DISCOVER_TIMEOUT_MS + 10 * 60_000);
    const started = Date.now();
    const sessions = v2bSessions();
    const group = await sshdGroup(page, sessions[0].pid);
    const ticket = page.waitForResponse((r) => r.url().endsWith("/api/vol3/discover") && r.request().method() === "POST");
    await group.getByTestId("sibling-discover").click();
    const taskId = ((await (await ticket).json()) as { task_id: string }).task_id;
    const verdict = group.getByTestId("sibling-discover-verdict");
    await waitWithSessionGuard(page, verdict, "the sshd Find and prove keys verdict", DISCOVER_TIMEOUT_MS);
    await expect(verdict).toHaveAttribute("data-verdict", "recovered");
    payload = await taskResultPayload<DiscoverPayload>(page, taskId);
    const pids = payload.members.map(memberPid);
    expect(sessions.filter((s) => !pids.includes(s.pid)), "session members of the discovery").toEqual([]);
    const summary = expectSixteenOfSixteen(discoveryKeys(payload), sessions, "7b v2b siblings",
      opensshMembers(V2B, ["session", "monitor"]));
    console.log(`[corpus] PASS 7b v2b sshd Find and prove keys (${((Date.now() - started) / 1000).toFixed(0)} s, ${pids.length} members): ${summary}`);
  });

  test("Export ONE session-key slot as a one-label plugin, learned without the held-out session, and register it", async () => {
    test.setTimeout(30 * 60_000);
    const sessions = v2bSessions();
    const heldOut = sessions[sessions.length - 1].pid;
    const heldOutPath = payload.members.find((m) => memberPid(m) === heldOut)?.path ?? "";
    const slots = payload.key_slots.filter((s) => s.chains.some((c) => c.startsWith("ds:")) && sessions.every((m) => s.pids.includes(m.pid)));
    console.log(`[corpus] 7b derived-state slots: ${slots.map((s) => `${s.label ?? "?"}=${s.slot}`).join(", ")}`);
    expect(slots.length, "derived-state session-key slots (enc_1, enc_2, mac_1, mac_2)").toBeGreaterThanOrEqual(4);
    const group = await sshdGroup(page, sessions[0].pid);
    await expect(group.getByTestId("sibling-discover-verdict")).toHaveAttribute("data-verdict", "recovered");
    const started = Date.now();
    const slot = slots.find((s) => s.label === "mac_1");
    if (!slot) throw new Error("the verified mac_1 slot is missing");
    const oneLabelPlugin = `memdiver_disc1_openssh_${(slot.label ?? slot.slot).replace(/\W+/g, "_")}`;
    await group.locator(`[data-testid="sibling-export-plugin"][data-slot="${slot.slot}"]`).scrollIntoViewIfNeeded();
    await captureFigure(page, "ui_sibling_discovery");
    await exportAndRegister(page, group, slot.slot, oneLabelPlugin, heldOutPath);
    await expectOneLabelProves(page, oneLabelPlugin, sessions[sessions.length - 1], `7b v2b held-out ${heldOut} (one-label plugin)`);
    await captureFigure(page, "ui_sibling_heldout");
    console.log(`[corpus] 7b registered ${oneLabelPlugin} (${((Date.now() - started) / 1000).toFixed(0)} s)`);
  });

  test("Export one plugin with all keys: ONE plugin with every label, proven on the held-out session", async () => {
    test.setTimeout(DISCOVER_TIMEOUT_MS + 10 * 60_000);
    const sessions = v2bSessions();
    const heldOut = sessions[sessions.length - 1].pid;
    const group = await sshdGroup(page, sessions[0].pid);
    await expect(group.getByTestId("sibling-discover-verdict")).toHaveAttribute("data-verdict", "recovered");
    const started = Date.now();
    const { payload: rerun, synthesis } = await exportAllKeys(page, group, ALL_KEYS_PLUGIN);
    expect(synthesis.status, `synthesis: ${synthesis.text}`).toBe("done");
    expect(synthesis.heldOut).toBe(String(heldOut));
    expect(synthesis.heldOutProven, `held-out proof: ${synthesis.text}`).toBe("true");
    const labels = Number(await group.getByTestId("sibling-synthesis-labels").getAttribute("data-count"));
    expect(labels, "labels of the one plugin").toBeGreaterThanOrEqual(4);
    expectSixteenOfSixteen(discoveryKeys(rerun), sessions, "7b v2b re-run", opensshMembers(V2B, ["session", "monitor"]));
    console.log(`[corpus] PASS 7b ${String(synthesis.plugin)}: ${labels} labels, held out ${heldOut} proven ` +
      `(${((Date.now() - started) / 1000).toFixed(0)} s): ${String(synthesis.text).replace(/\s+/g, " ")}`);
  });

  test("the all-keys plugin proves the held-out session's keys (Vol3 tab, group case)", async () => {
    test.setTimeout(30 * 60_000);
    const heldOut = v2bSessions().slice(-1);
    await expectPluginsProve(page, [ALL_KEYS_PLUGIN], heldOut, `7b v2b held-out ${heldOut[0].pid} (all-keys plugin)`);
  });

  test("v2c opened into the same case: the all-keys plugin proves the 16 keys of its 4 sessions", async () => {
    const missing = corpusSkipReason(V2C);
    test.skip(missing !== null, missing ?? "");
    test.setTimeout(40 * 60_000);
    await openImageInCase(page, V2C, caseName);
    await expectPluginsProve(page, [ALL_KEYS_PLUGIN], opensshSessions(V2C), "7b v2c (learned on v2b)");
  });
});
