import { expect, test, type Page } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";

import { enterWorkspaceWithMsl, switchToExplorationMode } from "../../fixtures/workspace";
import {
  CORPUS, PYTHON, SCRATCH, addDumpsByPath, keyIdOfHex, registry, runMslPlugin, runMslPluginFrom,
  installSessionProbe, sshMslSlice, taskResultPayload, waitWithSessionGuard, wireguardGoSlice, type MslSource, type PluginRun,
} from "./corpus";

/**
 * VALIDATION 8: synthesis from N Linux arm64 process dumps (`.msl`), from the web UI.
 *
 * The CLI `memdiver vol3 discover <5 .msl> ... --synthesize <name> --hold-out <i>` is the Consensus
 * tab's "Verify with oracle" (POST /api/vol3/discover with `dump_paths`) and its options panel:
 *
 *   8b  libssh r1..r5 (ssh-msl-corpus), `--residue`, hold-out r5 (index 4): verdict recovered, every
 *       member proves its gt.json keys C, D, E, F; synthesis done, held_out_proven; then the plugin the
 *       run wrote, from the `.msl` Vol3 form of r5 (plugin-dirs box), proves C, D, E, F.
 *       The same run once more as the Vol3 plugin `memdiver.discover.Discover --peer ...` on r1.
 *   8a  wireguard-go post_active of the 5 archive runs per role (converted to scratch `.msl` by the
 *       bridge), `--oracle-kind packet-residue --oracle-param protocol=wireguard --length 32 --top
 *       100000`, hold-out run 3 (copyfate2): every member proves exactly its epoch-0 send + receive
 *       keys by packet residue; the plugin proves exactly those 2 on the held-out run.
 *
 * Ground truth (scoring only, never an input): gt.json (libssh), the keylog or residency report
 * (wireguard-go), compared by key_id = first 16 hex digits of SHA-256.
 */

const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");
const DISCOVER_TIMEOUT_MS = 30 * 60_000;
const LIBSSH_RUNS = [1, 2, 3, 4, 5].map((n) => `S_libssh_r${n}`);
const LIBSSH_LETTERS = ["C", "D", "E", "F"] as const;
const LIBSSH_HOLD_OUT = 4;
const WGGO_HOLD_OUT = 3;

interface DiscoverPayload {
  verdict: string;
  verdict_reason: string;
  members: { pid: number; path: string; proven: { key_id: string; length: number; oracle?: { kind: string } | null }[] }[];
  synthesis?: {
    status: string; held_out?: number; learners?: number[]; reason?: string;
    result?: { held_out_proven?: boolean | null; keys?: { refused?: Record<string, unknown> } };
  };
}

const seconds = (since: number) => ((Date.now() - since) / 1000).toFixed(1);

/** `{letter: key_id}` of a libssh session's gt.json keys C..F. */
function libsshTruth(session: string): Record<string, string> {
  const gt = JSON.parse(readFileSync(path.join(CORPUS, "ssh-msl-corpus", session, "gt.json"), "utf8")) as
    { keys: Record<string, string> }[];
  return Object.fromEntries(LIBSSH_LETTERS.map((letter) => [letter, keyIdOfHex(gt[0].keys[letter])]));
}

/** Sorted key_ids of a wireguard-go `<run>:<role>`'s epoch-0 send and receive keys (the gate's own rule). */
function wgGoTruth(stem: string): string[] {
  const [run, role] = stem.split(":");
  const script = [
    "import json, sys",
    "from pathlib import Path",
    "from tests import _wg_go_corpus as w",
    "from tests.corpus_truth import _wg_go_epoch_transport",
    "run, role = Path(sys.argv[1]), sys.argv[2]",
    "log = w.keylog_path(run, role)",
    "if log.is_file():",
    "    e = _wg_go_epoch_transport(log.read_text())",
    "    out = [w.sha256_prefix(bytes.fromhex(e[k])) for k in ('send', 'receive')]",
    "else:",
    "    d = w.truth_digests(run, role)",
    "    out = [d['send'], d['receive']]",
    "print(json.dumps(sorted(out)))",
  ].join("\n");
  const runDir = path.join(CORPUS, "wireguard-go-lifecycle", run);
  return JSON.parse(execFileSync(PYTHON, ["-c", script, runDir, role], { cwd: REPO_ROOT, encoding: "utf8" })) as string[];
}

/** Options of "Verify with oracle" (unset = the server default). */
interface OracleOptions {
  residue?: boolean;
  kind?: string;
  protocol?: string;
  length?: number;
  top?: number;
  synthName: string;
  holdOut: number;
}

/** Load *dumps* into one workspace and open the Consensus tab's candidate panel. */
async function openDumps(page: Page, dumps: readonly string[]): Promise<void> {
  await installSessionProbe(page);
  await enterWorkspaceWithMsl(page, dumps[0]);
  await addDumpsByPath(page, dumps.slice(1));
  await switchToExplorationMode(page);
  await page.getByTestId("tab-consensus").first().click();
  await expect(page.getByTestId("candidate-oracle-check")).toBeVisible({ timeout: 60_000 });
}

async function fillOracleOptions(page: Page, options: OracleOptions): Promise<void> {
  const panel = page.getByTestId("candidate-oracle-options");
  await panel.locator("summary").click();
  if (options.residue) await panel.getByTestId("candidate-oracle-residue").check();
  if (options.kind) await panel.getByTestId("candidate-oracle-kind").selectOption(options.kind);
  if (options.protocol) await panel.getByTestId("candidate-oracle-protocol").fill(options.protocol);
  if (options.length) await panel.getByTestId("candidate-oracle-length").fill(String(options.length));
  if (options.top) await panel.getByTestId("candidate-oracle-top").fill(String(options.top));
  await panel.getByTestId("candidate-oracle-synthesize").check();
  await panel.getByTestId("candidate-oracle-synth-name").fill(options.synthName);
  await panel.getByTestId("candidate-oracle-hold-out").selectOption(String(options.holdOut));
}

/** The synthesized plugin as the UI shows it: its folder and `<module>.<Class>`. */
interface WrittenPlugin { dir: string; name: string }

/**
 * "Verify with oracle" with *options* over the loaded dumps: waits for the verdict, checks the
 * synthesis block (done, held-out proven) and returns the job's stored result and the plugin.
 */
async function verifyWithOracle(page: Page, options: OracleOptions): Promise<{ payload: DiscoverPayload; plugin: WrittenPlugin }> {
  await fillOracleOptions(page, options);
  const ticket = page.waitForResponse((r) => r.url().endsWith("/api/vol3/discover") && r.request().method() === "POST");
  const started = Date.now();
  await page.getByTestId("candidate-verify-oracle").click();
  const taskId = ((await (await ticket).json()) as { task_id: string }).task_id;
  const verdict = page.getByTestId("candidate-oracle-verdict");
  await waitWithSessionGuard(page, verdict, `the oracle verdict of ${options.synthName}`, DISCOVER_TIMEOUT_MS);
  const payload = await taskResultPayload<DiscoverPayload>(page, taskId);
  console.log(`[corpus] 8 discover ${options.synthName}: ${seconds(started)} s, verdict ${payload.verdict}, ` +
    `synthesis ${payload.synthesis?.status} ${payload.synthesis?.reason ?? ""}`);
  expect(payload.verdict, payload.verdict_reason).toBe("recovered");
  await expect(verdict).toHaveAttribute("data-verdict", "recovered");
  const synthesis = payload.synthesis;
  expect(synthesis?.status, `synthesis: ${JSON.stringify(synthesis).slice(0, 600)}`).toBe("done");
  expect(synthesis?.held_out).toBe(options.holdOut);
  expect(synthesis?.result?.keys?.refused ?? {}).toEqual({});
  expect(synthesis?.result?.held_out_proven, "held_out_proven").toBe(true);
  const block = page.getByTestId("candidate-oracle-synthesis");
  await expect(block).toHaveAttribute("data-status", "done");
  await expect(block).toHaveAttribute("data-held-out-proven", "true");
  const plugin = {
    dir: (await block.getByTestId("candidate-oracle-plugin-dir").innerText()).trim(),
    name: (await block.getByTestId("candidate-oracle-plugin-name").innerText()).trim(),
  };
  console.log(`[corpus] 8 plugin ${plugin.name} in ${plugin.dir}; learners ${JSON.stringify(synthesis?.learners)}`);
  return { payload, plugin };
}

/** Members of a dumps-form discovery by dump index (the member id). */
const memberAt = (payload: DiscoverPayload, index: number) => {
  const member = payload.members.find((m) => m.pid === index);
  if (!member) throw new Error(`no member ${index} among ${payload.members.map((m) => m.pid).join(", ")}`);
  return member;
};

/** Sorted key_ids of a synthesized plugin's proven rows (`Proven` `oracle:*`). */
const provenKeyIds = (run: PluginRun) => run.rows.filter((row) => String(row.Proven ?? "").startsWith("oracle:"))
  .map((row) => keyIdOfHex(String(row.KeyHex))).sort();

// --------------------------------------------------------------------------------------------- 8b

test.describe("VALIDATION 8b: libssh client, five sessions (.small.msl)", () => {
  test.skip(!CORPUS, "set MEMDIVER_SECRETS_CORPUS (its ssh-msl-corpus/)");
  test.use({ viewport: { width: 1600, height: 1000 } });
  const slices = () => LIBSSH_RUNS.map((session) => sshMslSlice(session).path);

  test("Verify with oracle (residue, synthesize, hold-out r5) proves C-F everywhere; the plugin proves r5", async ({ page }) => {
    test.setTimeout(DISCOVER_TIMEOUT_MS + 10 * 60_000);
    const dumps = slices();
    await openDumps(page, dumps);
    const { payload, plugin } = await verifyWithOracle(page,
      { residue: true, synthName: "memdiver_libssh_synth", holdOut: LIBSSH_HOLD_OUT });
    LIBSSH_RUNS.forEach((session, index) => {
      const truth = libsshTruth(session);
      const proven = new Set(memberAt(payload, index).proven.map((k) => k.key_id.slice(0, 16)));
      const missing = LIBSSH_LETTERS.filter((letter) => !proven.has(truth[letter]));
      expect(missing, `${session}: ground-truth keys not proven`).toEqual([]);
    });
    console.log("[corpus] PASS 8b discover: 20/20 keys C-F proven over r1..r5");

    const started = Date.now();
    await enterWorkspaceWithMsl(page, dumps[LIBSSH_HOLD_OUT]);
    const run = await runMslPluginFrom(page, plugin.name, [plugin.dir]);
    const truth = libsshTruth(LIBSSH_RUNS[LIBSSH_HOLD_OUT]);
    const found = new Set(provenKeyIds(run));
    expect(LIBSSH_LETTERS.filter((letter) => !found.has(truth[letter])), "r5 keys not proven by the plugin").toEqual([]);
    console.log(`[corpus] PASS 8b held-out r5: C-F proven, ${run.rows.length} rows (${seconds(started)} s)`);
  });

  test("the same discovery as the Vol3 plugin on r1: memdiver.discover.Discover --peer r2..r5 --residue", async ({ page }) => {
    test.setTimeout(DISCOVER_TIMEOUT_MS);
    const dumps = slices();
    const synthDir = path.join(SCRATCH, `synth-libssh-${Date.now()}`);
    await enterWorkspaceWithMsl(page, dumps[0]);
    const run = await runMslPlugin(page, "memdiver.discover.Discover", ["--peer", ...dumps.slice(1), "--residue",
      "--synthesize-dir", synthDir, "--synth-name", "memdiver_libssh_synth", "--hold-out", String(LIBSSH_HOLD_OUT)]);
    const keyIds = new Set(run.rows.filter((row) => row.Row === "key")
      .map((row) => /key_id=([0-9a-f]+)/.exec(String(row.Detail))?.[1]?.slice(0, 16)));
    const missing = LIBSSH_RUNS.flatMap((session) => {
      const truth = libsshTruth(session);
      return LIBSSH_LETTERS.filter((letter) => !keyIds.has(truth[letter])).map((letter) => `${session} ${letter}`);
    });
    expect(missing, "ground-truth keys not proven").toEqual([]);
    const verdict = run.rows.find((row) => row.Row === "verdict");
    expect(verdict?.Status, String(verdict?.Detail)).toBe("recovered");
    const written = run.rows.find((row) => row.Row === "plugin");
    expect(written?.Status, String(written?.Detail)).toBe("written");
    expect(String(written?.Detail)).toContain("held_out_proven True");
    console.log(`[corpus] PASS 8b Discover --peer (${run.elapsedS.toFixed(1)} s vol): 20/20 C-F; ${String(written?.Detail)}`);
  });
});

// --------------------------------------------------------------------------------------------- 8a

/** The registry's wireguard-go archive stems of *role*, in run order (the hold-out index counts these). */
const wgGoStems = (role: string) => (registry().find((e) => e.check === "wireguard_go_archive")?.stems ?? [])
  .filter((stem) => stem.endsWith(`:${role}`)).sort();

for (const role of ["initiator", "responder"]) {
  test.describe(`VALIDATION 8a: wireguard-go ${role}, five runs`, () => {
    test.skip(!CORPUS, "set MEMDIVER_SECRETS_CORPUS (its wireguard-go-lifecycle/)");
    test.use({ viewport: { width: 1600, height: 1000 } });

    test("Verify with oracle (packet-residue wireguard, hold-out run 3) proves send+receive; the plugin proves the held-out run",
      async ({ page }) => {
        test.setTimeout(DISCOVER_TIMEOUT_MS + 15 * 60_000);
        const stems = wgGoStems(role);
        expect(stems.length, "five archive runs").toBe(5);
        const sources: MslSource[] = [];
        try {
          for (const stem of stems) sources.push(wireguardGoSlice(stem));
          const dumps = sources.map((s) => s.path);
          await openDumps(page, dumps);
          const { payload, plugin } = await verifyWithOracle(page, {
            kind: "packet-residue", protocol: "wireguard", length: 32, top: 100_000,
            synthName: `memdiver_wggo_${role}`, holdOut: WGGO_HOLD_OUT,
          });
          stems.forEach((stem, index) => {
            const member = memberAt(payload, index);
            expect(member.proven.map((k) => k.key_id.slice(0, 16)).sort(), `${stem}: proven keys`).toEqual(wgGoTruth(stem));
            expect([...new Set(member.proven.map((k) => `${k.length}/${k.oracle?.kind}`))]).toEqual(["32/packet-residue"]);
          });
          console.log(`[corpus] PASS 8a ${role} discover: 10/10 keys, exactly send+receive per run`);

          const started = Date.now();
          await enterWorkspaceWithMsl(page, dumps[WGGO_HOLD_OUT]);
          const run = await runMslPluginFrom(page, plugin.name, [plugin.dir]);
          expect(provenKeyIds(run), `held-out ${stems[WGGO_HOLD_OUT]}`).toEqual(wgGoTruth(stems[WGGO_HOLD_OUT]));
          expect([...new Set(run.rows.filter((r) => String(r.Proven ?? "").startsWith("oracle:")).map((r) => r.Proven))])
            .toEqual(["oracle:packet-residue"]);
          console.log(`[corpus] PASS 8a ${role} held-out ${stems[WGGO_HOLD_OUT]}: 2/2 (${seconds(started)} s)`);
        } finally {
          for (const source of sources) source.cleanup?.();
        }
      });
  });
}
