import { expect, test, type Page } from "@playwright/test";
import { existsSync, rmSync } from "node:fs";
import path from "node:path";

import { enterWorkspaceWithMsl } from "../../fixtures/workspace";
import {
  CORPUS, SCRATCH, describeCaptures, logSmoke, registrySteps, runMslPlugin, smokeStep, type CaptureStep,
} from "./corpus";

/**
 * The plugins of vol3plugins/README.md without their own VALIDATION.md section, run from the web UI.
 *
 * Ground truth (registry checks): linux.keyring, linux.fscrypt, linux.ecryptfs, linux.btf_layouts,
 * memdiver.page_sharing (sibling groups, lineage pairs) and stock linux.pslist on the LA57 captures.
 * Smoke (rows, no checker): gocryptfs, ssh_hostkeys, keyscan, sibling_diff, extract, discover on
 * v2b (process-scoped by sidecar PIDs), and the msl.* plugins on an SSH `.msl` slice.
 */
const GROUND_TRUTH = ["linux.keyring", "linux.fscrypt", "linux.ecryptfs", "linux.btf_layouts",
  "memdiver.page_sharing.PageSharing", "linux.pslist"];
const EXTRACT_DIR = path.join(SCRATCH, "extract");

const V2B_SMOKE: CaptureStep[] = [
  smokeStep("memdiver.gocryptfs.GocryptfsKeys", ["--pid", "<gocryptfs[0].daemon_pids>"]),
  smokeStep("memdiver.ssh_hostkeys.SSHHostKeys", ["--pid", "<ssh[0].server_pids>"]),
  smokeStep("memdiver.keyscan.KeyScan", ["--pid", "<ssh_tier_a[0].pid>"]),
  smokeStep("memdiver.sibling_diff.SiblingDiff", ["--comm", "dropbear"]),
  smokeStep("memdiver.extract.Extract", ["--pid", "<ssh_tier_a[0].pid>", "--out-dir", EXTRACT_DIR]),
  smokeStep("memdiver.discover.Discover", ["--comm", "dropbear", "--budget", "60"]),
];

const steps = registrySteps(GROUND_TRUTH);
steps.set("v2b", [...(steps.get("v2b") ?? []), ...V2B_SMOKE]);
describeCaptures(steps);

test.afterAll(() => rmSync(EXTRACT_DIR, { recursive: true, force: true }));

const MSL = path.join(CORPUS, "ssh-msl-corpus", "S_libssh", "S_libssh_client_pid15.small.msl");
/** Each msl.* plugin and the fewest rows it must return on this slice (it records no KEY_HINT block). */
const MSL_PLUGINS: [string, number][] = [["msl.info", 1], ["msl.vasmap", 1], ["msl.pagemap", 1], ["msl.modules", 1],
  ["msl.threads", 1], ["msl.keyhints", 0], ["msl.verify", 1]];

test.describe("msl.* on an SSH .msl slice (smoke)", () => {
  test.skip(!CORPUS || !existsSync(MSL), `missing ${MSL}`);
  let page: Page;
  test.beforeAll(async ({ browser }) => {
    page = await browser.newPage();
    await enterWorkspaceWithMsl(page, MSL);
  });
  test.afterAll(async () => { await page?.close(); });

  for (const [plugin, minRows] of MSL_PLUGINS) {
    test(plugin, async () => {
      const run = await runMslPlugin(page, plugin);
      expect(run.rows.length, `${plugin} rows`).toBeGreaterThanOrEqual(minRows);
      if (plugin === "msl.verify") {
        expect(run.rows.find((row) => row.Type === "verdict")?.Result, "hash-chain verdict").toBe("valid");
      }
      logSmoke("S_libssh client .msl", run);
    });
  }
});
