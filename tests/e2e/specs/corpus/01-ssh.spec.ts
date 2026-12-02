import { expect } from "@playwright/test";

import {
  backToKernelView, describeCaptures, describeMslChecks, expectTruth, openProcessSubView, registrySteps,
  resolveArgs, runPlugin, sshMslSlice, type CaptureStep,
} from "./corpus";

/**
 * VALIDATION 1: `memdiver.ssh` from the Vol3 tab, every registry check of the plugin on a full image.
 *
 *   ssh_structural    4level, la57 (no --pid): OpenSSH/Dropbear client and server end hold the same keys,
 *                     the chacha20-poly1305 keys are proven from memory alone.
 *   ssh_tier_a_by_pid v2b: the libssh client's six KDF keys (A-F), run THROUGH THE PROCESS SUB-VIEW of that
 *                     pid (Processes -> Open process view -> Vol3 tab; the backend adds `--pid`).
 *   ssh_traffic       v2f-traffic with `--export wireshark`: the sidecar's libssh/Dropbear/OpenSSH session keys
 *                     proven, and the exported key log lets stock TShark verify the MAC of every decrypted SSH
 *                     packet of ssh_lo.pcap (C-SSH8, needs TShark >= 4.6 on PATH).
 *   ssh_msl_slice     the ssh-msl-corpus slices (S_go, S_go_aes, S_libssh, r1..r5, S_paramiko, S_wolfssh)
 *                     through the `.msl` exec form.
 */
const steps = registrySteps(["memdiver.ssh.SSHKeys"]);

/** The by-pid check as an analyst runs it: open the pid's own sub-view, then pick the plugin there. */
const subViewStep: CaptureStep = {
  title: "memdiver.ssh.SSHKeys on the PROCESS sub-view -> ssh_tier_a_by_pid",
  run: async (page, stem) => {
    const [, pid] = resolveArgs(["--pid", "<ssh_tier_a[0].pid>"], stem);
    await openProcessSubView(page, pid);
    const run = await runPlugin(page, "memdiver.ssh.SSHKeys");
    expect(run.command, "the backend scopes the run to the opened process").toMatch(new RegExp(`--pid[ =]${pid}\\b`));
    expectTruth("ssh_tier_a_by_pid", stem, run);
    await backToKernelView(page);
  },
};

steps.set("v2b", (steps.get("v2b") ?? []).filter((step) => !step.title.includes("--pid")).concat(subViewStep));
describeCaptures(steps);

/** ssh_msl_slice: every slice of the ssh-msl-corpus (S_go ... S_wolfssh) through the `.msl` exec form. */
describeMslChecks("ssh_msl_slice", sshMslSlice);
