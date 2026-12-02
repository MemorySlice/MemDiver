import { describeCaptures, describeMslChecks, registrySteps, wireguardGoSlice } from "./corpus";

/**
 * VALIDATION 2: `memdiver.wireguard_go`.
 *
 *   wireguard_go_image    v2g-wggo-traffic full image, `--export keylog` from the Vol3 tab of the kernel
 *                         view: both daemons' identities, peers and PSK equal the sidecar, eight transport
 *                         rows proven by packet residue (one daemon's send = the other's receive), and the
 *                         exported transport keys open 490 of the 1661 type-4 packets of wggo_gtgvA.pcap
 *                         (read by the bridge from the capture's traffic tar).
 *   wireguard_go_archive  wireguard-go-lifecycle: the post_active dump of each run and role, converted to a
 *                         scratch `.msl` (bridge --make-msl, deleted after its test), run through the `.msl`
 *                         exec form. The registry gives no plugin arguments for it (no `--oracle-sample`).
 */
describeCaptures(registrySteps(["memdiver.wireguard_go.WireGuardGo"]));
describeMslChecks("wireguard_go_archive", wireguardGoSlice);
