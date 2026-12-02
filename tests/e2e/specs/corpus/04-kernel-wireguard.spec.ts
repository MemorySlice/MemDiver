import { describeCaptures, registrySteps } from "./corpus";

/**
 * C-KWG*: `linux.wireguard --export json` from the Vol3 tab of each capture's kernel view; the
 * `wireguard_rows` check (PSK bound to a proven peer, transport keys proven by packet residue)
 * against the sidecar, plus the written wireguard.json (smoke). The gate's wg-transport.json
 * and keylog checks read files, not rows: not covered here.
 */
describeCaptures(registrySteps(["linux.wireguard"]));
