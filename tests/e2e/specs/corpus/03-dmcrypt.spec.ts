import { describeCaptures, registrySteps } from "./corpus";

/**
 * C-DM*: `linux.dmcrypt` from the Vol3 tab of each capture's kernel view, every registry check of
 * the plugin (keys, oracles, --nosymbols, AES-192-XTS, cipher cascades) against the sidecar.
 * The `--export dmsetup` text the gate also reads is checked here only as a written file (smoke).
 */
describeCaptures(registrySteps(["linux.dmcrypt"]));
