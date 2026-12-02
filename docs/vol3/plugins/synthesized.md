# Synthesized plugins

## Description

A synthesized plugin is a single `.py` file named after `--name`, with a class `MemDiverSynth<Name>`. It finds a key with an anchor pattern (and an entropy fallback), then lets an inlined oracle decide `Proven`. See [The oracle inside every synthesized plugin](../POINTER_PATHS.md#the-oracle-inside-every-synthesized-plugin). Details are in [Plugin synthesis](../SYNTHESIS.md). The repository ships one, `samples/plugins/memdiver_gocryptfs.py`, which proves gocryptfs master keys.

## Options of a synthesized plugin

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan (on a kernel image) |
| `--comm NAME [NAME ...]` | process names to scan (on a kernel image: exact match, every process of that name). On a Windows image the image name, with or without `.exe`, in any case |
| `--oracle-sample PATH` | oracle evidence: a packed sample or a raw artefact (for gocryptfs, one encrypted file with its `gocryptfs.conf`). Required when the recipe has no inline sample |
| `--oracle-param KEY=VALUE` | oracle parameter override (repeatable) |
| `--exhaustive` | run every locator even after a proof |
| `--show-unverified` | also print unproven candidates |
| `--oracle-budget SECONDS` | cap on time spent in the oracle (default 120, 0 = unlimited). Candidates left over are `unverified` with a `budget:` detail, never `rejected` |
| `--export`, `--export-path` | write a JSON report |

## Output Columns

`KeyOffset`, `KeyHex`, `KeyEntropy`, `KeyLength`, `PatternOffset`, `StaticRatio`, `Proven`, `Detail`, `Scope` (`msl:<pid>`, `process:<pid>` or `physical`).

A recipe with a thread-rooted pointer path (`root: "thread"`, see [Plugin synthesis](../SYNTHESIS.md) and [Pointer paths](../POINTER_PATHS.md)) finds its threads in one of three places:

- The `.msl` slice's Thread Context blocks.
- With `--pid` on a Linux x86_64 image: each thread's saved `pt_regs` (the task and `task.get_threads()`).
- With `--pid` / `--comm` on a Windows x64 image: each thread's saved user trap frame (`KTHREAD.InitialStack` minus `sizeof(_KTRAP_FRAME)`, else `KTHREAD.TrapFrame`). A frame counts only when `SegCs` is 0x33.

Any other target skips those paths (`thread.no_thread_context` in the `--export` stats of the `pointer_path` locator, `thread_skipped`). A frame anchor missing from every thread counts as `anchor_not_on_stack`. Rows found that way say `via pointer_path; path <label>` like any other pointer path.

## Example

```bash
vol -p "$P;samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

## Command: memdiver vol3 synthesize

Builds a plugin from a key located in one or more captures and verifies it. Keys are secrets: prefer `--key-hex-file FILE` (or `-` for stdin) over `--key-hex`, which is visible in the process list. No key is echoed, and the key is never written into the plugin or recipe, only its SHA-256.

```bash
python -c "import json; m = json.load(open('samples/samples.json'))['slices']; \
print(m['aes']['master_key_hex']); print(m['xchacha']['master_key_hex'])" |
memdiver vol3 synthesize --name memdiver_gocryptfs --oracle-kind gocryptfs-gcm --key-hex-file - \
    --oracle-sample samples/gocryptfs_aes.oracle --oracle-sample samples/gocryptfs_xchacha.oracle \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl
```

| Option | Description |
|---|---|
| `--name NAME` | plugin name (a Python identifier) |
| `--oracle-kind KIND` | the format oracle: one of the [nine kinds](../SYNTHESIS.md#the-nine-format-kinds) |
| `--key-hex HEX`, `--key-hex-file FILE`, `--hit HIT` | the key, one per dump or one for all |
| `--oracle-sample PATH`, `--oracle-param KEY=VALUE` | oracle evidence and parameters |
| `--context N` | bytes either side of the key that the anchor is measured over |
| `--verify-on TARGET`, `--no-verify` | verify targets (default `msl`) or skip verification |
| `--allow-high-entropy-context` | accept an anchor that may embed another secret |
| `--full-image IMAGE`, `--pid PID`, `--full-image-sample PATH`, `--full-image-key-hex-file FILE`, `-s DIR` | also run the new plugin under `vol` on a full image |
| `--prove-pid PID`, `--prove-path DUMP` | held-out mode: also prove the plugin on a PID of the image or on a dump it did not learn from, judged by its oracle alone (repeatable) |
| `--case CASE_DIR` | store the plugin in a case |
| `--key-file`, `--passphrase`, `--kem-key-file` | key material for encrypted `.msl` input |

The exit code is 0 when every verify target proved the key (or none ran) and 3 otherwise.

`memdiver vol3 exec --image IMAGE [-p DIR] [-s DIR] PLUGIN [ARGS...]` runs a plugin by name under the stock launcher. Options go before the plugin name. Volatility global options after it are refused.

## Output Files

All `--export` files are written by Volatility's own file mechanism into the `-o` directory. Files that contain key material are the point of the export. Treat them as secrets.
