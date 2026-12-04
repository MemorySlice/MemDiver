# Synthesized plugins

## Description

A synthesized plugin is a standalone `.py` file named after `--name`, with a class `MemDiverSynth<Name>`. A recipe can use byte anchors, pointer paths, and an entropy fallback in the same plugin. Each locator proposes candidates for an inlined oracle to verify. See [Plugin synthesis](../SYNTHESIS.md) and [The oracle inside every synthesized plugin](../POINTER_PATHS.md#the-oracle-inside-every-synthesized-plugin). The checked-in example `samples/plugins/memdiver_gocryptfs.py` proves gocryptfs master keys.

## Options of a synthesized plugin

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan (on a kernel image) |
| `--comm NAME [NAME ...]` | process names to scan (on a kernel image: exact match, every process of that name). On a Windows image the image name, with or without `.exe`, in any case |
| `--oracle-sample PATH` | Packed sample, raw artefact, or artefact directory. Supply it when the oracle requires external evidence and the recipe has no appropriate inline sample. |
| `--oracle-param KEY=VALUE [KEY=VALUE ...]` | Override oracle parameters. Put all overrides after one `--oracle-param` when using stock Volatility. |
| `--exhaustive` | run every locator even after a proof |
| `--show-unverified` | Include unproven candidates in the display. When no candidate passes verification, the default already shows a bounded preview. The raw view retains its row cap. |
| `--oracle-budget SECONDS` | cap on time spent in the oracle (default 120, 0 = unlimited). Candidates left over are `unverified` with a `budget:` detail, never `rejected` |
| `--view {keys,locations,raw}` | Choose grouped keys, one row per reported location, or the legacy row schema. |
| `--details` | Append full key bytes, locations, and verification evidence to the compact `keys` view in Volatility's `quick` renderer. |
| `--export` | Write a per-location JSON report. |
| `--export-path NAME` | Set the JSON filename used by `--export`. The default is `<recipe>.json`. |

## Output views

- `--view keys` groups observations by scope, label, and full key bytes. The Key ID is the first 16 hexadecimal characters of SHA-256 of the key bytes. Locations count distinct addresses for the group. The same bytes recovered in two processes produce two groups. Different values under one label also produce separate groups.
- `--view locations` shows individual memory locations with explicit scope, label, locator, Key ID, and verification. Scope is `msl:<pid>`, `process:<pid>`, or `physical`.
- `--view raw` preserves the legacy columns `KeyOffset`, `KeyHex`, `KeyEntropy`, `KeyLength`, `PatternOffset`, `StaticRatio`, `Proven`, `Detail`, and `Scope`. Use this view for scripts that expect the original schema.

The `quick` CLI renderer defaults to `keys`. Without an explicit `--view`, other renderers, column-filtered output, and library calls use the legacy rows. With machine renderers, explicitly choosing `keys` or `locations` returns the corresponding structured columns.

The compact summary counts distinct values by their full bytes and distinct
locations by scope and address. The same bytes or address can appear in
multiple table rows if the rows have different labels or scopes. Add
`--details` to see full hex values, individual addresses, oracle evidence,
and locator diagnostics. A group with different verification results shows
a mixed verdict, and its detailed locations retain their individual results.
An oracle's count of supporting state matches is distinct from the number of
addresses holding the recovered key. A synthesized label names a learned
role. Protocol direction requires separate evidence.

Previously generated plugins keep the interface of the template used to build them. Regenerate them to use these views. Older plugins already emit the raw schema and do not accept `--view raw`.

A recipe with a thread-rooted pointer path (`root: "thread"`, see [Plugin synthesis](../SYNTHESIS.md) and [Pointer paths](../POINTER_PATHS.md)) finds its threads in one of three places:

- The `.msl` slice's Thread Context blocks.
- With `--pid` on a Linux x86_64 image: each thread's saved `pt_regs` (the task and `task.get_threads()`).
- With `--pid` / `--comm` on a Windows x64 image: each thread's saved user trap frame (`KTHREAD.InitialStack` minus `sizeof(_KTRAP_FRAME)`, else `KTHREAD.TrapFrame`). A frame counts only when `SegCs` is 0x33.

Any other target skips those paths (`thread.no_thread_context` in the `--export` stats of the `pointer_path` locator, `thread_skipped`). A frame anchor missing from every thread counts as `anchor_not_on_stack`. Thread-rooted paths report the same `pointer_path` locator and label fields as other pointer paths.

## Example

On the v2c OpenSSH capture, a freshly generated plugin reports 16 distinct
key values at 24 locations across four processes. The two encryption-key
labels each have two locations per process. The two MAC-key labels each have
one. To inspect every observation from the generated plugin in `synth`:

```bash
vol -q --offline -s symbols -p "$P;synth" -f "$image" \
    memdiver_disc1_openssh.MemDiverSynthDisc1Openssh \
    --pid 11827 11869 11917 11967 --view locations
```

### Bundled gocryptfs plugin

The bundled gocryptfs plugin reports a row for each copy of the master key that authenticates a file block.

```bash
vol -p "$P;samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

## Command: memdiver vol3 synthesize

Builds and verifies a plugin from keys located in one or more captures. Prefer `--key-hex-file FILE` (or `-` for stdin) to keep key values out of the process list. The generated recipe stores a SHA-256 digest of each training key.

```bash
python -c "import json; m = json.load(open('samples/samples.json'))['slices']; \
print(m['aes']['master_key_hex']); print(m['xchacha']['master_key_hex'])" |
memdiver vol3 synthesize --name memdiver_gocryptfs --oracle-kind gocryptfs-gcm --key-hex-file - \
    --oracle-sample samples/gocryptfs_aes.oracle --oracle-sample samples/gocryptfs_xchacha.oracle \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl
```

| Option | Description |
|---|---|
| `DUMP [DUMP ...]` | Learning captures in key order. Use raw dumps or Memory Slices for byte anchors, or process views with virtual memory mappings for pointer paths. |
| `--name NAME` | Required Python identifier for the generated plugin. |
| `--key-hex HEX` | One value shared by all dumps, or repeat once per dump in input order. |
| `--key-hex-file FILE` | One hex value per nonempty line, with the same cardinality as `--key-hex`. Use `-` for stdin. |
| `--hit JSON` | Located key as `{"offset":N,"length":N}` or `{"key_hex":"HEX"}`. An offset hit can specify `dump_path` and `view`. |
| `--keys-file FILE` | JSON array of labeled key specifications. Use `-` for stdin. See the fields below. |
| `--keys-kind KIND` | Per-label oracle preset for `--keys-file`. The `ssh` preset selects derived-state and packet checks for the encryption and MAC roles. |
| `--oracle-kind KIND` | The default [oracle kind](../SYNTHESIS.md#the-nine-format-kinds). Required unless all labels get their oracles from their own entries or from a preset. |
| `--oracle-sample PATH` | One shared evidence path, or repeat once per dump. In multi-key mode, use one shared path or specify paths in the individual oracle entries. |
| `--oracle-param KEY=VALUE` | Repeat to supply parameters for the default oracle. Values accept JSON. |
| `--locator {auto,anchor_regex,pointer_path}` | Select the locator learning strategy. The default `auto` tries an anchor first for single-key synthesis. Multi-key synthesis accepts `auto` and `pointer_path` and learns each label separately. See [locator precedence](../POINTER_PATHS.md#pointer-paths-and-byte-anchors). |
| `--key-label LABEL` | Give a single-key pointer path a role label. With `--keys-file`, use the entry's `label` field. |
| `--context N` | Bytes on each side of the key used to build an anchor. Default 64. |
| `--allow-high-entropy-context` | Permit high-entropy static context, which may contain a neighboring secret. The key-derived wildcard guard still applies. |
| `--verify-on msl`, `--no-verify` | Verify on learning captures by default. `--no-verify` skips this check. Explicit full-image and held-out checks still run. |
| `--full-image IMAGE`, `--pid PID` | Verify on a full image under Volatility and optionally select one process. |
| `--full-image-sample PATH` | Try the full image's own oracle evidence before samples from learning captures. |
| `--full-image-key-hex HEX`, `--full-image-key-hex-file FILE` | Supply one expected key for single-key full-image verification. Prefer the file form or stdin. For multi-key verification, use the per-label `full_image_key_hex` field. |
| `-s DIR`, `--symbol-dir DIR` | Add an ISF directory for Volatility verification. Repeat to add more directories. |
| `--prove-pid PID`, `--prove-path DUMP` | Repeat to verify separate processes or captures. A PID uses `--full-image` or the shared backing image of the learning process views. A path is judged by the oracle alone and counts as held out when its capture identity differs from the learning sources. |
| `--vol-bin PATH`, `--vol-python PATH` | Select the verification launcher and its Python interpreter. The launcher defaults to `MEMDIVER_VOL3_BIN` or the available `vol` on PATH. |
| `--case CASE` | Store the plugin and recipe in an existing case, by name or directory. |
| `--key-file FILE`, `--passphrase TEXT`, `--kem-key-file FILE` | Open encrypted learning slices with their raw 32-byte key, Argon2id passphrase, or recipient private key, respectively. |
| `-o FILE`, `--output FILE` | Write the synthesis result JSON to a file. The default is stdout. |
| `-v`, `--verbose` | Accepted by the shared output parser. Synthesis emits the same report. |

Supply exactly one of `--key-hex`, `--key-hex-file`, `--hit`, and `--keys-file`.
Each entry in `--keys-file` has a unique `label` and exactly one of `key_hex`
or `hit`. To set its oracle chain, supply an `oracles` array of objects with
`kind`, optional `params`, and optional `sample_path`. For one oracle, the
entry can instead use `oracle_kind` and `oracle_params`. An entry's oracle
configuration takes precedence over `--keys-kind`, then the command-level
`--oracle-kind`. Each entry can also set `full_image_key_hex`.

The REST `POST /api/vol3/synthesize` and MCP `synthesize_vol3_plugin` surfaces
support additional process-view proof targets and a negative control for
single-key synthesis. The REST surface also supports asynchronous jobs and
source review. See the [MCP tool reference](../../api_reference/mcp_tools.md).

The exit code is 0 when every verify target proved the key (or none ran) and 3 otherwise.

`memdiver vol3 exec --image IMAGE [-p DIR] [-s DIR] PLUGIN [ARGS...]` runs a plugin by name under the stock launcher. Options go before the plugin name. Volatility global options after it are refused.

## Output Files

Run a generated plugin with `vol -o out … PLUGIN --export` to save a JSON
report. Put `-o` before the plugin name to select the output directory.
The report keeps collected per-location data, full keys, and verification
evidence independently of the selected display view and its filters. The
compact text view ends with the actual saved path, including any filename
suffix added to avoid a collision. Treat the report as key material.
