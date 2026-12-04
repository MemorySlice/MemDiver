# memdiver.discover

Stock Volatility accepts `memdiver.discover` when it uniquely matches the plugin. Help and structured tooling use the full identifier, `memdiver.discover.Discover`.

## Description

The blind run: keys PROVEN from memory alone, with no ground truth as input. It takes one sibling group of a full image or a `.msl` slice plus its peers. For a full image, select the group with `--comm`, `--pid` or `--group`, as in `memdiver.sibling_diff`. `--include-parent` adds the listener.

The plugin builds differential candidates and keyscan candidates. It checks each candidate window with a memory-only oracle against the memory of the member it came from. The default oracles are the derived-state chains `aes`, `hmac-sha256` and `hkdf-sha256`. `--residue` adds the SSH packet-residue oracle. 

The result is the proven keys with a role label (chain plus slot), a rank and a source, and one verdict per group. It is the Volatility front end of the CLI `memdiver vol3 discover` (see [memdiver vol3 discover](memdiver_sibling_diff.md#memdiver-vol3-discover)), the REST job `POST /api/vol3/discover` and the MCP tool `vol3_discover`. Coded warnings of the run, such as `discover.propagation_skipped` on native `.msl` slices, go to Volatility's log.

## Requirements

MemDiver installed (`pip install memdiver`). MemDiver is imported only inside `run()`. Without it the plugin refuses with `memdiver_not_installed`.. A full image needs `-s <ISF dir>`. Without it the plugin gives a `no_kernel` row. A `.msl` slice needs at least one peer, see [How many dumps you need](../POINTER_PATHS.md#how-many-dumps-you-need).

## Options

| Option | Description |
|---|---|
| `--comm NAME [NAME ...]` | process names (exact match). One discovery per name. Several names follow ONE `--comm` |
| `--pid PID [PID ...]` | the members as given |
| `--group N` | index of the sibling group when the selection has several |
| `--include-parent` | also compare the listener and intermediate processes |
| `--peer PATH [PATH ...]` | peer `.msl` slices of the `-f` slice. Space-separated after ONE `--peer`, because Volatility keeps only the last of a repeated list option |
| `--details` | append fingerprinted observations, slot definitions, coverage calculations and held-out verification to the terminal summary |
| `--json FILE` | also write the structured discovery rows under Volatility’s `-o` directory |
| `--residue` | also use the packet-residue oracle |
| `--top N` | ranked regions swept (default 1000) |
| `--budget SECONDS` | per member (default 120, `<= 0` unlimited) |
| `--synthesize-dir DIR` | write the plugin synthesized from the blind keys of N-1 members into DIR |
| `--synth-name NAME` | name of the synthesized plugin (default `memdiver_discovered`) |
| `--hold-out PID` | the member that proves the plugin without teaching it (default: the last). A process PID with an image, or the 0-based dump index or the dump's PID with `.msl` peers |

## Examples

```bash
vol -p "$P" -f ubuntu.lime -s symbols memdiver.discover --comm dropbear --residue
vol -p "$P" -f ubuntu.lime -s symbols memdiver.discover --pid 11642 11653 11664
vol -p "$P" -f a.msl memdiver.discover --peer b.msl c.msl
vol -p "$P" -f ubuntu.lime -s symbols memdiver.discover --comm dropbear --residue --synthesize-dir ./plugins
```

Measured 2026-11-20 on capture v2b, the Dropbear group (4 forked sessions), with `--comm dropbear --residue`. The verdict was `recovered` with 16 key rows across the 4 members. Derived-state `aes` on the word-swapped schedule found the encryption keys. Packet residue found the MAC keys. The result was identical under Volatility 2.27.0 and 2.28.2, 107 s each. With `--synthesize-dir` the run wrote a plugin (247 KB) and proved it on the held-out session (418 s).

## Terminal and structured output

The default renderer summarizes each group's discovery, member counts, synthesis outcome and diagnostics. A successful write includes the plugin path. The detailed view identifies observations by the first 16 hexadecimal digits of SHA-256 over the stored bytes. A role label identifies a slot. Assigning a protocol direction takes independent session evidence.

Use `-o out` before the plugin name and `--json discovery.json` after it to save the structured rows during the same run. Volatility's `-r json` renderer writes those rows to stdout. Library callers, column filters and other renderers also receive the flat table.

## Output Columns (Table Format)

`Row` (`key`, `verdict`, `plugin` or `refused`), `Status`, `Group`, `PID`, `COMM`, `VA`, `Length`, `Label`, `Proven`, `Oracle`, `Rank`, `Source`, `Detail`. A `key` row is one proven key of a member. `Source` is `differential` or `keyscan`, and `Detail` has the key kind and a `key_id`. No key bytes are printed. A `verdict` row is one per group, with `Status` `recovered`, `none_proven` or `inconclusive`. A `plugin` row reports the synthesized file and whether it proved.

## Refusal codes

`refused` rows carry a named reason, never a traceback: `memdiver_not_installed`, `no_selection`, `no_kernel`, `image_not_a_file`, `too_few_dumps`, `peer_not_found`, `peer_needs_msl`, `output_exists`, `synthesize_needs_one_group`, or a MemDiver code (`discover.*`, `sibling_diff.*`).

## Synthesis

`--synthesize-dir DIR` learns a plugin from the blind keys of every member except the held-out one. It proves the plugin on the held-out member (see [Synthesis](../SYNTHESIS.md) and [Pointer paths](../POINTER_PATHS.md)). Synthesis needs at least 2 learner members besides the held-out one, so at least 3 members, see [How many dumps you need](../POINTER_PATHS.md#how-many-dumps-you-need). It never overwrites. An existing target gives a refused row `output_exists`, checked before discovery starts.

Run the emitted plugin with its default grouped key view, `--details` for full values and locations, or `--view locations` for the location table. These options belong to the emitted plugin. See [Synthesized plugin output](synthesized.md#output-views).

Discovery first tries to pair candidates by rank and offset in the
differential. Then it checks the common rank slot. If no slot passes verification in every learner, or the plugin builder rejects the slot, discovery tries shared [pointer paths](../POINTER_PATHS.md). An AES key and its word-swapped representation count as one key.
The plugin row reports `pairing rank` or `pairing pointer_path` in `Detail`.

When every learner is a Windows minidump slice with a parsed heap,
discovery tries these paths in order:

1. Module-rooted paths bounded by decoded heap blocks.
2. Value-rooted paths bounded by decoded heap blocks. A static-data anchor,
   such as OpenSSH's pointer to a cipher table entry, can identify a group
   of corresponding keys.
3. Module-rooted paths bounded by a 0x800-byte window.

The summary reports `pointer_path.root_kind` as `module`, `value`, or
`module_window`. See `heap_bounded` for the bounded-stage results.
A static anchor can reach the same number of keys in every learner. Then one label
represents the group. See `keys_per_learner` and `peer_key_ids` in the slot.
If learner counts differ, discovery records
`discover.ambiguous_static_anchor` and tries the window. If no common path
can distinguish keys in one member, it refuses the result with
`discover.ambiguous_pointer_path`.

For OpenSSH ChaCha20-Poly1305, discovery can join unverified halves reported
by keyscan and verify the 64-byte key against packet residue. Use
`--no-residue` to disable that verification.


## Limits

"Proven" means a live key proven by the named chain. It is not necessarily the key you were looking for. The label is a role label, not ground truth, and says which chain proved it. 

Ground truth is never an input. A group with no proven key is `none_proven`. A run that could not decide is `inconclusive`. Neither one is a claim of absence.
