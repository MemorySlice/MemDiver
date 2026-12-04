# memdiver.sibling_diff

## Description

The plugin runs the differential over sibling processes of one image. N processes of one program (sessions of a forking server, independent daemons) are compared as N captures. Regions that differ between them are ranked as secret candidates. The plugin is the Volatility front end of MemDiver's `analysis.sibling_diff`.

It picks the sibling group (the same rules as `memdiver.page_sharing --group`), opens one process view per member, aligns them (`module_relative` plus pointer propagation by default), compares the members' private frames and ranks the non-invariant regions. Each region gets a taxonomy label: `session_secret_candidate`, `group_tier` or `unclassified`. A second pass lists invariant high-entropy regions that are private in every member (`per_process_long_term`, rank `L<n>`). Background and measured ranks: [Sibling processes](../SIBLINGS.md).

A rank is a candidate, not a proof. To prove a key, synthesize a plugin from the siblings ([Command: memdiver vol3 synthesize](synthesized.md#command-memdiver-vol3-synthesize)).

## Requirements

A Linux image with its ISF, and MemDiver installed (`pip install "memdiver[image]"`). MemDiver is imported only when the plugin runs, so `vol -h` stays fast. Without MemDiver, or when MemDiver refuses the selection, the plugin prints one `refused` row (`Status`, `Code`, `Detail`) and does not fail.

## Options

| Option | Description |
|---|---|
| `--comm NAME [NAME ...]` | the sibling group by process name. Several names follow ONE `--comm` (one differential per name). A repeated `--comm` keeps only its last value |
| `--pid PID [PID ...]` | the members as given. They must be one group |
| `--group N` | the N-th group of the selection, when a name has several |
| `--include-parent` | also compare the listener and intermediate processes (default: sessions only) |
| `--frames private\|all` | compare only frames private to one member (default) or every frame |
| `--align-by auto\|virtual_address\|module_relative` | override the alignment (default `auto`: `module_relative` with pointer propagation) |
| `--top N` | candidates per pass (default 20) |
| `--export-msl DIR` | write one `.msl` per member (`<comm>.<pid>.msl`, never overwriting) |

## Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --comm dropbear
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --comm dropbear sshd
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --pid 11970 12011 12056
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --comm sshd --group 1 \
    --export-msl ./members
```

## Output Columns (Table Format)

One row per (candidate, member): `Rank`, `Group` (`<comm>:<index>`), `Shape`, `PID`, `COMM`, `VA` (the region's address in this member), `Length`, `Classes` (byte-class counts), `Score`, `Regime`, `Path` (the pointer-propagation path, `-` without one, see [Pointer paths](../POINTER_PATHS.md)), `Taxonomy`.

## The same differential from MemDiver

`memdiver image siblings IMAGE` lists the groups. `memdiver image sibling-diff IMAGE` runs the differential. Both take `--isf FILE` and `--comm NAME`. `sibling-diff` also takes `--pids 11642,11653`, `--group N`, `--include-parent`, `--frames`, `--top` (default 50), `--align-by`, `--no-propagate` and `--case DIR` (where the member `.mdview` files go).

The same call is `analysis.sibling_diff` in the library (`memdiver.services.sibling_diff_result`), `POST /api/image/sibling-diff` (a job) and the MCP tool `image_sibling_diff`.

```bash
memdiver image siblings ubuntu.lime --isf kernel.isf.json --comm sshd
memdiver image sibling-diff ubuntu.lime --isf kernel.isf.json --comm dropbear
```

## memdiver vol3 discover

Use `memdiver vol3 discover` to compare a group of process captures and
verify candidates with a memory-only oracle. The command does not need a
ground-truth key.

The default report is readable text on stdout. Add `-o FILE` to also save the
full JSON. Use `--json` for JSON on stdout, or combine it with `-o FILE` to
send the readable completion report to stderr and JSON to the file.
`--details` expands the readable report. `--quiet` suppresses progress and
the stderr completion report. Warnings and requested output are still emitted.

- Supply positional `.msl` or `.mdview` captures. For one memory image, use
  `--image IMAGE` and select a group with `--comm`, `--pids`, or `--group`.
  The image options also include `--isf`, `--include-parent`, `--align-by`,
  `--no-propagate`, `--top`, and `--case`.
- Windows x64 image: `--image IMAGE --isf <ntkrnlmp ISF>` (plus `-s DIR`
  for further symbol directories) and `--comm` or `--pids`. The selected
  processes are written as `.msl` slices by `vol ... memdiver.extract
  --threads`, and discovery runs over those slices. `--group` needs a Linux
  image.
- Native `.msl` slices cannot propagate pointers (they align by module and
  offset, not by VA). Discovery then runs the differential without
  propagation and adds the warning `discover.propagation_skipped`. It does
  not refuse the dumps.
- Use `--source differential|keyscan` to choose candidate sources. Repeat
  the option to select both, which is the default. Set `--length`,
  `--budget SECONDS`, and `--max-regions` to bound the search. `--budget`
  (default 120, `<= 0` unlimited) is one wall-clock deadline per member that
  keyscan and the differential sweep share. Use `--unaligned` to allow
  unaligned candidates.
- Candidate windows sit on a 16-byte grid of absolute addresses plus each
  region's start, so a key is found whatever byte its region begins at.
  When the budget is tight, the `hkdf-sha256` chain runs before
  `hmac-sha256`.
- Use `--oracle-kind`, `--oracle-param`, and `--oracle-sample` to override
  the suggested verifier. The image-sample and residue flags control which
  evidence sources discovery can use.
- Use `--synthesize NAME` to build a plugin from the verified findings.
  Select the verification member with `--hold-out`. The held-out member
  participates in discovery and is excluded from locator learning. The
  plugin then runs on that member. The default is the last member.
  For an image, use the PID. For positional captures, use the zero-based
  input index, so `--hold-out 3` selects the fourth input. A captured PID
  also works when it identifies one member and does not match an index.
- By default the rows contain `key_id` and `fingerprint`. Use
  `--include-keys` to include key bytes in the JSON report.
- A member has one proof row per (address, key): a key proven at two
  addresses is two rows. `regions` lists every ranked region that proved the
  row, and `sources` the candidate sources. A low-entropy key (such as an
  all-zero HKDF salt) is one row per chain whose `copies` counts its proven
  addresses. The payload's `proven_by` lists the chains that proved keys.

The result records the plugin path in `synthesis.plugin_path`. Set
`--synth-case` to place it in a case. Otherwise it is in a temporary
directory. Synthesis also accepts `-s DIR`, `--vol-bin`, and
`--vol-python`.

With N dumps, the plugin is proven by running it on the
held-out dump (`vol3 synthesize --prove-path`). On an image, it is proven on
the held-out PID. Pairing tries rank slots, then [pointer paths](../POINTER_PATHS.md). On dumps
with thread registers (`memdiver.extract --threads`), thread-rooted paths are
the last fallback. On a native memslicer `.msl`, pointer paths root at the
modules of the slice's recorded memory map.

Windows minidump slices can use decoded heap blocks to constrain pointer
paths. The fallback uses a fixed 0x800-byte window. See
[Pointer paths on minidump .msl](../../heap/windows_nt_heap.md#pointer-paths-on-minidump-msl)
for the distinction and the recorded validation results.

```bash
memdiver vol3 discover --image ubuntu.lime --isf kernel.isf.json --comm dropbear \
    --synthesize memdiver_dropbear -o discovered.json
memdiver vol3 discover a.msl b.msl c.msl --source keyscan --json
memdiver vol3 discover --image win10_x64.raw --isf ntkrnlmp.json.xz --comm ssh \
    -s symbols -o discovered.json
```

Take the two gocryptfs sample slices. With defaults, `memdiver vol3 discover samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl` skips propagation (warning above). It uses its full 120 s budget per member (245 s in all). It reports recovery with 13 proven records. The JSON reports nine slots and the proving chains `ds:aes` and `ds:hkdf-sha256`. The gocryptfs master key is proven by `hkdf-sha256` at both of its addresses in each session.

The exit code is 0 when the group `verdict` is `recovered`. It is 3 for `none_proven` / `inconclusive`. The same call is `analysis.discover` in the library (`memdiver.services.discover_keys_result`), `POST /api/vol3/discover` and the MCP tool `vol3_discover`.

`POST /api/vol3/discover` is always a job (`vol3_discover` kind, `vol3_discover_result` artifact). It has no `include_keys`. Its `synth_options` are limited to `case_dir`, `symbol_dirs`, `verify_on` and `context`. The MCP tool has the same `synth_options` limit.

### Choosing an oracle

If you omit `--oracle-kind`, discovery uses the first capture to suggest
a verifier. To override it, choose based on the evidence available for
checking the key.

- Use `packet-residue` when the capture retains authenticated packets.
  Set `--oracle-param protocol=wireguard` for WireGuard transport packets.
- Use `derived-state` when memory retains derived cryptographic state,
  such as an AES key schedule.
- Use a format-specific oracle when you have its required sample. For
  example, use `gocryptfs-gcm` with a gocryptfs sample via `--oracle-sample`.

See the [oracle reference](../SYNTHESIS.md#the-nine-format-kinds) for the
evidence each kind needs.

## memdiver pipeline run

`memdiver pipeline run DUMP DUMP ... --output-dir DIR` runs the whole pipeline in one call (consensus, search-reduce, brute force, floor-free escalation, plugin emit) over at least two dumps (see [How many dumps you need](../POINTER_PATHS.md#how-many-dumps-you-need)). It returns the verdict Recovered, Floor too high, Absent or Inconclusive. Give exactly one oracle: `--oracle SCRIPT` (with `--oracle-config`), `--oracle-kind KIND` or `--pcap`. `--oracle-kind` selects a first-party format oracle and takes `--oracle-sample` and `--oracle-param KEY=VALUE`. The payload is JSON (stdout, or `-o FILE`). A verdict line goes to stderr.

The exit code is 0 for Recovered and Floor too high, 2 for Absent, 3 for Inconclusive or no verdict.

The web UI, REST, MCP and the library share these defaults. Candidates are reduced in `rank` order, and escalation is on (`--no-escalate` turns it off). The `--order` option has three values:

- `--order rank`: the variance floor stays and the strongest candidates come first. If you leave `--order` unset, the floor scales with the number of dumps: 0 for N≤5, 2000 for N=30 to 40, up to 2500 for N≥50.
- `--order offset`: the floor stays and candidates are in offset order.
- `--order variance`: the floor is dropped.

Escalation sweeps the floor-free candidate set when brute force verifies no key. With `--expected-keys N` (a minimum: at least N keys), it also runs when brute force verified fewer than N distinct keys. The keys already found are skipped. Escalation keeps every additional distinct key it verifies, not only the missing number (a TLS 1.3 session often holds five or more secrets). The keys are merged into `escalate/hits.json`, which becomes the run's hit set (sorted by offset). The plugin is built from this set.

A key found only below the floor makes the run verdict Floor too high. If escalation finds nothing more, the brute-force Recovered verdict stands and the reason says so.

`--template auto|anchor|proven` chooses the emitted plugin.

- `auto` (the default): the proven plugin when the run allows it, otherwise the anchor plugin with a coded fallback `pipeline.emit.anchor_fallback`. Its `cause` is the proven refusal. The causes are:
  - `pipeline.emit.proven_needs_format_oracle`: the oracle is not a first-party format oracle (severity `info`).
  - `pipeline.emit.proven_single_capture`: fewer than two dumps hold a key (see [How many dumps you need](../POINTER_PATHS.md#how-many-dumps-you-need)).
  - `pipeline.emit.proven_synthesis_refused`: the synthesizer refused. Its own code is in `cause_detail`.
  - `pipeline.emit.proven_failed`: the proven path raised an unexpected error. The message names the error type and text with the key hex replaced by `<key>`, and `error_type` names the type.

   A cancelled run is never turned into a fallback, and `--template proven` lets an unexpected error propagate instead. A `warning`-severity fallback is also a run warning. A proven plugin whose own self-test does not prove it on every dump is still emitted, with the run warning `pipeline.emit.self_test_unproven`.
- `anchor`: the variance-anchor plugin, which carries no oracle.
- `proven`: the proven plugin through the same synthesizer as `vol3 synthesize`. Otherwise you get the named refusal and no plugin. It needs a first-party format oracle (`--oracle-kind`). The refusal is recorded in `summary["emit"]` when the run starts, so it also appears when brute force finds no hit. The run itself does not fail, and its brute-force and escalation results stay usable.

The proven plugin learns one key per dump. For the reference dump, it uses the verified key. For each other dump, it finds the key at the reference key's anchor. The format oracle proves it with that dump's own sample, otherwise from its memory alone.

`--oracle-sample` given once is the first dump's sample. Repeated, it is one sample per dump in dump order (`-` for none). `summary.emit.keys` names each dump's proof (`brute_force`, `format_oracle`, `derived_state`, or `none` with the reason).

The verdict line carries `plugin=<path> template=<template>`, or `plugin=none [<code>] <message>` when no plugin was emitted. `--no-emit` skips the plugin. The same call is the MCP tool `pipeline_run` (WRITE).

On the two gocryptfs sample slices with `--oracle-kind gocryptfs-gcm --oracle-sample samples/gocryptfs_aes.oracle`, the run takes 9.4 s and emits a proven plugin (`template=proven`, 4 proven hits): the aes key by `brute_force`, the xchacha key by `derived_state`. With a second `--oracle-sample samples/gocryptfs_xchacha.oracle`, the xchacha key is proven by `format_oracle`.

Encrypted `.msl` dumps take one of `--key-file PATH` (a 32-byte raw content key), `--passphrase TEXT` (Argon2id-derived key) or `--kem-key-file PATH` (X25519 / ML-KEM / hybrid recipient private key). The container header decides which one applies.

The key material opens every dump for the method detection and for every stage, the emitted plugin's peer dumps included. Without it, an encrypted cohort under `--method auto` resolves to `positional` with the reason code `method.encrypted`.

The same inputs are `key_file` / `passphrase` / `kem_key_file` in the library, the MCP tool `pipeline_run` and `POST /api/pipeline/run`, and the key-material panel on the dumps stage of the web pipeline form.

MemDiver never stores a passphrase. The REST task record shows it as `<redacted>`. The method probe given key material is never cached. The web form keeps the three inputs out of browser storage, so a reload asks for them again.

The CLI collect session `consensus-begin --allocator auto` (no `--size`) picks the heap method at `search-reduce` time. It opens the dumps with `search-reduce`'s `--key-file` / `--passphrase` / `--kem-key-file`, so an encrypted Windows heap, Go heap or Scudo cohort is detected decrypted. The detection can give up in three cases. The first is an encrypted cohort (no or wrong key material). The second is a reference with no heap method. The third is a Scudo cohort whose dumps do not all name a `[anon:scudo:primary]` mapping.

Then `search-reduce` falls back to the Scudo session. It detects the allocator on the reference opened with `search-reduce`'s own `--key-file` / `--passphrase` / `--kem-key-file`. It also finds a primary through anonymous mappings.

It prints `memdiver: heap method scudo (auto): fell back to Scudo detection with key material (...)` on stderr. A reference that is not Scudo there is refused with `consensus.no_heap_method`, naming both reasons.

## memdiver pipeline suggest-method

`memdiver pipeline suggest-method DUMP DUMP ...` probes the dumps read-only. It prints the method `--method auto` would pick, with its reason (`windows_heap`, `go_heap`, `scudo` or `positional`). It takes the same `--key-file` / `--passphrase` / `--kem-key-file` as `pipeline run`. An encrypted cohort is probed decrypted, so the answer is the keyed run's method. Without key material, it suggests `positional` (`method.encrypted`). The exit code is 0 either way.

The same call is `suggest_pipeline_method` in the library and MCP, and `POST /api/pipeline/method-suggestion` (`dump_paths`, `key_file`, `passphrase`, `kem_key_file`). The web pipeline form sends its key-material panel with the suggestion.
