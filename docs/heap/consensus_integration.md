# Consensus integration

This page describes how the heap analysis connects to the positional
consensus and to the pipeline. A positional consensus compares the same byte
position across dumps. The heap analysis adds a **role** to each byte, for
example `user_data`, `chunk_header` or `free_link`. The candidate stages then
use these roles through a **heap policy**.

The heap methods `scudo`, `windows_heap` and `go_heap` do not use positions.
They pair heap blocks across dumps. The [block consensus engine](block_consensus.md)
describes them. This page tells you where each path starts and what it writes.

## Which path do I use?

| Path | Start it with | Use it when |
|---|---|---|
| Batch consensus | `memdiver consensus`, MCP `consensus`, library `memdiver.consensus` | You have all dumps now and want the heap roles of each dump merged. |
| Incremental session | `consensus-begin --size N`, then `consensus-add`, then `search-reduce` | You add dumps one at a time to a positional (Welford) consensus. |
| Collect session | `consensus-begin --allocator auto\|scudo\|windows_heap\|go_heap` without `--size`, then `consensus-add`, then `search-reduce` | The heap layout changes between runs, so byte positions do not line up. MemDiver pairs heap blocks instead. |
| Pipeline run | `memdiver pipeline run`, MCP `pipeline_run`, web **Key hunt runs** | You want the full chain from dumps to verified keys. The run picks the method itself. |

`--allocator auto` without `--size` makes a `heap_auto` collect session.
MemDiver selects the heap method at `search-reduce`. See
[Collect sessions and heap_auto](#collect-sessions-and-heap_auto).

## Heap roles in a positional consensus

When a consensus runs with an allocator other than `off`, MemDiver parses the
heap of the dumps. It projects the role runs into consensus (slab)
coordinates. When it projects more than one dump, it merges the projections
byte by byte:

- A byte gets role *R* when each dump with a heap role at that byte says *R*.
  A dump with no role there (`NONE`) does not count.
- When the dumps do not agree, the byte gets the role `mixed`.
- `agree` counts the dumps whose role at that byte is the same as the role of
  the anchor dump. The anchor is the first projected dump, usually dump 0.
  `NONE` counts as a role for `agree`.

`agree` is thus a measure of **layout stability** for each byte. A
deterministic workload gives full agreement. Allocation jitter gives `mixed`
bytes and lower agreement.

The heap annotation never changes the consensus itself. A failure becomes a
`status` value in the report:

| Status | Meaning |
|---|---|
| `ok` | The heap roles are available. |
| `no_va_coordinate` | No dump has a memory map, so there are no virtual addresses to project through. A set of raw dumps gives this status. |
| `empty_consensus` | The consensus has no bytes. |
| `error` | The heap analysis failed. |
| `unsupported_allocator` | Incremental session only: the detected allocator cannot feed the reduction (for example `scudo`). |

Use `allocator="off"` (CLI `--allocator off`) to skip the annotation.

## What each path writes

The paths do not write the same files. The batch path analyses each dump. The
incremental paths analyse fewer dumps.

| Path | Heap analysis | What it writes |
|---|---|---|
| Batch producer (MCP `consensus`, library `memdiver.consensus`) | Each dump, merged | `heap_roles.npz` (merged runs and the chunk index of the anchor) beside `variance.npy`, and a `"heap"` block in `consensus.json` |
| CLI `memdiver consensus` | Each dump, merged | A `"heap"` block (status, report, run and chunk counts, records for each dump) in the `-o` JSON, and a heap line on stderr |
| Incremental session (`consensus-begin --size N`) | Each dump at `consensus-add`, merged at `search-reduce` | `<state stem>.heap/NNNN.npz`, one projection for each dump |
| `pipeline run` consensus stage | The reference dump only | `consensus/heap_roles.npz` and `consensus/heap.json`. It writes **no** `consensus.json`. |
| Collect session, heap method of a pipeline run | No heap roles. The engine pairs blocks. | `candidates.json` with verdicts and the method fields |

The `pipeline run` consensus stage is incremental (`persist_welford=True`).
It annotates only the reference dump, because the candidates come from that
dump. This needs one heap analysis instead of N. Thus each `agree` value in a
pipeline run is 1.

## Choose the allocator

The `--allocator` option selects the parser for the heap roles. These CLI
commands accept it:

| Command | Values |
|---|---|
| `consensus`, `consensus-window`, `consensus-regions`, `analyze-candidates`, `locate-key`, `consensus-reference rows`, `consensus-reference check` | `auto` (default), an allocator name, or `off` |
| `search-reduce` | `auto` (default), `golang`, `cpython`, `ptmalloc2`, `segment_heap`, `nt_heap`, `off` |
| `consensus-begin` | The `search-reduce` values, and also `scudo`, `windows_heap`, `go_heap`. Default `auto` with `--size`. Required without `--size`. |

The web requests for consensus, aligned window, consensus regions, consensus
reference rows and check, candidates and locate key have an `allocator`
field. The MCP tools `consensus`, `aligned_window`, `consensus_regions`,
`consensus_reference_rows`, `consensus_reference_check`, `analyze_candidates`
and `locate_key` have an `allocator` parameter.

## Heap policy

The candidate stages `search-reduce` and `analyze-candidates` take a **heap
policy**. Use `--heap-policy` on the CLI, and `heap_policy` on the web
candidates request and on the MCP tools `analyze_candidates` and
`search_reduce`.

| Policy | Effect |
|---|---|
| `annotate` (default) | Each candidate region gets a `heap` block: `role_counts`, `chunk` (`start`, `size`, `state`, `offset_in_chunk`, `agree`), `residual` and `agreement`. **The candidate set and all scores do not change.** |
| `mask` | Also removes the bytes with role `chunk_header`, `free_link`, `allocator_meta` or `top` before the reduction. A region that touches metadata gets a score change of `-0.5`. A region fully in live user data gets `+0.1`. `mixed` is never masked, because disagreement is not proof of metadata. |
| `user_data` | Keeps only user data, freed data and mixed bytes, when the allocator supports this filter. |
| `off` | Does not use heap roles in the reduction. |

`mask` and `user_data` need the heap roles. When `heap_roles.npz` is not
available, the stage fails with a precondition error.

```bash
memdiver consensus snapshots/*.msl -o consensus.json --allocator auto
memdiver analyze-candidates snapshots/*.msl --heap-policy mask -o candidates.json
```

### The user_data filter

Use `--heap-policy user_data` to keep the heap payload bytes. The filter keeps
freed slots and marks them with `heap.freed`. The result lists the
overlapping chunks in `heap.chunks[]`. It counts the removed bytes in
`stages.heap_outside_user_data`.

This filter needs a heap map that is not empty, from `ptmalloc2`, `golang`,
`cpython`, `segment_heap` or `nt_heap`. An entropy-only scan of the repository
samples (2026-11-20) measured this effect:

| Sample | Candidate bytes, `annotate` | Candidate bytes, `user_data` |
|---|---|---|
| wolfSSH | 3,504 | 1,888 |
| libssh | 9,560 | 9,392 |

Both scans kept the known keys that `annotate` found.

### Residual chunks

**`residual: true`** means that the region starts in a chunk with state
`free`, `cached` or `quarantined`. The bytes can come from an earlier
allocation. Do an independent check of the bytes before you identify them as
key material. The metadata mask keeps freed payload bytes.

## Batch consensus options

The MCP and library `consensus` and the CLI `memdiver consensus` accept these
options. They are the same options as for `analyze-candidates`:

- `align_by` / `--align-by`
- `frames` / `--frames private`
- `propagate` / `--propagate`

The result and `consensus.json` show values that are not the default. The
producer writes the slab-to-VA layout to `slab_layout.json`
(`slab_layout_path`, null for a flat build).
`memdiver.engine.slab_layout.slab_offset_to_va` changes a hit offset back into
its VA.

These options need the batch path. The producer refuses them together with
`persist_welford` (code `consensus.options_need_batch`). The pipeline run and
the web runner use the incremental path, so they do not accept these options.

## Incremental session

`search-reduce` reduces the variance of an incremental (Welford) session
(`consensus-begin --size N`, then `consensus-add`). It takes `--allocator`
together with `--heap-policy`.

Only the reduce-ready allocators feed the reduction:

- `ptmalloc2` (glibc)
- `cpython`
- `segment_heap` (Windows segment heap)
- `nt_heap` (Windows NT heap)
- `golang` (Go runtime heap)

Another detected allocator, for example `scudo`, gives the status
`unsupported_allocator`. Android Scudo dumps from different cold boots need a
different method. Scudo places each chunk again on each run, so byte positions
do not line up. Use the `scudo` heap method, see
[Scudo allocator](scudo_allocator.md). Windows and Go processes have the same
problem across processes. See [Windows NT heap](windows_nt_heap.md),
[Windows segment heap](windows_segment_heap.md) and
[Go allocator](go_allocator.md).

### Heap role source

The heap roles come from one of two sources:

- **session** (preferred). `consensus-begin --size N --allocator auto` (or a
  reduce-ready name) makes each `consensus-add` project the heap of that dump
  onto the session slab. It stores the projection as
  `<state stem>.heap/NNNN.npz`. `search-reduce` merges the stored projections
  with the same rule as the batch consensus. `agree` thus counts the dumps (of
  N) that give a byte the same role. When you run `consensus-begin` again on
  the same `--state`, it removes the old `NNNN.npz` projections (four or more
  digits).
- **reference** (fallback). A session without projections falls back to the
  `--reference-dump` alone. Examples are a session from before heap support,
  or a session with `--allocator off`. Each `agree` is then 1, and the report
  gives the reason in `fallback_reason`.

When you omit `--allocator` with `--size`, the session records heap roles as
`auto`. When you give `--size` together with `scudo`, `windows_heap` or
`go_heap`, `consensus-begin` refuses the command
(`consensus.size_allocator_xor`).

### Messages on stderr

stderr first gives the source, then one status line. For example:

```text
memdiver: heap source=session (dumps_recorded=4, dumps_folded=4)
memdiver: heap status=ok allocator=ptmalloc2 chunks=8 runs=17 residual=0/2
```

Under `--heap-policy mask`, the status line also has `heap_masked=N`. If some
recorded projection files are missing, the merge uses the other files. The
report lists the missing files in `missing_projections`, and stderr shows a
warning.

### Allocator and policy

| Allocator | `annotate` (default) | `mask` | `user_data` | `off` |
|---|---|---|---|---|
| `auto` or a reduce-ready name, heap available | Adds heap annotations. | Removes metadata bytes. | Keeps user and freed data when the allocator and the role map support it. | Does not use heap roles. |
| `auto` or a reduce-ready name, heap not available | Shows a warning and the heap status. | Fails with a precondition error. | Fails with a precondition error. | Does not use heap roles. |
| `off` | No heap annotations. | Refuses the arguments. | Refuses the arguments. | Does not use heap roles. |

The CLI exits with status 2 for these precondition and argument errors.

### The heap block

The `heap` block of the payload holds these items:

- The status.
- The merge report: `allocator`, `coordinate`, `source`, `dumps_recorded`,
  `dumps_folded`, `chunk_count`, `role_counts`, `min_agree`, and
  `fallback_reason` when it applies.
- The `per_dump` records.

The block never contains the run arrays or the chunk arrays.
`thresholds.allocator` is the requested value (`auto` stays `auto`).
`heap.allocator` is the resolved value.

```bash
memdiver consensus-begin --state s.json --size 4096 --allocator auto
for d in snapshots/*.msl; do memdiver consensus-add --state s.json "$d"; done
memdiver search-reduce --state s.json --reference-dump snapshots/run1.msl \
    --allocator auto -o candidates.json
memdiver search-reduce --state s.json --reference-dump snapshots/run1.msl \
    --heap-policy mask -o masked.json
```

## Collect sessions and heap_auto

`consensus-begin` without `--size` makes a **collect** session. The session
only collects the dump paths. `search-reduce` then runs the heap method on all
dumps together.

| `--allocator` | Session | Method at `search-reduce` |
|---|---|---|
| `scudo` | Scudo collect session | `scudo` |
| `windows_heap` | Windows heap collect session | `windows_heap` |
| `go_heap` | Go heap collect session | `go_heap` |
| `auto` | `heap_auto` collect session | Selected from the dumps |
| Omitted | Refused (`consensus.mode_required`) | None |

Another allocator name without `--size` is refused
(`consensus.bad_scudo_allocator`).

`search-reduce` thus reduces two kinds of session: Welford sessions and
collect sessions. For a collect session, the state file sets the method, so
`search-reduce` ignores `--allocator`. It still refuses `--allocator off`
together with `--heap-policy mask` or `user_data`.

### How heap_auto selects the method

For a `heap_auto` session, `search-reduce` does these steps:

1. It runs the same detector as `pipeline run --method auto`. The detector
   uses `--reference-dump` as the reference.
2. It gives the detector the key material from `--key-file`, `--passphrase`
   or `--kem-key-file`. The detector can then read an encrypted set of dumps.
3. It writes the choice to stderr, for example
   `memdiver: heap method windows_heap (auto): <reason>`.
4. It reduces the session with the handler of that method. The result is the
   same as a session that started with that allocator.

`candidates.json` records the choice with `method_source` `auto`. See
[Method fields](block_consensus.md#method-fields).

### Scudo fallback

When the detector selects no heap method, `search-reduce` tries Scudo for
three reasons only:

- The reference dump is encrypted and the detector could not read it
  (`method.encrypted`).
- The reference has no heap that a heap method reads (`method.no_heap_fits`).
  It has no parsed Windows heap, no validated Go heap and no named Scudo
  primary mapping.
- Not every dump is a readable Scudo `.msl` with a named
  `[anon:scudo:primary]` mapping (`method.scudo_mixed_cohort`).

The Scudo method then detects the allocator itself on the reference, opened
with the key material. Its probe also finds a primary through anonymous
mappings. If the reference is not Scudo, `search-reduce` refuses the session.

### Refusal

For all other reasons, or when the Scudo fallback fails, `search-reduce`
refuses the session with the code `consensus.no_heap_method`. The message
gives the detector reason. Run `consensus-begin` again with `--size` (the
positional pipeline) or with a forced allocator, for example
`--allocator scudo`.

```bash
memdiver consensus-begin --state s.json --allocator auto
for d in dumps/*.msl; do memdiver consensus-add --state s.json "$d"; done
memdiver search-reduce --state s.json --reference-dump dumps/run0.msl \
    -o candidates.json
```

## Heap policy in a pipeline run

A pipeline run analyses the heap of the reference dump in its consensus stage.
This is true for `memdiver pipeline run`, MCP `pipeline_run`, the library
`memdiver.app.tools_pipeline_run.pipeline_run`, and the web and REST run. The stage writes
`consensus/heap_roles.npz` and `consensus/heap.json`. Thus the policies
`annotate`, `mask` and `user_data` all apply to its reduce stage. The stage
skips the heap analysis only for an explicit heap policy `off`.

### Automatic heap policy

When you give no `heap_policy`, the run selects one:

- `user_data`, when both conditions are true:
  - The variance floor resolves to 0. This occurs for N of 5 or less with the
    N-scaled default, or for an explicit `min_variance` of 0. It also occurs
    for named byte classes or for `order="variance"`.
  - The reference heap is an allocator that supports both the reduction and
    the user-data filter: `ptmalloc2`, `golang`, `cpython`, `segment_heap` or
    `nt_heap`.
- `annotate` in all other cases.

An explicit `heap_policy` always has priority. In TLS 1.3 runs of OpenSSL,
BoringSSL and GnuTLS at N=3 and N=5, the automatic `user_data` kept each key
that `annotate` found. The candidate bytes fell from approximately 3-4 MB to
4-17 KB.

### Heap fallback

`user_data` keeps only chunk user data. It drops a key in `.bss`, on a stack
or in a mapping. An automatic `user_data` run can prove fewer distinct keys
than `expected_keys` (or none). Brute force then runs one more time, over the
candidates that the filter removed. These are the unfiltered candidates minus
the windows that the run tested before, strongest first.
`escalate_oracle_budget` limits this run when you set it.

Keys that the fallback adds have `source: "heap_fallback"` in
`brute_force/hits.json`. The fallback writes `heap_fallback/candidates.json`
and `heap_fallback/hits.json`.

### Reported fields

Each surface reports these fields:

- `heap_policy_effective`: the policy that the run used.
- `heap_policy_source`: `explicit`, `auto_floor0` or `default`.
- `heap_fallback`: `eligible`, `ran`, `reason`, `regions`, `bytes`,
  `candidates`, `budget`, `truncated`, `hits`, `keys_added`, `seconds`.

### Which method a run uses

A run that names no method (`--method auto`, the default on each surface)
selects `windows_heap`, `go_heap`, `scudo` or `positional` from its dumps. It
uses `positional` when you set an option that only a positional run uses. These
options are an N-sweep, a plugin request, an explicit escalation, a region
filter, or a reduce setting. `heap_policy` is a reduce setting.

The heap policy thus applies to positional runs only. A heap method has no
`heap_policy`, so its `heap_policy_effective` is empty. Each surface reports
`method_effective`, `method_source`, `method_reason`, `method_reason_code` and
`method_reason_params`. `pipeline suggest-method` (MCP `suggest_pipeline_method`) shows the choice without a run.

An encrypted `.msl` set is detected and run decrypted when the run gets its
key material:

- CLI: `--key-file`, `--passphrase` or `--kem-key-file`.
- Other surfaces: `key_file`, `passphrase` or `kem_key_file`.
- Web: the **Encrypted .msl dumps** panel in the pipeline form.

Without key material, `auto` resolves to `positional` (`method.encrypted`).
MemDiver never stores a passphrase. Task records hide it, and the web form
does not keep it. `pipeline run --heap-allocator` accepts only `auto`,
`segment_heap` and `nt_heap`. It is a parser hint for `--method windows_heap`.
See [Heap analysis](index.md) for the full decision order.

## Located-key hits

`locate-key` adds the chunk of each hit:
`{allocator, chunk_va, chunk_size, state, offset_in_chunk, role}`. The value
is `null` when the hit is outside all chunks or has no virtual address. The
row of each dump has a `heap` list parallel to `offsets`. The annotation is
soft: a parser failure never makes a searched dump unreadable. Use
`allocator="off"` to turn it off. See [Locating a known key](../user_guide/locate_key.md).

The option is `--allocator` / `allocator` (default `auto`) on all surfaces.

## Web UI

The **Key hunt runs** tab shows the heap integration of a pipeline run.

| Where | What you see |
|---|---|
| **Thresholds** step, **Reduction method** | The method picker: **Automatic (recommended)**, **Positional consensus**, **Android Scudo (cold boots)**, **Windows heap (processes)**, **Go heap (processes)**. |
| **Thresholds** step, below the picker | The suggestion notice: "Automatic will use: ..." or "These options only work with positional consensus, so the automatic method uses it: ...". |
| **Thresholds** step, **Search-reduce** panel | The **Heap policy** select. **Automatic (default)** sends no `heap_policy`, so the server selects it. |
| **Dumps** step, **Encrypted .msl dumps** | The key material for an encrypted set. |
| Run results, **Localize** phase | The **Method** line ("Method: ... (picked automatically)") with its reason, and the **Heap policy** line ("Heap policy: ... (automatic, variance floor 0)") with the fallback counts. |

## Library and REST

The library producer `memdiver.consensus` writes the batch outputs:

```python
import memdiver

meta = memdiver.consensus(
    dump_paths=["run0.msl", "run1.msl", "run2.msl"],
    output_dir="out/consensus",
    allocator="auto",
)
print(meta.get("heap", {}).get("status"))
```

`memdiver.search_reduce` then reads `heap_roles.npz` beside `variance.npy`,
with `heap_policy="annotate"` as the default.

| REST endpoint | Heap field |
|---|---|
| `POST /api/analysis/consensus` | `allocator` |
| `POST /api/analysis/consensus/aligned-window` | `allocator` |
| `POST /api/analysis/consensus/regions` | `allocator` |
| `POST /api/analysis/consensus/reference/rows`, `/check` | `allocator` |
| `POST /api/analysis/candidates` | `allocator`, `heap_policy` |
| `POST /api/analysis/locate-key` | `allocator` |
| `POST /api/pipeline/run` | `method`, and one of `scudo`, `windows_heap`, `go_heap` with its own `allocator` |
| `POST /api/pipeline/method-suggestion` | The method that `auto` would select |

## Reference

| Module | Contents |
|---|---|
| `memdiver.engine.consensus_heap` | Projection and merge rule, `STATUS_OK`, `STATUS_NO_VA`, `STATUS_EMPTY`, `STATUS_ERROR`, `STATUS_UNSUPPORTED`, `FREED_STATE_VALUES`, `save_heap_npz` |
| `memdiver.engine.candidate_heap` | Heap policies on candidates: `METADATA_ROLES`, `USER_DATA_ROLES`, `METADATA_PENALTY` (-0.5), `USER_DATA_BONUS` (0.1) |
| `memdiver.app.tools_consensus_stage` | The `consensus` producer, `persist_welford`, `CONSENSUS_OPTIONS_NEED_BATCH` |
| `memdiver.app._pipeline_heap` | `HEAP_ROLES_FILENAME` (`heap_roles.npz`), `HEAP_BLOCK_FILENAME` (`heap.json`), `checked_heap_policy`, `load_heap_beside` |
| `memdiver.app.welford_heap` | Session projections (`<stem>.heap/NNNN.npz`), reference fallback, `missing_projections` |
| `memdiver.app.pipeline.heap_policy_auto` | Automatic heap policy, `consensus_allocator`, heap fallback |
| `memdiver.app.pipeline.pipeline_runner` | The pipeline consensus stage (`persist_welford=True`) |
| `memdiver.app.pipeline_method` | `detect_pipeline_method`, `detect_heap_method`, the reason codes |
| `memdiver.engine.slab_layout` | `SLAB_LAYOUT_FILENAME` (`slab_layout.json`), `slab_offset_to_va` |
| `memdiver.cli.pipeline` | `search-reduce` dispatch, `heap_auto`, Scudo fallback, `consensus.no_heap_method` |
| `memdiver.cli.consensus` | `consensus-begin` session modes, `STATE_MODE_HEAP_AUTO` |
| `memdiver.cli._search_reduce_heap` | `effective_allocator`, the session heap roles |
| `memdiver.cli.heap_report` | The stderr heap lines |

See [Allocator internals](index.md#allocator-internals) for layout details and sources by allocator.
