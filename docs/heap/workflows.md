---
myst:
  html_meta:
    "description lang=en": "Task-oriented heap workflows in MemDiver: identify the allocator, inspect blocks and free lists, read byte roles, and find keys across processes with a heap method."
---

# Heap workflows

This page shows common heap tasks step by step. Each workflow starts with
the Web UI. The CLI, MCP and library equivalents follow. For the concepts,
see [Heap analysis](index.md). For error messages, see
[Troubleshooting](troubleshooting.md).

All `memdiver heap` actions take the same options:

| Option | Use |
|---|---|
| `DUMP` | The dump to analyze (`.msl`, ELF core, minidump or raw) |
| `--allocator NAME` | The allocator to parse the heap as. The default `auto` lets the detector select one. |
| `--base-va ADDR` | The virtual address of byte 0 of a flat raw dump without a memory map |
| `--json` | Print the JSON payload instead of a text report |
| `-o FILE` | Write the JSON payload to a file |
| `--key-file`, `--passphrase`, `--kem-key-file` | Key material for an encrypted `.msl` |

The output is a text report by default. `--json` gives the producer payload
without changes. See the [CLI reference](../user_guide/cli_reference.md) for
all flags.

## Identify the allocator

Goal: find out which allocator made the heap of a dump, and how sure
MemDiver is.

1. Open a process dump in the Web UI.
2. Select **Heap** in the mode selector. The **heap** side tab opens.
3. Read the allocator badge and its confidence. A **Partial** or
   **Heuristic** tag tells you that the parse is incomplete or inferred.
4. Read **Platform** and **Version** below the badge.
5. Expand **Other candidates** and **Evidence** to see why the detector
   selected this allocator.

If the hex viewer shows the raw bytes of a Memory Slice file, Heap mode
changes it to the memory view.

CLI:

```bash
memdiver heap detect capture.msl
```

The report ranks the candidates and lists the evidence for each. MCP: call
`heap_detect` first, then the other heap tools.

To force a parser, set the allocator. In the Web UI, change the allocator
selector from **Auto-detect** to the allocator you want. A change clears the
previous heap results. On the CLI, use `--allocator`, for example
`--allocator segment_heap` or `--allocator nt_heap`.

`auto` finds most allocators. Select one manually when `auto` misses it:

| Capture | Allocator selector | `--allocator` | Page |
|---|---|---|---|
| Go process with an arena outside the arena hints | **Go runtime (mheap)** | `golang` | [Go runtime allocator](go_allocator.md#allocator-detection) |
| macOS process that `auto` does not detect | **macOS libmalloc** | `libmalloc` | [macOS libmalloc](libmalloc_allocator.md#detection) |
| glibc or Android dump without region names | **glibc ptmalloc2** or **Scudo** | `ptmalloc2` or `scudo` | [Troubleshooting](troubleshooting.md#wrong-allocator-detected) |

The allocator pages give the detection rules of each allocator.

## Get a heap overview

Goal: see how many blocks the heap has, their states and their sizes.

1. In Heap mode, open the **heap** side tab.
2. Read **Chunks by state** for the block counts.
3. Click a region in **Heap regions** to move the hex view to it.
4. Open the **heap** bottom tab and select **Size histogram**.

CLI:

```bash
memdiver heap summary capture.msl
```

The summary gives the block counts and bytes for each state, a size
histogram and the metadata bytes. MCP: `heap_summary`.

## Find the block at an address

Goal: find the block that holds an address, and the role of that byte.

1. In Heap mode, move the hex cursor to the address.
2. Open the **heap** bottom tab and read the **Chunk inspector**.
3. Read **Header**, **User range**, **Offset in chunk** and
   **Offset in user data**.
4. Click **Previous chunk** or **Next chunk** to move to a neighbor block.

CLI:

```bash
memdiver heap at capture.msl --va 0x55d0c0a012a0
```

`heap at` also takes `--offset` with `--view` (`vas`, `raw` or `va`)
instead of `--va`. MCP: `heap_chunk_at`.

A typical agent loop runs `heap_detect`, then `heap_summary`. It then runs
`heap_chunk_at` on each candidate offset that `search_reduce` or `locate_key`
gives.

## List and filter blocks

Goal: list the blocks that match a state, size or address range.

1. Open the **heap** bottom tab.
2. Set **State**, **Min size**, **Max size**, **From address** or
   **To address** in **Filters**.
3. Click **Apply**.
4. Click a row to move the hex view to that block.

CLI:

```bash
memdiver heap chunks capture.msl --state cached --min-size 0x20 --page-size 50
```

`heap chunks` also takes `--max-size`, `--va-start`, `--va-end`,
`--offset` with `--length` and `--view`, and `--page`. The states are
`in_use`, `free`, `cached`, `quarantined` and `unknown`. MCP: `heap_chunks`.

## Walk the free lists

Goal: see the free lists of the allocator and find cycles or damaged links.

1. Open the **heap** bottom tab and select **Free lists**.
2. Read the **Cycle** and **Corrupt** columns.

CLI:

```bash
memdiver heap free-lists capture.msl --kind tcache
```

`--kind` keeps one kind of free list, for example `tcache` or `fastbin`.
MCP: `heap_free_lists`. Some allocators have no free-list decoder. The
Web UI then shows "Free-list decoding is unavailable for this allocator."

## Read the byte roles

Goal: see which bytes are headers, user data, free-list links or allocator
metadata.

1. In Heap mode, the hex view shows the heap layer. Each byte has the color
   of its role, and a tick marks each block start.
2. Open the heap legend to read the colors.
3. Click **Heap layer** in the hex toolbar to hide the layer and read the
   plain bytes.

CLI:

```bash
memdiver heap roles capture.msl --view vas --offset 0x10000 --length 0x2000
```

The command gives the role runs of a window in a byte view (`vas`, `raw`
or `va`). MCP: `heap_roles`. The [hub page](index.md) lists the roles and
the block states.

## Analyze a flat raw dump

Goal: parse the heap of a raw `.bin` or `.dump` that has no memory map.

MemDiver reads such a dump with `offset = va - base_va`. The default
`base_va` is 0. Heap pointers are absolute virtual addresses, so give the
address of the first byte of the dump:

```bash
memdiver heap summary heap.bin --base-va 0x55d0c0a00000 --allocator ptmalloc2
```

The REST routes take the same value as `base_va`.

## Find keys across processes with a heap method

Goal: reduce the candidate bytes of a set of process dumps when the heap
blocks are at different addresses in each dump.

A positional consensus compares the same address in each dump. Separate
processes put their heap blocks at different addresses, so a heap method
pairs the blocks instead. Use one of these for the matching allocator:

| Dumps | Heap method | Page |
|---|---|---|
| Windows processes (segment heap or NT heap) | `windows_heap` | [Windows NT heap](windows_nt_heap.md), [Windows segment heap](windows_segment_heap.md) |
| Go processes | `go_heap` | [Go runtime allocator](go_allocator.md) |
| Android apps across cold boots | `scudo` | [Scudo allocator (Android)](scudo_allocator.md) |

Web UI:

1. Open the **Key hunt runs** bottom tab.
2. On the **Recipe** step, select **Start blank**, or select
   **Windows heap (processes)** or **Android Scudo (cold boots)**.
3. On the **Dumps** step, add the `.msl` dumps. Dump 1 is the reference.
4. If the dumps are encrypted, open **Encrypted .msl dumps** and enter the
   key material.
5. On the **Oracle** step, select or upload an oracle.
6. On the **Thresholds** step, keep **Reduction method** at
   **Automatic (recommended)**.
7. Read the notice below the picker, for example
   "Automatic will use: Windows heap".
8. Start the run.
9. In the results, read the **Method** line and its reason.

To use one method, select **Windows heap (processes)**,
**Go heap (processes)**, **Android Scudo (cold boots)** or
**Positional consensus** in step 6.

CLI:

```bash
# Show which method auto selects. Nothing runs.
memdiver pipeline suggest-method dumps/*.msl

# Run the pipeline with the automatic method.
memdiver pipeline run dumps/*.msl --output-dir out --oracle my_oracle.py --method auto
```

`--method` accepts `auto`, `positional`, `windows_heap`, `go_heap` and
`scudo`. For `windows_heap`, `--heap-allocator` accepts `auto`,
`segment_heap` or `nt_heap`. For encrypted dumps, add `--key-file`,
`--passphrase` or `--kem-key-file` to both commands.

MCP: `suggest_pipeline_method`, then `pipeline_run` with `method`. The
stand-alone tools are `search_reduce_windows_heap`, `search_reduce_go_heap`
and `search_reduce_scudo`.

Do not set an N-sweep, a region filter, a reduce option, escalation or a
plugin request with `auto`. Each of these makes the run positional. The
[Block consensus engine](block_consensus.md) page explains the pairing and
the output.

## Reduce a heap collect session on the CLI

Goal: add the dumps one at a time, and let `search-reduce` select the heap
method at the end.

1. Begin a collect session without `--size`:

   ```bash
   memdiver consensus-begin --state s.json --allocator auto
   ```

2. Add each dump:

   ```bash
   for d in dumps/*.msl; do memdiver consensus-add --state s.json "$d"; done
   ```

3. Reduce the session:

   ```bash
   memdiver search-reduce --state s.json --reference-dump dumps/run0.msl \
       -o candidates.json
   ```

4. Read the method line on stderr, for example
   `memdiver: heap method windows_heap (auto): <reason>`.
5. Run brute force on `candidates.json` without `--state`.

To force one method, use `--allocator windows_heap`, `go_heap` or `scudo`
in step 1. The Web UI, REST and MCP have no collect sessions. See
[Collect sessions and heap_auto](consensus_integration.md#collect-sessions-and-heap_auto).

## Use heap roles in a positional reduction

Goal: add block and role data to the candidates, or remove allocator
metadata before the reduction.

1. On the **Thresholds** step of **Key hunt runs**, open **Search-reduce**.
2. Set **Heap policy** to **Annotate**, **Mask metadata**,
   **User data only** or **Off**. **Automatic (default)** lets the server
   select the policy.

CLI:

```bash
memdiver consensus snapshots/*.msl -o consensus.json --allocator auto
memdiver analyze-candidates snapshots/*.msl --heap-policy mask -o candidates.json
```

MCP: `analyze_candidates` or `search_reduce` with `heap_policy`. The policies
and the incremental session are in
[Consensus integration](consensus_integration.md).

## Check the block of a located key

Goal: see the block and the role of each hit of a known key.

```bash
memdiver locate-key dumps/*.msl --key-hex "aa bb cc ..." -o hits.json
```

Each hit gets `{allocator, chunk_va, chunk_size, state, offset_in_chunk, role}`.
The value is `null` when the hit is outside all blocks. Use
`--allocator off` to turn the annotation off. See
[Located-key hits](consensus_integration.md#located-key-hits).

## Use the library

Goal: read a heap layout in Python.

```python
from memdiver import analyze_heap, HeapRole

layout = analyze_heap("capture.msl")            # allocator="auto"
print(layout.allocator.value, layout.confidence, layout.version_hint)
for line in layout.diagnostics:
    print("note:", line)

chunk = layout.chunk_at(0x55D0C0A012A0)
if chunk is not None:
    print(chunk.state.value, hex(chunk.va), chunk.size, chunk.bin)

# Coalesced (va, length, role) runs over a VA window.
for va, length, role in layout.role_runs(0x55D0C0A00000, 0x55D0C0A04000):
    if role is HeapRole.FREE_LINK:
        print(f"free-list pointer at {va:#x} (+{length})")

print(layout.role_counts(0x55D0C0A00000, 0x55D0C0A04000))
```

The signature is
`analyze_heap(source, allocator="auto", *, base_va=None, max_chunks=200_000, regions=None)`.
`source` is a path or an open `DumpSource`. `regions` limits the parse to
the mappings whose name matches one of the fnmatch patterns. A `[` is
literal, so `"[heap]"` works.

The surface payloads are also available. For example, call
`memdiver.heap_summary_result(memdiver.ToolSession(), "capture.msl")`. The
other five producers use the same pattern. `memdiver.detect_allocator(source)`
gives the ranked detection result. Some probes read and validate allocator
structures during detection.

MemDiver keeps the layouts in a cache for each dump file. The cache key
contains the path, mtime, size, region filter and all options. The cache
holds 8 entries. Do not change a returned layout. Encrypted sources are
never in the cache.

## Check the parsers on your own captures

The unit tests use synthetic heaps. The parsers were also checked on real
captures:

| Allocator | Real captures | Page |
|---|---|---|
| CPython | Ubuntu 24.04, Python 3.12.3: two Paramiko processes and `unattended-upgrade` | [CPython allocator](cpython_allocator.md#real-data) |
| Windows NT heap | Four `ssh.exe` minidumps, Windows 10 22H2 x64 | [Windows NT heap](windows_nt_heap.md#results-on-windows-10) |
| Windows segment heap | Six `ssh.exe` dumps and one Notepad dump, Windows 11 25H2 ARM64 | [Windows segment heap](windows_segment_heap.md#results-on-windows-11) |
| Go runtime | gocryptfs, Go 1.22.1 | [Go runtime allocator](go_allocator.md#example-gocryptfs) |

To check detection and parsing on your own dumps, put them in one directory.
Then set `MEMDIVER_REAL_HEAP_DUMPS` to that directory and run the test file:

```bash
MEMDIVER_REAL_HEAP_DUMPS=~/captures/heaps pytest tests/test_heap_real_dumps.py -v
```

The tests open every dump in the directory (`.msl`, ELF cores,
`*.gdb_raw.bin`, `*.lldb_raw.bin`, raw `.bin` and `.dump`). They check that
detection gives candidates, that no two blocks overlap and that the coverage
is reported. To make the checks stricter, add a file `<dump>.expect.json`
next to a dump:

```json
{"allocator": "ptmalloc2", "min_chunks": 100}
```

Without the variable, pytest skips the tests.

## Reference

REST routes of Heap mode:

| Route | Use |
|---|---|
| `GET /api/heap/detect` | Ranked allocator candidates |
| `GET /api/heap/summary` | Counts, histogram and coverage |
| `GET /api/heap/chunks` | One page of the block table |
| `GET /api/heap/chunk-at` | The block at an address |
| `GET /api/heap/free-lists` | Walked free lists |
| `GET /api/heap/roles` | Role runs of a window |

Each route takes `dump_path`, `allocator` and an optional `base_va`. An
invalid view, state or byte window gives HTTP 400. A missing dump gives
HTTP 404. An allocator name outside the schema gives HTTP 422.

| Surface | Heap tools |
|---|---|
| CLI | `memdiver heap detect`, `summary`, `chunks`, `at`, `free-lists`, `roles` |
| MCP | `heap_detect`, `heap_summary`, `heap_chunks`, `heap_chunk_at`, `heap_free_lists`, `heap_roles` ([MCP reference](../user_guide/mcp_reference.md)) |
| Library | `memdiver.analyze_heap`, `memdiver.detect_allocator`, `memdiver.heap_summary_result` and the other `heap_*_result` producers |
| Web UI | Heap mode ([Web UI tour](../user_guide/web_ui_tour.md#heap-mode)) |

See [Allocator internals](index.md#allocator-internals) for layout details and sources by allocator.
