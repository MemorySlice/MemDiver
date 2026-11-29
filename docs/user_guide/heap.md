---
myst:
  html_meta:
    "description lang=en": "Heap allocator awareness in MemDiver: detect the allocator, walk its chunks and free lists, and report the roles of bytes the parser can classify."
---

# Heap allocator awareness

Use heap analysis to find the allocation that contains an address. When the
capture includes enough allocator metadata, MemDiver reports the chunk
boundaries, the allocation state, and the role of each byte it can classify.

- Inspect a finding in context. Check whether it is in user data, a chunk
  header, or an allocator structure.
- Mask allocator metadata during candidate reduction when the analysis
  supports it. Fields such as free-list links can vary across captures.
- Check whether the allocator identifies a chunk as freed. A match there
  can be residual data. The chunk state describes the capture time.

The CLI, Web API, MCP server, and library use
`memdiver.heap.analyze_heap` for this analysis.

## Supported allocators

The analysis levels describe what each parser can report. **L0** identifies
the allocator. **L1** attributes regions. **L2** reports chunks or slots.
**L3** walks free lists.

| Allocator | Where to look for it | Levels | What MemDiver reports |
|---|---|---|---|
| `ptmalloc2` | Linux with glibc | L0–L3 | Main heap, thread heaps, mapped chunks, tcache, and supported arena bins. |
| `dlmalloc` | Embedded heaps and older Android bionic | L0–L2 | Boundary-tag chunks. Free chunks get a size-based bin label. |
| `scudo` | Android 11 and later, or standalone LLVM Scudo | L0–L2 | Primary chunks from validated headers and inferred stride. Partial. |
| `mallocng` | Linux with musl 1.2.1 or later | L0–L2 | Groups, slot state, and requested sizes where the header is readable. |
| `jemalloc` | FreeBSD and applications that use jemalloc | L0–L1, plus slot inference | Named mappings and inferred slots where the stride holds. Slot state remains unknown. Partial. |
| `golang` | Supported 64-bit Go runtimes | L0–L2 | [Object slots and allocation state](#go-runtime-heap). Partial. |
| `libmalloc` | macOS captures with malloc VM tags | L0–L2 | [Named regions and supported Small magazine blocks](#macos-libmalloc). Partial. |
| `generic` | Other allocators with in-band size words | L0–L1 | Candidate size chains with at least four links. State remains unknown and confidence is at most 0.3. Heuristic. |
| `cpython` | Supported 64-bit CPython builds with pymalloc | L0–L3 | [Pools, allocation state, and supported Python objects](#cpython-pymalloc), with chunks from the underlying malloc allocator when available. |
| `segment_heap` | Supported 64-bit Windows segment heaps | L0–L2 | [Page ranges, VS chunks, LFH blocks, and backend blocks](#windows-segment-heap). |
| `nt_heap` | Supported 64-bit Windows NT heaps | L0–L3 | [Backend chunks, free lists, LFH blocks, and large allocations](#windows-nt-heap). |

Detection checks the mappings and, where supported, the heap contents. Mappings
can include `libc.so.6` or `libc-2.*.so` for glibc, `libscudo*` or
`[anon:scudo:*]` for Scudo, `ld-musl-*.so.1` or `libc.musl-*` for musl,
and `libjemalloc*` or jemalloc-named regions for jemalloc. An Android
`[anon:libc_malloc]` region is also a jemalloc signal if Scudo mappings are
absent. Confirm dlmalloc by its chunk layout.

On Windows, ptmalloc2, dlmalloc, Scudo, mallocng, and jemalloc return a
zero score with an OS diagnostic. Go, CPython, and the generic parser
have no registry-level OS restriction. Libmalloc requires macOS.

A **partial** result covers a subset of the allocator's structures. A
**heuristic** result uses inferred boundaries. Read `partial`, `heuristic`,
and `levels` in the summary or use the badges in Heap mode.

### Known limitations

Check the summary for diagnostics about unsupported layouts, missing
metadata, and incomplete reads.

- **ptmalloc2.** The main arena uses `[heap]`. The parser walks boundary
  tags and recognizes the 64-bit tcache layouts used by glibc 2.26–2.29
  and 2.30 and later. It handles the safe-linking added in glibc 2.32.
  When it locates `main_arena` in writable glibc memory, it can walk
  fastbins and the unsorted, small, and large bins.
  - *Thread arenas* are found through the `main_arena.next` ring or, when
    `main_arena` is not available, by scanning `HEAP_MAX_SIZE`-aligned
    (64 MiB on 64-bit, 1 MiB on 32-bit) anonymous writable maps for a valid
    `heap_info`. Each of their heaps is walked as a `thread_heap` region of
    arena 1..n, and the arena's tcache is decoded. Coverage reports
    `thread_arenas` and `arena_discovery` (`ring` or `heap_info_scan`).
  - *mmapped chunks* (ptmalloc2 only) are found by a page-granular scan of
    captured, writable, anonymous regions that are neither the heap nor a
    stack, looking for a `{prev_size = correction, size | IS_MMAPPED}` header.
    Each hit is an in-use chunk with bin `mmapped` in a pseudo arena of kind
    `mmap`, recorded as a region of kind `mmapped_chunk`. With an explicit
    `--regions`, only the selected regions are scanned (and only selected
    thread heaps are walked). Coverage reports the count as `mmapped_chunks`.
  - Remaining limitations: `main_arena` is not found in statically linked
    binaries, so thread arenas then come from the `heap_info` scan and their
    bins (fastbins, unsorted / small / large) are not decoded. The offset of
    `top` inside `malloc_state` is learnt once from the arena ring and assumed
    to be the same for every arena. dlmalloc mmapped chunks are not
    enumerated. An i386 glibc built with `MALLOC_ALIGNMENT == 16` is not
    handled. Corrupt headers are skipped by resyncing to the next plausible
    header, and the diagnostic names the address.
- **dlmalloc.** The parser can walk `[heap]` and `[anon:libc_malloc]`.
  It uses `CINUSE` for the current chunk's state and assigns free chunks
  a `smallbin` or `treebin` label by size.
- **scudo.** `[anon:scudo:secondary]` mappings are listed but their
  `LargeBlock::Header` is not decoded. BatchClass blocks (ClassId 0) and the
  per-class `TransferBatch` free lists are not walked, so no free lists are
  produced. A ClassId needs at least two headers on its stride to be walked.
  Realigned (`memalign`) chunks may come out as `unknown`.
- **mallocng.** The parser checks the back-pointer from metadata to the
  group. It uses `avail_mask` and `freed_mask` for slot state. It does
  not locate `malloc_context` or report free lists.
- **jemalloc.** The rtree and the `edata_t` extent metadata are not walked. A
  mapping whose stride cannot be inferred is reported as a region only.
  Inferred slots use the jemalloc 5.x size-class table and have confidence
  of at most 0.6.
- **generic.** Nothing about allocation state, free lists or metadata is inferred.

## Go runtime heap

Use a mapped process capture that includes the Go arenas and anonymous
writable mappings outside the arenas. Go stores its span metadata outside
the arenas. A capture of arena bytes alone can contain objects but lack the
metadata required to identify their boundaries.

```bash
memdiver heap detect capture.msl
memdiver heap summary capture.msl --allocator golang --json
memdiver heap chunks capture.msl --allocator golang --state free
```

The parser includes layouts for 64-bit Go 1.18–1.26. It uses build information
from the capture when available. It validates candidate `mspan` records
against the captured mappings and selects the layout that validates the most
records. This works with stripped executables.

Automatic detection looks for an anonymous writable mapping at a runtime
arena hint. If the runtime chooses an arena base outside those hints, select
`golang` explicitly. The parser can validate spans in eligible unhinted
mappings. Check the diagnostics to see which spans it could identify.

MemDiver uses validated entries from the runtime's `heapArena.spans` tables
when it can locate the tables. Validated records found by scanning can cover
spans without a located table. Check the summary diagnostics for missing tables
and chunk limits. In the JSON summary, `coverage.spans_from_table` and
`coverage.spans_scan_only` count spans by source. The coverage fraction
describes captured pages for which the parser has evidence of use. It does
not measure coverage of all pages in the live heap.

Each reported chunk describes an object slot. MemDiver finds the slot from
the span metadata. For profiles that use an in-slot type header, the reported
user range starts after the header. MemDiver uses the span's allocation
cursor and bitmap to classify slots. A slot below the allocation cursor
is allocated. At or above the cursor, a readable bitmap gives its state.
Manual spans and slots that require unreadable bitmap bytes have unknown
state. A free slot can contain residual bytes.

If a heapArena's `spans` table gets too few votes (its `mspan` records can sit
in a mapping the capture tool attributes to a module, which the scan skips),
MemDiver reads the runtime's own arena index, `mheap_.arenas`, from the
`heapArena` address of a located table, and keeps a recovered table only when
its entries resolve to valid spans. `coverage.span_tables_via_arena_map`
counts recovered tables, and a diagnostic names each one.

### Pages outside any span

Resident arena pages that belong to no parsed span get a chunk too
(`bin == "spanless_pages"`, one chunk per run of pages with the same
evidence, `extra.page_state` says which). The runtime never clears a freed
span's `heapArena.spans` entries, and every page of an in-use span points at
that span, so the table proves these pages free:

| `page_state` | Table entry for the page | Chunk state (role) |
| --- | --- | --- |
| `freed_span` | a dead `mspan` (state 0) that covered the page | `free` (`FREE_DATA`) |
| `stale_entry` | an `mspan` since reused for other pages | `free` (`FREE_DATA`) |
| `no_span_entry` | nil: the page never held a span | `free` (`FREE_DATA`) |
| `no_span_table` | the arena's table was not located | `unknown` (`USER_DATA`) |
| `entry_not_captured`, `record_not_captured`, `invalid_span` | unreadable or not provable | `unknown` (`USER_DATA`) |

Free page-heap pages hold the stale payload of the freed span, like a free
slot. `coverage.spanless_pages_by_reason` counts the pages.

### Types and reachability (Go 1.22+)

The Go parser also reads the runtime's type metadata without symbols. It finds
`runtime.firstmoduledata` by matching the pclntab header magic in read-only
module memory to the word in writable module memory that points at it, and it
keeps the struct only if its section bounds are ordered and its data/bss GC
masks have one bit per data/bss word. Field offsets for `moduledata`, `_type`,
`itab` and the struct and pointer types come from the generated layouts
(`tools/go_runtime_layouts`, Go 1.20–1.26, amd64 and arm64). Go < 1.20 is
reported, not guessed.

On Go 1.22 and later, each slot chunk gains these `extra` keys (the existing
keys are unchanged):

- `type_source`: how the type is known: `malloc_header` (scan slots over
  512 B), `large_type` (`mspan.largeType`), `iface` / `eface` (an interface
  word pair points at the slot), `field` (a typed parent's pointer or slice
  field), or `heap_bits` / `noscan` / `stack` when no type is recorded;
- `type_name` and `type_via`: the runtime type string (`aes.gcmAsm`) and the
  interface or field that named it (`cipher.AEAD(*aes.gcmAsm)`, `ks`);
- `pointer_offsets`: slot-relative pointer-word offsets, for slots up to 512 B
  (from the heap bitmap at the end of a small scan span, or the type's mask);
- `reachable` and `anchor`: whether a pointer path from `.data`/`.bss` reaches
  the slot, and the label of that path from the nearest typed slot
  (`aes.gcmAsm->ks`, or `bss+0x6e0->+0x18->…` when no slot on it is typed).

The roots are the global pointer words only. Goroutine stacks are not walked,
so a slot referenced only from a stack reads as unreachable. Older releases
keep types in `heapArena.bitmap`, and the parser reports that instead of
typing them. `coverage.go_runtime` summarises the module and the live slots
that are named and reachable. The library entry point is
`memdiver.heap.allocators.golang.go_semantics_in_context(ctx)`; its
`interface_values(interface, dynamic)` lists live `(itab, data)` pairs, for
example every `cipher.AEAD` holding a `*aes.gcmAsm`.

Measured on 20 gocryptfs dumps (Go 1.22.1, amd64, non-PIE), the module was
found in all 20. 25% of the live slots are named and 91% are reachable from
the globals (90–96% per dump). Following the `cipher.AEAD` → `*aes.gcmAsm` or
`*chacha20poly1305.xchacha20poly1305` and `cipher.Block` →
`*aes.aesCipherGCM` interface values gives exactly one live hit per cipher per
dump that holds that dump's derived key (20/20, no false hits). On 140
wireguard-go dumps (Go 1.25, arm64), the module was found in all 140, and all
866 key copies that previously had no span now fall in `freed_span` (806) or
`stale_entry` (60) page runs.

Heap annotations can identify the slot that contains a finding. In
[sibling analysis](../vol3/SIBLINGS.md), pointer propagation and Go span
pairing can align objects across captures.

The Go heap is reduce-ready and user-data-ready (since 2026-11-29): with the
span-less page runs given roles, `heap_policy user_data` kept exactly the keys
`off` kept in all 153 checked reductions -- gocryptfs N = 3, 5, 10 (references
0-4; 3/5 at N = 10 under both policies) and wireguard-go (28 role x phase
groups x 5 references, 1242/1242 keys under both, the 8 keys that previously
sat on span-less pages included) -- while cutting the candidate bytes about
8x (gocryptfs N = 5: 20.1 MB -> 2.4 MB) and 35x (wireguard-go: 106.9 MB ->
3.1 MB). A session `search-reduce --heap-policy user_data` on gocryptfs keeps
the master key in 93 regions (470 KB). So a positional pipeline run over Go
dumps picks `user_data` by itself when its floor resolves to 0.

### Go heap slots across processes (`go_heap`)

Separately started Go processes do not place objects at the same addresses,
so a positional consensus over them compares unrelated bytes. The `go_heap`
pipeline method compares Go heap slots instead, live and freed alike: on the
v2b/v2c gocryptfs captures (stripped go1.22.2 daemons, pinned by
`tests/test_heap_golang_corpus.py`) every ground-truth master-key copy sits in
a freed 128-byte `noscan` slot (span class 21, key at slot offset 32). That
the slot is a freed `crypto/sha256.digest` HMAC buffer is an inference from
that layout, not something the parser or a test establishes; see
[Go heap](../heap_reduction/go_heap.md). Slots are paired in three steps,
each over what the earlier steps left:

1. **Span pairing** (primary): whole spans are paired by geometry, slot
   states and word shapes, then by pointer-masked content, then by a bounded
   slot shift (`engine.go_span_pairing`). Every slot row of a paired span is
   one row.
2. **Anchor labels** (secondary): a reachable live slot's `anchor` label that
   names exactly one unpaired slot of one size in every dump pairs those
   slots; when several labels agree on a set of otherwise-unpaired spans (same
   geometry and slot shift) the whole spans are paired, freed slots included.
   A label never overrides span pairing: a slot or span span pairing already
   paired in any dump is not a candidate, so a conflicting label loses. (When
   labels were allowed to win conflicts, the gocryptfs master key was lost at
   N = 20.)
3. **Block fallback**: the remaining slots go through the allocator-agnostic
   block consensus (signature `go:sc<spanclass>:s<size>`, then pointer-masked
   content), as Scudo and Windows blocks do.

Every slot of the reference gets one verdict from the shared rule
(`engine.heap_block_verdicts`). Unlike Scudo and Windows blocks, a kept slot is
not emitted whole: span pairing is a true slot correspondence, so each byte
has a per-byte variance, and the positional reduce gates (N-scaled variance
floor, entropy, alignment, minimum region) run over the kept slots at their
defaults; an unpaired dynamic slot passes the variance gate and meets the
others. Regions are ranked, never filtered, by reachability: live slots a
global reaches first, then other live slots, then freed slots (by reduce
score within a tier). Each region carries `rank`, `score`, `pairing`
(`span`, `anchor_span`, `anchor`, `block`), `slot_va`, `slot_state`,
`reachable` and, when known, `type_name`. Without readable runtime metadata
the method still runs (span pairing and the fallback) and says so
(`goheap.untyped`).

Like the other heap-block methods it has no positional consensus along the
reference's address space, so plugin generation, the N-sweep, region filters,
reduce knobs and an explicit escalation are refused
(`goheap.plugin_unsupported`, `goheap.unsupported_option`) and escalation is
off by default. A dump without a validated Go heap is refused
(`goheap.wrong_allocator`). A constant content hint (the SHA-256 HMAC ipad
midstate in front of the gocryptfs key copies) was considered and not added:
the midstate depends on the HMAC key, so the constant is specific to
gocryptfs's fixed HKDF salt, and the per-byte variance already separates the
constant prefix from the per-run tail.

A reference with a short captured run (every gocryptfs capture has one, a
partial page past the Go heap) is not refused: regions reaching that run are
left out and counted (`skipped.behind_truncated_run`), because brute force's
flat read drifts from there on.

Like the Windows method it is selectable on every surface: the library
(`search_reduce_go_heap`), the CLI collect session
(`consensus-begin --allocator go_heap`, `consensus-add`, `search-reduce`) and
`pipeline run --method go_heap`, MCP (`search_reduce_go_heap`, `pipeline_run`
with `method="go_heap"`), REST (`go_heap: {}`) and the web UI.

Measured through the pipeline (exhaustive brute force with the gocryptfs vault
oracle) on gocryptfs (Go 1.22.1 dataset runs, a different corpus from the
go1.22.2 v2b/v2c captures above), N = 3, 5, 10, 20, references 0-4: `go_heap`
verified every reference's own master key (18/18 runs), from 20-55 KB of
candidates (N = 20: 19.7-46.7 KB) in 9-12 s (N <= 5), 21-23 s (N = 10) and
44-47 s (N = 20). The positional run kept the key in its candidates for 3/5
references at N = 10 and 20 (70-570 KB) and recovered the other two only
through escalation (verdict "floor was too high", 69-101 s). The key sits in
freed span-paired slots, so it ranks behind the live tiers: rank 100-242 at
N <= 5 and 19-27 at N >= 10.

See also: [Go heap](../heap_reduction/go_heap.md) in the heap-aware reduction
section (span pairing, runtime metadata, the in-slot reduce).

## macOS libmalloc

Use `--allocator libmalloc` to inspect a macOS capture that preserves malloc
VM tag names. The region list identifies classes such as Nano, Tiny, Small,
Medium, and Large.

MemDiver can decode the supported Small magazine layout in little-endian
arm64 and x86-64 captures. The parser requires aligned 8 MiB regions and
readable block metadata. It reports blocks marked free as free. A clear
free bit leaves the state unknown because the magazine cache can retain
freed blocks. Other classes provide region attribution only.

[Apple XNU VM tags](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_statistics.h)

## Rust process dumps

Open the process dump in Heap mode. Rust lets an application choose its global
allocator. Programs using Rust's `System` allocator use the platform's
allocation API, so the available heap detail depends on that implementation and
on which pages the capture contains.
[Rust `System` allocator documentation](https://doc.rust-lang.org/std/alloc/struct.System.html)

| Captured process | Heap mode support |
|---|---|
| Linux with glibc | ptmalloc2 analysis. |
| Windows | NT Heap or Segment Heap analysis where MemDiver supports the captured heap layout. |
| Android using Scudo | Partial analysis of Primary chunks in captured regions. |
| macOS using libmalloc | Region attribution when the capture preserves malloc VM tag names, with block boundaries for supported Small magazine regions. |

The MSL can be opened on its own. For the Apple Silicon layout verified on
macOS 26, MemDiver reads early malloc block boundaries and states from the
captured arena bitmaps. It also resolves regular Tiny slabs through the
main zone's direct segment table and reads their slot geometry and bump
state. Tiny slabs that require free-list or thread-cache decoding and other
xzone allocation strategies may need the optional Apple heap report. Raw
analysis needs a capture with the relevant allocator metadata pages and a
matching layout. [Apple xzone design](https://github.com/apple-oss-distributions/libmalloc/blob/main/doc/xzone_malloc.md)

On macOS, `bash tests/fixtures/capture_rust_system_heap.sh` saves a
compressed MemSlicer capture, the marker addresses, and a `vmmap` report
when available. It also records live allocation ranges with Apple's
`heap --addresses=all --noContent`. Keep the resulting
`rust-system-heap.msl.heap.txt` beside the MSL. Heap mode uses it to show
active blocks and their payload bytes when the report's PID matches the
capture and a reported range fits in captured writable memory. Collect the
report during the same process run, immediately before MemSlicer captures
the process. Some MemSlicer captures preserve the Apple malloc library
in the module list but omit malloc tags from anonymous mappings. Heap mode can identify libmalloc in those captures and decode supported raw
layouts where the metadata validates. Keep the `vmmap` report with the capture when
investigating an unfamiliar zone layout.

For a controlled check, compile `tests/fixtures/rust_system_heap.rs` on the
target platform. Redirect stdout to a file while leaving stdin open. When the
program prints `READY` and its PID, take a process snapshot before pressing
Enter. The fixture's printed addresses belong to that exact process run.
Run `python -m tests.fixtures.check_rust_system_heap DUMP MANIFEST ALLOCATOR`
from a MemDiver checkout, passing the stdout file as `MANIFEST` and the
expected parser kind (for example, `ptmalloc2`) as `ALLOCATOR`.

## Fallback

In automatic mode, `analyze_heap` tries candidates with a positive score
in rank order. It appends `generic` when that parser is absent from the
ranked list. With an explicit allocator, it tries that parser first and
uses `generic` as the fallback. A libmalloc layout can
be usable when it contains identified regions without decoded chunks.

Check `coverage.analysis` for the requested, detected, and chosen allocator
and the list of attempts. Check `diagnostics` for parser failures. An unknown
allocator name raises an input error. Opening the source can also fail.

## Heap policy in a pipeline run

A pipeline run (`memdiver pipeline run`, MCP `pipeline_run`, the library
`pipeline_run` and the web/REST run) analyses the reference dump's heap in its
consensus stage and writes `consensus/heap_roles.npz` plus `consensus/heap.json`,
so `heap_policy` `annotate`, `mask` and `user_data` all apply to its reduce.

When no `heap_policy` is given, the run picks one: `user_data` when the variance
floor resolves to 0 (N <= 5 under the N-scaled default, or an explicit
`min_variance` 0) and the reference heap is an allocator that is both
reduce-ready and user-data-ready (ptmalloc2, golang, cpython, segment_heap,
nt_heap);
otherwise `annotate`. An explicit `heap_policy` always wins. `user_data` keeps
only chunk user data, so a key in `.bss`, on a stack or in a mapping is
dropped: when such a run proves fewer distinct keys than `expected_keys` (or
none), brute force runs once more over the candidates the filter removed (the
unfiltered candidates minus the windows already tested, strongest first,
capped by `escalate_oracle_budget` when set). Keys it adds carry
`source: "heap_fallback"` in `brute_force/hits.json`; its own artifacts are
`heap_fallback/candidates.json` and `heap_fallback/hits.json`.

Every surface reports `heap_policy_effective`, `heap_policy_source`
(`explicit`, `auto_floor0` or `default`) and `heap_fallback` (`eligible`, `ran`,
`reason`, `regions`, `bytes`, `candidates`, `budget`, `truncated`, `hits`,
`keys_added`, `seconds`).

See also: [Heap-aware reduction](../heap_reduction/index.md) for how heap roles
and the heap methods fit together.

### Which method a run uses

A run that names no method (`--method auto`, the default on every surface)
picks one from its dumps (`app.pipeline_method`): `windows_heap` when every
dump is a Windows `.msl` whose segment / NT heap parses with allocated blocks,
`go_heap` when the reference has a validated Go heap and readable runtime
metadata and every other dump is a native `.msl` of the same OS with a Go
arena mapping, else
`positional`. An explicit method always wins, and `auto` resolves to
`positional` whenever an option only a positional run honours is set (an
N-sweep, a plugin request, an explicit escalation, a region filter or any
reduce knob, `heap_policy` included). The heap policy above therefore applies
to positional runs only: a heap-block method has no `heap_policy` (its
`heap_policy_effective` is empty). Every surface reports `method_effective`,
`method_source` (`explicit` or `auto`) and `method_reason`;
`suggest_pipeline_method` (CLI `pipeline suggest-method`,
`POST /api/pipeline/method-suggestion`) shows the choice without running, and
the web UI shows it as information. `auto` never picks the Android Scudo
method: the CLI and MCP `pipeline run --method` choices are `auto`,
`positional`, `windows_heap` and `go_heap`, there is no MCP Scudo tool, and
Scudo runs only when asked for (REST / web `method: "scudo"`, the CLI collect
session `consensus-begin --allocator scudo`, or the library
`search_reduce_android`); see [Android Scudo](../heap_reduction/scudo.md) and
[Choosing a method](../heap_reduction/index.md#choosing-a-method).

Probing a Windows dump's heap is cheap, so every Windows dump is probed. A Go
heap parse takes about 2 s per gocryptfs dump, so only the reference is parsed
and the others are checked for a Go arena mapping; the `go_heap` run refuses
(`goheap.wrong_allocator`) if one of them then has no Go heap.

## CPython (pymalloc)

In a standard 64-bit CPython build with pymalloc enabled, pymalloc serves
requests of up to 512 bytes. It groups blocks into pools and arenas.
Larger requests use the raw allocator, such as glibc's `malloc` on Linux.

A native malloc parser cannot recover the Python blocks inside each
pymalloc arena. Select `cpython` to inspect the pools and blocks. The layout
can also include chunks from a supported native allocator.

### Layout

pymalloc carves arenas into **pools** (aligned to their size), and a pool into
**blocks** of one size class, a multiple of 16 bytes (16 … 512, 32 classes on
64-bit). Each pool starts with a 48-byte `struct pool_header`:

| Offset | Field | Meaning |
|---|---|---|
| +0 | `ref.count` (uint32) | blocks allocated in the pool |
| +8 | `freeblock` | head of the pool's free list |
| +16 / +24 | `nextpool` / `prevpool` | size-class ring, or the arena's free-pool list |
| +32 | `arenaindex` (uint32) | owning `arena_object` |
| +36 | `szidx` (uint32) | size class: block size = (szidx + 1) × 16 |
| +40 | `nextoffset` (uint32) | offset of the first never-used block |
| +44 | `maxnextoffset` (uint32) | pool size − block size |

Detection needs no symbols. Every 4 KiB-aligned address of the captured
anonymous writable memory is parsed as a header and kept only when it is
self-consistent: `szidx < 32`; `maxnextoffset + block size` is a pool size the
address is aligned to; `nextoffset` lies on a block boundary between the second
block and the pool end; `ref.count` does not exceed the blocks carved so far;
`freeblock` is `NULL` or a carved block. Pools sharing an `arenaindex` within
one arena span form an arena; a lone pool with no `nextpool` / `prevpool` link
to a sibling is reported as unconfirmed.

Blocks below `nextoffset` were handed out at least once. Those on the pool's
free list (walked from `freeblock`, each free block's first word links to the
next) are `free`, the rest `in_use`. Blocks at or beyond `nextoffset` are
*virgin* in this incarnation of the pool. A free list that leaves the pool,
cycles or runs into uncaptured bytes stops the walk; the blocks it did not
reach are `unknown`, and `ref.count` is checked against the walk (a pool whose
count disagrees is counted in `inconsistent_pools`).

A block holds a `PyObject` at offset 0, or 16 for GC objects (a 16-byte
`PyGC_Head` comes first), or 32 from 3.11 on (two managed dict / weakref words
precede the GC head). The object's `ob_type` must point to a ready type object:
a printable `tp_name`, sane `tp_basicsize` / `tp_itemsize`, `Py_TPFLAGS_READY`,
and a metatype chain that ends at `type`. The type's own GC and managed-dict
flags must predict the same offset, which rules out a pointer that merely looks
like a type.

| Version (64-bit) | Arena | Pool | `int` layout | Notes |
|---|---|---|---|---|
| 3.8, 3.9 | 256 KiB | 4 KiB | `ob_size` = ±ndigits | |
| 3.10 | 1 MiB | 16 KiB | `ob_size` | radix tree (default); 1 MiB / 4 KiB when built without it |
| 3.11 | 1 MiB | 16 KiB | `ob_size` | managed-dict pre-header |
| 3.12, 3.13 | 1 MiB | 16 KiB | `lv_tag` = ndigits << 3 \| sign | immortal refcounts (≥ `0x3FFFFFFF`) |

Detection reads the pool size from each header, so all three pool / arena
configurations work without knowing the version. The version comes from the
`Py_Version` dynamic symbol of the mapped interpreter (3.11+, when its pages are
captured) or from the image's file name (`python3.12`, `libpython3.11.so.1.0`);
`coverage.cpython.version_source` says which. It picks the `int` layout:
30-bit digits at +24, the digit count and sign in `ob_size` before 3.12 and in
`lv_tag` from 3.12. A `bytes` object is the object head, `ob_size` (+16),
`ob_shash` (+24) and the NUL-terminated payload at +32, the same on every
supported version.

### What the layout holds

`analyze_heap(dump, "cpython")` returns ONE layout with both layers:

- every pool's header as an `allocator_meta` chunk (`bin = "pymalloc_pool_header"`);
- one chunk per carved block (`bin = "pymalloc_<size>"`, `extra.allocator = "pymalloc"`).
  A freed block's first 8 bytes are `free_link`, the rest `free_data`;
- the never-used tail of each pool as one `free` chunk (`bin = "pymalloc_virgin"`);
- the chunks of the process's malloc allocator (the best auto-detected
  non-CPython candidate, ptmalloc2 on glibc), minus any that overlap a pool,
  with `extra.allocator` naming it;
- arenas of kind `pymalloc_arena` (with `arenaindex`, `pools`, `confirmed`), regions
  of kind `pymalloc_arena`, and one free list of kind `pymalloc_pool` per pool
  with free blocks (`index` = size class).

A block or malloc chunk holding a validated object carries `extra.type`
(`tp_name`), `object_va` and `object_offset` (past the pre-header),
`object_size` when it can be measured (`bytes` and `int` from their length
fields, other types `tp_basicsize + tp_itemsize × |ob_size|`), `refcnt` when it
survives, and for `bytes` also `bytes_len`. `coverage.cpython` is the census:
version and its source, arenas, pools by block size, block states, the top 20
types (live and freed) by count with their bytes, and `explained_bytes` /
`explained_fraction` — how much of the captured anonymous memory the pools and
malloc chunks cover.

### Freed objects are residue

Freeing a pymalloc block writes ONE word: the free-list link, over `ob_refcnt`
of a plain object (`_gc_next` of a GC one). `ob_type`, the length fields and the
payload stay until the block is handed out again, so a freed `bytes` object
still decodes to its full content. Those blocks are flagged `extra.residue =
true` and keep their type. pymalloc reuses a size class's most recently freed
block first, so residue is short-lived in a busy size class and long-lived in a
quiet one, and it disappears with its arena: an arena whose pools all become
empty is unmapped.

This matters because Python code cannot wipe memory. A key held in a `bytes`
object (Paramiko's session keys, a `hashlib` digest sliced to an IV) cannot be
overwritten in place, and every slice, concatenation or `int.to_bytes` makes
another copy that is freed, not cleared. The `cpython` layout tells you, for
each copy, whether it is a live object (still referenced) or residue, and which
type held it.

### Real data

Ubuntu 24.04 capture v2b (Python 3.12.3, `Py_Version` read from
`/usr/bin/python3.12`), processes extracted with `memdiver.extract`:

| Process | Arenas / pools | Blocks live / freed / virgin | Typed live | Anonymous memory explained |
|---|---|---|---|---|
| Paramiko server (pid 11578) | 9 / 537 (16 KiB) | 87,610 / 153 / 1,924 | 82,289 (94 %) | 96.0 % (pools 8.8 MB + glibc chunks 5.2 MB) |
| Paramiko client (pid 11635) | 9 / 541 | 88,579 / 255 / 2,349 | 83,218 (94 %) | 96.1 % |
| unattended-upgrade (pid 884) | 5 / 293 | 48,850 / 85 / 2,275 | 46,373 (95 %) | 95.9 % |

The top live types by count are `str`, `tuple`, `bytes`, `function` and
`code` in all three. Every Python-side copy of the SSH session material in the
nine Paramiko processes (pids 11578, 11635, 11646, 11657, 11668, 11692, 11721,
11751, 11850) is a live `bytes` object whose payload starts exactly at the key:
in the server 7 objects (the IVs A/B as 16-byte, the keys C–F and H, which is
also the session id, as 32-byte `bytes`), in each client 6 (IVs, cipher and MAC
keys of both directions). The copies OpenSSL holds sit in in-use glibc chunks,
and the shared secret K survives once per client in mpint encoding inside a
freed (tcache) glibc chunk of 288–912 bytes that is not a Python object. The
freed `bytes` objects of these processes (39 in the server, 22 in client
11635) hold none of the ground-truth keys. By chunk bytes, a ptmalloc2 walk
alone covers about 37 % of the server's captured anonymous memory and the
pymalloc pools about 63 %.

### Using it

```bash
memdiver heap summary dump.msl --allocator cpython --json   # census in coverage.cpython
memdiver heap chunks dump.msl --allocator cpython --state free
memdiver heap at dump.msl --allocator cpython --va 0x7502b06ee350
```

`--allocator auto` (the default) already answers `cpython` for a Python process
with validated pools; `--allocator cpython` forces it. The REST routes take
`?allocator=cpython`, the MCP heap tools `allocator="cpython"`, and the library
`analyze_heap(dump, "cpython")`. The consensus commands accept `--allocator
cpython` for the heap-role annotation, `consensus-begin` / `search-reduce` too
(it is reduce-ready), and `heap_policy="user_data"` is enabled for it (see
[user_data on a CPython heap](#user_data-on-a-cpython-heap)). For sibling
alignment, `pointer_alignment.member_from_source(source)` pairs Python objects
at their exact object extent (auto-detected; it was `"cpython"`-only before).

The layout core is the standard-library module
`vol3plugins/linux/secrets/cpython_heap.py` (`scan_pymalloc`, `TypeResolver`,
`iter_typed_blocks`, `decode_bytes`, `decode_int`, `census`), which the Volatility
plugins can use on `(va, bytes)` segments of a process directly.

### Auto-detection (since 2026-11-20)

A CPython process is also a glibc process. Until 2026-11-20 the descriptor was
registered with `opt_in=True` (never ranked under `auto`), so a Python process
detected as `ptmalloc2`. It is now a normal candidate:

- no interpreter image mapped: the probe scores 0 and reads nothing, so every
  non-Python process detects exactly as before (checked on real OpenSSH sshd,
  Dropbear, gocryptfs, wireguard-go, libssh and wolfSSH slices: same verdict,
  same chunks);
- interpreter mapped but no validated pymalloc pool: the probe scores 0 (its
  evidence still lists the interpreter and the missing pools) and the process
  falls back to its malloc allocator;
- a confirmed pymalloc arena: the probe scores 1.0, ties glibc, and the higher
  priority (55 vs 50) makes `cpython` the verdict. On capture v2b all nine
  Paramiko processes and `unattended-upgrade` now detect as `cpython` (about
  100,000 chunks instead of about 12,000 ptmalloc2 chunks; about 4.5 s instead
  of 2.4 s per 30 MB slice).

A plugin that wants the old behaviour re-registers the descriptor with
`opt_in=True`. `cpython` is also reduce-ready, so an incremental session
(`consensus-begin --allocator auto`) over a Python process keeps its heap roles
instead of turning `unsupported_allocator`.

### user_data on a CPython heap

`heap_policy="user_data"` keeps, on a `cpython` layout, exactly what it keeps
on ptmalloc2, by role:

- kept: live pymalloc objects and live malloc chunk payload (`user_data`);
  freed pymalloc blocks (`residue`) and freed / tcache malloc chunks as
  `free_data`, flagged `freed`, because freed objects keep their payload until
  the block is reused (only the first word is overwritten); the never-carved
  tail of a pool (`pymalloc_virgin`, `free_data`) for the same reason (a reused
  pool can hold a former size class's bytes there); `mixed` bytes;
- dropped: pool headers (`allocator_meta`), a freed block's first word (the
  pool free-list link, `free_link`, like ptmalloc2's `fd`), malloc chunk
  headers, the top chunk, and every byte outside a parsed pool or chunk
  (including pools whose header is not self-consistent).

Validated on capture v2b (2026-11-20): in each of the nine Paramiko processes
all 12 ground-truth key hits (A–F, H / session id, K in three encodings; 108
in total) lie in user-data roles of the `cpython` layout, while a ptmalloc2
layout of the same slice drops the pymalloc-held ones (8 of 12 in the server, 6
of 12 per client). On a real `analyze-candidates` run over the eight client
slices (`--align-by file_offset`, the only regime that maps their heap bytes;
`module_relative` and `virtual_address` compare no heap byte that holds a key)
`user_data` removed 4,969,330 of 15,586,188 variance survivors, cut the regions
from 23,053 (575,262 bytes) to 7,393 (181,260 bytes) and kept all 96 key hits
inside the kept bytes and every key hit the `off` run had in a region. The same
run forced to `--allocator ptmalloc2` (the old auto verdict) dropped 48 of the
96 key hits and every key-bearing region.

### Limits

- 64-bit little-endian only; free-threaded builds (`python3.13t`) use mimalloc
  and are not covered.
- A pool whose header page was not captured is invisible; a pool whose tail was
  not captured keeps its captured blocks.
- The arena's own `arena_object` table (`address`, `nfreepools`) and the
  interpreter's `usedpools` are not located, so an arena's extent is bounded by
  its validated pools.
- Type names that are not printable ASCII (non-ASCII class names) are not
  resolved; such objects stay untyped. Objects inside malloc chunks are typed
  only when they start at the chunk's user data.
- Debug builds (`PYTHONMALLOC=debug`, `pymalloc_debug`) add guard bytes around
  every block and fill freed memory; `PYTHONMALLOC=malloc` disables pymalloc
  entirely (then everything is glibc).

## Windows segment heap

A Windows process can use a segment heap (`_SEGMENT_HEAP`) as its process
heap. All Windows 11 build 26200 process heaps in the examined captures
used this layout. Use `--allocator segment_heap` to select the parser.
Automatic detection uses the platform and the validated heap metadata.

The segment and NT heap parsers share target checks, cached reads, heap
discovery, and the PEB walk in `heap/allocators/winheap_common.py`.

```bash
memdiver heap summary ssh.msl                          # auto: segment_heap
memdiver heap summary ssh.msl --allocator segment_heap --json
memdiver heap at ssh.msl --va 0x20000123c0                  # component / block of a key VA
```

### Structures

- **Discovery.** The parser scans captured pages for the segment heap
  signature. If a captured TLS register leads to a readable Thread
  Environment Block (TEB), the parser also checks `PEB.ProcessHeaps`.
  This uses `x18` on ARM64 or `gs_base` on amd64. A header
  becomes a heap only when one **layout profile's self-pointers** all hold:
  both `SegContexts[i].Heap` point back at it, `SegContexts[0].LfhContext` and
  `.VsContext` point at the heap's own members, and `LfhContext.BackendCtx`
  points at `SegContexts[0]`. The build number is never used to pick a profile.

  | Profile | Builds | `_SEGMENT_HEAP` | SegContexts / VsContext / LfhContext | LFH bitmap | Verified |
  |---|---|---|---|---|---|
  | `seg_26100plus` | Win11 24H2 / 25H2 | 0xa00 | 0x140 / 0x2c0 / 0x340 | +0x40, one u64 per 32 blocks | ntdll.pdb ARM64 26200 + real 26200 dumps |
  | `seg_19h1_22h2` | Win10 1903 .. 22H2 | 0x800 | 0x100 / 0x280 / 0x340 | +0x30, 2 bits per block | public x64 type listings only |

- **Heap roles.** A heap listed in `PEB.ProcessHeaps` is `process`. A heap with
  `GlobalFlags == 0x2400000` is the heap manager's `metadata` heap, and every
  byte of it is `ALLOCATOR_META`, never user data. A heap the PEB does not list
  is `unlisted`; with no PEB reachable the role is `unknown`. Chunks of
  `unlisted` and `unknown` heaps carry confidence 0.8.
- **Page segments.** Each of the two segment contexts chains its page segments
  (1 MiB of 4 KiB units in context 0, 16 MiB of 64 KiB units in context 1).
  The 256 page-range descriptors are walked from `FirstDescriptorIndex`. The
  range head flags are `0x0f` VS subsegment, `0x0b` LFH subsegment, `0x03`
  backend block and `0x02` free range.
- **VS chunks.** `_HEAP_VS_SUBSEGMENT` is checked with
  `(Signature & 0x7fff) ^ Size == 0x2BED`. Each 16-byte chunk header decodes as
  `u64 ^ chunk_va ^ HeapKey` into `UnsafeSize`, `UnsafePrevSize` and
  `Allocated`. The walk checks allocated ∈ {0, 1}, a zero top byte, the
  previous size chain and the area bounds, and it must consume the area
  exactly. On a failed check the walk stops; it never resyncs. The remainder of
  the area becomes one `unknown` chunk (`bin = seg_vs_unwalked`). A busy
  chunk's `UnusedBytes` tail is `SLACK`. A free chunk's `[8, 0x20)` is its
  red-black node (`FREE_LINK`).
- **LFH blocks** are headerless: block `i` is
  `sub + FirstBlockOffset + i * BlockSize` and its user data starts at the
  block. `BlockOffsets` decodes as `Encoded ^ LfhKey32 ^ (u32)(sub >> 12)`.
  Block states come from the bitmap. The bitmap layout is chosen by a
  self-check: `BlockCount - busy == FreeCount` on every subsegment except
  active ones whose `FreeCount` is 0. If no layout fits, block states are
  `unknown`. Freed LFH blocks are `free` with `extra.residue = true`: their
  bytes are the previous allocation's.
- **Backend blocks** (`0x03`): user data at the range start; the descriptor's
  `UnusedBytes` is `SLACK`. **Free ranges** (`0x02`) are `free` residue.
- **Large allocations** come from the `LargeAllocMetadata` red-black tree. They
  are implemented per the spec but **unverified**: no large allocation occurred
  in the data, so the node-pointer encoding is a reading, not a measurement. Each
  carries `extra.unverified = true`. The parser refuses the whole tree on a
  cycle, an unreadable node or a VA that is not a mapping base.
- **Chunk fields.** `extra.component` (`lfh` / `vs` / `backend` / `large` /
  `meta`), `heap_va`, `heap_role`, `block_size`, plus `subsegment_va` and
  `index` for LFH blocks and `unused_bytes` where the allocator records it.
  `bin` is `seg_lfh_<size>`, `seg_vs`, `seg_backend`, `seg_free_range`,
  `seg_large`, or a `seg_*_header` meta chunk. Arenas are the heaps
  (`arena_id` = heap VA).

### Symbol-free keys

Both process-global keys are derived from known plaintext, without
ntdll symbols. The census reports only the outcome of the derivation, never a
key value.

- **HeapKey.** Every page segment stores `Signature = segment ^ &SegContext ^
  HeapKey`; on 26200 user mode there is no additional constant. The kernel and
  older builds are documented with an extra `^ 0xA2E64EADA2E64EAD`. Both
  variants give one candidate on every segment, so consistency alone cannot
  choose. The variant under which the VS chunk headers decode wins. The
  candidate must be identical over every page segment of every segment heap
  of the process.
- **LfhKey** (low 32 bits). For each LFH subsegment, every `(BlockSize, FBO)`
  that packs the range *tightly* (FBO 16-aligned and past the bitmap,
  `FBO + BlockCount * BlockSize <= R`, tail `< BlockSize`) gives a candidate key.
  The parser keeps the one key under which every subsegment of the process
  packs tightly, and accepts it only when it is unique. One or two subsegments
  can leave several survivors; the key is then refused.

### What is verified where

On Win11 25H2 (26200.9711) ARM64, six OpenSSH `ssh.exe` slices and one Notepad
dump, `memdiver heap summary` (auto) reproduces the reference probe of the
WINHEAP spec exactly:

| Dumps | Heaps | Page segments | HeapKey | LfhKey | VS chunks (walked to end) | LFH subsegments / blocks | Backend / free ranges | Large |
|---|---|---|---|---|---|---|---|---|
| ssh × 6 | 3 (1 process, 1 metadata, 1 unlisted) | 4 | plain variant, 1 candidate | unique | 361–376 (7/7) | 34–35 / 3081–3407 | 1 / 4–5 | 0 |
| Notepad | 6 (1 process, 1 metadata, 4 unlisted) | 26 | plain variant, 1 candidate | unique | 1860 (68/68) | 528 / 99204 | 6 / 22 | 0 |

The FreeCount self-check fails only on active subsegments with `FreeCount == 0`
(1–6 per ssh dump, 8 in Notepad). Notepad also has one context-1 (16 MiB,
64 KiB-unit) page segment with 2 backend blocks and 1 free range. The heaps explain 60.9 % (Notepad) and
66–68 % (ssh) of the captured private memory; the rest is thread stacks,
TEB/PEB and VirtualAlloc regions. All 12 OpenSSH session keys (c2s/s2c × 6
dumps) sit at offset 0 of a busy LFH block of exactly the key's length (64
bytes ChaCha20-Poly1305, 32 bytes AES-256-CTR). The parser therefore gives
exact object bounds where a window search has none.

Not verified on data: the `seg_19h1_22h2` profile and its pairwise bitmap,
the legacy-constant HeapKey variant, large allocations,
x64 user mode (ARM64 26200 matches the x64 25H2 type listings field for field)
and builds 21H2–23H2. Synthetic tests (`tests/test_heap_segheap_*.py`) cover
each of them byte-exactly.

### Refusals

A refusal yields an empty or opaque result with a named diagnostic, never a
misparse:

- pointer size ≠ 8 or big endian; no `ntdll.dll` and a platform that is not
  `windows` (score 0, no memory read);
- a `0xDDEEDDEE` header no profile's self-pointers accept (or several do):
  that candidate is listed in `coverage.segment_heap.refused_candidates` and
  the other heaps continue;
- HeapKey candidates differ across page segments, there is no VS subsegment to
  pick the variant, or VS headers decode under neither (or both) variants: VS
  ranges become opaque `unknown` chunks at confidence 0.3; backend ranges stay
  judged in-use blocks (`bin = seg_backend`) with their confidence lowered to
  0.3 (the walk diagnostic still calls both "opaque");
- no unique LfhKey: LFH ranges become opaque `unknown` chunks
  (`bin = seg_lfh_range`), with no blocks;
- a bitmap no layout fits: LFH block states are `unknown`;
- an uncaptured header or descriptor page, a cycle in a list or tree, or an
  exhausted budget: the walk stops and the diagnostic names it.

Update (2026-11-20): `segment_heap` and `nt_heap` are in
`USER_DATA_ALLOCATORS` (see
[user_data on a Windows heap](#user_data-on-a-windows-heap)), and a process
that also holds NT heaps reports them in the same layout (see
[Windows NT heap](#windows-nt-heap)). Neither was `reduce_ready` on that date.

Update (2026-11-21): `segment_heap` is `reduce_ready`, so the incremental
session reduce picks it automatically (see
[Session reduce on a Windows heap](#session-reduce-on-a-windows-heap)).
`nt_heap` followed on 2026-11-29: both are now `reduce_ready` (see
[Windows NT heap](#windows-nt-heap)).

## Windows NT heap

The classic Windows heap (`_HEAP`, "NT heap") still backs the private heaps of
a process whose process heap is a segment heap, and the process heap of
processes that do not opt in to the segment heap. `--allocator nt_heap` forces
it (`AllocatorKind.NTHEAP`, value `nt_heap`); the parser is
`heap/allocators/ntheap*.py`, and it shares gating, reads, signature scan and
PEB walk with the segment heap (`winheap_common.py`). Levels L0–L3, priority
45 (below `segment_heap` at 50), `reduce_ready` since 2026-11-29 (see
[Session reduce on a Windows heap](#session-reduce-on-a-windows-heap)). It is no longer flagged
**partial** (2026-11-29, see [Evidence on Windows 10](#evidence-on-windows-10)).

```bash
memdiver heap summary notepad.msl                      # auto: usually segment_heap + NT chunks
memdiver heap summary notepad.msl --allocator nt_heap --json
```

### Detection

- **Gate.** Off Windows (no `ntdll.dll` mapped and a platform that is not
  `windows`) the score is 0 without reading memory, exactly as for the segment
  heap.
- **Discovery.** Every 64 KiB-aligned captured base with `0xFFEEFFEE` at
  `+0x10` and `0xEEFFEEFF` at `+0x98` is a candidate, plus the
  `PEB.ProcessHeaps` entries when a TEB is stored. A candidate becomes a heap
  only when its self-pointers hold; a refused one is named in
  `coverage.ntheap.refused` and contributes no chunk.
- **Score.** When the PEB is readable it alone decides: an NT heap scores 1.0
  only if it is `PEB.ProcessHeap`, else 0.5. Without a readable PEB, a heap
  with an active LFH or at least 256 KiB committed scores 1.0. It then ties a segment heap, and the segment
  heap wins by priority. Smaller NT heaps score 0.5.

### Chunks

`extra.component` is `backend`, `lfh` or `large`:

- **Backend entries.** `_HEAP_ENTRY` headers are decoded with `_HEAP.Encoding`
  (when `EncodeFlagMask` asks for it) and checked by the `SmallTagIndex`
  checksum; a failed checksum stops that segment (no resync). The chunk spans
  `[entry + 8, entry + 8 + Size * 16)`, because the first 8 bytes of a header
  belong to the previous block; user data starts at `entry + 0x10`.
  `user_len` is an upper bound (the raw `UnusedBytes` is in
  `extra.unused_bytes_raw`). Free entries carry their free-list links as
  `FREE_LINK` and `extra.residue = true`. Uncommitted ranges are skipped.
- **LFH blocks** (`FrontEndHeapType == 2`): the `_HEAP_ENTRY` of block `i` is
  at `e = UserBlocks + FirstAllocationOffset + i * stride`. As for a backend
  entry, the chunk spans `[e + 8, e + 8 + stride)` (8-byte header, user data
  from `e + 0x10`, `user_len = stride - 8` as an upper bound). The state is bit
  `i` of `BusyBitmap`, cross-checked with the header's `UnusedBytes`; a block
  where they disagree is `unknown`. A busy block's requested size
  (`stride - (UnusedBytes & 0x7f)`) is `extra.requested_size`, and
  `extra.header_ok` records the encoded-header check. The `UserBlocks` header
  and bitmap are `ALLOCATOR_META`, the bytes after the last block are
  `nt_lfh_tail`.
- **Large blocks** (`VirtualAllocdBlocks`): a 0x40 header, user data after it.

VirtualAlloc'd blocks are verified on synthetic fixtures only: no NT heap in
the available Windows dumps had a large block.

### LFH layout and encoding (Windows 10 x64)

Offsets are from public symbol information (ntdll.pdb) and published LFH
research; the encodings were checked on the real dumps below.

| Structure | Field | Offset | Notes |
|---|---|---|---|
| `_HEAP` | `FrontEndHeap` / `FrontEndHeapType` | `+0x198` / `+0x1a2` | 1903 and later; `_LFH_HEAP.Heap` (`+0x18`) must point back |
| `_LFH_HEAP` | `SubSegmentZones` | `+0x08` | list of `_LFH_BLOCK_ZONE` |
| `_LFH_BLOCK_ZONE` | `NextIndex` | `+0x10` | used `_HEAP_SUBSEGMENT` records (0x40 each) follow the header |
| `_HEAP_SUBSEGMENT` | `UserBlocks` / `BlockSize` / `BlockCount` | `+0x08` / `+0x24` / `+0x28` | `BlockSize` in 16-byte units = stride |
| `_HEAP_USERDATA_HEADER` | `SubSegment` / `Signature` / `EncodedOffsets` | `+0x00` / `+0x14` / `+0x18` | signature `0xF0E0D0C0` |
| `_HEAP_USERDATA_HEADER` | `BusyBitmap` (`SizeOfBitMap`, `Buffer`, bits) | `+0x20`, `+0x28`, `+0x30` | `SizeOfBitMap == BlockCount`; bits past it are not zero |
| LFH block `_HEAP_ENTRY` | `SubSegmentCode` / `UnusedBytes` | `e + 0x08` (u32) / `e + 0x0f` | first 8 bytes belong to the previous block |

- `EncodedOffsets = ((stride << 16) | FirstAllocationOffset) ^ (u32)UserBlocks
  ^ (u32)_LFH_HEAP ^ RtlpLFHKey`.
- `FirstAllocationOffset = align16(0x38 + bitmap bytes)`: 0x40, 0x50 or 0x60
  for 8, 16 or 32 bitmap bytes. This is an observation on every subsegment of
  the 19045 dumps (kept as `expected_first_offset` for the tests), not a rule
  the parser applies: the parser decodes the offset from `EncodedOffsets` and,
  during key recovery, accepts any 16-aligned offset past the header and
  bitmap that leaves a tail shorter than two strides. Up to one whole spare
  stride was seen after the last block.
- `SubSegmentCode = RtlpLFHKey ^ (u32)_HEAP ^ (u32)(e >> 4) ^ (((e -
  UserBlocks) >> 4) << 16)`. `UnusedBytes` is plain: `0x80` for a free block,
  `0x80 | n` for a busy block with `n` unused bytes (8 to 23 seen).

`RtlpLFHKey` is a per-process secret, but the minidump does not need to hold
it in a known place: MemDiver recovers it by known plaintext (the stride half
of `EncodedOffsets` gives the high 16 bits; the legal `FirstAllocationOffset`
values give the low 16). When two keys remain, the block headers decide. When
no key fits, a subsegment is still placed if exactly one legal offset makes
every `UnusedBytes` agree with `BusyBitmap` (key-free fallback). Otherwise it
is reported as `nt_lfh_subsegment_opaque`. The recovered key is never printed.
`coverage.ntheap.heaps[].lfh` reports `offsets_mode`, `headers_checked`,
`headers_ok`, `state_conflicts`, and `key_in_ntdll`, which counts aligned
copies of the key in ntdll's writable data.

### Evidence on Windows 10

Four `ssh.exe` minidumps (Windows 10 22H2 build 19045, x64, OpenSSH for
Windows 9.5p1) have an NT heap as `PEB.ProcessHeap`, and auto detection picks
`nt_heap`. Each process has three valid NT heaps. The process heap has an
active LFH.

| Check | Result |
|---|---|
| LFH subsegments placed | 178 of 178 (`offsets_mode = key`); 5 stale zone records refused (`UserBlocks.SubSegment` mismatch) |
| Blocks, header codes valid | 11,719 blocks, 11,719 valid header codes |
| `BusyBitmap` vs `UnusedBytes` | 0 conflicts (9,809 busy, 1,910 free) |
| Tiling | every subsegment tiles its `UserBlocks` entry exactly; `FirstAllocationOffset` matches the rule on all 178 |
| `RtlpLFHKey` in ntdll `.data` | exactly 1 aligned copy in every process |
| Explained bytes | equal to committed bytes on all four (before: 344 to 368 bytes short) |
| Process heap user data | before: 0.87 to 0.88 MB user data and 0.16 to 0.17 MB opaque; after: 1.01 to 1.03 MB user data and 0 opaque |
| 8 proven ChaCha20-Poly1305 session keys | each at offset 0 of a busy 0x50-byte LFH block, requested size 64, header valid |

Windows 11 ARM64 dumps whose process heap is a segment heap have no NT LFH
subsegments, so their layouts are unchanged.

`reduce_ready` since 2026-11-29: a session `search-reduce` on these four
dumps, each as the reference (default floor and `--min-variance 1`), kept
under `--heap-policy user_data` exactly the key coverage of `off` in all 16
runs (all 8 proven keys whole at the default floor) while dropping about
99.7 % of the surviving bytes (5.2 MB to about 13 KB). NT VirtualAlloc'd
blocks are still checked only on synthetic fixtures.

### One layout per process

Whichever Windows heap kind wins detection, its layout also carries the other
kind's chunks (`heap/allocators/winheap_composite.py`). A foreign chunk is
tagged `extra.allocator` with its own kind (`segment_heap` / `nt_heap`); one
that overlaps a chunk of the winning layout is dropped. The foreign census
keeps its own coverage key (`segment_heap` / `ntheap`), and the composition
is recorded in `coverage.windows_heaps`. `memdiver heap summary` prints the NT
heap census (heaps, role, front end, segments, entries, busy, LFH blocks,
large blocks, committed bytes) and a `Windows heaps (composed)` block (the
primary kind, the number of secondary chunks, the dropped overlaps).

On Windows 11 dumps: six `ssh.exe` client dumps give a `segment_heap` verdict
with about 3.5k–3.8k segment-heap chunks plus 3 NT heap chunks; a Notepad dump
gives about 101.7k segment-heap chunks plus 154 NT heap chunks.

In the web UI the allocator lists and badges read "Windows segment heap" and
"Windows NT heap". The chunk inspector shows the Windows fields of both kinds
(component, block size, unused bytes, heap role, residue, subsegment, entry /
segment, NT flags), and an NT chunk inside a segment-heap layout is labelled by
its own tag (`frontend/src/components/heap/chunk-fields.ts`).

### user_data on a Windows heap

`heap_policy="user_data"` is accepted for `segment_heap` and `nt_heap` since
2026-11-20 (`USER_DATA_ALLOCATORS` in `app/_pipeline_heap.py`). One composite
layout carries both kinds, so the policy applies to both:

- kept: busy block payloads (LFH, VS, backend, large) as `user_data`; freed
  LFH / VS blocks and free page ranges as `free_data`, flagged `freed`;
- dropped: the segment heap header, page-segment descriptors, VS / LFH
  subsegment headers, the whole metadata heap, VS chunk headers and free-tree
  links, the NT `_HEAP` and segment headers, `HEAP_ENTRY` headers, NT free-list
  links, LFH `UserBlocks` headers and slack.

Validated on six Windows 11 `ssh.exe` client dumps: every one of the 12 proven
session keys lies in kept user data, and no metadata byte is kept. A reduce
over 3-dump sets with `--align-by file_offset` cut the variance survivors by
about 96 % (for example about 23.3 MB to 0.88 MB) and the regions from about
1.8k–2.0k to 10–12 at the default thresholds of the time (2026-11-20: a fixed
variance floor of 3000, before the floor became N-scaled; for N = 3 the
current default floor is 0, so these counts do not carry over). With
`min_variance=1` and
`entropy_from=all` it went from about 46 MB to 1.6 MB with the same key hits
as `heap_policy="off"`.

`virtual_address` alignment does not apply across distinct Windows processes:
their heap addresses differ, so the policy's precondition fails with "no user
data mapped". The segment heap and, since 2026-11-29, the NT heap support
automatic session reduction.

### Session reduce on a Windows heap

Since 2026-11-21 `segment_heap` is `reduce_ready`. An incremental session
(`consensus-begin --size N --allocator auto`, then `consensus-add`) over
Windows `.msl` dumps records a segment-heap projection per dump instead of
`unsupported_allocator`, and `search-reduce` merges them under every
`--heap-policy`. `--allocator segment_heap` forces it and gives the same
result. A process whose layout also carries NT heap chunks keeps them: the
segment-heap layout is the composite one (see
[One layout per process](#one-layout-per-process)).

```bash
memdiver consensus-begin --state s.json --size 52506624 --allocator auto
for d in ssh_session{1,2,3}.msl; do memdiver consensus-add --state s.json "$d"; done
memdiver search-reduce --state s.json --reference-dump ssh_session1.msl \
    --heap-policy user_data -o candidates.json
```

Measured on the two three-dump Windows 11 `ssh.exe` sets used above (AES-CTR
and ChaCha20-Poly1305): every dump resolved to `segment_heap` (confidence 1.0,
about 3.5k–3.8k chunks), and every session number equals the batch
`--align-by file_offset` number: each stage count, the region count, the
region bytes and the key hits, under `off`, `annotate`, `mask` and
`user_data`, at the default thresholds and at `--min-variance 1`. "Default"
here is the fixed floor of 3000 in force when this was measured (2026-11-21);
the current N-scaled default is 0 for these three-dump sets. The merged
session map keeps the same user-data bytes (about 2.9 MB / 2.0 MB), and all six
key spans of each set lie inside them. At the floor of 3000 `user_data` cuts the
regions from 1,795 to 10 (AES) and 1,982 to 12 (ChaCha). At `--min-variance 1`
it cuts them from about 236k to 149 / 129 with the reference dump's keys hit
exactly as under `off`.

The session is flat-view only: it compares the dumps at the same flat offset,
with no ASLR correction. That is the batch `file_offset` regime. The batch
`virtual_address` alignment has no session equivalent, and on these distinct
processes it leaves the key addresses outside the compared bytes anyway. A
session begun with `--allocator off` falls back to the reference dump's heap
(`fallback_reason` in the report); that map lacks the other dumps' roles, so
its counts can differ slightly from the merged map (ChaCha `user_data` at
`--min-variance 1`: 130 regions instead of 129, same key hits).

`nt_heap` joins the session reduce since 2026-11-29: `--allocator nt_heap`
is a `consensus-begin` / `search-reduce` choice, and `auto` on a process
whose detected heap is `nt_heap` records its projection. Measured on the four
Windows 10 x64 `ssh.exe` dumps whose process heap is an NT heap (see
[Evidence on Windows 10](#evidence-on-windows-10)).

### Windows heap blocks across processes

The session reduce above compares dumps at the same flat offset. Separate
Windows processes place their heap blocks differently, so a positional
differential across them is not comparable: a virtual-address or
module-relative consensus, and the `.msl` region-key alignment of the
positional pipeline, drop heap and other private memory that does not line up.
They then report the warning `alignment.private_memory_not_comparable` with
the amount dropped, unless every dump's heap was compared; it fires when a
dump lost all its captured heap pages or when the dropped private bytes reach
5 % of all captured bytes (`core.private_memory_alignment`).

The `windows_heap` pipeline method compares heap blocks instead of
positions, like the [Scudo method](../quickstart/cli.md#android-scudo-heaps-across-cold-boots).
Allocated blocks of the segment heap and the NT heap (LFH included) are paired
across dumps by block signature (heap kind, role, component, size class, user
length) and pointer-masked content, every block of the reference gets one
verdict, and the kept blocks are written as `candidates.json` for brute force.
Heap areas the parser cannot decode are reported as `opaque` (not judged).

```bash
memdiver consensus-begin --state win.json --allocator windows_heap
for d in ssh_session{1,2,3,4}.msl; do memdiver consensus-add --state win.json "$d"; done
memdiver search-reduce --state win.json --reference-dump ssh_session1.msl -o candidates.json
```

It is selectable on every surface: the library (`search_reduce_windows_heap`),
the CLI (`consensus-begin --allocator windows_heap`), MCP
(`search_reduce_windows_heap`, `pipeline_run` with `method="windows_heap"`),
REST and the web UI, which suggests it when every dump is a Windows `.msl`
with a parsed heap (`suggest_pipeline_method`,
`POST /api/pipeline/method-suggestion`). Like the Scudo method it has no
positional consensus: plugin generation, the N-sweep, region filters and an
explicit escalation are refused (`winheap.plugin_unsupported`,
`winheap.unsupported_option`), and escalation is off by default. On the
Windows `ssh.exe` dumps (Windows 11 ARM64 segment heap, Windows 10 x64 NT
heap) every proven session key was kept and found by brute force.

See also: [Windows heaps](../heap_reduction/windows_heap.md) and the shared
[block consensus engine](../heap_reduction/block_consensus.md).

### Pointer paths on minidump .msl

`member_from_source(source)` (`engine/pointer_alignment.py`) keeps its default
on a minidump-derived `.msl`: pointer hops are searched in a fixed 0x800-byte
window. `windows_heap_bounded_member(source)` (same module) instead bounds the
hops by the real Windows heap blocks of the parsed segment / NT heaps, and
returns `None` when the source is not a minidump `.msl` with a parsed heap.
Synthesis uses it for its heap-bounded stages (module, static-data anchor,
thread root) before falling back to the window.

On the Windows OpenSSH captures used for validation, the bounded search
found no common module-rooted path to the keys. The synthesis results
include static-data and thread-rooted paths. The window fallback can
also find paths that cross block boundaries and depend on repeated
allocation order. Check which path kind the recipe records before
testing it on a different capture. See [Plugin synthesis](../vol3/SYNTHESIS.md#recipe-v2).

## Roles and states

### Chunk states

| State | Meaning |
|---|---|
| `in_use` | Allocated and handed to the program |
| `free` | Released to a bin or free list (or marked free in a mask) |
| `cached` | Parked in a fast cache (glibc tcache, fastbin). Its in-use bit still says *allocated* although the program freed it. |
| `quarantined` | Held back from reuse (scudo quarantine) |
| `unknown` | The parser can report a boundary but cannot determine the allocation state. |

`free`, `cached`, and `quarantined` count as **freed** for heap
annotations. These chunks can retain bytes from previous allocations.

### Byte roles

The role map assigns one role to each classified byte. Unclassified bytes
have role `NONE`. The numeric values are stored in role maps and in
`heap_roles.npz`.

| Value | Role | Meaning |
|---|---|---|
| 1 | `chunk_header` | Allocator header in front of the user bytes (and mallocng's in-band slot header) |
| 2 | `user_data` | Chunk payload that the parser has not classified as freed |
| 3 | `free_link` | fd/bk pointers, tcache `next` / `key`, fastbin `fd` |
| 4 | `free_data` | Payload of a chunk classified as freed |
| 5 | `allocator_meta` | `tcache_perthread_struct`, mallocng `meta` / group headers |
| 6 | `top` | glibc top chunk (the unallocated tail of the heap) |
| 7 | `slack` | Bytes of a chunk after its user data |
| 254 | `mixed` | Consensus only: the dumps disagree about this byte |
| 255 | `uncovered` | Consensus only: no heap coordinate is known here |

Bytes outside every chunk have role `none` and are left out of role runs.

## Workflows

### CLI

`memdiver heap <action> DUMP` takes the same options for every action:
`--allocator NAME`,
`--base-va` (for flat raw dumps), `--json`, `-o FILE`, and the usual key-material
flags for encrypted `.msl` files.
The Windows heaps are selected the same way: `--allocator segment_heap` or
`--allocator nt_heap`.

```bash
# Which allocator is this? Ranked candidates with their evidence.
memdiver heap detect capture.msl

# Overview: chunk counts and bytes per state, size histogram, metadata bytes.
memdiver heap summary capture.msl

# One page of the chunk table, filtered.
memdiver heap chunks capture.msl --state cached --min-size 0x20 --page-size 50

# Who owns this address? Role, offset in chunk and user data, neighbours.
memdiver heap at capture.msl --va 0x55d0c0a012a0

# Walked free lists with cycle / corruption flags.
memdiver heap free-lists capture.msl --kind tcache

# Byte-role runs of a window in a byte view (vas, raw or va).
memdiver heap roles capture.msl --view vas --offset 0x10000 --length 0x2000
```

Output is a text report by default. `--json` emits the producer payload
unchanged. See the [CLI reference](cli_reference.md) for every flag.

### Web UI: heap mode

Open a process capture and select **Heap** in the mode selector. If the
hex viewer shows the raw bytes of a Memory Slice file, Heap mode switches
it to the packed memory view. The workspace shows:

- a **Heap** side tab (opened on entering the mode) with the allocator badge,
  its confidence, the *Partial* / *Heuristic* tags, the platform and version
  hint, other candidates with their evidence, the heap regions (click one to
  jump there) and chunk counts by state;
- a **Heap** bottom tab with the chunk table (filter by state, size and address
  range; click a row to jump the hex view to the chunk), a size histogram, the
  free-list tree, and a chunk inspector with header fields, the user range and
  the neighbouring chunks;
- a **hex heap layer** that colors every byte by its role and marks chunk starts
  with a tick, and a heap legend. The **Heap layer** button in the hex toolbar
  hides the layer if you want to read the plain bytes.

The allocator selector defaults to **Auto-detect**. For a Go capture choose
**Go runtime (mheap)**. For a tagged macOS capture choose **macOS libmalloc**.
Changing the allocator clears the previous heap results. See the
[Web UI tour](web_ui_tour.md#heap-mode).

The REST routes behind the mode are `GET /api/heap/{detect,summary,chunks,chunk-at,free-lists,roles}`.
Each takes `dump_path`, `allocator`, and optional `base_va`. An invalid
view, state, or byte window returns HTTP 400. A missing dump returns
HTTP 404. An allocator name outside the schema returns HTTP 422.

### MCP

Six tools mirror the CLI actions: `heap_detect` (start here), `heap_summary`,
`heap_chunks`, `heap_chunk_at`, `heap_free_lists` and `heap_roles`. See the
[MCP reference](mcp_reference.md). A typical agent loop is to run
`heap_detect`, then `heap_summary`, then `heap_chunk_at` on each candidate
offset that `search_reduce` or `locate_key` returned.

### Library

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

`analyze_heap(source, allocator="auto", *, base_va=None, max_chunks=200_000, regions=None)`
accepts a path or an already open `DumpSource`. `regions` restricts parsing to
mappings whose name matches one of the given fnmatch patterns (`[` is literal,
so `"[heap]"` works). The surface payloads are also available directly:
`memdiver.heap_summary_result(memdiver.ToolSession(), "capture.msl")`, and the
same pattern works for the other five producers. To get the ranked
detection result, call `memdiver.detect_allocator(source)`. Some probes
read and validate allocator structures as part of detection.

Layouts are cached per dump file (path, mtime, size, region filter and every
option), and the cache holds 8 entries. Treat a returned layout as read-only.
Encrypted sources are never cached.

## Consensus integration

When `build_consensus(..., allocator="auto")` runs, every dump's heap is parsed
and its role runs are projected into consensus (slab) coordinates. The
projections are merged per byte:

- a byte takes role *R* when every dump that has a heap role there says *R*;
- when the dumps disagree, the byte is `mixed`;
- `agree` counts the dumps whose role matches the anchor dump (dump 0). It
  works as a per-byte measure of **layout stability**. A deterministic workload
  gives full agreement, and allocation jitter gives `mixed` and lower agreement.

The heap annotation never changes the consensus itself. A failure becomes a
report entry (`status`: `ok`, `no_va_coordinate`, `empty_consensus` or `error`).
A corpus of pure raw dumps with no memory map has no virtual addresses to
project through and reports `no_va_coordinate`. Pass `allocator="off"` to skip
the annotation entirely.

The pipeline's consensus stage writes the merged runs and the anchor's chunk
index to `heap_roles.npz` beside `variance.npy`, and adds a `"heap"` block to
`consensus.json`. The reduce stages read the file back.

The allocator is chosen with `--allocator` on the CLI (`consensus`,
`consensus-window`, `consensus-regions`, `analyze-candidates`, `locate-key`),
the `allocator` field on the matching web requests, and the `allocator`
parameter on the MCP tools (`consensus`, `aligned_window`, `consensus_regions`,
`analyze_candidates`, `locate_key`). Values: `auto` (default), `off`, or an
allocator name.

The candidate stages (`search-reduce`, `analyze-candidates`) take a **heap
policy**:

| Policy | Effect |
|---|---|
| `annotate` (default) | Every candidate region gets a `heap` block: `role_counts`, `chunk` (`slab_start`, `size`, `state`, `agree`, `offset_in_chunk`), `residual` and `agreement`. **The candidate set and every score are unchanged.** |
| `mask` | Additionally removes bytes whose consensus role is `chunk_header`, `free_link`, `allocator_meta` or `top` before the reduction. A region touching metadata gets a `-0.5` score adjustment, and one lying entirely in live user data gets `+0.1`. `mixed` is never masked, because disagreement is not evidence of metadata. Requires `heap_roles.npz`; without it the stage fails with a precondition error. |
| `user_data` | Keeps user payload and freed data when the allocator supports the filter. |
| `off` | Ignores heap roles during reduction. |

```bash
memdiver consensus snapshots/*.msl -o consensus.json --allocator auto
memdiver analyze-candidates snapshots/*.msl --heap-policy mask -o candidates.json
```

Use `--heap-policy user_data` to keep heap payload bytes. The filter
keeps freed slots and marks them with `heap.freed`. The result lists
overlapping chunks in `heap.chunks[]` and counts removed bytes in
`stages.heap_outside_user_data`.

This filter requires a nonempty heap map from `ptmalloc2`, `golang`,
`cpython`, `segment_heap`, or `nt_heap`. Incremental heap reduction has its own
support rules. See [Session reduce on a Windows heap](#session-reduce-on-a-windows-heap).

On 2026-11-20, an entropy-only scan of the repository samples reduced
candidate bytes from 3,504 to 1,888 for wolfSSH and from 9,560 to 9,392 for
libssh. Both scans kept the known-key coverage of `annotate`.

`consensus` (MCP / library) and `memdiver consensus` (CLI) accept `align_by`/`--align-by`, `frames`/`--frames private` and `propagate`/`--propagate`, the same options as `analyze-candidates`. Non-default values are echoed in the result and in `consensus.json`, and the slab-to-VA layout is written to `slab_layout.json` (`slab_layout_path`, null for a flat build); `memdiver.engine.slab_layout.slab_offset_to_va` turns a hit offset back into its VA. These options need the batch path and are refused together with `persist_welford` (code `consensus.options_need_batch`). The web runner is unchanged.

`--heap-policy` (CLI), `heap_policy` (web candidates request, MCP
`analyze_candidates` / `search_reduce`) select the policy. For
`search-reduce` over a saved `--state` session, see
[Allocator-aware search-reduce](#allocator-aware-search-reduce).

**`residual: true`** means the region starts in a chunk classified as
`free`, `cached`, or `quarantined`. The bytes can come from an earlier
allocation. Verify the bytes independently before identifying them as
key material. The metadata mask preserves freed payload bytes.

### Allocator-aware search-reduce

`search-reduce` reduces the variance of an incremental (Welford) session
(`consensus-begin` / `consensus-add`). It takes
`--allocator {auto,golang,cpython,ptmalloc2,segment_heap,nt_heap,off}` (default `auto`) next to
`--heap-policy`. Only the reduce-ready allocators feed the reduction: ptmalloc2
(glibc), cpython (since 2026-11-20), the Windows segment heap (since
2026-11-21), the Windows NT heap and the Go heap (`golang`, both since
2026-11-29); another detected allocator (for example `scudo`) reports
`unsupported_allocator`.

Android Scudo dumps taken across cold boots use a different method, because
Scudo re-places every chunk each run and byte positions do not line up. That
path pairs heap chunks by allocator signature and content instead of reading
heap roles; see
[Android Scudo heaps across cold boots](../quickstart/cli.md#android-scudo-heaps-across-cold-boots).
Windows processes have the same problem across processes; see
[Windows heap blocks across processes](#windows-heap-blocks-across-processes).

The heap roles come from one of two sources:

- **session** (preferred): `consensus-begin --allocator auto` (or a
  reduce-ready name: `golang`, `cpython`, `ptmalloc2`, `segment_heap`, `nt_heap`) makes
  every `consensus-add` project that dump's heap onto the session slab and store
  it as `<state stem>.heap/<index>.npz`. `search-reduce` merges the stored
  projections the same way the batch consensus does, so `agree` counts the
  dumps (out of N) that give a byte the same role. Re-running `consensus-begin`
  on the same `--state` removes the old `NNNN.npz` projections (four or more
  digits).
- **reference** (fallback): a session without projections (begun before heap
  support or with `--allocator off`) falls back to the `--reference-dump`
  alone. Every `agree` is then 1, and the report names the reason
  (`fallback_reason`).

stderr names the source and then prints a single status line, for example
`memdiver: heap source=session (dumps_recorded=4, dumps_folded=4)` and
`memdiver: heap status=ok allocator=ptmalloc2 chunks=8 runs=17 residual=0/2`
(plus `heap_masked=N` under `--heap-policy mask`). If some recorded
projection files are missing, the merge runs over the rest; the report lists
them in `missing_projections` and stderr adds a warning.

| Allocator selection | `annotate` (default) | `mask` | `user_data` | `off` |
|---|---|---|---|---|
| `auto` or a reduction-ready name, usable heap | Include heap annotations. | Remove metadata bytes. | Keep user and freed data when the resolved allocator and role map support it. | Ignore heap roles during reduction. |
| `auto` or a reduction-ready name, unavailable heap | Warn and report the heap status. | Fail with a precondition error. | Fail with a precondition error. | Ignore heap roles during reduction. |
| `off` | Omit heap annotations. | Reject the arguments. | Reject the arguments. | Ignore heap roles during reduction. |

The CLI exits with status 2 for these precondition and argument errors.

The payload's `heap` block holds the status, the merge report (`allocator`,
`coordinate`, `source`, `dumps_recorded`, `dumps_folded`, `chunk_count`,
`role_counts`, `min_agree`, `fallback_reason` when it applies) and `per_dump`
records. It never embeds the run or chunk arrays. `thresholds.allocator` is
the requested value (`auto` stays `auto`), and `heap.allocator` is the
resolved one.

```bash
memdiver consensus-begin --state s.json --size 4096 --allocator auto
for d in snapshots/*.msl; do memdiver consensus-add --state s.json "$d"; done
memdiver search-reduce --state s.json --reference-dump snapshots/run1.msl \
    --allocator auto -o candidates.json
memdiver search-reduce --state s.json --reference-dump snapshots/run1.msl \
    --heap-policy mask -o masked.json
```

### Located-key hits

`locate-key` annotates each hit with its chunk:
`{allocator, chunk_va, chunk_size, state, offset_in_chunk, role}`. The value is
`null` when the hit lies outside every chunk or has no virtual address. The
per-dump row carries a `heap` list parallel to `offsets`. Annotation is soft: a
parser failure never makes a searched dump unreadable. Pass `allocator="off"`
to disable it. See [Locating a known key](locate_key.md).

On every surface the option is `--allocator` / `allocator` (default `auto`).

## Real-dump opt-in tests

The unit tests run against hand-built synthetic heaps (`tests/fixtures/synth_heap.py`).
To check detection and parsing on your own captures, point
`MEMDIVER_REAL_HEAP_DUMPS` at a directory of dumps:

```bash
MEMDIVER_REAL_HEAP_DUMPS=~/captures/heaps pytest tests/test_heap_real_dumps.py -v
```

Every dump in the directory (`.msl`, ELF cores, `*.gdb_raw.bin` /
`*.lldb_raw.bin`, raw `.bin` / `.dump`) is opened. The tests assert that
detection returns candidates, that chunks never overlap and that coverage is
reported. To tighten the assertions, add a sidecar `<dump>.expect.json`:

```json
{"allocator": "ptmalloc2", "min_chunks": 100}
```

Without the variable, the tests are skipped.

## Troubleshooting

**Detected as `unknown` or `generic` on a dump you know is glibc / Android.**
Detection mostly relies on mapping and module names. `.msl` files store region
names only when the capture recorded them. Check with `memdiver heap detect
DUMP` and look at the evidence lines. If there are no module or region signals,
the dump has no names. Re-capture with names, or force the allocator with
`--allocator ptmalloc2`. A fridump import without a `.maps` sidecar has no names
either.

**A flat raw dump gives no chunks.** A raw `.bin` / `.dump` without a memory
map is read with `offset = va - base_va`, and `base_va` defaults to 0. Heap
pointers are absolute virtual addresses, so pass the address of the dump's
first byte:

```bash
memdiver heap summary heap.bin --base-va 0x55d0c0a00000 --allocator ptmalloc2
```

Without `--base-va` the pointers land nowhere and the parsers find nothing.

**arm64 Android pointers look like `0xb400007a…`.** Those are Top-Byte-Ignore
tags. The heap layer strips bits 56–63 on arm64 before following a pointer
(`memdiver.heap.strip_tag`), so you do not need to clean them. If
the target's architecture is not detected as arm64 (no MSL header, no ELF
machine, no `lib64` paths), tags are not stripped. In that case use an `.msl` or
core file, which records the architecture.

**`partial` or `heuristic` badge.** See the
[allocator table](#supported-allocators) for the flag and its meaning.
Unclassified bytes have role `none`. Check the diagnostics and capture
coverage before concluding that a region is unused.

**Fell back to another allocator.** `coverage.analysis.fell_back` is `true` and
a diagnostic such as `fell back from ptmalloc2 to generic` explains why. This
usually means the heap region was not captured, or its first header is
corrupt.

See also: [heap architecture](../architecture/heap.md) and
[adding an allocator](../contributing/adding_allocator.md).
