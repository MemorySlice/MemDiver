# Adding a heap allocator

A *heap allocator* plugin teaches MemDiver to recognise one allocator in a dump
and walk its heap. Once registered, an allocator works everywhere at the same
time: `memdiver heap …`, `/api/heap/*`, the `heap_*` MCP tools, consensus heap
roles, `locate-key` hit annotation and the web heap mode. All of these call
`analyze_heap`, and `analyze_heap` asks the registry.

Read [the heap architecture](../architecture/heap.md) first. The data model and
the coordinate rules there are the contract.

## 1. Pick a kind

The registry is keyed by `memdiver.heap.AllocatorKind`, a closed `str` enum
(`ptmalloc2`, `dlmalloc`, `scudo`, `mallocng`, `jemalloc`, `golang`, `generic`,
`unknown`, `cpython`, `segment_heap`, `nt_heap`, `libmalloc`).

- **Replacing a built-in.** An out-of-tree package can do this. Reuse its kind,
  because registering an existing kind replaces the descriptor. A typical case
  is a full jemalloc parser that walks the rtree.
- **A new allocator family.** This needs a new `AllocatorKind` member in
  `heap/model.py`, and so an in-tree change. `AllocatorKind("foo")` raises for
  an unknown value. Add the member and its `heap.json` label in
  `frontend/src/i18n/locales/en/heap.json` (`allocators.<kind>`), plus the
  frontend lists in `frontend/src/api/heap.ts` / `api/types.ts`
  (`tests/test_heap_allocator_vocab_parity.py` fails until every hand-written
  copy names it). The backend lists derive from the registry: the CLI
  `--allocator` choices (`cli/_shared.ALLOCATOR_CHOICES`, enum order), the
  allocator lists in the MCP tool and API help prose, `USER_DATA_ALLOCATORS`
  and `WINDOWS_HEAP_KINDS` need no edit.

The examples below use a fictional `FOO` member. Substitute your kind.

## 2. Write a detector

A detector gets a `DetectContext` and returns a `DetectScore(score, evidence)`
with `score` in `[0, 1]`. The context computes every field lazily, so use the
cheapest signal that answers the question:

| Field / helper | What it gives you |
|---|---|
| `ctx.platform` | `TargetPlatform` (`os`, `arch`, `pointer_size`, `endianness`, `is_android`) |
| `ctx.regions`, `ctx.region_names`, `ctx.has_region("[anon:foo:*")` | The memory map. Pattern matching is fnmatch with a literal `[`. |
| `ctx.modules`, `ctx.matching_modules("libfoo*")` | Mapped module paths / basenames |
| `ctx.memory` | A `VaMemory` for content probes (`read`, `u32`, `u64`, `ptr`) |

```python
from memdiver.heap import DetectScore, Evidence

def detect_foo(ctx):
    evidence = [Evidence("module", f"libfoo mapped: {m}", 0.7)
                for m in ctx.matching_modules("libfoo*.so*")[:1]]
    if ctx.has_region("[anon:foo:*"):
        evidence.append(Evidence("region", "[anon:foo:*] regions present", 0.6))
    return DetectScore(min(1.0, sum(e.weight for e in evidence)), evidence)
```

Rules:

- **Be cheap.** Detection runs for every registered allocator on every
  analysis. Look at names first, and read bytes only to break ties.
- **Explain yourself.** Every point of score should come from an `Evidence`
  line. `memdiver heap detect` prints these lines, and they are the only way a
  user can tell why your allocator won.
- **Never raise on purpose.** `run_detector` catches exceptions and scores them
  0 with a `detector_error` line. A crash costs your allocator the detection
  but does not break the others.
- **Declare the OS, do not test it.** Set the descriptor's `os_family`
  (`"linux"` — Android included —, `"windows"` or the default `"any"`).
  `run_detector` scores a source of the other OS 0 with one `os` evidence line.
  For a Windows-only allocator off Windows, this is the `winheap` line
  `ntdll.dll absent and platform is not windows`. `run_detector` then never
  calls your detector, so it reads no memory. The source is Windows when
  `ntdll.dll` is mapped or the platform says `windows` (`ctx.is_windows`).
  Anything else counts as `linux`. An explicit `--allocator` hint can also
  reach a parser, and then no detection runs. So the parser must still refuse
  a foreign OS itself, as the Windows parsers do with
  `winheap_common.gate_refusal`.

## 3. Write a parser

```python
from memdiver.heap import (AllocatorKind, ChunkState, HeapChunk, HeapLayout,
                           HeapRegion, HeapRole)

def parse_foo(memory, ctx, options):
    chunks, regions, notes = [], [], []
    for region in ctx.regions:
        if not region.name.startswith("[anon:foo:") or not options.selects(region):
            continue
        regions.append(HeapRegion(region.va, region.size, region.name, "foo-arena"))
        va = region.va
        while va + 16 <= region.end and len(chunks) < options.max_chunks:
            size = memory.u64(va)                 # None = page not captured
            if size is None or size < 16 or va + size > region.end:
                notes.append(f"foo: stopped at {va:#x}")
                break
            in_use = bool(size & 1)
            size &= ~0xF
            chunks.append(HeapChunk(
                va=va, size=size, header_len=16, user_va=va + 16,
                user_len=size - 16,
                state=ChunkState.IN_USE if in_use else ChunkState.FREE,
                # optional: paint a free-list pointer at user+0
                roles=None if in_use else ((16, 8, HeapRole.FREE_LINK),),
            ))
            va += size
    return HeapLayout(AllocatorKind.FOO, platform=ctx.platform,
                      regions=tuple(regions), chunks=tuple(chunks),
                      confidence=0.8 if chunks else 0.0,
                      diagnostics=tuple(notes),
                      coverage={"regions_walked": len(regions)})
```

The contract every parser must honour:

- **Think in virtual addresses.** Read only through `memory` (`VaMemory`).
  Never compute file offsets yourself. A read returns `None` for bytes the
  dump never captured, so treat that as a gap, not as zero.
- **Strip pointer tags.** Pass every pointer you follow through
  `memdiver.heap.strip_tag(ptr, memory.platform)` (arm64 TBI). Use
  `memory.platform.pointer_size` and `endianness` instead of hard-coding
  64-bit LE.
- **Chunks never overlap.** `HeapLayout` sorts them, but overlap is a bug, and
  the real-dump test asserts against it.
- **Roles.** The defaults (header, user / free data, slack) come from
  `header_len`, `user_va`, `user_len` and `state`. Set `HeapChunk.roles` only
  for sub-ranges you know better, as `(offset_from_va, length, HeapRole)`.
  Mark a whole chunk as metadata with `extra={"meta": True}`, or as the top
  chunk with `bin="top"`.
- **Honour `ParseOptions`.** Stop at `options.max_chunks`, and skip regions for
  which `options.selects(region)` is false.
- **Diagnose instead of guessing.** If you cannot decode a structure, add a
  line to `diagnostics` and leave it out. Do not invent chunks.
- **Raising is allowed but costly.** `analyze_heap` catches the exception,
  records `parser raised …` and falls back to the next candidate.

### Segment-based parsers (recommended)

The flat loop above is fine for a first parser. Allocators with more than one
arena or more than one kind of mapping are easier to get right with the shared
shape in `heap/segments.py`. A parser then works in three steps:

1. **Discover** the allocator's arenas (`HeapArena`) and the contiguous
   segments (`HeapSegment(va, end, walk_start, arena_id, kind, name)`) each
   arena owns: the main heap, thread heaps, mmapped chunks, size-class
   regions, groups.
2. **Walk** each segment from its `walk_start`. A single `ChunkBudget` shared
   by all segments enforces `ParseOptions.max_chunks` the same way for every
   allocator (`budget.take(n)` returns `False` and sets `truncated` once the
   budget runs out).
3. **Assemble** with a `LayoutAssembler`. It records each segment as a
   `HeapRegion`, stamps the segment's `arena_id` onto chunks that do not set
   one themselves, accumulates the standard coverage keys and builds the
   `HeapLayout`.

```python
from memdiver.heap import AllocatorKind
from memdiver.heap.model import ARENA_MAIN, REGION_MAIN_HEAP, Evidence, HeapArena
from memdiver.heap.segments import ChunkBudget, HeapSegment, LayoutAssembler

def parse_foo(memory, ctx, options):
    asm = LayoutAssembler(AllocatorKind.FOO, ctx.platform)
    budget = ChunkBudget(options.max_chunks)
    for arena, segments in discover_foo_arenas(memory, ctx, options):
        asm.add_arena(arena)            # e.g. HeapArena(0, ARENA_MAIN, va=...)
        for seg in segments:            # HeapSegment(..., kind=REGION_MAIN_HEAP)
            chunks, walked, skipped = walk_foo_segment(memory, seg, budget)
            asm.add_segment(seg, chunks, walked=walked, skipped=skipped)
        for free_list in foo_free_lists(memory, arena):
            asm.add_free_list(free_list)   # FreeList(..., arena_id=arena.arena_id)
    if budget.truncated:
        asm.mark_truncated(budget.max_chunks)   # adds the shared diagnostic once
    asm.evidence(Evidence("foo_magic", "arena magic matched", 0.9))
    return asm.build(version_hint=None)   # confidence defaults to walked / total
```

Use `asm.diagnose(message)` for anything you could not decode. `build()` takes
`extra_coverage` (allocator-specific keys, merged last), `extra_evidence` and an
explicit `confidence`.

Conventions:

- **Arena kinds.** `HeapArena.kind` is one of `ARENA_MAIN` (`"main"`),
  `ARENA_THREAD` (`"thread"`) or `ARENA_MMAP` (`"mmap"`, a pseudo arena that
  owns mmapped chunks). Allocator-specific strings are allowed when none fits.
- **Region kinds.** Reuse `REGION_MAIN_HEAP` (`"heap"`), `REGION_THREAD_HEAP`
  (`"thread_heap"`) and `REGION_MMAPPED_CHUNK` (`"mmapped_chunk"`) for the
  common cases. Allocator-specific kinds (`"arena"`, `"group"`, scudo
  size-class regions, ...) are allowed too.
- **`HeapArena.top_va`** is the address of the arena's `top` *field* (the slot
  inside the control structure, for ptmalloc2 `&arena.top`), not the top chunk.
  Put the top chunk's VA in `extra["top_chunk_va"]`. `va` is the control
  structure (e.g. `malloc_state`) when known, and `region_vas` lists the
  regions the arena owns.
- **`arena_id`** links chunks, regions and free lists to their arena.
  `HeapChunk.arena_id` and `HeapRegion.arena_id` are filled from the segment.
  Set `FreeList.arena_id` yourself, because bin `kind` / `index` repeat across
  arenas.
- **Standard coverage keys** (`HeapLayout.coverage`): `regions` (segment
  names, or hex VAs for nameless segments), `arenas` (count), `bytes_total`,
  `bytes_walked`, `bytes_skipped`, `bytes_uncaptured`, `chunk_count` and
  `truncated`.

The reference implementation is ptmalloc2: `heap/allocators/ptmalloc2.py`
(probe and parse orchestration), `ptmalloc2_walk.py` (chunk walker),
`ptmalloc2_bins.py` (tcache, fastbins and bins, `main_arena`),
`ptmalloc2_arenas.py` (thread-arena discovery),
`ptmalloc2_segments.py` (segments, fenceposts, `assemble_layout`) and
`ptmalloc2_mmapped.py` (mmapped-chunk scan).

## 4. Register a descriptor

```python
from memdiver.heap import AllocatorDescriptor, AllocatorKind, register_allocator

register_allocator(AllocatorDescriptor(
    kind=AllocatorKind.FOO,
    detect=detect_foo,
    parse=parse_foo,           # None = detect-only
    priority=45,               # dispatch order among equal scores
    levels=frozenset({"L0", "L1", "L2"}),
    partial=False,             # True: only part of the allocator is parsed
    heuristic=False,           # True: structure is guessed, not read
))
```

Be honest with `levels` / `partial` / `heuristic`. They are shown to the user in
every summary and as badges in the web UI.

**In-tree** allocators use a different path: add a module under
`heap/allocators/` that exports `DESCRIPTOR_OVERRIDES = {AllocatorKind.FOO:
(probe_foo, parse_foo)}`, and a `BuiltinSpec` row in `heap/builtin.py`.
`name_detector` then combines your probe with the name signals you add to
`NAME_SIGNALS` in `heap/detect.py`.

## 5. (Optional) out-of-tree via entry point

An installed package registers through the `memdiver.allocators` entry-point
group. The registry loads it once per process, right after the built-ins:

```toml
# pyproject.toml of your out-of-tree package
[project.entry-points."memdiver.allocators"]
# a module whose import calls register_allocator(...)
foo = "my_pkg.memdiver_allocator"
# ...or a callable that self-registers when invoked
# foo = "my_pkg.memdiver_allocator:register"
```

Discovery is additive and failure-isolated. A broken entry point is logged and
skipped. Because built-ins register *before* plugins load, and a plugin's
`register_allocator` call replaces by default, a plugin that reuses a built-in
kind replaces that built-in. Out-of-tree packages can only reuse existing kinds
(see step 1).

## 6. Test

Build the expected answer by hand, then check that the parser recovers it.
`tests/fixtures/synth_heap.py` is the pattern to follow:

- A builder writes the allocator's structures field by field from the upstream
  struct definitions and returns a `SynthHeap`: the region bytes plus the list
  of `ExpectedChunk(va, size, state, header_len, user_len, bin)` a correct
  parser must report. There is no allocation simulation, and the result is
  deterministic.
- `as_regioned_raw(tmp_path, [heap], modules=[...])` writes it as a
  `.gdb_raw.bin` + `.maps` pair (add module mappings to drive name detection),
  and `open_regioned(path)` opens it through `open_dump`.

```python
from memdiver.heap import analyze_heap
from tests.fixtures.synth_heap import as_regioned_raw, open_regioned

def test_foo_recovers_every_chunk(tmp_path):
    heap = foo_heap(base_va=0x7F00_0010_0000)          # your builder
    source = open_regioned(as_regioned_raw(tmp_path, [heap]))
    try:
        layout = analyze_heap(source, "foo")
    finally:
        source.close()
    got = [(c.va, c.size, c.state) for c in layout.chunks]
    assert got == [(c.va, c.size, c.state) for c in heap.chunks]
```

Cover at least:

- exact chunk boundaries, states and role runs
- 32-bit and big-endian, if the allocator supports them
- a corrupt header (the parser resyncs and reports a diagnostic)
- a negative control: `random_region()` must not be detected as your allocator,
  with a false-positive rate under 1 % for content probes
- registry isolation (see `tests/test_heap_registry.py` for the
  `restore_registry` fixture that snapshots and restores the registry).

Then run the surface parity tests (`tests/test_heap_surfaces.py`,
`tests/test_tools_heap.py`) and, if you have real captures, the opt-in
`MEMDIVER_REAL_HEAP_DUMPS` suite described in the
[heap workflows](../heap/workflows.md#check-the-parsers-on-your-own-captures).

## 7. Opting into allocator-aware reduction

`search-reduce` and `consensus-begin --allocator` only accept allocators whose
descriptor sets `reduce_ready=True`, because a wrong heap role there can mask
the key you are looking for. The flag defaults to `False`. Opt in only when:

- [ ] The parser follows the segment-based shape above (arenas, segments,
      `arena_id`, standard coverage keys).
- [ ] Synthetic tests cover every arena and segment kind it reports, including
      negative controls. Random bytes and look-alike regions are not
      detected, and no chunks are invented.
- [ ] The descriptor sets `reduce_ready=True`. For in-tree allocators, set it
      in a `BuiltinSpec` row of `heap/builtin.py`
      (`_spec(..., reduce_ready=True)`). For plugins, set it in
      `AllocatorDescriptor(..., reduce_ready=True)`.
- [ ] Nothing else: `cli/_shared.SEARCH_REDUCE_ALLOCATOR_CHOICES` is
      `auto` + `memdiver.heap.registry.reduce_ready_kinds()` + `off`
      (`tests/test_heap_registry.py` pins the built-in set).

`ptmalloc2`, `golang`, `cpython`, `segment_heap` and `nt_heap` are `reduce_ready` today.
ptmalloc2 (`heap/allocators/ptmalloc2*.py`) is the reference to follow.

The `user_data` heap policy (keep only chunk user data) has its own opt-in,
`user_data_ready=True` on the descriptor (`_spec(..., user_data_ready=True)`).
Set it only after a real-dump run showed every known key inside the kept
bytes. Record that run on `USER_DATA_ALLOCATORS` (`app/_pipeline_heap.py`, now
derived from the flag). Then flip the kind's row in `USER_DATA_DECISION`
(`tests/test_heap_allocator_vocab_parity.py`). Today: ptmalloc2, golang,
cpython, segment_heap, nt_heap.

## 8. (Optional) pointer-alignment objects and a summary census

Two more descriptor hooks let the rest of MemDiver use your allocator without
naming it. Both default to "nothing special".

**`object_provider`** — sibling alignment (`engine/pointer_alignment.py`)
pairs pointer targets by the object that holds them. By default a layout's
chunks are the objects (`HeapLayoutObjects`: user-data extent and state, plus
a 16-byte size slack for malloc rounding). A layout without chunks knows no
object. Register a hook when your allocator knows better, e.g. exact size
classes or objects that start past a pre-header:

```python
class FooObjects:
    def __init__(self, layout):
        self._layout = layout

    def object_at(self, va):           # -> ObjectExtent | None (None: unknown to Foo)
        from memdiver.engine.pointer_alignment import ObjectExtent  # engine builds on heap
        chunk = self._layout.chunk_at(va)
        return None if chunk is None else ObjectExtent(chunk.user_va, chunk.user_len,
                                                      chunk.state.value)


def foo_object_provider(layout: HeapLayout, ctx: DetectContext):
    return FooObjects(layout) if layout.chunks else None   # None = the default
```

*ctx* is the `DetectContext` the layout was analysed in, so a structure your
parser cached there (`context_cache`) is reused instead of parsed again.
In-tree, export `OBJECT_PROVIDERS = {AllocatorKind.FOO: foo_object_provider}`
from the parser module (`heap/builtin.py` picks it up). A plugin passes
`AllocatorDescriptor(..., object_provider=foo_object_provider)`. References:
`golang.go_object_provider` (validated `mspan` slots, exact size classes) and
`cpython.cpython_object_provider` (the `PyObject` extent past the GC header).
The Windows heaps register none: their blocks are ordinary chunks.

**`census_blocks`** — `memdiver heap summary` prints allocator-specific
coverage after the size histogram. The JSON payload carries your
`layout.coverage["foo"]` unchanged. For the text report, add a function that
turns it into a `CensusBlock` and returns `None` when the key is absent:

```python
from memdiver.heap.model import CensusBlock, CensusTable, census_hex

def census_block(coverage) -> Optional[CensusBlock]:
    census = coverage.get("foo")
    if not isinstance(census, dict):
        return None
    facts = (("Arenas", f"{census.get('arenas')}"),      # "  Arenas:   3"
             ("", f"{census.get('note')}"))               # unlabelled line
    rows = tuple((census_hex(a.get("va")), a.get("chunks"))
                 for a in census.get("arena_list", []))
    return CensusBlock("Foo heap", facts, (CensusTable(("ARENA", "CHUNKS"), rows),))
```

One generic renderer (`cli/heap.render_census_block`) prints the title, each
fact as `  Label:   value` (labels padded to `Explained:`), and every table
that has rows (an optional `title=` goes above it). Export
`CENSUS_BLOCKS = {AllocatorKind.FOO: (census_block,)}` in-tree, or pass
`census_blocks=(census_block,)` on the descriptor. Blocks print in
`AllocatorKind` order, and a descriptor's own blocks print in tuple order
(`nt_heap` lists its census, then the composed `windows_heaps` block). Keep the facts free of key
material, as every existing census is.

## 9. Heap-block methods: window refinement

The Android Scudo `search-reduce` (`app/tools_pipeline_android.py`) cuts its
kept blocks down to key windows with `engine/chunk_window_refine.py`. The
refinement does not depend on the allocator. It reads only the
`per_dump_chunks` of the consensus: objects with `.data`, `.user_va` and `.sig`
(see its `ChunkSource` protocol). Thus another heap-block method needs no code
for it, but it needs evidence. Turn refinement on by default for a method only
when a real corpus of that allocator shows all of these points. The ground
truth is a key log or secrets that an oracle verified.

- [ ] Each secret of the unrefined run is still inside a region of the refined
      run, for each choice of reference.
- [ ] The same is true with `entropy_filter=False`.
- [ ] The offsets of the secrets inside their blocks are known, also unaligned
      offsets. BoringSSL stores TLS secrets at a 49-byte stride. A unit test in
      `tests/test_chunk_window_refine.py` covers such a layout.

Scudo refines by default. The CLI `search-reduce` (`--no-window-refine`,
`--no-entropy-filter`) and the MCP tool `search_reduce_scudo` (`window_refine`,
`entropy_filter`) can turn it off. The pipeline run (web UI, `pipeline run`,
MCP `pipeline_run`) always refines. The table shows the evidence from
2026-12-01. Each dump of each corpus was the reference once, and an exact search
for the key log of the run gave the ground truth.

| Corpus (10 runs) | Windows for each reference: unrefined / refined / no entropy check | Per-run key occurrences over all references: unrefined → refined, no entropy check |
|---|---|---|
| OpenVPN, Galaxy S20+ | 163 k / 19.7 k / 29.2 k | 80 → 80, 80 |
| OpenVPN, Galaxy S20+ (second set) | 163 k / 19.6 k / 29.1 k | 80 → 80, 80 |
| OpenVPN, Android emulator | 166 k / 19.0 k / 28.2 k | 80 → 80, 80 |
| Toy `malloc(32)` secret, emulator (8 runs) | 2.7 k / 1 / 8 | 8 → 8, 8 |

On the S20+ set, brute-force with the OpenVPN oracle verified the same 3 keys
for each reference before and after refinement. The static tls-crypt key of
OpenVPN is the same in each run, and refinement drops it by design. Snapchat on
a Galaxy S20+ has ten 3.3 GB dumps with 32-byte TLS 1.3 secrets. There,
refinement cut about 19 M windows to about 70–100 k and kept each secret that
the oracle verified (prototype measurement). The test
`test_unaligned_secrets_at_a_49_byte_stride_all_survive` covers the unaligned
49-byte-stride layout.
