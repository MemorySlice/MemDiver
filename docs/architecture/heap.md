# heap/

The allocator layer builds a `HeapLayout` from a dump source. The layout holds
the regions, chunks, and free lists the parser can recover. It also records
detection evidence, diagnostics, and the byte roles the parser can classify. For the researcher view, see
[Heap analysis](../heap/index.md).

## Module map

| Module | Responsibility |
|---|---|
| `heap/model.py` | Plain data types: `AllocatorKind`, `ChunkState`, `HeapRole` (stable `IntEnum` values), `HeapChunk`, `HeapRegion`, `FreeList`, `Evidence`, `HeapArena`, `HeapLayout` (`chunk_at`, `role_runs`, `role_counts`, `to_dict`, `arenas`). It also defines the arena kinds `ARENA_MAIN` / `ARENA_THREAD` / `ARENA_MMAP` and the shared region kinds `REGION_MAIN_HEAP` / `REGION_THREAD_HEAP` / `REGION_MMAPPED_CHUNK`. Chunks, regions and free lists carry an optional `arena_id`. |
| `heap/segments.py` | The shared parser shape: `HeapSegment` (one contiguous range of an arena, walked from `walk_start`), `ChunkBudget` (`max_chunks` across all segments), `LayoutAssembler` (stamps `arena_id`, accumulates the standard coverage keys, builds the `HeapLayout`), the shared truncation diagnostic |
| `heap/platform.py` | `TargetPlatform` (os, arch, pointer size, endianness, *how we know*) and `memory_map_of` → `MappedRegion` list, read from the MSL header and region blocks, the ELF core `e_machine` + NT_FILE, or `.maps` names. Falls back to `ASSUMED_PLATFORM` (x86_64 LE) and never raises. |
| `heap/memory.py` | `VaMemory`: reads by virtual address over any source. `strip_tag` (arm64 TBI) |
| `heap/registry.py` | `AllocatorDescriptor`, `DetectContext`, `DetectScore`, `ParseOptions`, `register_allocator`, `run_detector`, and the `memdiver.allocators` entry-point group |
| `heap/detect.py` | Name / module / OS signals per allocator. `detect_allocator` ranks every registered detector into a `DetectionResult` |
| `heap/builtin.py` | The built-in descriptors (`BUILTIN_SPECS`): priority, levels, `partial` / `heuristic`. `name_detector` combines name signals with each parser's content probe |
| `heap/analyze.py` | `analyze_heap`, the single facade: detect, parse, fall back, annotate, cache |
| `heap/allocators/` | One parser module per allocator family. Each exports `DESCRIPTOR_OVERRIDES = {kind: (probe, parse)}`. |
| `heap/allocators/ptmalloc2_walk.py` | ptmalloc2 / dlmalloc boundary-tag walker: geometry and flavours, paged reads, the chunk-header walk with resync and fencepost detection, and the per-chunk slot model |
| `heap/allocators/ptmalloc2_bins.py` | ptmalloc2 free-list decoding: tcache (plain / safe-linked), fastbins, unsorted / small / large bins, and locating `main_arena` in glibc's writable data |
| `heap/allocators/ptmalloc2_segments.py` | ptmalloc2 / dlmalloc segment bookkeeping: `WalkSpan`, glibc fencepost detection, the main arena (arena 0) and its `heap` segments, `assemble_layout` |
| `heap/allocators/ptmalloc2_arenas.py` | ptmalloc2 thread-arena discovery: the `main_arena.next` ring, or a `heap_info` scan of `HEAP_MAX_SIZE`-aligned anonymous maps. It yields arenas 1..n with their `thread_heap` segments |
| `heap/allocators/ptmalloc2_mmapped.py` | ptmalloc2 mmapped-chunk scan: page-granular search of captured, writable, anonymous, non-heap / non-stack regions for `{prev_size, size \| IS_MMAPPED}` headers. Hits become in-use `mmapped_chunk` segments of a pseudo arena of kind `mmap` |

Consumers outside the package:

| Module | Uses the layer for |
|---|---|
| `app/tools_heap.py` | The six `heap.*` producers (`detect`, `summary`, `chunks`, `chunk_at`, `free_lists`, `roles`) behind the CLI (`cli/heap.py`), web (`api/routers/heap.py`) and MCP tools |
| `engine/consensus_heap.py` | Projecting N layouts into slab coordinates (`ConsensusHeap`, `HeapRoleRuns`, `HeapChunkIndex`, `heap_roles.npz`) |
| `engine/consensus_service.py` | `build_consensus(..., allocator="auto")` attaches `cm.heap` |
| `engine/candidate_heap.py` | Heap annotations and role filtering in `reduce_search_space` |
| `app/_pipeline_heap.py` | Persisting `heap_roles.npz` and the `"heap"` block of `consensus.json`, and loading them back for the reduce stages |
| `engine/heap_hits.py` | The `heap` annotation of `locate_key` hits |

## Data flow

The figure shows the three phases: detect the allocator, parse the heap with
a fallback, and use the layout.

:::{figure} ../_static/figures/architecture/heap_dataflow.svg
:alt: Three phase bands, read from left to right. The Detect band goes from top to bottom. A DumpSource (an .msl file, an ELF core, a raw dump, or an image process view) goes to analyze_heap, the facade with an LRU cache. analyze_heap first builds a DetectContext of the source (step 1). Its fields platform, regions, modules and memory are computed lazily. detect_in_context (step 2) skips the detectors when an allocator hint is given. Otherwise run_detector scores each entry of registered_allocators(), with an OS gate and a clamp to the range 0 to 1. The result is a ranked DetectionResult with the score 1 minus (1 minus names) times (1 minus probe). The Parse band goes from bottom to top. _attempt_order lists the hint, or the candidates with a positive score in rank order, plus generic. The allocator-specific desc.parse(ctx.memory, ctx, ParseOptions) runs for each attempt. A diamond asks whether the layout is usable (step 3): it has chunks, or for libmalloc regions. If not, a dashed fallback arrow goes back to parse the next candidate. If yes, the result is a HeapLayout with chunks, free lists and coverage, drawn with a small strip of header, user data and freed bytes. A note says that when no layout is usable, the first layout a parser returned is used. The Use band fans the HeapLayout out to HeapLayout.role_runs (step 4), app/tools_heap (the CLI, web and MCP heap producers), heap_hits (annotates locate-key and keyfinder hits) and pointer_alignment (heap objects as pointer targets). role_runs feeds compute_consensus_heap (step 5), which runs analyze_heap once per dump and is called by build_consensus. Its cm.heap goes to write_consensus_heap in app/_pipeline_heap, which writes the files heap_roles.npz and consensus.json["heap"]. reduce_search_space reads the heap runs and applies metadata_mask and user_data_mask, and writes candidates.json whose regions carry a heap block. A legend names allocator-specific boxes, input and output, files on disk, the fallback route, and header, user data and freed bytes.
:width: 100%
:align: center

Data flow of the heap layer: detect, parse with fallback, then use the layout.
:::

The numbers in the figure match the steps below.

1. **Source → context, platform and memory map.** `analyze_heap` first wraps
   the source in a `DetectContext`. Its lazy `platform` field calls
   `platform_of`, which asks each source in the way that source can answer. `memory_map_of` returns one `MappedRegion` shape
   (`va, size, perms, name, module_path, captured`) whatever the format.
2. **Detect.** `DetectContext` computes each field on first use, so a detector
   that only needs region names never builds a `VaMemory`. A built-in detector
   scores name signals (weights summed, capped at 1.0) and combines them with
   its parser's content probe as independent evidence:
   `1 − (1 − names) · (1 − probe)`. `run_detector` clamps scores to `[0, 1]`
   and turns a raising detector into a 0 score with a `detector_error`
   evidence line, so one bad plugin cannot break detection. It is also the
   one OS check. A descriptor whose `os_family` (`linux`, `windows`, `any`)
   does not match the source scores 0, and MemDiver does not call its
   detector (no memory read). The source is Windows when `ntdll.dll` is mapped or the
   platform says `windows` (`DetectContext.is_windows`), else `linux`. On a
   Windows process the Linux allocators (ptmalloc2, dlmalloc, scudo,
   mallocng, jemalloc) get one `os` evidence line. Off Windows, the Windows
   heaps (segment_heap, nt_heap) get the `winheap` line `ntdll.dll absent and
   platform is not windows`. The registry applies no OS check to `golang`,
   `cpython`, `libmalloc`, and `generic`. The `libmalloc` parser itself
   requires a macOS target.
3. **Parse with fallback.** `analyze_heap` tries the hinted allocator, or else
   every candidate with a positive score in rank order. It appends
   `generic` if that parser is absent from the list. A layout is usable when it has chunks. A libmalloc layout is also
   usable when it has regions. The first usable layout wins. If no layout
   meets these conditions, MemDiver uses the first layout returned by a parser.
   Every attempt is recorded in
   `coverage["analysis"]`.
4. **Role runs.** `HeapChunk.role_segments` paints default layers (slack, then
   header, then user or free data, or `top` / `allocator_meta` for a whole
   chunk) and then the parser's `roles` overrides on top. An example override
   is the tcache `next` / `key` words as `FREE_LINK`. `HeapLayout.role_runs`
   clips these to a window, never lets them overlap, and coalesces adjacent
   equal runs.
5. **Consensus projection.** See [below](#consensus-projection).

## Registry and plugin contract

```python
@dataclass(frozen=True)
class AllocatorDescriptor:
    kind: AllocatorKind
    detect: Callable[[DetectContext], DetectScore]
    parse: Optional[Callable[[VaMemory, DetectContext, ParseOptions], HeapLayout]] = None
    priority: int = 0
    levels: FrozenSet[str] = frozenset({"L0"})
    partial: bool = False
    heuristic: bool = False
    reduce_ready: bool = False
    opt_in: bool = False
    os_family: str = "any"            # "linux" / "windows" / "any"
    user_data_ready: bool = False
    object_provider: Optional[Callable[[HeapLayout, DetectContext], Optional[ObjectProvider]]] = None
    census_blocks: Tuple[Callable[[Mapping[str, Any]], Optional[CensusBlock]], ...] = ()
```

- The registry is keyed by `AllocatorKind`. Registering a kind that is already
  present **replaces** it, so a plugin can override a built-in. Built-ins
  register with `replace=False`, so a plugin registered earlier is never
  overwritten.
- `registered_allocators()` sorts by descending `priority` and breaks ties by
  registration order. The built-in specifications in `heap/builtin.py` define
  the priorities.
- Loading is lazy and happens once per process: built-ins first, then
  `load_entry_point_registrations("memdiver.allocators")`. An entry point that
  resolves to a module is imported, and one that resolves to a callable is
  invoked.
- `parse=None` declares a detect-only allocator. `analyze_heap` records
  `no parser registered` and moves on.
- `partial` / `heuristic` / `levels` are surfaced verbatim in every summary
  payload and in the UI badges.
- `reduce_ready` opts an allocator in to heap-aware candidate reduction
  (`search-reduce`, `consensus-begin --allocator`). It defaults to `False`.
  `reduce_ready_kinds()` lists the opted-in kinds in priority order (today:
  `golang`, `cpython`, `ptmalloc2`, `segment_heap`, `nt_heap`).
  `cli/_shared.SEARCH_REDUCE_ALLOCATOR_CHOICES` is derived from it.
- `user_data_ready` opts an allocator in to the `user_data` heap policy.
  `user_data_kinds()` lists them in `AllocatorKind` order (today: `ptmalloc2`,
  `golang`, `cpython`, `segment_heap`, `nt_heap`), and `USER_DATA_ALLOCATORS`
  (`app/_pipeline_heap.py`) is that value. `os_family` (default `any`) is the
  OS check above. `windows_heap_kinds()` (the `windows` ones) is
  `engine/pointer_alignment.WINDOWS_HEAP_KINDS`.
- `object_provider` is the allocator's object view for sibling pointer
  alignment: `engine/pointer_alignment._objects_of` looks it up with
  `object_provider_hook(layout.allocator)` and never names an allocator. A hook
  returning `None` (or none registered) means the layout's chunks bound the
  objects (`HeapLayoutObjects`). Registered today: `golang`
  (`GoHeapObjects` over the validated mspan slots of the context's cached Go
  heap) and `cpython` (`CPythonHeapObjects`). `windows_heap_bounded_member`
  resolves its provider the same way. `windows_heap_kinds()`, asked per call,
  decides which layouts count as a Windows heap.
- `census_blocks` turn `HeapLayout.coverage` entries into `CensusBlock`s
  (`heap/model.py`: title, `(label, value)` facts, `CensusTable`s) for the
  `memdiver heap summary` text report. `census_builders()` lists them in
  `AllocatorKind` order and `cli/heap.render_census_block` is the one renderer.
  Built-ins: `cpython.census_block`, `segheap_census.census_block`,
  `ntheap.census_block`, `winheap_composite.census_block` (on `nt_heap`). The
  JSON payload is the coverage dict itself, so web and MCP are unaffected.
  In-tree parser modules export both hooks as `OBJECT_PROVIDERS` /
  `CENSUS_BLOCKS` maps beside `DESCRIPTOR_OVERRIDES`.
- The user-facing allocator lists derive from the registry too:
  `registered_kinds()` (enum order) gives the CLI `--allocator` choices, and
  `describe_allocators()` the lists in the MCP tool descriptions and API help
  text. Only the frontend lists are hand-written, pinned by
  `tests/test_heap_allocator_vocab_parity.py`.
- A parser returns one `HeapLayout`. Besides chunks, regions and free lists it
  may fill `HeapLayout.arenas` (a tuple of `HeapArena`: `arena_id`, `kind`,
  `va` of the control structure, `top_va` = address of the arena's `top`
  field, not the top chunk, `region_vas`, `extra`), and tag chunks, regions and
  free lists with the owning `arena_id`. Parsers built on
  `heap/segments.LayoutAssembler` get this, and the standard coverage keys
  (`regions`, `arenas`, `bytes_total`, `bytes_walked`, `bytes_skipped`,
  `bytes_uncaptured`, `chunk_count`, `truncated`), for free.

See [Adding an allocator](../contributing/adding_allocator.md) for a worked
plugin.

## Caching

`analyze_heap` keeps a process-wide LRU of 8 layouts (`CACHE_SIZE`), keyed by
the resolved dump path, `st_mtime_ns`, `st_size`, the source's region-filter
note, the allocator hint, `base_va`, `max_chunks` and `regions`. It follows the
same pattern as `app/reader_cache.py`.

- A source that cannot be stat'ed is not cached, and neither is a pathless
  source.
- Encrypted sources, whether keyed or locked, **bypass** the cache. A layout
  derived from decrypted bytes must never be served to a caller without the key.
- Cached layouts are shared objects, so treat them as read-only.
  `clear_heap_cache()` drops every entry.

The frontend keeps its own cache. See [UI layer](#ui-layer).

## Coordinate spaces

Three coordinate systems meet in the heap layer. Mixing them up is the most
common bug.

The figure shows one key byte in an `.msl` with three different offsets, one
per byte view, and the address spaces of a full RAM image.

:::{figure} ../_static/figures/architecture/byte_views.svg
:alt: Two bands. The top band shows one .msl file in three byte views, stacked as byte strips with thin lines joining the same page in each view. The raw view is the file bytes: a file header, the header of region 1, the page data of the pages at 0x10000 and 0x11000, the header of region 2, and the page data of the page at 0x16000. The va view is sparse: its offset is the VA minus the first mapped VA, and it keeps holes. It shows the captured pages 0x10000 and 0x11000, the NotResident page 0x12000, the Failed page 0x13000, the Unmapped page 0x14000, a gap between the regions, and the captured page 0x16000. A brace says that the NotResident, Failed and Unmapped pages have no bytes in the file. The vas view packs the captured runs end to end, with the same offsets as MslVasLayer: pages 0x10000, 0x11000 and 0x16000. One key byte is marked in all three views and joined by a line. Its numbers are file offset 0x2480 in raw, VA 0x16240 and va offset 0x6240 in va, and vas offset 0x2240 in vas. A double arrow between the va and vas numbers is labelled VaMemory.va_to_view_offset and view_offset_to_va. A box explains the slab offset of the consensus: the rows of cm.msl_layout, (slab_offset, page_size, [va per dump]), map one slab offset to one VA in each dump. A note says that keys scan defaults to --view va for an .msl, and verify --offset defaults to vas, so an offset must be given in the view it came from. The bottom band shows the Location spaces of an .mdview of a full RAM image: kernel_va (--view kernel) and process_va (--view process --pid) go through a page-table walk to physical (--view physical), and the physical address goes to an offset in the image file. A line of text says that memdiver image translate VIEW VA, or --offset with --coordinate va or vas, returns pa and image_offset. All numbers are an example with 0x1000-byte pages.
:width: 100%
:align: center

The same byte has a different offset in each view, so always name the view of an offset.
:::

| Space | Who uses it | Notes |
|---|---|---|
| **Virtual address (VA)** | Parsers, `HeapLayout`, `HeapChunk.va`, free-list pointers | What the allocator itself stores. Kernel-half VAs (≥ 2⁶³) are kept as `uint64` so they still sort. |
| **View offset** | Producers (`view_offset` columns), the hex viewer, `locate-key` offsets | Offset in a byte view: `vas` (dense captured memory), `raw` (the file), `va` (sparse VA view of an `.msl`). `VaMemory.va_to_view_offset` / `view_offset_to_va` translate. |
| **Slab offset** | Consensus, `HeapRoleRuns`, `HeapChunkIndex`, candidates | Index into the consensus vector. Aligned builds map via `cm.msl_layout` rows `(slab_offset, page_size, [va_per_dump])`, and flat builds via each source's `vas` runs. |

`VaMemory` reads by VA in three modes:

- **Sparse `va` view** (`.msl`) through `read_range_with_validity`. A page the
  dump never captured yields `None` instead of zero filler.
- **Dense `vas` projection** (gcore, gdb/lldb regioned raw), after checking that
  the whole range lies in contiguous captured runs.
- **Flat** (`RawDumpSource`, or any source with an explicit `base_va`):
  `offset = va - base_va`.

Every read returns exactly `n` captured bytes or `None`. Parsers treat `None`
as "not captured" and skip ahead, recording that in `coverage`.

## Consensus projection

`engine/consensus_heap.compute_consensus_heap(cm, sources, allocator)`:

1. Builds one VA → slab map per dump. Aligned builds use their `msl_layout`
   rows. Flat builds clip the source's captured `vas` runs to the slab, and a
   dump with no VA map is not projected. When no dump has a VA map, the result
   is `ConsensusHeap.unavailable("no_va_coordinate")`.
2. Projects each dump's `role_runs` through its map into `(starts, lengths,
   roles)` pieces.
3. Merges the pieces with run-based numpy interval arithmetic (nothing loops
   per byte). A byte takes role *R* when every dump with a non-`NONE` role there
   agrees, and is `MIXED` otherwise. `agree` counts the dumps whose role equals
   the anchor's (the first projected dump), `NONE` included.
4. Projects the anchor's chunks into a `HeapChunkIndex`
   (`slab_starts, sizes, states, agree`).

Bytes no dump assigns a role are not stored. `HeapRoleRuns.window` paints them
with `fill`, which is `NONE` for a computed result and `UNCOVERED` for an
unavailable one. `save_heap_npz` / `load_heap_npz` persist runs and chunks
together in `heap_roles.npz`, with the chunk arrays under a `chunk_` key prefix.

`engine/candidate_heap.py` consumes the runs and chunk index:
`region_heap_annotation` builds the `CandidateRegion.heap` block, and
`metadata_mask` plus `heap_score_adjustment` implement `mask`. The heap layer
is imported only when a caller passes heap runs, so `candidate_pipeline` stays
heap-free under `off`.

`aligned_window_from_vector` adds `heap_status`, `heap_roles` (one role code
per byte, parallel to `classes`, where `255` = uncovered) and a `heap_role_names`
legend whenever the consensus vector carries heap roles.

## UI layer

The heap mode is described from the user's side in the
[web UI tour](../user_guide/web_ui_tour.md#heap-mode). Its architecture:

- **App mode.** `APP_MODES = ["verification", "exploration", "heap"]` in
  `stores/app-store.ts`. Heap mode is exploration plus the heap panels, so
  every consumer that checks for "not verification" treats it like exploration.
  `useHeapModeLayer` mirrors "heap mode and an active dump" into the heap store
  and turns the layer off again when the mode or dump changes. It switches
  an MSL capture from `raw` to `vas` on entry without changing the saved
  view preference.
- **`stores/heap-store.ts`** holds per-dump state (detection, summary, a
  chunk-page cache keyed by filters, view and page, free lists, `layerEnabled`,
  `selectedChunk`). It fetches through `api/heap.ts` (`/api/heap/*`). A
  per-dump generation counter turns a response that arrives after an allocator
  change into a no-op, so a stale answer cannot overwrite the new one.
- **Role windows.** The hex layer is deliberately *not* a set of
  `highlightedRegions`. The left-walk lookup in `highlight-utils` collapses on
  a 100 KiB top chunk. Instead the store fetches `/api/heap/roles` in windows
  aligned to `HEAP_ROLE_WINDOW_SIZE` (64 KiB), keyed by
  `(dumpPath, view, windowStart)`, and keeps at most `HEAP_MAX_ROLE_WINDOWS`
  (48) of them. Every window arrival bumps `roleWindowsVersion`, which is the
  single value a viewer subscribes to.
- **Binary-search lookup.** `utils/heap-roles.ts` indexes each window's
  sorted, non-overlapping runs. The run covering a byte is the last one whose
  start is ≤ the byte, found with one `upperBound` (O(log n)). The answer is
  one packed number per byte: the role code in the low byte, OR-ed with
  `HEAP_CHUNK_START_BIT` (`0x100`) at a chunk start. The memoised `HexRow`
  therefore allocates nothing per cell.
- **Ground classes.** Roles map to `heap-header`, `heap-user`, `heap-freelink`,
  `heap-free`, `heap-meta`, `heap-top` and `heap-slack`, which are registered
  in `components/hex/ground-classes.ts` with rules in `styles/hex.css` and
  `--md-hl-heap-*` tokens for the light, dark and high-contrast themes in
  `styles/globals.css`. The chunk-start tick (`heap-chunk-start`) is a
  box-shadow, not a ground, so it combines with any role color. `HexRow` asks
  the heap layer only after the existing highlights.
- **Panels.** `HeapOverview` (side tab), `HeapPanel` (bottom tab: chunk table,
  size histogram, free lists, chunk inspector) and `HeapLegend` /
  `HeapLayerToggle` in the hex toolbar. Navigation goes through
  `heap-navigation.ts`. A `view_offset` goes straight to
  `hex-store.scrollToOffset`, and a bare VA is first translated by
  `/api/heap/chunk-at`.
- **i18n.** Every string lives in the `heap` namespace
  (`i18n/locales/en/heap.json`).

- **Consensus overlay.** `OVERLAY_RENDER_MODES` gains `"heap"`, which
  paints the aligned window's `heap_roles` with the same ground classes plus
  `heap-mixed` for bytes the dumps disagree on. It is disabled, with a
  localized reason, whenever `heap_status` is not `ok`. `OverlayByteInspector`
  shows the inspected byte's role. The candidate table adds chunk-state,
  residual and offset-in-chunk columns when candidates carry a `heap` block,
  and `HeapPolicySelect` sets `heap_policy` in the candidate filters and the
  pipeline's search-reduce thresholds.

## Runtime-specific layouts

The [Go heap parser](../heap/go_allocator.md) validates captured
`mspan` records and caches the result in the detection context. Detection,
chunk enumeration, and the Go object provider share that result. The layout
generator reads runtime definitions from Go toolchains. Parsing a capture
uses the generated profiles and does not require a Go toolchain. Beyond the
heap parse, the Go runtime metadata (`runtime.firstmoduledata`, types, itabs)
types and labels live slots. The `go_heap` pipeline method uses it to pair
slots across processes and to decide whether `--method auto` may pick it. See
[Go runtime allocator](../heap/go_allocator.md) and, for the heap methods built on the
registry (`scudo`, `windows_heap`, `go_heap`),
[Heap analysis](../heap/index.md).

The [macOS libmalloc parser](../heap/libmalloc_allocator.md) uses
captured VM tags for region attribution and reads block metadata for supported
Small regions.
