# Go runtime allocator

MemDiver parses the heap of a 64-bit Go process from the dump alone, without
symbols. Go organizes its heap into fixed-size regions called *arenas*. To
allocate objects, the runtime groups consecutive pages into *spans* and divides
each span into object slots. MemDiver identifies these structures in the dump
and determines the allocation state of each slot. It also reads the Go runtime
metadata to name and rank the slots.
The `go_heap` heap method uses this parse to compare heap slots, not addresses,
across dumps of separately started Go processes. Live and freed slots both take
part.

Go, Scudo and Windows use the same [block consensus engine](block_consensus.md).
The [heap overview](index.md) compares the heap methods.

## How the Go heap is organized

This section describes the parts of the Go runtime allocator that MemDiver reads
(`runtime/mheap.go`, `mcentral.go`, `mbitmap.go`, `sizeclasses.go`). MemDiver
reads 64-bit runtimes of Go 1.18 to 1.26 on amd64 and arm64. It reads a newer
minor release with the newest layout.

### Arenas and pages

The Go heap is in **arenas**. An arena is a 64 MiB region of anonymous `rw-`
memory (4 MiB on 64-bit Windows, `heap_arena_bytes()`). On amd64 the runtime
asks the kernel for arenas at fixed *hint* addresses `i<<40 | 0x00c0<<32`. On
arm64 the hint is `i<<40 | 0x0040<<32`, with `i ≤ 127`. An arena is cut into
8 KiB **pages** (`PAGE_SIZE = 8192`).

Up to Go 1.25, the heap usually starts at `0xc000000000`. Go 1.26 randomizes
the heap base, so automatic detection and `--method auto` usually miss it.
Select `--allocator golang` or `--method go_heap` explicitly.

The runtime keeps one `heapArena` record for each arena. MemDiver reads two of
its fields:

- `spans`: one `*mspan` pointer for each page of the arena (8192 entries for a
  64 MiB arena). Every page of an in-use span points at the record of that span.
- `pageInUse`: one bit for each page. The bit is set on the first page of each
  in-use span. MemDiver uses it as a coverage check.

The offset of `spans` in `heapArena` changes with the release:

| Release | Fields before `spans` | Offset of `spans` |
|---|---|---|
| go1.18, go1.19 | a 2 MiB `bitmap` | +2097152 |
| go1.20, go1.21 | a 1 MiB `bitmap` and the `noMorePtrs` bitmap | +1064960 (amd64) |
| go1.22 and later | none (`pageInUse` follows at +65536) | 0 |

MemDiver reads the offset from generated layout data. It never uses a constant
that is typed by hand.

### Spans (`runtime.mspan`)

A **span** is a run of `npages` contiguous pages that the runtime manages as one
unit. The span descriptor, `runtime.mspan`, is **not in the arena**. The runtime
allocates it from a separate fixed-size allocator in other anonymous memory.
The table shows the fields that MemDiver decodes, with the go1.22 to go1.25
offsets. Every layout is generated from DWARF.

| Field | Offset (go1.22–1.25) | Meaning |
|---|---|---|
| `startAddr` | +24 | first byte of the span (page-aligned, in an arena) |
| `npages` | +32 | number of 8 KiB pages |
| `freeindex` | +48 (u16) | allocation cursor: every slot below it is allocated |
| `nelems` | +50 (u16) | number of slots |
| `allocBits` | +64 (pointer) | bitmap, one bit per slot (1 = allocated at the last sweep) |
| `allocCount` | +96 (u16) | allocated slots (validation only) |
| `spanclass` | +98 (u8) | size class and `noscan` bit |
| `state` | +99 (u8) | 0 dead (`mSpanDead`), 1 in use, 2 manual |
| `elemsize` | +104 | slot size in bytes |
| `limit` | +112 | end of the slot data |

`startAddr` (+24) and `npages` (+32) have the same offsets in every supported
layout. The other offsets move between releases. For example, go1.18 to go1.20
use 8-byte `freeindex` and `nelems` at +48 and +56. They also put `allocBits` at +72.
go1.21 moves `allocCount`, `spanclass`, `state`, `elemsize` and `limit` by 8
bytes. MemDiver does not read `gcmarkBits`.

There are three kinds of span:

| Kind | Size class | Contents |
|---|---|---|
| small | ≥ 1 | `nelems` slots of equal size |
| large | 0 | one object, `elemsize` equals the span size |
| manual | (state 2) | goroutine stacks or GC work buffers, no object slots |

MemDiver never pairs a manual span.

### Size classes, span classes and `noscan`

Go rounds every small allocation up to one of **68 size classes**. The classes
are 0 (large), 8, 16, 24, 32, 48, 64, 80, 96, 112, 128, and more, up to 32768
bytes (`MAX_SMALL_SIZE`). Each class has a fixed span size (`class_to_allocnpages`).
Size class 10 is 128 bytes in a one-page span. The `spanclass` byte holds the
size class and one more bit:

```text
spanclass = sizeclass << 1 | noscan        sizeclass = spanclass >> 1, noscan = spanclass & 1
```

`noscan = 1` means that the objects contain no pointers. The GC does not scan
them. From Go 1.22, they have no pointer bitmap and no malloc header. Thus span
class **21** is size class 10 (128 bytes) with `noscan` set. Figure 1 shows how
the byte is divided.

:::{figure} ../_static/figures/heap/go_spanclass.svg
:alt: The spanclass byte 21 drawn as the eight bits 00010101. Bits 7 to 1 are the size class, 10, which maps to 128 bytes per slot, one 8 KiB page and 64 slots. Bit 0 is the noscan bit, which marks pointer-free objects with no pointer bitmap and no malloc header. A note says that 20 is size class 10 scan and 21 is size class 10 noscan.
:width: 80%

Figure 1. The span class byte holds the size class in bits 7–1 and the `noscan` flag in bit 0.
:::

The span geometry changes with the release (`SpanGeometry`):

| Geometry | Releases | Rule |
|---|---|---|
| legacy | Go ≤ 1.21 | `nelems = span_bytes // elemsize` |
| allocheaders | 1.22–1.25 | A scan span with `elemsize ≤ 512` keeps the last `span_bytes/64` bytes for the pointer bitmap. A scan object over 512 bytes starts with an 8-byte **malloc header**, a `*_type` pointer. |
| greentea | 1.26 | Also keeps 128 bytes of inline mark bits in every small span with `16 ≤ elemsize ≤ 512`, scan and `noscan`. |

`limit` is `start + (N // e) * e` up to Go 1.22, and `start + nelems * e` from
Go 1.23. Here N is the span size in bytes and `e` is `elemsize`. MemDiver
accepts both formulas.

### Slots and their allocation state

Slot `i` of a small span starts at `startAddr + i * elemsize`. The runtime
allocates by moving `freeindex` through the span. It skips the slots that have
their `allocBits` bit set. A sweep replaces `allocBits` with the mark bits and
resets `freeindex`. The MemDiver rule (`GoSpan.slot_state`) follows from this:

```text
manual span                           -> unknown
index < freeindex                     -> allocated
allocBits byte not captured           -> unknown
allocBits bit (index) == 1            -> allocated
allocBits bit (index) == 0            -> free
```

A **free** slot is memory that the program released. Its bytes keep their last
contents. The runtime does not clear them, and MemDiver does not clear them.

### Freed spans and span-less pages

When the runtime frees a full span, its pages go back to the page heap. The
`state` of the span record becomes `mSpanDead`. The runtime **never clears the
`heapArena.spans` entries**, and every page of an in-use span points at that
span. Thus the table can prove that a resident arena page with no in-use span is
free. MemDiver classifies each such page from its table entry
(`golang_pages.classify_pages`):

| `page_state` | Table entry for the page | Chunk state (role) |
|---|---|---|
| `freed_span` | a dead `mspan` (state 0) that covered the page | `free` (`FREE_DATA`) |
| `stale_entry` | an `mspan` that the runtime reused for other pages | `free` (`FREE_DATA`) |
| `no_span_entry` | nil: the page never held a span | `free` (`FREE_DATA`) |
| `no_span_table` | the table of the arena was not found | `unknown` (`USER_DATA`) |
| `entry_not_captured`, `record_not_captured`, `invalid_span` | the evidence is missing or not valid | `unknown` (`USER_DATA`) |

Consecutive pages with the same `page_state` merge into one `GoPageRun` (heap bin
`spanless_pages`). The `page_state` is in `extra.page_state`. A free page run
holds the stale payload of the freed span, like a free slot. Figure 2 shows the
arena, the table and the slots of one span.

:::{figure} ../_static/figures/heap/go_heap_anatomy.svg
:alt: Panel a shows a heapArena spans table of six entries above six arena pages. The entries point at mspan records A, B, D and E, which are in anonymous memory outside the arena. Pages 0 to 2 belong to the live spans A and B. The entry of page 3 points at the dead mspan D (freed_span). The entry of page 4 is nil (no_span_entry). The entry of page 5 points at the reused record E (stale_entry). These three pages are span-less, provably free and FREE_DATA. A box lists the mspan fields of the go1.22 layout. Panel b shows the first 16 slots of span A with freeindex 3. Slots 0 to 2 are allocated because they are below freeindex, slot 1 also when its allocBits bit is 0. The other slots follow their allocBits bit. The freed slot 4 is shown as sixteen 8-byte words, with key bytes at offsets 32 to 63.
:width: 100%

Figure 2. MemDiver reads the arena pages, the `spans` table of each arena and the `mspan` records (a), and the slot states of each span (b).
:::

## How MemDiver finds the heap

Release builds of Go programs are frequently stripped, and an `.msl` dump has no
symbol table for the target. Thus MemDiver finds the heap from the data alone
(`heap/allocators/golang.py`, `parse_go_heap`).

### Capture requirements

Use a mapped process capture that includes the Go arenas and the anonymous
writable mappings outside the arenas. Go keeps the span metadata outside the
arenas. A capture of the arena bytes alone can contain objects, but it does not
contain the metadata that sets their boundaries.

### Parse steps

1. **Arena candidates.** MemDiver divides the anonymous writable mappings into
   three groups. *Hinted* arenas are at a Go arena hint. *Unhinted* arenas are
   64 MiB-aligned. *Scan* memory is captured anonymous memory that is not a
   hinted arena, where the `mspan` records are. MemDiver keeps an unhinted arena
   only if it contains at least `UNHINTED_ARENA_MIN_SPANS = 2` validated spans.
   MemDiver reads only 64-bit runtimes.
2. **Go version.** MemDiver looks for the `.go.buildinfo` header
   (`"\xff Go buildinf:"`) in the captured non-executable module mappings. It
   decodes the version string, for example `go1.22.2`. The minor version selects
   the *preferred* layout profile.
3. **Candidate records.** Each aligned word pair in scan memory that looks like
   `startAddr, npages` is a candidate. The first word must be page-aligned and in
   an arena. The second word must be in the range `1 ≤ npages ≤ 2^20`. The record
   starts 24 bytes before the pair.
4. **Layout selection.** Each generated `RuntimeProfile` (go1.18–1.20, go1.21,
   go1.22–1.25, go1.26+) decodes every candidate. The profile that **validates
   the most records** wins. A tie goes to the preferred profile. This works with
   stripped executables.
5. **Record validation.** `span_violations` checks the placement (aligned start,
   full span in one arena), `state ∈ {in use, manual}` and `sizeclass < 68`. For
   a small span it also checks `elemsize == class_to_size` and
   `npages == class_to_allocnpages`. It checks `nelems` for the release geometry,
   `limit` for one of the two formulas, and `allocCount, freeindex ≤ nelems`. Large and
   manual spans have their own rules. A random word pair almost never passes all
   of these checks, so the scan is safe without symbols.
6. **The `spans` table by vote.** Each aligned word in scan memory that equals a
   validated `mspan` address votes for a table base. The base is the address of
   the word minus `8 × (page index of the span start in its arena)`. Only the
   first page of a span votes, because MemDiver skips repeated equal words. A
   base needs `MIN_TABLE_VOTES = 3`. MemDiver then decodes the entries of the
   accepted table. Each entry that points at a valid record gives a span
   (`source="table"`). This also recovers spans whose records the scan did not
   find.
7. **Recovery through `mheap_.arenas`.** An arena table can get fewer than 3
   votes. For example, its `mspan` records can be in an anonymous mapping that
   the capture gives to a module, and the scan does not read that mapping. Then
   MemDiver finds the L2 arena index of the runtime, an array of `*heapArena` with
   one entry for each arena index. MemDiver takes the word that holds the
   `heapArena` address of a *found* arena. It moves `8 × (index difference)` from
   that word to the `heapArena` of the missing arena. The table address is that
   value plus the `spans` offset. MemDiver keeps a recovered table only if its
   entries resolve to valid spans.
8. **Merge and slot states.** MemDiver merges the table spans and the scanned
   spans and counts overlaps as conflicts. It then reads `allocBits`
   (`(nelems+7)//8` bytes) for each span that is not manual. Last, it classifies
   the span-less resident pages.

The result is a `GoHeap`. It holds the validated spans, the arenas, the Go
version and profile, the found span tables, the span-less page runs, a
`coverage` report and diagnostics. The layout confidence is 0.95 with found span
tables, 0.75 from the scan alone, and 0 without spans.

### Allocator detection

`probe_golang` gives a score of 0 and reads nothing more if no anonymous `rw-`
mapping is at a Go arena hint. If there is such a mapping, it combines three
items of evidence as `1 − Π(1 − w)`:

| Evidence | Weight |
|---|---|
| a mapping at a Go arena hint | 0.3 |
| the Go buildinfo | 0.6 |
| validated `mspan` records | 1.0 |

The `golang` allocator has priority over ptmalloc2, because a cgo binary also
maps glibc. If the runtime puts an arena base outside the hints, automatic
detection does not find it. This is usual for Go 1.26, which randomizes the
heap base. Then select `golang` explicitly. The parser accepts an unhinted
64 MiB-aligned mapping (4 MiB on Windows) that holds at least two validated
spans. Examine the diagnostics to see
which spans it found.

### Runtime metadata without symbols

The heap parse tells *where the slots are and if they are live*. The Go
**runtime metadata** tells *what a slot is* and *how the program gets to it*.
MemDiver also reads this metadata without symbols (`golang_moduledata.py`,
`golang_objects.py`, `golang_reach.py`, `golang_semantics.py`). Figure 3 shows
the steps.

:::{figure} ../_static/figures/heap/go_metadata_walk.svg
:alt: Three areas. The read-only module mappings hold the runtime.pcHeader with its magic, the _type records with their field offsets, the abi.Name string that the Str offset of a _type points to, and an itab whose Type field points to the concrete _type. The writable module mappings hold runtime.firstmoduledata, whose word 0 points at the pcHeader and whose fields find the types, typelinks, itablinks and the GC masks. They also hold the .data and .bss words with one mask bit per word. The numbered steps are: 1 find the magic, 2 find its address as an aligned writable word, 3 make sure that the mask bit counts equal the section sizes in words, 4 read the types and itabs, 5 walk from the masked words. The itab word of a global interface value points at the itab and has mask bit 0. Its data word has mask bit 1 and points into the Go heap at a live slot named main.gcm. That slot leads through the field ks to a [32]uint8 slot with the anchor label main.gcm->ks, tier 0. A live slot that only a goroutine stack points to is tier 1, and a freed slot is tier 2.
:width: 100%

Figure 3. The metadata walk goes from the pclntab header to the module data, its types and itabs, and then from the globals into the heap.
:::

**Module data (Go ≥ 1.20).** Every Go binary has a module descriptor,
`runtime.firstmoduledata`. It holds the bounds of the text, data, bss and types
sections, the `typelinks` and `itablinks` slices, and the GC pointer masks of
`.data` and `.bss`. Its **first word** points at the pclntab header
(`runtime.pcHeader`), which starts with a magic number. Thus the search has two
steps:

```text
for layout in layouts_to_try(go_version):              # generated, never guessed
  headers = 8-aligned VAs in captured read-only, non-exec module mappings whose bytes are
            u32 magic (0xfffffff1, Go 1.20+) | 00 00 | minLC in {1,2,4} | ptrSize 8
  for header in headers:
    for va in 8-aligned words == header in captured WRITABLE module mappings:
      decode the candidate struct with this release's moduledata layout
      accept iff  f.pcHeader == header
              and section bounds are ordered (text<etext, types<etypes, data<=edata, ...)
              and gcdatamask.nbits == (edata - data) / 8        # decisive:
              and gcbssmask.nbits  == (ebss  - bss)  / 8        # one mask bit per word
```

The GC-mask check makes the search reliable. A random word can be equal to the
header address. But such a word is almost never in a struct whose two
bit-vector lengths match the data and bss sizes. For go1.22 on amd64 the fields are at `data@208`,
`bss@224`, `types@296`, `etypes@304`, `typelinks@352`, `itablinks@376`,
`gcdatamask@536` and `gcbssmask@552`.

The version limits are in `golang_meta_layouts.py`:

- The metadata needs Go ≥ 1.20 (`MIN_METADATA_MINOR`): the `0xfffffff1` header
  and the validated module data shape. A known version below 1.20, or a version
  without a generated layout, gives a diagnostic. MemDiver never guesses a
  layout.
- Object typing needs Go ≥ 1.22 (`MIN_TYPING_MINOR`). From 1.22, the allocator
  records types next to the objects (allocation headers). Older heaps keep this
  data in `heapArena.bitmap`, which MemDiver does not read. The parser reports
  this, and does not type the objects.
- Only `amd64` and `arm64` are mapped. The layouts come from
  `tools/go_runtime_layouts` (Go 1.20–1.26).

**Types and names.** An address is a Go type (`abi.Type`, the runtime `_type`)
if it is 8-aligned and in `[types, etypes)`. A `_type` record is 48 bytes:
`Size_@0`, `PtrBytes@8`, `TFlag@20`, `Kind_@23`, `GCData@32` and `Str@40`. `Str`
is an int32 offset from `types` to an `abi.Name`. An `abi.Name` is a flag byte, a
uvarint length and the UTF-8 bytes. When `TFlag & 0x02` (extra star) is set,
MemDiver removes the leading `*`. The kind is `Kind_ & 0x1F`. `GCData` gives the
pointer mask (`PtrBytes/8` bits). The reader also decodes the struct fields
(name, offset, type) and the element types of pointers, slices and arrays.
`typelinks` lists each type as an offset from `types`.

**Interface tables (itabs).** A non-empty Go interface value is **two words**: an
`itab` pointer and a `data` pointer. The `itab` is a static record in read-only
module data. Its `inter` field (@0) points at the *interface* type, for example
`cipher.AEAD`. Its `Type` field (@8) points at the *concrete* type, for example
`*aes.gcmAsm`. The method table follows. An empty interface (`any`) uses a
`_type` pointer in place of an itab. The heap layer identifies an itab **by
shape**. A word `w` is an itab if it is 8-aligned and `kind(*w)` is `interface`.
Also, `*(w+8)` must be a type in the module. The heap layer does not iterate `itablinks`. It
only counts them.

## Heap analysis

In the generic heap layout, each slot becomes one chunk, with the bin
`class_<sizeclass>`, `large` or `manual`. Each span-less page run becomes one more
chunk with the bin `spanless_pages`. MemDiver finds the slot from the span
metadata. For profiles with an in-slot type header, the user range starts after
the 8-byte header. The object of a large span ends at `limit`.

### Coverage

The JSON summary has a `coverage` report:

| Key | Meaning |
|---|---|
| `spans_from_table` | spans found through a `spans` table |
| `spans_scan_only` | validated spans that only the scan found |
| `span_tables_via_arena_map` | tables recovered through `mheap_.arenas` (a diagnostic names each table) |
| `in_use_coverage` | fraction of captured pages for which the parser has evidence of use |
| `spanless_pages_by_reason` | span-less pages for each `page_state` |
| `go_runtime` | the module, and the live slots that are named and reachable |

The report also counts spans by kind and the matched `pageInUse` bits. The
coverage fraction does not measure the coverage of all pages in the live heap.
Examine the summary diagnostics for missing tables and chunk limits.

### Byte roles

The `golang` allocator is `reduce_ready` and `user_data_ready`, so the
`user_data` heap policy of a positional run can use it:

| Chunk | Role |
|---|---|
| live slot, slot with unknown state | `USER_DATA` (user extent) |
| freed slot | `FREE_DATA` (kept, marked as freed) |
| free span-less page run | `FREE_DATA` |
| span-less page run without proof | `USER_DATA` |

A free slot or page can contain residual bytes. A positional pipeline run over
Go dumps selects `user_data` automatically when its variance floor resolves to 0.
On the measured gocryptfs and wireguard-go reductions, `user_data` kept the same
keys as `heap_policy off` in all 153 checked reductions:

| Corpus | Reductions | Candidate bytes, `off` → `user_data` |
|---|---|---|
| gocryptfs, N = 3, 5, 10, references 0–4 | 3 of 5 references at N = 10 kept the key under both policies | N = 5: 20.1 MB → 2.4 MB (about 8x) |
| wireguard-go, 28 role × phase groups × 5 references | 1242/1242 keys under both policies, including the 8 keys on span-less pages | 106.9 MB → 3.1 MB (about 35x) |

A session `search-reduce --heap-policy user_data` on gocryptfs keeps the master
key in 93 regions (470 KB).

### Types and reachability (Go 1.22 and later)

On Go 1.22 and later, each slot chunk also has these `extra` keys. The other keys
do not change.

| Key | Contents |
|---|---|
| `type_source` | how the type is known (table below) |
| `type_name` | the runtime type string, for example `aes.gcmAsm` |
| `type_via` | the interface or field that named it, for example `cipher.AEAD(*aes.gcmAsm)` or `ks` |
| `pointer_offsets` | slot-relative pointer-word offsets for slots up to 512 B, from the heap bitmap at the end of a small scan span or from the type mask |
| `reachable` | `true` if a pointer path from `.data` or `.bss` gets to the slot (see [Pointer paths](../vol3/POINTER_PATHS.md#why-pointer-paths)) |
| `anchor` | the label of that path from the nearest typed slot |

`ObjectTyper.slot_type` gives each slot a type that the allocator recorded, if
one exists:

| Slot | `type_source` | How |
|---|---|---|
| manual span | `stack` | no type |
| `noscan` span | `noscan` | no pointers, no name (no header, no bitmap) |
| large span | `large_type` | `*_type` at `mspan + largeType` (+152) |
| small scan, `elemsize > 512` | `malloc_header` | `*_type` in the first 8 bytes of the slot. The value starts at +8. |
| small scan, `≤ 512` | `heap_bits` | pointer bits from the bitmap at the span end, no name |
| named by an edge | `iface`, `eface`, `field` | found during the reachability walk |

Thus MemDiver can **never name a freed `noscan` slot**. It has no header and no
pointers, and no live object points at it.

**Roots and walk.** The **roots** are the words that the GC scans in the module:
every word of `.data` and `.bss` whose bit is set in `gcdatamask` or `gcbssmask`.
A breadth-first walk (`walk_from_globals`) then runs:

```text
for each root word (section, word_va, value, previous word):
    reach(value, edge=(section, offset), named = iface_type(previous word))
while queue:
    slot = pop()
    pointer words = slot type's pointer offsets          # header / largeType / heap bits
                    or EVERY word if the mask is unknown ("conservative")
                    (none for noscan)
    for each pointer word into an arena:
        named = iface_type(previous word)                # (itab|type, data) names the target
             or field_type(parent type, offset)          # struct field / array element
        reach(word, edge=(slot, offset, hop), named)
reach(v): v is in an arena, the slot at v is in a non-manual span, not yet visited
          -> record the first edge (a shortest path), queue it
```

The walk has a budget (`MAX_REACH_SLOTS = 1 000 000`, `MAX_REACH_BYTES = 1 GiB`)
and reports truncation. **Goroutine stacks are not roots.** A stack frame needs
the pclntab stack maps. Thus a slot that only a stack points to has
`reachable = false`. The walk never enters a manual span.

**Anchor label.** `GoReachability.anchor` follows the chain of first edges up to
the nearest *named* slot and adds the hops. Examples are `main.gcm->ks`,
`cryptocore.CryptoCore->AEADCipher` and `aes.gcmAsm->ks`. When no slot on the path
has a type, the label starts at the global, for example `bss+0x1a0->+0x18`. A slot
that its own allocator record types is its own anchor. A slot that only the edge
to it names gets its label from the side of its parent.

**Reachability tiers.** MemDiver puts each slot in one tier:

| Tier | Slots |
|---|---|
| 0 | live slots that a global gets to |
| 1 | other live slots |
| 2 | freed slots |

**Reachability only ranks. It never filters.** The table shows what the metadata
does and does not do:

| Used for | Not used for |
|---|---|
| chunk attributes in heap analysis: `type_name`, `type_source`, `pointer_offsets`, `reachable`, `anchor` | removing a byte or a slot from the candidates |
| the anchor-label pairing step of `go_heap` | overriding span pairing (a label never wins a conflict) |
| the ranking tiers of `go_heap` | deciding if a slot is kept |
| the automatic method choice: a reference without readable module data stays `positional` | the heap parse (spans and slot states need no metadata) |
| the vol3 itab route, which uses the same module data and name logic (stdlib port) | |

The gocryptfs master key is in a freed, untyped, unreachable slot. A rule such as
"keep only reachable or typed slots" would remove it.

### Library access

The library entry point is
`memdiver.heap.allocators.golang.go_semantics_in_context(ctx)`. Its method
`interface_values(interface, dynamic)` lists the live `(itab, data)` pairs. Each
pair is an `InterfaceValue` with the fields `holder`, `slot`, `interface`,
`dynamic`, `dynamic_va` and `data`:

```python
from pathlib import Path

from memdiver.core.dump_source import open_dump
from memdiver.heap.allocators.golang import go_heap_in_context, go_semantics_in_context
from memdiver.heap.registry import DetectContext

with open_dump(Path("run_0/memslicer.msl")) as source:
    ctx = DetectContext(source)
    heap = go_heap_in_context(ctx)              # the GoHeap of section "Parse steps"
    semantics = go_semantics_in_context(ctx)
    for value in semantics.interface_values("cipher.AEAD", "*aes.gcmAsm"):
        print(hex(value.slot), value.dynamic, hex(value.data))
```

Heap annotations can identify the slot
that contains a finding. In [sibling analysis](../vol3/SIBLINGS.md), pointer
propagation and Go span pairing can align objects across captures.

## Go heap consensus (go_heap method)

### Why positional consensus fails on Go heaps

The default reduction is **positional**. It compares the byte at the same address
in N dumps of N separately started runs. It keeps the bytes whose value changes
from run to run. This works only when the same object is at the same address in
every dump. Go processes break this assumption in two ways:

1. **Objects do not co-locate.** The heap grows from an arena hint, and
   goroutines allocate through per-P caches. The GC reuses free slots in an order
   that depends on timing. Thus a positional comparison at address X compares the key
   in dump 1 with an unrelated object in dump 2. A slot that holds the key in only
   some dumps can fall below the variance floor.
2. **Many key copies are in freed memory.** Go does not clear memory when it frees
   it. A freed slot keeps its last bytes until a new allocation uses it again.
   Short-lived buffers that held secrets thus leave stale copies.

The `go_heap` heap method parses the Go heap of each dump into spans and slots. It
pairs the slots across dumps and calculates a per-byte variance for each paired
slot row. It runs the positional reduce checks inside the kept slots of the
reference dump. Then it ranks the regions by reachability and writes
`candidates.json` in the flat `vas` view of the reference. Figure 4 shows the
steps.

:::{figure} ../_static/figures/heap/go_slot_matrix.svg
:alt: Three panels. Panel a shows the same 8-slot span at three different addresses in three dumps. Lines connect slot 4 of each span, a freed slot that holds the key, because the span signature matches. A second pair of spans is matched with slot t of dump 0 linked to slot t+2 of dump 1, with the label at-shift 0,2. Panel b shows one paired slot row as a 3 by 16-word matrix, one row for each dump. The words at offsets 32 to 63 are different in each dump, and the variance row below is zero except at those four words. Panel c shows the pairing sequence: span, then anchor labels, then the block fallback. It then shows a reduce slab of the kept slots of the reference, with 64 zero bytes between them, where the reduce checks keep only the key bytes, and a ranked output by tier.
:width: 100%

Figure 4. `go_heap` pairs spans (a), makes one N × slot-length matrix for each paired slot row (b), and reduces inside the kept slots (c).
:::

`build_goheap_consensus` (`engine/goheap_block_consensus.py`) builds the
consensus. `search_reduce_go_heap` (`app/goheap_reduce.py`) turns it into
candidates.

### What is compared

For each dump, MemDiver does these steps:

```text
open the source (a LOCKED encrypted dump is refused before any slot is read)
heap = go_heap_in_context(ctx)                # the cached heap parse
if no spans: diagnostic "no validated Go heap span"; contribute nothing
semantics = go_semantics_in_context(ctx)      # optional; typed only if the walk ran
for every NON-MANUAL span, every slot:
    state unknown           -> unknown_slots++, left out
    bytes not all captured  -> uncaptured_slots++, left out (never paired on partial bytes)
    slot = (va, user bytes, state live|freed, reachable, anchor (if reachable), type_name)
```

The user extent skips the 8-byte malloc header where there is one. **Live and
freed slots both take part.** Only the slots of parsed spans are paired. The
span-less page runs are not slots, and they do not take part in `go_heap`. If a
dump has no validated Go heap, the consensus is empty and the producer refuses
with `goheap.wrong_allocator`.

### How slots are paired

MemDiver pairs slots in three steps. The order of precedence is
`span > anchor_span > anchor > block`.

**Step 1: span pairing.** `pair_go_spans` (`engine/go_span_pairing.py`) works on
full spans. It makes a signature for each span that is not manual, in slot order:

```text
pattern = []
for slot in span:
    not allocated   -> "-"
    live, unreadable -> "?"
    live, readable   -> "|".join(word shape per 8-byte word):
                         "0" zero word, "1" other word,
                         "mod:<module-relative key>" for a pointer into a file-backed mapping
content += live bytes with every word that points into any mapping zeroed
signature = blake2b-6( f"{spanclass}/{npages}/" + "/".join(pattern) )
```

The bytes of a freed slot never go into the signature or the content key. Only
the `-` token does. Pointers into modules are compared module-relative, so ASLR
does not change the signature. The span pairing then has three stages:

1. *Signature pairs.* A signature that occurs **one time in every dump** pairs
   its spans.
2. *Content pairs.* A signature that is in every dump but repeats in a dump is
   divided by the pointer-masked live content. Content keys that are unique in
   all dumps pair. MemDiver counts the others as `ambiguous_spans_skipped`.
3. *Shift pairs.* MemDiver groups the remaining spans by geometry
   `(spanclass, npages, object_count, object_size)`. The slots of a span can move
   by some positions, because the allocation order is slightly different between
   runs. MemDiver compares the span with every candidate at every shift
   `s ∈ [−4, 4]` (`DEFAULT_SHIFT_WINDOW`). Slot `t` of span A is compared with
   slot `t+s` of span B:

   ```text
   score = (#both live − #known and different states)
         + (#equal module keys − #unequal module keys)
         + #equal non-zero pointer-masked words          # free slots' words included
   ```

   An edge needs these conditions. The best forward match and the best backward
   match agree on the target **and** the shift. The score is
   `≥ MIN_SHIFT_SCORE = 8`. The lead over the second-best match is
   `≥ MIN_SHIFT_MARGIN = 4`. MemDiver never accepts a tie. With more than two
   dumps, the shifts must agree pairwise. MemDiver normalizes the offsets so that
   the smallest is 0, and the row path carries `@shift=o0,o1,...`. A
   pointer-evidence check can reject a shift pair, but it needs pointer-propagated
   objects. `go_heap` gives none, so the check has no effect here. It has an effect
   in the positional object-pairing extension that also calls `pair_go_spans`.

Every slot row of a paired span becomes one row, `go:span:<path>`, **free slots
included**. For a shift pair, row `p` takes slot `p + offset[d]` of dump `d`.

**Step 2: anchor labels.** This step uses only the slots that step 1 did not
claim:

1. Among the unclaimed slots with an anchor, the `(anchor, size)` keys that are
   **unique in every dump** make label tuples.
2. Tuples whose spans are all unclaimed and have one geometry vote for
   `(span starts, normalized slot shifts)`. The combination with the most votes
   wins first, and MemDiver uses each span one time. Every slot row of those spans
   is paired as `go:anchor_span:<hash>#p`, freed slots included. Thus one live
   label also pairs its freed neighbors.
3. Tuples whose slots are still unclaimed become single-slot rows,
   `go:anchor:<hash>:s<size>`.

MemDiver refuses a row if the slot of a dump is unreadable or already claimed. In
`go_heap`, a slot has an anchor only if it is reachable. **A label never overrides
span pairing.** A slot or span that step 1 paired in a dump is not a candidate, so
a label that does not agree loses. In one measurement on the Go 1.22.1 gocryptfs
dataset, labels that won conflicts lost the master key at N = 20. Without readable
metadata, this step pairs nothing and the run reports `goheap.untyped`.

**Step 3: block fallback.** Each slot that is still unclaimed becomes a block with
the signature **`go:sc<spanclass>:s<size>`**. It goes through
`align_and_assemble(..., content_alignment=True)` of the shared engine. Blocks with
a unique signature pair. Then the pointer-masked content separates
`content_invariant`, `dynamic_residue` and dynamic candidates. Refer to the
[block consensus engine](block_consensus.md).

### The per-byte variance rows

The consensus is a list of **rows** (`GoSlotRow`). Row `r` has one slot for each
dump (`user_vas[d]`) and `length = min slot size`. Each row is an **N × length
byte matrix**:

```text
B_r[d, i] = byte i of dump d's slot           d = 0..N-1, i = 0..length-1
var_r[i]  = population variance over d of B_r[d, i]     (float32)
```

Rows from steps 1 and 2 store `mean_variance = mean_i var_r[i]` with
`content_class = "signature_unique"`. Fallback rows use the variance vector of the
block engine. The full matrix is the stack of these rows: `Σ_r length_r` columns
by N dumps. It is reduced, because only the slots of parsed spans, paired one to
one, take part.

The shared rule (`engine/heap_block_verdicts.py`) gives one verdict to each slot of
the *reference*:

| Verdict | Kept |
|---|---|
| paired row, `mean_variance > 0` → `signature_unique` | yes |
| paired row, `mean_variance == 0` → `signature_unique_invariant` | no |
| `dynamic_residue` | yes |
| `content_invariant` | no |
| unpaired, masked content only in this dump → `dynamic_candidate` | yes |
| signature not in some dump → `missing` | not judged |
| repeated content → `content_shared`, no bytes → `empty` | no |

### The in-slot reduce

The Scudo and Windows methods emit a kept block **whole**. `go_heap` does not.
Span pairing is a true slot correspondence, so each kept slot has a per-byte
variance. Thus the *positional* reduce checks can run inside the slots
(`reduce_kept_slots`):

```text
kept = reference verdicts with kept == True, sorted by VA
slab = 64 zero bytes; for each kept slot: its bytes padded to a multiple of 16, then 64 zero bytes
var  = per-byte row variance at each slot's bytes (0 in the separators)
       an unpaired dynamic candidate gets UNPAIRED_VARIANCE = 1e6 per byte:
       it has no cross-dump variance, so the variance check must not judge it
       (entropy, density and minimum-region checks still do)
regions = reduce_search_space(var, slab, N, order="rank", heap_policy="off")
          # N-scaled defaults: floor default_floor_for_n(N) (0 for N <= 5, 500 at 10,
          # 1500 at 20, 2000 at 30-40, 2500 from 50, linear between);
          # entropy window 32 bytes / 4.5 bits; block-density check (32-byte blocks,
          # step 8, density 0.5); minimum region 16 bytes
for each region: clip it to every slot it overlaps -> KeptSlice(sub-range, score, tier,
                 pairing, slot_va, slot_state, reachable, type_name)
sort by (tier, -score, VA)     # tier 0 reachable live, 1 other live, 2 freed
```

The separators prevent a region that spans two slots. MemDiver clips a region that
starts in a separator. With fewer than three dumps, the reduce skips its variance
and density checks. You cannot tune these checks for this method. The reduce
always uses `heap_policy="off"`, because every byte in the slab is already a user
byte of a slot.

A freed slot is in tier 2 and comes after every live slot, but MemDiver never
removes it. This rule is the reason that MemDiver finds the gocryptfs master key.

### Output fields

MemDiver checks every slice against the bytes that the consensus judged
(`heap_block_reduce.translate_regions`). It writes the slices in the flat **`vas`**
view of the reference. `brute-force --candidates ... --dump <reference>` reads this
file without changes. MemDiver does not refuse a reference with a short captured
run. Every gocryptfs capture has one: a partial page after the Go heap. MemDiver
leaves out a region that gets to that run and counts it as
`skipped.behind_truncated_run`. The reason is that the flat read of brute force
moves out of alignment from that point.

`candidates.json` contains these top-level fields:

| Field | Contents |
|---|---|
| `source` | `search-reduce:goheap` |
| `method` | `go_heap` |
| `consensus.method` | `goheap_slot_pairing` |
| `go_heap` | the pairing report: span pairing counts, anchor pairing counts, rows by pairing, skipped rows |
| `reduce` | slots, slot bytes, floor, stage counts |
| `funnel`, `not_judged`, `skipped`, `totals`, `diagnostics` | the verdict funnel and what MemDiver left out |
| `regions` | the regions in rank order |

Each region has `rank`, `score`, `pairing` (`span`, `anchor_span`, `anchor` or
`block`), `slot_va`, `slot_state`, `reachable` and, when known, `type_name`. A
pipeline run also writes the five method fields: `method_effective`,
`method_source`, `method_reason`, `method_reason_code` and
`method_reason_params`.

### Worked example (synthetic test data)

The synthetic data of `tests/test_go_span_pairing.py` and
`tests/test_goheap_block_consensus.py` has these values:

- **N = 3** processes. Process `i` has its arena at `0xc000000000 + i·0x100000`
  and its module at `0x5550_0000_0000 + i·0x10_0000_0000`. Thus nothing
  co-locates.
- One-page spans of **span class 21** (`10 << 1 | 1`): 128-byte `noscan` slots,
  `nelems = 8192 / 128 = 64`.
- A 32-byte key, different in each run, at **slot 4, offset 32**. Slot 4 is
  **freed** in every process.

The steps are:

1. Each process parses to the same span: class 21, 1 page, the same live and free
   pattern, and the same word shapes in the live slots. The signature is the same
   and unique in each dump, so the span pairs in step 1.
2. All **64** slot rows of that span become `span` rows, freed slots included.
   **0** rows go to the block fallback (`rows.span == 64`, `rows.block == 0`).
3. The row of slot 4 is a 3 × 128 matrix. Its variance is **0 at bytes 0–31 and
   64–127** and **> 0 at every byte 32–63**, as the test asserts.
4. The key row has `mean_variance > 0` and is kept. Rows with zero variance are
   `signature_unique_invariant` and are removed.
5. The floor for N = 3 is 0, so the variance check passes every byte, and the
   entropy check removes bytes. The 32 key bytes pass it (the test key has 32
   different bytes) and pass the 16-byte minimum. Most of the constant remainder
   of the slot does not pass. The region at `slot + 32` comes out as one
   `KeptSlice` with `(pairing, slot_state, tier) == ("span", "freed", 2)`. A run
   of the test data gives slot bytes 26–69. These 44 bytes are the key plus 6
   constant bytes on each side that the 32-byte entropy window includes. The test
   only makes sure that no slice of the slot starts before `slot + 16`.
6. For two kept slots of 48 and 32 bytes, the slab is
   `64 + 48 + 64 + 32 + 64 = 272` bytes, as the test asserts.

With metadata (`tests/test_heap_golang_metadata.py`, go1.22.2 test data), a global
holds an interface value `(cipher.AEAD itab, data)`. Its data points at a
`main.gcm` slot. Its field `ks` points at a `[32]uint8` slot. Thus that slot gets
`type_name == "[32]uint8"`, `anchor == "main.gcm->ks"`, `reachable is True` and
`pointer_offsets == []`. Three runs of this data through `go_heap`
(`tests/test_goheap_reduce.py`) put the key region of the reachable live slot
first (`rank == 1`, `pairing == "span"`). A separate test examines the anchor
step, with labels set by hand on the span-pairing data
(`tests/test_goheap_block_consensus.py`). Four labels that are unique in every
dump give `{"label_pairs": 4, "anchor_spans": 1}`.

## Use it

`go_heap` reads native `.msl` dumps, because the parser needs their region table
and VAS map. It needs at least two dumps. The first dump is the reference in a
pipeline run.

### Web UI

To run the `go_heap` heap method:

1. Open the **Key hunt runs** tab.
2. Add two or more `.msl` dumps in the **Dumps** step.
3. Select an oracle in the **Oracle** step.
4. In the **Thresholds** step, find the **Reduction method** picker.
5. Select **Go heap (processes)**, or keep **Automatic (recommended)**.
6. Select **Detect the Go heap per dump** or **Require the Go heap**.
7. Start the run with **Start Go heap slot reduction → verify**.

The results show the **Go heap slot verdicts**. If you turn on a plugin, the
N-sweep, a region filter or a changed search-reduce setting, the automatic method
selects positional consensus. With **Go heap (processes)** selected, these
options are not available.

To examine the Go heap of one dump:

1. Select the **Heap** analysis mode.
2. Open the dump.
3. In the allocator selector, keep **Auto-detect** or select
   **Go runtime (mheap)**.
4. Examine the chunk table, the heap panel and the heap layer in the hex view.

### CLI

Examine the heap of one dump:

```bash
memdiver heap detect capture.msl
memdiver heap summary capture.msl --allocator golang --json
memdiver heap chunks capture.msl --allocator golang --state free
```

Run the full pipeline with the `go_heap` heap method:

```bash
memdiver pipeline run run_*/memslicer.msl --output-dir out --oracle oracle.py --method go_heap
memdiver pipeline suggest-method run_*/memslicer.msl     # what --method auto would pick, and why
```

Run the reduction alone as a collect session:

```bash
memdiver consensus-begin --state go.json --allocator go_heap
for d in run_*/memslicer.msl; do memdiver consensus-add --state go.json "$d"; done
memdiver search-reduce --state go.json --reference-dump run_0/memslicer.msl -o cand.json
```

`--size` together with `--allocator go_heap` is refused
(`consensus.size_allocator_xor`). `brute-force --state` on a `go_heap` session is
also refused. Run `brute-force` without `--state` on the `candidates.json`. The
[heap workflows](workflows.md#reduce-a-heap-collect-session-on-the-cli) have more
examples.

### MCP

- `search_reduce_go_heap(dump_paths, reference_path, output_dir, key_sizes=None,
  key_file, passphrase, kem_key_file, allocator="auto"|"golang", mixed_ok=False,
  force_memory=None)`. `key_sizes=None` means 32 bytes.
- `pipeline_run(method="go_heap")`.
- `suggest_pipeline_method`, which shows the automatic choice.

### REST and library

- `POST /api/pipeline/run` with `method: "go_heap"`, or
  `go_heap: {"allocator": "auto" | "golang"}` (`GoHeapParams`). The response has
  the five method fields.
- `POST /api/pipeline/method-suggestion` shows the choice before the run.
- The reducer has no separate REST endpoint.
- `services` has the `pipeline.search_reduce_go_heap` capability
  (`memdiver.app.goheap_reduce.search_reduce_go_heap`):

```python
from memdiver.app.goheap_reduce import search_reduce_go_heap

summary = search_reduce_go_heap(           # keyword arguments only
    dump_paths=["run_0/memslicer.msl", "run_1/memslicer.msl", "run_2/memslicer.msl"],
    reference_path="run_0/memslicer.msl",
    output_dir="out",
    key_sizes=(32,),          # the default
    allocator="auto",         # or "golang"
)
```

The function has the same parameters, hooks and return shape as
`search_reduce_windows_heap`. The other parameters are `key_file`, `passphrase`,
`kem_key_file`, `mixed_ok`, `on_source`, `on_progress`, `is_cancelled`,
`force_memory` and `method_record`.

### Automatic method choice

The automatic order is `windows_heap`, `go_heap`, `scudo`, `positional`
(`app/pipeline_method.py`). An explicit method always wins. A positional-only
option makes `auto` resolve to `positional`: an N-sweep, an explicit escalation, a
region filter, reduce settings (`heap_policy` included) or a plugin.

Otherwise, with at least two native `.msl` dumps, MemDiver fully parses the
reference. A gocryptfs dump takes about 0.5 s, so MemDiver parses only the
reference. It reads the spans, the Go version and the module data, but it does not
do the reachability walk. The result is `go_heap` only if these conditions are
true:

- The reference has validated spans **and** readable module data.
- Every other dump is an `.msl` of the same OS with an anonymous mapping at a Go
  arena hint.

A Go reference without readable module data stays `positional`, with the reason
"has a Go heap but its runtime metadata (module data) could not be read". An
explicit `--method go_heap` still runs on such dumps without types
(`goheap.untyped`). A reference without a Go heap goes on to the `scudo` check.
When every dump also names a Scudo primary mapping, the choice stays `go_heap`
and the reason says that `--method scudo` pairs the Scudo chunks.

The automatic choice uses the key material. An encrypted dump without key
material never selects a heap method. With `--key-file`, `--passphrase` or
`--kem-key-file`, MemDiver decrypts the dumps for the probe.

### Refusals and diagnostics

| Code | When |
|---|---|
| `goheap.wrong_allocator` | a dump has no validated Go heap span, or `allocator` is not `auto` or `golang` |
| `goheap.unsupported_option` | an N-sweep, escalation, region filter or reduce setting was given |
| `goheap.plugin_unsupported` | a Volatility 3 plugin was requested. A plugin needs the variance along the address space of the reference. `emit=false` or `--no-emit` is accepted and does not force `positional`. |
| `goheap.too_few_dumps`, `dump_not_found`, `duplicate_dumps`, `not_msl`, `reference_not_in_dumps`, `invalid_key_sizes` | the shared input checks of the heap methods |
| `goheap.untyped` (info) | no metadata: no anchors, no reachable tier |
| `goheap.uncaptured_slots`, `goheap.not_judged`, `goheap.candidates_skipped`, `goheap.candidates_empty` | what MemDiver left out, and why |

## Example: gocryptfs

### Where the keys are

gocryptfs unwraps a 32-byte **master key** from `gocryptfs.conf` with the
password. It never encrypts with the master key directly. HKDF-SHA256 (salt = 32
zero bytes) derives two keys from it:

- The **content key**, with the info `"AES-GCM file content encryption"` or
  `"XChaCha20-Poly1305 file content encryption"`. It is live behind
  `CryptoCore.AEADCipher`, a `cipher.AEAD` (`*aes.gcmAsm`,
  `*chacha20poly1305.xchacha20poly1305`, and others).
- The **EME filename key**, with the info `"EME filename encryption"`. It is live
  behind `EMECipher` as a `cipher.Block` (`*aes.aesCipherGCM`, and others).

AES keys are stored as their expanded **240-byte AES-256 key schedule**.

The tests make sure of these facts on the v2b and v2c gocryptfs daemons (stripped
go1.22.2, [test captures](../vol3/VALIDATION.md#test-captures)). Every
ground-truth master-key copy is in a **freed 128-byte `noscan` slot (span class
21), at slot offset 32**. "Every copy" refers to the ground-truth copies that were
observed.

**Inference, not a verified fact:** the slot is possibly a freed
`crypto/sha256.digest` of the HMAC in the HKDF. The layout agrees with this: 32
bytes of constant state come before the key, and a 113-byte `digest` rounds up to
the 128-byte class. The parser cannot name a freed `noscan` slot, and no test
gives the type name. Nothing in the repository proves that no live copy exists.
Figure 5 shows which route finds which key.

:::{figure} ../_static/figures/heap/go_gocryptfs_keys.svg
:alt: The master key, unwrapped from gocryptfs.conf, goes into HKDF-SHA256 with a zero salt, which derives the content key and the EME filename key. The content key is live behind CryptoCore.AEADCipher as a cipher.AEAD. The EME key is live behind EMECipher as a cipher.Block. Both are 240-byte AES-256 schedules. A dashed line goes from the master key to a freed box: stale master-key copies in 128-byte noscan slots, span class 21, key at offset 32, with the note that the digest-buffer identification is an inference. The itab route box points to the two live derived keys and is crossed out towards the freed master-key copies. The reduce route box (go_heap or positional search-reduce, then brute force with the gocryptfs-gcm oracle with candidate_is master) points to the freed copies.
:width: 100%

Figure 5. The itab route finds the two live derived keys. The reduce route finds the freed copies of the master key.
:::

### The reduce route (master key)

The master key comes from the reduce route: `go_heap` or a positional
search-reduce, then brute force with a master-key oracle. The registered oracle
kind is **`gocryptfs-gcm`** (`oracles/formats/gocryptfs_gcm.py`). Its
`candidate_is` is `master` (the default: HKDF, then open block 0), `content`,
`eme` or `derived`.

### The itab route (derived keys)

The metadata also supports a second route that needs no comparison across dumps.
It follows **live interface values** to the keys behind them. The Volatility 3
plugin `memdiver.gocryptfs.GocryptfsKeys` (`vol3plugins/memdiver/gocryptfs.py`,
engine `gocryptfs_engine.py`, locator `go_itab.py`) uses this route. It uses only
the standard library and runs in `vol` on an `.msl` slice or on a Linux image with
an ISF. It is a separate port of the module data and name logic, without symbols,
with its own rules:

```text
1 pcHeader: magic 0xfffffff1 (Go 1.20+) or 0xfffffff0 (Go 1.18/1.19), 8-aligned, read-only memory
2 firstmoduledata: aligned writable word == pcHeader VA; accept if section bounds are ordered,
  types < etypes, typelinks/itablinks slices are sane, and a sample of itabs has inter and
  _type inside [types, etypes)          # itab sampling, NOT the heap layer's GC-mask check
3 type names: Str -> abi.Name; tflag & 2 strips "*"
4 wanted static itabs (from itablinks):
     cipher.AEAD  + concrete contains "xchacha20poly1305" -> content key (xchacha)
     cipher.AEAD  + concrete contains "gcm"               -> content key (aes-gcm)
     cipher.Block + concrete names "aes"                  -> EME filename key
5 interface values: every 8-aligned WRITABLE word equal to a wanted itab whose next word
  (data) is a readable pointer          # raw word scan, no liveness or heap typing
6 key: xchacha -> the 32 bytes at data; AES -> a 240-byte AES-256 schedule searched exactly at
  the targets of the object's first 8 pointer words, then in a 512-byte window at data, then in
  256-byte windows at those targets and one level deeper (POINTER_DEPTH = 2);
  an XOR-recurrence prefilter, then an exact re-expansion of all 240 bytes (4 encodings)
7 dedupe by key; prove every key against every --vault
```

The plugin has **no master-key path**, because only the two derived keys are live
behind interfaces. The plugin gives two verdicts.
**`oracle:gocryptfs-eme-names`** means that the names in the vault root decrypt
under EME with sufficient evidence. **`oracle:gocryptfs-content`** means that
block 0 of a content file opens. These verdicts are labels of the plugin. They
are not oracles in the MemDiver oracle registry.

```bash
vol -p "$P" -f run_0001/memslicer.msl memdiver.gocryptfs.GocryptfsKeys --vault run_0001/cipher
```

| | Heap metadata reader | vol3 `go_itab` locator |
|---|---|---|
| Go versions | ≥ 1.20 (typing ≥ 1.22) | ≥ 1.18 (both pcHeader magics) |
| Module data validation | GC-mask bit counts = section words | ordered bounds and sampled itabs in `[types, etypes)` |
| Finds interface values | in live, typed heap slots (`GoSemantics.interface_values`) | raw scan of writable words for wanted itab addresses |
| Needs a parsed Go heap | yes | no |

The library equivalent of the plugin is
`go_semantics_in_context(ctx).interface_values("cipher.AEAD", "*aes.gcmAsm")`.
[The plugin usage](../vol3/plugins/memdiver_gocryptfs.md) gives
the options and the output.

### Measured results

The numbers come from **two different gocryptfs corpora**:

- the **dataset runs**: gocryptfs built with **Go 1.22.1**, amd64, non-PIE, in
  cohorts of N runs. These were measured one time.
- the public **v2b and v2c captures**: stripped **go1.22.2** daemons. Tests that
  need `MEMDIVER_SECRETS_CORPUS` check these.

These facts are checked by tests each time the corpus is present:

| Fact | Test |
|---|---|
| The v2b and v2c daemons parse as `go1.22.2` with the `go1.22-1.25` profile. Every ground-truth master-key address is in a **free** slot of size 128, span class 21, key at offset 32. The in-use coverage is ≥ 0.95, and every `pageInUse` start matches. | `tests/test_heap_golang_corpus.py` |
| gocryptfs daemons detect as `golang`. ssh sessions stay ptmalloc2 (golang score 0). | `tests/test_heap_golang_corpus.py` |
| Positional reduction with propagation and span pairing ranks the master-key copies 5 and 6 on v2b, and 11 and 12 on v2c. The spans pair only with a slot shift of 2. The member order has no effect. | `tests/test_go_span_pairing_corpus.py` |
| `GocryptfsKeys`, one run without `--pid` with the vaults of all four daemons, gives exactly 8 proven rows: the EME key and the content key of each daemon. Each key is proven by its own vault and is byte-equal to the HKDF-SHA256 of the sidecar master key. The rows are the same under vol 2.27.0 and 2.28.2. | `tests/test_vol3plugins_corpus_gate.py` |

These results were measured one time. No committed test or script runs them
again:

| Result | Corpus |
|---|---|
| `go_heap` through the pipeline (exhaustive brute force, gocryptfs vault oracle), N = 3, 5, 10, 20, references 0–4: the master key of the reference was verified in **18/18** runs, from 20–55 KB of candidates (N = 20: 19.7–46.7 KB). Run time 9–12 s (N ≤ 5), 21–23 s (N = 10), 44–47 s (N = 20). Key rank 100–242 at N ≤ 5 and 19–27 at N ≥ 10, because freed slots rank after the live tiers. | Go 1.22.1 dataset |
| Positional reduction on the same runs kept the key for only **3/5 references at N = 10 and at N = 20** (70–570 KB). The other two references needed escalation ("floor was too high", 69–101 s). | Go 1.22.1 dataset |
| Anchor labels that won conflicts lost the master key at N = 20. | Go 1.22.1 dataset |
| The **itab route on the library side** (`interface_values`, not the vol3 plugin) found the module in 20/20 dumps. 25 % of live slots were named and 91 % were reachable (90–96 % for each dump). It found exactly one live hit for each cipher in each dump, with the derived key of that dump: **20/20, no false hits**. | 20 Go 1.22.1 dumps |
| wireguard-go: the module was found in 140/140 dumps. 866 key copies that previously had no span are now in `freed_span` (806) or `stale_entry` (60) page runs. | Go 1.25 arm64 |
| On 5 of 20 gocryptfs dumps, the vote did not find the page-to-span table for the second arena. The `mheap_.arenas` recovery finds it. | Go 1.22.1 dataset |

The `go_heap` and positional numbers are results of the full method (span
pairing, anchors and fallback together). They do not measure span pairing alone.

## Limits

- **Go 1.26 random heap base.** Go 1.26 makes the heap base random by default, so
  its arenas usually match no arena hint. `probe_golang` and `has_go_arena_hint`
  both need a hint mapping. Such a dump gets the score 0 in allocator
  detection, and `auto` does not select `go_heap`. The parser accepts unhinted
  64 MiB-aligned arenas with at least two validated spans. Thus an explicit
  `--allocator golang` or `--method go_heap` can work, but only a synthetic
  unit test covers it. No real Go 1.26 capture tests it.
- **Goroutine stacks are not roots.** A key that only a stack frame points to is
  unreachable and goes to tier 1. This changes the rank, not the recall.
- **Freed keys rank last.** Tier 2 comes after every live slot. The measured ranks
  (100–242 at N ≤ 5) assume an exhaustive brute force over the candidates.
- **Span-less pages are not paired.** `FREE_DATA` page runs hold stale payload,
  but `go_heap` pairs only the slots of parsed spans. A positional run with
  `user_data` keeps such copies. `go_heap` does not find them.
- **No settings, no plugin, no escalation, no N-sweep.** The variance is in a slab
  of paired slots, not along the address space of the reference.
  `build_goheap_consensus(shift_window=...)` exists, but no surface sets it (the
  default is 4).
- **Unreadable state or bytes.** MemDiver leaves out the slots with an unknown
  allocation state (missing `allocBits` byte). It also leaves out the slots whose
  bytes are not fully captured. It counts both. It never pairs them on partial bytes.
- **Version limits are different for each component.** The heap parser reads Go
  1.18–1.26. The metadata reader needs ≥ 1.20. Typing and reachability need
  ≥ 1.22. The vol3 itab locator accepts ≥ 1.18. Only 64-bit amd64 and arm64
  runtimes are read.
- **The master-key type name is an inference.** The tests prove the freed state,
  the class, the size and the offset, not the type.

## Related pages

- [Heap overview](index.md)
- [Block consensus engine](block_consensus.md)
- [Heap consensus in the pipeline](consensus_integration.md)
- [Heap workflows: identify the allocator](workflows.md#identify-the-allocator)
- [Heap workflows: reduce a heap collect session on the CLI](workflows.md#reduce-a-heap-collect-session-on-the-cli)

## Reference

The table lists the code and the tests for each subject. Paths are relative to
the package root.

| Subject | Code | Tests |
|---|---|---|
| runtime facts, slot state, validation, buildinfo | `heap/allocators/golang_runtime.py`, `golang_profiles.py`, `golang_layouts_data.py` (generated by `tools/go_runtime_layouts/`) | `tests/test_go_runtime_layouts.py` |
| heap parse, span-table vote, detection, layout | `heap/allocators/golang.py` | `tests/test_heap_golang.py`, `tests/test_heap_golang_corpus.py` |
| span-less pages, `mheap_.arenas` recovery | `heap/allocators/golang_pages.py` | `tests/test_heap_golang_pages.py` |
| module data, types, itabs | `heap/allocators/golang_moduledata.py`, `golang_meta_layouts.py` | `tests/test_heap_golang_metadata.py` |
| slot typing, interface values | `heap/allocators/golang_objects.py` | `tests/test_heap_golang_metadata.py` |
| reachability, anchor labels | `heap/allocators/golang_reach.py`, `golang_semantics.py` | `tests/test_heap_golang_metadata.py` |
| span pairing, slot shift | `engine/go_span_pairing.py`, `engine/go_span_shift.py` | `tests/test_go_span_pairing.py`, `tests/test_go_span_shift.py`, `tests/test_go_span_pairing_corpus.py` |
| `go_heap` consensus, in-slot reduce, tiers | `engine/goheap_block_consensus.py` | `tests/test_goheap_block_consensus.py` |
| shared verdicts, block engine | `engine/heap_block_verdicts.py`, `engine/heap_block_consensus.py` | [Block consensus engine](block_consensus.md) |
| producer, refusals, output | `app/goheap_reduce.py` | `tests/test_goheap_reduce.py` |
| automatic method choice | `app/pipeline_method.py` | `tests/test_pipeline_method_auto.py` |
| `golang` in the heap policy and `user_data` | `app/_pipeline_heap.py`, `heap/builtin.py` | |
| itab route (vol3) | `vol3plugins/memdiver/go_itab.py`, `gocryptfs_engine.py`, `gocryptfs.py` | `tests/test_vol3plugins_go_itab.py`, `tests/test_vol3plugins_corpus_gate.py` |
| gocryptfs oracle | `oracles/formats/gocryptfs_gcm.py` | |

## Sources and further reading

- **Runtime source.** Compare `mheap`, `heapArena`, and `mspan` in the
  release that matches your capture. The bitmap code describes how the runtime
  interprets heap metadata. [Go 1.24 heap source](https://github.com/golang/go/blob/go1.24.0/src/runtime/mheap.go),
  [Go 1.26 heap source](https://github.com/golang/go/blob/go1.26.0/src/runtime/mheap.go),
  [Go 1.22 bitmap source](https://github.com/golang/go/blob/go1.22.0/src/runtime/mbitmap.go).
- **Research and companion code.** Hala Ali, Andrew Case, and Irfan Ahmed
  (2026) describe a separate Go memory-forensics framework. Its Volatility 3
  plugins reconstruct runtime metadata and walk typed heap objects.
  [Memory Forensics Techniques for Automated Detection and Analysis of Go Malware](https://www.sciencedirect.com/science/article/pii/S2666281726000752),
  [open preprint](https://arxiv.org/abs/2605.14020),
  [Go Memory Forensics plugins](https://github.com/HalaAli198/Go-Memory-Forensics).
