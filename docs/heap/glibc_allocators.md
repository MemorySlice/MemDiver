---
myst:
  html_meta:
    "description lang=en": "Linux allocators in MemDiver: glibc ptmalloc2, dlmalloc, musl mallocng and jemalloc, plus the generic fallback parser."
---

# Linux allocators

MemDiver has heap-mode parsers for four Linux allocators: glibc ptmalloc2,
dlmalloc, musl mallocng and jemalloc. A generic parser is the fallback for
other allocators. This page tells what each parser reads, how complete it
is, and how to use it.

## Overview

The analysis levels tell what a parser can report. **L0** identifies the
allocator. **L1** attributes regions. **L2** reports chunks or slots.
**L3** walks free lists.

| Allocator | Selector label | Levels | Status | Priority | Heap-aware reduce | `user_data` policy |
|---|---|---|---|---|---|---|
| `ptmalloc2` | glibc ptmalloc2 | L0–L3 | Full | 50 | Yes | Yes |
| `dlmalloc` | dlmalloc | L0–L2 | Full | 40 | No | No |
| `mallocng` | musl mallocng | L0–L2 | Full | 50 | No | No |
| `jemalloc` | jemalloc | L0–L1, plus inferred slots | Partial | 30 | No | No |
| `generic` | Generic (heuristic) | L0–L1 | Heuristic | 0 | No | No |

A **partial** result covers a subset of the allocator's structures. A
**heuristic** result uses inferred boundaries. The summary carries the
`partial`, `heuristic` and `levels` fields. Heap mode shows them as badges.

The four Linux parsers read the Linux and Android layouts. On a Windows or
macOS process they return a score of zero with an OS diagnostic. The `generic`
parser has no OS restriction.

### Detection signals

Detection combines mapping names with a check of the heap contents. These
names are signals:

| Allocator | Mapping or module names |
|---|---|
| ptmalloc2 | `libc.so.6`, `libc-2.*.so`, and the `[heap]` brk region (weight 0.25) when the process is not Android |
| mallocng | `ld-musl-*.so.1`, `libc.musl-*` |
| jemalloc | `libjemalloc*`, regions with "jemalloc" in the name, and `[anon:libc_malloc]` only on Android when no Scudo mapping is present |
| dlmalloc | No name signal. The chunk layout confirms it. |

When two candidates have the same score, the higher priority wins.

## glibc ptmalloc2

ptmalloc2 is the `malloc` of glibc. Chunks lie back to back. Each chunk
starts with a two-word header `{prev_size, size}`. The low three bits of
`size` are flags: `PREV_INUSE` (1), `IS_MMAPPED` (2) and `NON_MAIN_ARENA`
(4). The parser masks the flags (`size & ~7`) and steps to the next chunk.
The alignment is `2 * SIZE_SZ`: 16 bytes on 64-bit, 8 bytes on 32-bit.

### What MemDiver parses

- **Main heap.** The parser walks the `[heap]` mapping. A chunk is free
  when the `PREV_INUSE` bit of the next chunk is clear. The last chunk is
  `top`.
- **tcache.** The first chunk can be a `tcache_perthread_struct`. Its size
  gives the glibc version: 0x290 (`uint16_t counts`, glibc 2.30 and later)
  or 0x250 (`char counts`, glibc 2.26 to 2.29). The parser walks each bin
  with plain and with safe-linked pointers (`(pos >> 12) ^ ptr`, glibc
  2.32 and later). The decoding that makes chains in the heap wins.
  Chunks in the tcache have the state `cached`. Their `next` and `key`
  fields have the role `free_link`.
- **Arena bins.** The parser looks for `main_arena` in the writable glibc
  mapping. When it finds it, it walks the fastbins, the unsorted bin, the
  small bins and the large bins. Fastbin chunks are `cached`.
- **Thread arenas.** The parser follows the `main_arena.next` ring. Without
  `main_arena`, it scans anonymous writable mappings at `HEAP_MAX_SIZE`
  alignment for a valid `heap_info`. `HEAP_MAX_SIZE` is 64 MiB on 64-bit
  and 1 MiB on 32-bit. Each heap of a thread arena is a `thread_heap`
  region of arena 1 to n. The parser decodes the tcache of each arena.
  Coverage reports `thread_arenas` and `arena_discovery` (`ring` or
  `heap_info_scan`).
- **Mapped chunks.** A page-granular scan looks at captured, writable,
  anonymous regions that are not the heap or a stack. It looks for a
  `{prev_size = correction, size | IS_MMAPPED}` header. Each hit is an
  in-use chunk with bin `mmapped`, in a pseudo arena of kind `mmap` and a
  region of kind `mmapped_chunk`. Coverage reports the count as
  `mmapped_chunks`.

The mapped-chunk scan runs only when the parser walked a main heap or found
a thread arena. With an explicit region selection, the parser scans only
the selected regions and walks only the selected thread heaps.

The free-list kinds are `tcache`, `fastbin`, `unsorted`, `smallbin` and
`largebin`.

### Use it

ptmalloc2 is the only Linux allocator on this page that supports
heap-aware reduction and the `user_data` heap policy. Use
`--allocator ptmalloc2` with `consensus-begin --size N` and with
`search-reduce`. See [Consensus integration](consensus_integration.md).

### Limits

- The parser does not find `main_arena` in statically linked binaries.
  Thread arenas then come from the `heap_info` scan, and their bins are not
  decoded. A diagnostic reports this case.
- The parser learns the offset of `top` in `malloc_state` once, from the
  arena ring. It uses the same offset for each arena.
- An i386 glibc built with `MALLOC_ALIGNMENT == 16` is not supported.
- The parser skips a corrupt header. It continues at the next aligned
  header that has a plausible next chunk. A diagnostic names the address.
  Pages that the dump does not contain are skipped in the same way and
  counted in `coverage`.

## dlmalloc

dlmalloc is Doug Lea's allocator. It is found in embedded heaps and in
older Android bionic. MemDiver uses the ptmalloc2 chunk walker for it.

### What MemDiver parses

- The parser walks `[heap]`, `[anon:libc_malloc]` and the regions whose name
  contains `dlmalloc`.
- The `0x2` flag in the chunk's own size word is `CINUSE`. It gives the
  state of the chunk.
- Free chunks get a `smallbin` or `treebin` label by size.

### Limits

- The parser does not decode `malloc_state`. It does not walk free lists.
- The parser does not find dlmalloc mapped chunks.
- dlmalloc has no name signal. The chunk layout must confirm it.

## musl mallocng

mallocng is the allocator of musl 1.2.1 and later. It keeps slot state in
bit masks, not in free lists. The parser follows the layouts in musl
`src/malloc/mallocng/meta.h`.

### What MemDiver parses

| Structure | What the parser reads |
|---|---|
| `struct group` | The `meta` pointer and `active_idx` at the start of each group |
| `struct meta` | `prev`, `next`, `mem`, `avail_mask`, `freed_mask`, `last_idx`, `freeable`, `sizeclass`, `maplen` |
| `struct meta_area` | One page with `check`, `next`, `nslots` and the `meta` slots |

1. The parser scans the captured mappings at 16-byte alignment for a group
   header.
2. The group's `meta` pointer must point to writable memory with a
   `struct meta`.
3. `meta->mem` must point back to the group. musl `get_meta()` asserts the
   same check, so the parser does not need `ctx.secret`.
4. The `meta` must be valid: masks inside `last_idx`, a known
   `sizeclass`, and a `maplen` that covers the slots. It must also be on a
   slot boundary of its page-aligned `meta_area`.

The slot stride is `UNIT * size_classes[sizeclass]`. A single-slot mapped
group uses `maplen * 4096 - UNIT`. Slots in `avail_mask` are `free` with
bin `avail`. Slots in `freed_mask` are `free` with bin `freed`. All other
slots are `in_use`. The parser decodes the in-band header of an in-use slot
to confirm the slot and to get the requested size.

`struct meta`, the `meta_area` header and each group header have the role
`allocator_meta`. The last bytes of a slot hold the in-band header of the
next slot. They have the role `chunk_header`.

### Limits

- mallocng has no free lists, so the parser reports none.
- The parser does not find `ctx.active[]` or `malloc_context`.
- A group in a slot of another group replaces that outer slot in the chunk
  list. Chunks never overlap.

## jemalloc

jemalloc is the allocator of FreeBSD and of some applications. Older
Android versions also use it. The jemalloc parser is partial.

### What MemDiver parses

- The parser identifies jemalloc mappings by name first.
- A jemalloc library can be mapped while no mapping has a known name. The
  parser then inspects anonymous writable mappings.
- The parser infers a slot stride from byte changes and word transitions.
  It compares them with the 36 small size classes of jemalloc 5.x (8 to
  14,336 bytes). It looks at the first MiB of a mapping only.
- A stride must be at least 16 bytes and must repeat at least four times.

Inferred slots have the state `unknown` and a confidence of at most 0.6.
When no stride fits, the parser reports the mapping as a region only.

### Limits

- The parser does not walk the rtree or the `edata_t` extent metadata. It
  does not read slab bitmaps.
- Slot state is always `unknown`. The parser reports no free lists.

## Generic fallback

The `generic` parser is a heuristic for allocators with in-band size words.
It tries four aligned start offsets in each mapping. At each offset it reads
the size word, masks the low three flag bits and steps by the size. It stops
when the size is unreadable, not plausible, or outside the mapping.

The parser reports chains of at least four links. The chunk state is
`unknown` and the confidence is at most 0.3. The parser does not infer
allocation state, free lists or allocator metadata.

### How MemDiver selects the fallback

`analyze_heap` selects a parser in this order:

1. In automatic mode, it tries the candidates with a positive score in rank
   order.
2. With an explicit allocator, it tries that parser first.
3. In both modes, it adds `generic` at the end when it is not in the list.

A layout with chunks is usable. A `libmalloc` layout with a positive
confidence is also usable, also when it has no decoded chunks. MemDiver uses the first
usable layout.

Check `coverage.analysis` for the requested, detected and selected
allocator and the list of attempts. Check `diagnostics` for parser
failures. An unknown allocator name causes an input error. An error can
also occur when MemDiver opens the source.

## Rust programs

Rust lets an application choose its global allocator. A program that uses
Rust's `System` allocator uses the allocation API of the platform. A
program can also select another allocator, for example jemalloc. The heap
detail in Heap mode depends on that allocator and on the pages in the
capture. Refer to the
[Rust `System` allocator documentation](https://doc.rust-lang.org/std/alloc/struct.System.html).

| Captured process | Heap mode support |
|---|---|
| Linux with glibc | ptmalloc2 analysis |
| Windows | NT heap or segment heap analysis where MemDiver supports the layout |
| Android with Scudo | Partial analysis of primary chunks in captured regions |
| macOS with libmalloc | See [macOS libmalloc](libmalloc_allocator.md) |

To do a controlled check of a Rust process:

1. Compile `tests/fixtures/rust_system_heap.rs` on the target platform.
2. Start the program. Send stdout to a file and keep stdin open.
3. When the program prints `READY` and its PID, capture the process.
4. Push Enter to stop the program.
5. Run `python -m tests.fixtures.check_rust_system_heap DUMP MANIFEST ALLOCATOR`
   from a MemDiver checkout.

`MANIFEST` is the stdout file. `ALLOCATOR` is the expected parser kind, for
example `ptmalloc2`. The printed addresses are valid for that process run
only.

## Use it

### Web UI

1. Open the dump.
2. Select the Heap mode.
3. In the allocator selector, select "Auto-detect" or one of these labels:
   "glibc ptmalloc2", "dlmalloc", "musl mallocng", "jemalloc" or
   "Generic (heuristic)".
4. Use the Heap panel and the heap layer in the hex toolbar to inspect the
   chunks.

### CLI

```bash
memdiver heap detect dump.msl
memdiver heap summary dump.msl --allocator ptmalloc2 --json
memdiver heap chunks dump.msl --allocator mallocng --state free
memdiver heap at dump.msl --allocator ptmalloc2 --va 0x55d0c2a1b2c0
memdiver heap free-lists dump.msl --allocator ptmalloc2 --kind tcache
memdiver heap roles dump.msl --allocator ptmalloc2 --offset 0 --length 4096
```

Each `heap` action accepts `--allocator`. The default is `auto`. Use
`--base-va` for a flat raw dump without a memory map.

The consensus commands accept each allocator for the heap-role annotation.
`consensus-begin` and `search-reduce` accept only reduce-ready allocators.
From this page that is `ptmalloc2` only.

### MCP

The MCP heap tools are `heap_detect`, `heap_summary`, `heap_chunks`,
`heap_chunk_at`, `heap_free_lists` and `heap_roles`. Each tool takes an
`allocator` argument, for example `allocator="mallocng"`.

### REST

The REST routes are `/api/heap/detect`, `/api/heap/summary`,
`/api/heap/chunks`, `/api/heap/chunk-at`, `/api/heap/free-lists` and
`/api/heap/roles`. Each route takes the query parameter `allocator`, for
example `?allocator=jemalloc`.

## Limits

- The ptmalloc2, dlmalloc, mallocng and jemalloc parsers score zero on a
  Windows or macOS process.
- Only ptmalloc2 supports heap-aware reduction and the `user_data` policy.
  A session reduce on a dlmalloc, mallocng or jemalloc process gets the
  status `unsupported_allocator`.
- jemalloc slots and generic chains have the state `unknown`.

## Related pages

- [Heap analysis](index.md)
- [Consensus integration](consensus_integration.md)
- [Troubleshooting](troubleshooting.md)
- [CPython allocator](cpython_allocator.md)
- [macOS libmalloc](libmalloc_allocator.md)

## Sources and further reading

- **glibc ptmalloc2.** The glibc source describes the chunk layout, bins,
  and thread-local cache. These tagged copies let you compare older and
  newer tcache layouts.
  [glibc 2.29 allocator source](https://github.com/bminor/glibc/blob/glibc-2.29/malloc/malloc.c),
  [glibc 2.39 allocator source](https://github.com/bminor/glibc/blob/glibc-2.39/malloc/malloc.c).
- **dlmalloc.** Doug Lea's design notes explain boundary tags and binning.
  Use them as historical context when reading the allocator in a particular
  build. [A Memory Allocator](https://www.cs.tufts.edu/~nr/cs257/archive/doug-lea/malloc.html).
- **musl mallocng.** The tagged musl source defines groups, slot masks, and
  out-of-band metadata. Rich Felker's working draft explains the rationale
  behind the design before it was integrated into musl.
  [musl 1.2.5 mallocng metadata](https://github.com/ifduyue/musl/blob/v1.2.5/src/malloc/mallocng/meta.h),
  [mallocng design draft](https://github.com/richfelker/mallocng-draft).
- **jemalloc.** The manual explains the allocator's current terminology and
  interfaces. The tagged source shows arena implementation details. Jason
  Evans's 2006 paper describes the original FreeBSD design.
  [jemalloc manual](https://jemalloc.net/jemalloc.3.html),
  [jemalloc 5.3.0 arena source](https://github.com/jemalloc/jemalloc/blob/5.3.0/src/arena.c),
  [A Scalable Concurrent malloc(3) Implementation for FreeBSD](https://papers.freebsd.org/2006/bsdcan/evans-jemalloc/).
- **Generic fallback.** The heuristic belongs to MemDiver. See
  [Generic fallback](#generic-fallback) above for how it interprets a capture.
