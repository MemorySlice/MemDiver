---
myst:
  html_meta:
    "description lang=en": "macOS libmalloc in MemDiver: malloc VM tag regions, Small magazine blocks, the early malloc arena, xzone Tiny slabs and the Apple heap report."
---

# macOS libmalloc

The `libmalloc` parser reads macOS captures. It identifies malloc regions by
their VM tags and decodes the block layouts that it supports. The parser is
partial: some zones give regions only, without block boundaries.

## Overview

| Property | Value |
|---|---|
| Selector label | macOS libmalloc |
| Levels | L0–L2 |
| Status | Partial |
| Priority | 50 |
| OS | macOS only |
| Heap-aware reduce | No |
| `user_data` policy | No |

MemDiver gets libmalloc blocks from four sources. It uses them in this
order:

1. An Apple heap report next to the dump. When the report gives blocks,
   MemDiver uses only the report.
2. Small magazine regions (arm64 and x86-64).
3. The early malloc arena (arm64).
4. xzone Tiny slabs (arm64).

When no source gives blocks, the layout has regions only. Automatic
detection still accepts a libmalloc layout with identified regions and no
blocks.

## Detection

The parser looks for anonymous mappings with malloc VM tags from XNU
`osfmk/mach/vm_statistics.h`. Refer to the
[Apple XNU VM tags](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_statistics.h).

| VM tag | Region kind |
|---|---|
| `MALLOC` | `malloc` |
| `MALLOC_NANO` | `nano` |
| `MALLOC_TINY` | `tiny` |
| `MALLOC_SMALL` | `small` |
| `MALLOC_MEDIUM` | `medium` |
| `MALLOC_LARGE` | `large` |
| `MALLOC_HUGE` | `huge` |
| `MALLOC_LARGE_REUSABLE`, `MALLOC_LARGE_REUSED` | `large_reusable`, `large_reused` |
| `MALLOC_PROB_GUARD` | `prob_guard` |

With tagged mappings, the probe score is 0.95. Some MemSlicer captures keep
`libsystem_malloc.dylib` in the module list but have no malloc tags on
anonymous mappings. The probe score is then 0.7. The parser can still
decode the supported raw layouts where the metadata is valid. On other
operating systems the score is 0.

## Small magazine blocks

The parser decodes the Small magazine layout in little-endian arm64 and
x86-64 captures.

- A Small region is 8 MiB and must be aligned to 8 MiB.
- The quantum is 512 bytes. A region holds 16,319 quanta.
- The parser reads the metadata table after a 40-byte trailer. Each 16-bit
  word gives a block size in quanta and a free bit (`0x8000`).
- The marked block bytes must agree with `bytes_used` in the trailer. The
  active magazine can reserve the first and last span. The parser excludes
  them when that makes the count agree.

A block with the free bit has the state `free`. A block without the free
bit has the state `unknown`, because the magazine cache can keep freed
blocks. The bin is `small`. The confidence is 0.9.

## Early malloc arena

On macOS arm64, xzone uses a 64-bit, 4 MiB early malloc arena. The parser
follows Apple `src/early_malloc.c`.

- The arena is 4 MiB, page-aligned, writable, captured and not file-backed.
- The payload starts at offset 64 KiB. The quantum is 16 bytes.
- The parser reads the block boundaries and states from the captured
  bitmaps.
- The live block count and the live quanta must agree with the arena
  header.

Allocated blocks are `in_use`. Other blocks are `free`. The region kind is
`early_malloc`. The confidence is 0.98.

## xzone Tiny slabs

The parser reads the regular Tiny xzone layout seen on macOS 26 arm64.
Refer to the
[Apple xzone design](https://github.com/apple-oss-distributions/libmalloc/blob/main/doc/xzone_malloc.md).

1. The parser finds the main zone. It checks the zone version, the zone
   table and pointers into executable mappings.
2. It reads the direct segment table of the main zone.
3. For each 4 MiB segment, it reads the slice entries of its 16 KiB slices.
4. It keeps Tiny slices with a block size of 16 to 4,096 bytes.

The parser decodes a slab only when its free list is empty and no thread
cache holds it. Then all free slots are above the bump cursor. Slots below
it are `in_use`. The region kind is `xzone`. The confidence is 0.98.

Tiny slabs with a free list or a thread cache are skipped. Other slab and
segment layouts are also skipped. A diagnostic reports this.

## Apple heap report

The Apple `heap` tool can list the live allocations of a process. MemDiver
reads such a report when it is next to the dump with the name
`<dump>.heap.txt`, for example `rust-system-heap.msl.heap.txt`.

- The PID in the report must agree with the PID of the capture.
- A reported block is used only when it fits in captured writable memory.
- Blocks from the report are `in_use`, with the confidence 0.95.
- The report must be a regular file of at most 32 MiB, not a symbolic
  link.

Collect the report during the same process run, immediately before the
capture.

### Capture a test process

On macOS, `bash tests/fixtures/capture_rust_system_heap.sh` makes a
compressed MemSlicer capture of a Rust test program. It also saves the
marker addresses and a `vmmap` report when available. It records the live
allocation ranges with `heap --addresses=all --noContent`. Keep the
`.heap.txt` file next to the MSL. Keep the `vmmap` report when you
investigate a zone layout that you do not know. See
[Linux allocators](glibc_allocators.md#rust-programs) for the check
procedure.

## Use it

### Web UI

1. Open the macOS dump.
2. Select the Heap mode.
3. In the allocator selector, keep "Auto-detect" or select
   "macOS libmalloc".
4. Read the diagnostics. They tell which sources gave blocks.

### CLI

```bash
memdiver heap detect app.msl
memdiver heap summary app.msl --allocator libmalloc --json
memdiver heap chunks app.msl --allocator libmalloc --state free
memdiver heap at app.msl --allocator libmalloc --va 0x600000c04000
```

The consensus commands accept `--allocator libmalloc` for the heap-role
annotation. `consensus-begin` and `search-reduce` do not accept it, because
`libmalloc` is not reduce-ready.

### MCP and REST

- The MCP heap tools (`heap_detect`, `heap_summary`, `heap_chunks`,
  `heap_chunk_at`, `heap_free_lists`, `heap_roles`) take
  `allocator="libmalloc"`.
- The REST routes `/api/heap/*` take `?allocator=libmalloc`.

## Limits

- Nano, Tiny (outside xzone), Medium and Large regions give region
  attribution only.
- Small blocks without the free bit have the state `unknown`.
- The parser reports no free lists.
- Raw analysis needs the allocator metadata pages in the capture and a
  matching layout.
- `libmalloc` does not support heap-aware reduction or the `user_data`
  policy.

## Related pages

- [Heap analysis](index.md)
- [Consensus integration](consensus_integration.md)
- [Troubleshooting](troubleshooting.md)
- [Linux allocators](glibc_allocators.md)

## Sources and further reading

- **Apple source and design.** Use the libmalloc source for magazine
  allocator implementation details, the xzone design for its slab
  organization, and the XNU header for VM tag definitions. Compare the
  revision with the OS build in your capture.
  [Apple libmalloc sources](https://github.com/apple-oss-distributions/libmalloc/tree/main/src),
  [Apple xzone design](https://github.com/apple-oss-distributions/libmalloc/blob/main/doc/xzone_malloc.md),
  [Apple XNU VM tags](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/vm_statistics.h).
- **Independent analysis.** Jonathan Levin's Darwin XZone analysis explains
  how to inspect heap state and includes observations from specific Darwin
  releases. [Darwin: libsystem_malloc .dylib and XZone](https://df-f.com/blog/darwin-libsystem-malloc-dylib-and-xzone).
