---
myst:
  html_meta:
    "description lang=en": "Heap allocator awareness in MemDiver: detect the allocator, walk its chunks and free lists, and label every heap byte with its role."
---

# Heap allocator awareness

Older MemDiver releases understood heap memory only at the region level. A
mapping named `[heap]` or `[anon:scudo:primary]` was tagged *heap*, and that was
all. Since 0.10.0 MemDiver also reads the **allocator's own structures**: chunk
headers, free lists, tcache, arenas and slot metadata. That gives three things
a researcher could not get before:

- **Chunk context for every byte.** For any address you can ask which chunk owns
  it, whether that chunk is in use or freed, and what the byte is for: header,
  user data, free-list link, allocator metadata.
- **Less consensus noise.** Allocator fields such as safe-linked tcache `next`
  pointers, the random `tcache_key` and fd/bk links vary from dump to dump
  without ever being key material. Consensus now labels them, and can mask them
  if you ask it to.
- **Residual keys.** A key that sits in a *freed* chunk is stale memory, not live
  state. Candidates and located-key hits that fall in freed chunks are flagged.

Everything goes through one analysis facade,
`memdiver.heap.analyze_heap`. The CLI, the web API, the MCP server and
the library all call it, so every surface returns the same answer.

## Supported allocators

Analysis levels: **L0** detection, **L1** attribution of regions to the
allocator, **L2** chunk walk, **L3** free-list walk.

| Allocator | Typical platforms | Detection signals | Levels | What is decoded | Flags |
|---|---|---|---|---|---|
| `ptmalloc2` | glibc Linux (x86_64, arm64, 32-bit) | glibc mapped (`libc.so.6`, `libc-2.*.so`), a `[heap]` region on a non-Android target, content probe | L0–L3 | Boundary-tag chunk walk of `[heap]` (flags `PREV_INUSE` / `IS_MMAPPED` / `NON_MAIN_ARENA`), `tcache_perthread_struct` (size `0x290` means glibc ≥ 2.30, `0x250` means 2.26–2.29), tcache bins with and without safe-linking (glibc ≥ 2.32), `main_arena` located in glibc's writable mapping, then fastbins and the unsorted / small / large bins. Thread arenas (via the `main_arena.next` ring, or a `heap_info` scan of `HEAP_MAX_SIZE`-aligned anonymous maps) walked as `thread_heap` regions of arenas 1..n. mmapped chunks found by a page-granular header scan (pseudo arena of kind `mmap`). | — |
| `dlmalloc` | embedded heaps, older bionic (`[anon:libc_malloc]`) | content probe only (dlmalloc has no naming convention) | L0–L2 | Same boundary-tag walker; bit 2 is `CINUSE`. Free chunks are labelled `smallbin` / `treebin` by size. | — |
| `scudo` | Android ≥ 11, LLVM standalone scudo | `[anon:scudo:*]` regions, `libscudo*` mapped, Android OS prior, content probe | L0–L2 | Primary-region chunks. The packed 64-bit header (`ClassId`, `State`, size, `Offset`, checksum) is judged on **structure** because the checksum cookie is per-process. Stride and slot phase are inferred from the bytes. | **partial** |
| `mallocng` | musl ≥ 1.2.1 (Alpine and static musl builds) | musl loader / libc mapped (`ld-musl-*.so.1`, `libc.musl-*`) | L0–L2 | Groups found through the `meta->mem == group` back-pointer check, slot state from `avail_mask` / `freed_mask`, in-band slot headers decoded to recover the requested size | — |
| `jemalloc` | FreeBSD, Firefox, Redis, pre-11 Android bionic | `libjemalloc*` mapped, `jemalloc`-named regions, `[anon:libc_malloc]` on Android when no scudo regions exist | L0–L1 (+ slot inference) | Region attribution, plus one slot stride per mapping inferred from the jemalloc 5.x small size-class table. Slots are headerless, in state `unknown`, with confidence ≤ 0.6. | **partial** |
| `generic` | anything else with in-band size words | weak fallback whenever a memory map exists | L0–L1 | Boundary-tag size chains of at least 4 links. State is always `unknown` and confidence is capped at 0.3. | **heuristic** |
| `cpython` | CPython 3.8–3.13 processes (64-bit) | CPython interpreter mapped (`python3.X` / `libpython3.X`) AND validated pymalloc pools (content probe); a confirmed arena scores 1.0 and outranks ptmalloc2 (priority 55 vs 50); no pools scores 0, so the process falls back to its malloc allocator | L0–L3 | pymalloc pools found by their self-consistent headers, blocks live / freed / virgin from the pool free lists, Python objects typed through `ob_type -> tp_name`, `bytes` / `int` decoded; plus the malloc allocator's chunks (ptmalloc2 on glibc). See [CPython (pymalloc)](#cpython-pymalloc). | — |
| `segment_heap` | Windows 10 19H1+ / Windows 11 processes (64-bit) | `ntdll.dll` mapped or a `windows` platform (else 0 without reading memory) AND a `0xDDEEDDEE` header whose layout-profile self-pointers hold; 1.0 when the PEB's process heap is one (or no PEB is reachable), 0.5 when the PEB names another heap | L0–L2 | Every segment heap of the process (signature scan + PEB), page segments and range descriptors, VS chunks (encoded headers), LFH blocks (headerless, encoded offsets, block bitmap), backend blocks, free page ranges, large allocations (unverified). Keys derived without symbols. See [Windows segment heap](#windows-segment-heap). | — |
| `nt_heap` | Windows processes (64-bit) with NT heaps (`_HEAP`) | `ntdll.dll` mapped or a `windows` platform (else 0 without reading memory) AND a `0xFFEEFFEE` / `0xEEFFEEFF` header whose self-pointers hold; with a readable PEB, 1.0 only when it is `PEB.ProcessHeap`, else 0.5; without a PEB, 1.0 for a heap with an active LFH or >= 256 KiB committed (it then ties a segment heap, which wins by priority 50 vs 45), else 0.5 | L0–L3 | Every NT heap of the process (signature scan + PEB), backend `_HEAP_ENTRY` walk over the segments (uncommitted ranges skipped), free lists, LFH blocks (`UserBlocks` + `BusyBitmap`), `VirtualAllocdBlocks` large blocks. LFH and large blocks are verified on synthetic fixtures only. See [Windows NT heap](#windows-nt-heap). | **partial** |

On a Windows process (`ntdll.dll` mapped or a `windows` platform) the Linux
allocators (`ptmalloc2`, `dlmalloc`, `scudo`, `mallocng`, `jemalloc`) score 0
with one `os` evidence line, without reading memory; `golang`, `cpython` and
`generic` run on every OS.

**partial** means only part of the allocator's structures are parsed, so chunks
outside them are not listed. **heuristic** means chunk boundaries are inferred,
not read from allocator metadata. Both flags are reported in every summary
payload (`partial`, `heuristic`, `levels`). The web UI shows them as badges.

### Known limitations

These come from the parser modules (`heap/allocators/*.py`). Each one produces
a diagnostic instead of a guess.

- **ptmalloc2.** The main heap is the region named `[heap]` (for dlmalloc
  also `[anon:libc_malloc]`), walked as arena 0.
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
- **scudo.** `[anon:scudo:secondary]` mappings are listed but their
  `LargeBlock::Header` is not decoded. BatchClass blocks (ClassId 0) and the
  per-class `TransferBatch` free lists are not walked, so no free lists are
  produced. A ClassId needs at least two headers on its stride to be walked.
  Realigned (`memalign`) chunks may come out as `unknown`.
- **mallocng.** mallocng has no free lists (state lives in the masks), so none
  are reported. The `malloc_context` is not located.
- **jemalloc.** The rtree and the `edata_t` extent metadata are not walked. A
  mapping whose stride cannot be inferred is reported as a region only.
- **generic.** Nothing about allocation state, free lists or metadata is inferred.
- Windows NT heaps (`_HEAP`) and macOS libmalloc are not supported; the
  Windows segment heap is (see [Windows segment heap](#windows-segment-heap)).
- Since 2026-11-20 the Windows NT heap is supported as well (`nt_heap`, see
  [Windows NT heap](#windows-nt-heap)); macOS libmalloc is still not.

### Fallback

`analyze_heap` never raises on a parse failure. It tries the detected allocator
first, then the other candidates in score order, and finally `generic`. Every
attempt is recorded in `coverage.analysis` (`requested`, `detected`, `chosen`,
`fell_back`, `attempts`), and every failed attempt adds a line to
`diagnostics`. The only error is an unknown allocator name.

## CPython (pymalloc)

A Python process allocates in two layers. Requests of at most 512 bytes (almost
every object: `str`, `tuple`, `bytes`, `int`, `dict`, frames, small buffers) are
served by CPython's own **pymalloc** (`Objects/obmalloc.c`); larger ones go to
`PyMem_RawMalloc`, which is glibc `malloc`. pymalloc takes its memory as
anonymous `mmap` **arenas**, not as malloc chunks, so a ptmalloc2 walk of a
Python process never sees the objects that make up most of its heap. The
`cpython` allocator reads both layers.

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

Since Windows 10 19H1 the default heap of a modern process is a **segment
heap** (`_SEGMENT_HEAP`); on Windows 11 build 26200 every process heap we have
examined is one. `--allocator segment_heap` forces it, and `auto` selects it on
a Windows process (`ntdll.dll` mapped or a `windows` platform) that holds a
validated segment heap. The parser is `heap/allocators/segheap*.py`. The pieces
it shares with a future NT heap parser (gating, page-cached reads, signature
scan, PEB walk) are in `heap/allocators/winheap_common.py`.

```bash
memdiver heap summary ssh.msl                          # auto: segment_heap
memdiver heap summary ssh.msl --allocator segment_heap --json
memdiver heap at ssh.msl 0x20000123c0                  # component / block of a key VA
```

### Structures

- **Discovery.** A page-granular scan for `Signature == 0xDDEEDDEE` at `+0x10`
  is the primary path, because a minidump-derived `.msl` keeps no PEB. When a
  stored thread register with the TLS role (`x18` on ARM64, `gs_base` on amd64)
  leads to a TEB, `TEB+0x60 -> PEB.ProcessHeaps` is read as well. A header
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
  and backend ranges become opaque `unknown` chunks at confidence 0.3;
- no unique LfhKey: LFH ranges become opaque `unknown` chunks
  (`bin = seg_lfh_range`), with no blocks;
- a bitmap no layout fits: LFH block states are `unknown`;
- an uncaptured header or descriptor page, a cycle in a list or tree, or an
  exhausted budget: the walk stops and the diagnostic names it.

Update (2026-11-20): `segment_heap` and `nt_heap` are in
`USER_DATA_ALLOCATORS` (see
[user_data on a Windows heap](#user_data-on-a-windows-heap)), and a process
that also holds NT heaps reports them in the same layout (see
[Windows NT heap](#windows-nt-heap)). Neither is `reduce_ready`.

Update (2026-11-21): `segment_heap` is `reduce_ready`, so the incremental
session reduce picks it automatically (see
[Session reduce on a Windows heap](#session-reduce-on-a-windows-heap)).
`nt_heap` is still not `reduce_ready`.

## Windows NT heap

The classic Windows heap (`_HEAP`, "NT heap") still backs the private heaps of
a process whose process heap is a segment heap, and the process heap of
processes that do not opt in to the segment heap. `--allocator nt_heap` forces
it (`AllocatorKind.NTHEAP`, value `nt_heap`); the parser is
`heap/allocators/ntheap*.py`, and it shares gating, reads, signature scan and
PEB walk with the segment heap (`winheap_common.py`). Levels L0–L3, priority
45 (below `segment_heap` at 50), flagged **partial**, not `reduce_ready`: no
real process whose process heap is an NT heap has been checked yet (the real
NT heaps seen so far are the few private heaps beside a segment process heap),
so a session reduce never resolves to it. `user_data` alone accepts it.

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
  only if it is `PEB.ProcessHeap`, else 0.5. Without a readable PEB (a
  minidump-derived `.msl` keeps none), a heap with an active LFH or at least
  256 KiB committed scores 1.0. It then ties a segment heap, and the segment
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
- **LFH blocks** (`FrontEndHeapType == 2`): block `i` is
  `UserBlocks + FirstAllocationOffset + i * stride`, its state is bit `i` of
  `BusyBitmap`; the `UserBlocks` header and bitmap are `ALLOCATOR_META`. The
  `RtlpLFHKey` part of the encoded offsets is recovered by known plaintext,
  without symbols.
- **Large blocks** (`VirtualAllocdBlocks`): a 0x40 header, user data after it.

LFH and VirtualAlloc'd blocks are verified on synthetic fixtures only: no NT
heap in the available Windows dumps had an active LFH or a large block.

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
1.8k–2.0k to 10–12 at the default thresholds. With `min_variance=1` and
`entropy_from=all` it went from about 46 MB to 1.6 MB with the same key hits
as `heap_policy="off"`.

`virtual_address` alignment does not apply across distinct Windows processes:
their heap addresses differ, so the policy's precondition fails with "no user
data mapped". Because neither kind is `reduce_ready`, the automatic session
reduce (`auto`) does not select them; an explicit `user_data` works. Go heaps
(`golang`) are still refused.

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
`user_data`, at the default thresholds and at `--min-variance 1`. The merged
session map keeps the same user-data bytes (about 2.9 MB / 2.0 MB), and all six
key spans of each set lie inside them. At the defaults `user_data` cuts the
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

`nt_heap` stays out of the session reduce. `--allocator nt_heap` is not a
`consensus-begin` / `search-reduce` choice (the library refuses it with
"cannot feed a candidate reduction"), and `auto` on a process whose detected
heap is `nt_heap` records `unsupported_allocator`, so `--heap-policy mask` /
`user_data` fail with that status. The reason is the missing real data: the
NT-heap user-data map was checked only on the private NT heaps of segment-heap
processes and on synthetic fixtures, never on a process whose process heap is
an NT heap.

### Pointer paths on minidump .msl

`member_from_source(source)` (`engine/pointer_alignment.py`) keeps its default
on a minidump-derived `.msl`: pointer hops are searched in a fixed 0x800-byte
window. `windows_heap_bounded_member(source)` (same module) instead bounds the
hops by the real Windows heap blocks of the parsed segment / NT heaps, and
returns `None` when the source is not a minidump `.msl` with a parsed heap.
Synthesis uses it for its heap-bounded stages (module, static-data anchor,
thread root) before falling back to the window.

On real Windows OpenSSH dumps the bounded search finds no module-rooted path:
the object chain above each key is referenced only from thread stacks. The
window paths that do prove there are adjacency paths, which rely on the same
allocation order in every session. The bounded search therefore stays opt-in,
and plugin synthesis for Windows processes keeps the window default.

## Roles and states

### Chunk states

| State | Meaning |
|---|---|
| `in_use` | Allocated and handed to the program |
| `free` | Released to a bin or free list (or marked free in a mask) |
| `cached` | Parked in a fast cache (glibc tcache, fastbin). Its in-use bit still says *allocated* although the program freed it. |
| `quarantined` | Held back from reuse (scudo quarantine) |
| `unknown` | Boundaries known, state not (jemalloc slots, `generic`, low-confidence scudo slots) |

`free`, `cached` and `quarantined` count as **freed**. Bytes in a freed chunk
are stale.

### Byte roles

Each heap byte has exactly one role. The numeric values are stable, because
they are stored in role maps and in `heap_roles.npz`.

| Value | Role | Meaning |
|---|---|---|
| 1 | `chunk_header` | Allocator header in front of the user bytes (and mallocng's in-band slot header) |
| 2 | `user_data` | Bytes handed to the program in an in-use chunk |
| 3 | `free_link` | fd/bk pointers, tcache `next` / `key`, fastbin `fd` |
| 4 | `free_data` | Stale payload left in a freed chunk |
| 5 | `allocator_meta` | `tcache_perthread_struct`, mallocng `meta` / group headers |
| 6 | `top` | glibc top chunk (the unallocated tail of the heap) |
| 7 | `slack` | Bytes of a chunk after its user data |
| 254 | `mixed` | Consensus only: the dumps disagree about this byte |
| 255 | `uncovered` | Consensus only: no heap coordinate is known here |

Bytes outside every chunk have role `none` and are left out of role runs.

## Workflows

### CLI

`memdiver heap <action> DUMP` takes the same options for every action:
`--allocator {auto,ptmalloc2,dlmalloc,scudo,mallocng,jemalloc,generic}`,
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

The **mode banner** at the top of the workspace now has a third mode, **Heap**,
next to verification and exploration. Heap mode is exploration plus:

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

The allocator selector defaults to *Auto-detect*. Choosing another allocator
discards everything derived from the previous one. See the
[web UI tour](web_ui_tour.md#heap-mode).

The REST routes behind the mode are `GET /api/heap/{detect,summary,chunks,chunk-at,free-lists,roles}`.
Each takes `dump_path`, `allocator`, `base_va` and the usual key material. Bad
input (unknown allocator, view or state) returns `400` and a missing dump
returns `404`.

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
same pattern works for the other five producers. To rank allocators without
parsing, call `memdiver.detect_allocator(source)`.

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
| `off` | Ignores heap roles. The output is exactly what it was before 0.10.0. |

```bash
memdiver consensus snapshots/*.msl -o consensus.json --allocator auto
memdiver analyze-candidates snapshots/*.msl --heap-policy mask -o candidates.json
```

New `--heap-policy user_data` (CLI, MCP, REST, key finders) uses the heap as a filter: it keeps only bytes inside heap chunk user data; freed slots are kept and flagged `heap.freed`; each candidate lists its overlapping chunks in `heap.chunks[]`; the removed bytes are counted in `stages.heap_outside_user_data`. ptmalloc2 and (since 2026-11-20) cpython; other allocators and empty heap maps are refused. Measured 2026-11-20 on the in-repo samples (single dumps, entropy-only): wolfSSH client 3,504 → 1,888 candidate bytes (-46 %), libssh client 9,560 → 9,392, with the same known keys covered as under `annotate`. Go heaps are not enabled (no real-data proof yet). The Web UI policy selectors (candidate filters, pipeline thresholds, key finders) offer it since 2026-11-20.

Since 2026-11-20 `user_data` is also accepted for the Windows `segment_heap` and `nt_heap` (see [user_data on a Windows heap](#user_data-on-a-windows-heap)); they are not `reduce_ready`, so the automatic session reduce does not pick them, and `golang` is still refused.

Update (2026-11-21): `segment_heap` is `reduce_ready`, so the automatic session reduce picks it (see [Session reduce on a Windows heap](#session-reduce-on-a-windows-heap)); `nt_heap` is still not.

`consensus` (MCP / library) and `memdiver consensus` (CLI) accept `align_by`/`--align-by`, `frames`/`--frames private` and `propagate`/`--propagate`, the same options as `analyze-candidates`. Non-default values are echoed in the result and in `consensus.json`, and the slab-to-VA layout is written to `slab_layout.json` (`slab_layout_path`, null for a flat build); `memdiver.engine.slab_layout.slab_offset_to_va` turns a hit offset back into its VA. These options need the batch path and are refused together with `persist_welford` (code `consensus.options_need_batch`). The web runner is unchanged.

`--heap-policy` (CLI), `heap_policy` (web candidates request, MCP
`analyze_candidates` / `search_reduce`) select the policy. For
`search-reduce` over a saved `--state` session, see
[Allocator-aware search-reduce](#allocator-aware-search-reduce).

**`residual: true`** means the region starts in a freed chunk (`free`, `cached`
or `quarantined`). A high-entropy residual is often a real key that the program
freed without wiping, so it is evidence about the key's lifecycle, not live
state. Masking does not remove residuals. Only allocator-owned bytes are
masked.

### Allocator-aware search-reduce

`search-reduce` reduces the variance of an incremental (Welford) session
(`consensus-begin` / `consensus-add`). It takes
`--allocator {auto,cpython,ptmalloc2,segment_heap,off}` (default `auto`) next to
`--heap-policy`. Only the reduce-ready allocators feed the reduction: ptmalloc2
(glibc), cpython (since 2026-11-20) and the Windows segment heap (since
2026-11-21); another detected allocator (for example `nt_heap`, `scudo`,
`golang`) reports `unsupported_allocator`.

Android Scudo dumps taken across cold boots use a different method, because
Scudo re-places every chunk each run and byte positions do not line up. That
path pairs heap chunks by allocator signature and content instead of reading
heap roles; see
[Android Scudo heaps across cold boots](../quickstart/cli.md#android-scudo-heaps-across-cold-boots).

The heap roles come from one of two sources:

- **session** (preferred): `consensus-begin --allocator auto` (or a
  reduce-ready name: `cpython`, `ptmalloc2`, `segment_heap`) makes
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

| `--allocator` | `annotate` (default) | `mask` | `off` |
|---|---|---|---|
| `auto` / a reduce-ready name, heap `ok` | regions get `heap` blocks; payload gains `heap`, `heap_status`, `thresholds.allocator` | metadata bytes removed (`stages.heap_masked`) | historical payload |
| `auto` / a reduce-ready name, heap unavailable (raw dumps, other allocator, error) | stderr warning, regions unannotated, `heap.status` says why | precondition error naming the status, exit 2 | historical payload |
| `off` | historical payload (no `heap` key) | argument error, exit 2 | historical payload |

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

**`partial` or `heuristic` badge.** This is expected for scudo, jemalloc and
`generic`. Chunks the parser cannot see are not listed, and their bytes have
role `none`. Read the diagnostics before concluding that a region is unused.

**Fell back to another allocator.** `coverage.analysis.fell_back` is `true` and
a diagnostic such as `fell back from ptmalloc2 to generic` explains why. This
usually means the heap region was not captured, or its first header is
corrupt.

See also: [heap architecture](../architecture/heap.md) and
[adding an allocator](../contributing/adding_allocator.md).
