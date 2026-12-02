---
myst:
  html_meta:
    "description lang=en": "CPython pymalloc in MemDiver: pools and blocks, typed Python objects, freed-object residue, and the user_data policy on Python processes."
---

# CPython allocator (pymalloc)

The `cpython` parser reads the pymalloc pools of a 64-bit CPython process.
It also adds the chunks of the native malloc allocator, so one layout shows
both layers. For each Python object, it gives the type and tells if the
object is live or freed.

## Overview

In a standard 64-bit CPython build, pymalloc serves requests of up to 512
bytes. It groups blocks into pools and pools into arenas. Larger requests
go to the raw allocator, for example glibc `malloc` on Linux.

A native malloc parser cannot find the Python blocks in a pymalloc arena.
Select `cpython` to inspect the pools and the blocks.

| Property | Value |
|---|---|
| Selector label | CPython (pymalloc + malloc) |
| Levels | L0–L3 |
| Status | Full (not partial, not heuristic) |
| Priority | 55 (glibc ptmalloc2 has 50) |
| Heap-aware reduce | Yes |
| `user_data` policy | Yes |
| OS | Any |

## Pools and blocks

pymalloc divides an arena into **pools**. Each pool is aligned to its size.
A pool holds **blocks** of one size class. The block size is a multiple of
16 bytes, from 16 to 512. There are 32 classes on 64-bit. Each pool starts
with a 48-byte `struct pool_header`:

| Offset | Field | Meaning |
|---|---|---|
| +0 | `ref.count` (uint32) | Blocks allocated in the pool |
| +8 | `freeblock` | Head of the pool's free list |
| +16 / +24 | `nextpool` / `prevpool` | Size-class ring, or the arena's free-pool list |
| +32 | `arenaindex` (uint32) | Owning `arena_object` |
| +36 | `szidx` (uint32) | Size class: block size = (szidx + 1) × 16 |
| +40 | `nextoffset` (uint32) | Offset of the first block that was never used |
| +44 | `maxnextoffset` (uint32) | Pool size − block size |

### Pool detection

Detection needs no symbols. The parser reads each 4 KiB-aligned address of
the captured anonymous writable memory as a pool header. It keeps a header
only when all these checks pass:

- `szidx` is less than 32.
- `maxnextoffset` plus the block size is a pool size, and the address is
  aligned to it.
- `nextoffset` is on a block boundary between the second block and the
  pool end.
- `ref.count` is not more than the number of blocks used so far.
- `freeblock` is `NULL` or points to a block that was used.

Pools with the same `arenaindex` in one arena span make an arena. An arena is
unconfirmed (`confirmed: false`) when it holds a single pool with no
`nextpool` or `prevpool` link to another valid pool.

### Block states

| Blocks | State |
|---|---|
| Below `nextoffset`, on the pool's free list | `free` |
| Below `nextoffset`, not on the free list | `in_use` |
| At or after `nextoffset` | Never used in this pool (bin `pymalloc_virgin`) |
| Not reached by a free-list walk that stopped | `unknown` |

The walk starts at `freeblock`. The first word of each free block points
to the next free block. The walk stops when the list leaves the pool, makes
a cycle, or reaches bytes that the capture does not contain. The parser
compares `ref.count` with the walk. The census counts a pool that does not
agree in `inconsistent_pools`.

### Python objects

A block holds a `PyObject` at one of three offsets:

- Offset 0 for a plain object.
- Offset 16 for a GC object. A 16-byte `PyGC_Head` comes first.
- Offset 32 from Python 3.11. Two managed dict and weakref words come
  before the GC head.

The object's `ob_type` must point to a ready type object. The type must have
a printable `tp_name`, valid `tp_basicsize` and `tp_itemsize`,
`Py_TPFLAGS_READY`, and a metatype chain that ends at `type`. The GC and
managed-dict flags of the type must give the same offset. This check
rejects a pointer that only looks like a type.

### Python versions

| Version (64-bit) | Arena | Pool | `int` layout | Notes |
|---|---|---|---|---|
| 3.8, 3.9 | 256 KiB | 4 KiB | `ob_size` = ±ndigits | |
| 3.10 | 1 MiB | 16 KiB | `ob_size` | Radix tree (default). 1 MiB / 4 KiB without it. |
| 3.11 | 1 MiB | 16 KiB | `ob_size` | Managed-dict pre-header |
| 3.12, 3.13 | 1 MiB | 16 KiB | `lv_tag` = ndigits << 3 \| sign | Immortal refcounts (≥ `0x3FFFFFFF`) |

Detection reads the pool size from each header. Thus all three pool and
arena configurations work without the version. The parser gets the version
from one of two sources. `coverage.cpython.version_source` tells which:

1. `Py_Version`: the dynamic symbol of the mapped interpreter (3.11 and
   later, when its pages are in the capture).
2. `module name`: the file name of the image, for example `python3.12` or
   `libpython3.11.so.1.0`.

The version selects the `int` layout. The 30-bit digits start at +24. The
digit count and sign are in `ob_size` before 3.12 and in `lv_tag` from
3.12. A `bytes` object has the object head, `ob_size` (+16), `ob_shash`
(+24) and the NUL-terminated payload at +32. This layout is the same in
all supported versions.

## What the layout contains

`analyze_heap(dump, "cpython")` returns one layout with both layers:

- The header of each pool as an `allocator_meta` chunk
  (`bin = "pymalloc_pool_header"`).
- One chunk for each used block (`bin = "pymalloc_<size>"`,
  `extra.allocator = "pymalloc"`). In a freed block, the first 8 bytes
  have the role `free_link` and the other bytes have the role `free_data`.
- The unused end of each pool as one `free` chunk (`bin = "pymalloc_virgin"`).
- The chunks of the process's malloc allocator. This is the best
  auto-detected candidate that is not CPython, for example ptmalloc2 on
  glibc. Chunks that overlap a pool are removed. `extra.allocator` names
  the allocator.
- Arenas of kind `pymalloc_arena` (with `arenaindex`, `pools`,
  `confirmed`) and regions of kind `pymalloc_arena`.
- One free list of kind `pymalloc_pool` for each pool with free blocks.
  The `index` is the size class.

A block or malloc chunk with a valid object has these fields:

| Field | Content |
|---|---|
| `extra.type` | The `tp_name` of the type |
| `object_va`, `object_offset` | The object address and its offset after the pre-header |
| `object_size` | `bytes` and `int` from their length fields. Other types: `tp_basicsize + tp_itemsize × \|ob_size\|`. Only when it can be measured. |
| `refcnt` | The reference count, when it is not overwritten |
| `bytes_len` | The payload length of a `bytes` object |

`coverage.cpython` is the census. It contains the version and its source,
the arenas, the pools by block size and the block states. It also lists the
top 20 types (live and freed) by count with their bytes. `explained_bytes`
and `explained_fraction` tell how much of the captured anonymous memory the
pools and malloc chunks cover.

## Freed objects are residue

When pymalloc frees a block, it writes one word: the free-list link. The
link replaces `ob_refcnt` of a plain object or `_gc_next` of a GC object.
`ob_type`, the length fields and the payload stay until pymalloc uses the
block again. Thus a freed `bytes` object still decodes to its full content.
MemDiver sets `extra.residue = true` on these blocks and keeps their type.

pymalloc first uses the most recently freed block of a size class. Thus
residue is short-lived in a busy size class and long-lived in a quiet one.
When all pools of an arena are empty, pymalloc unmaps the arena and its
residue.

Python code cannot clear memory. A key in a `bytes` object cannot be
overwritten in place. Examples are Paramiko session keys and a `hashlib`
digest sliced to an IV. Each slice, concatenation or `int.to_bytes` makes
a new copy, which Python frees but does not clear. The `cpython` layout
tells, for each copy, if it is a live object or residue, and which type
held it.

## Real data

These results come from an Ubuntu 24.04 capture with Python 3.12.3. The
version came from `Py_Version` in `/usr/bin/python3.12`. The processes
were extracted with `memdiver.extract`.

| Process | Arenas / pools | Blocks live / freed / never used | Typed live | Anonymous memory explained |
|---|---|---|---|---|
| Paramiko server (pid 11578) | 9 / 537 (16 KiB) | 87,610 / 153 / 1,924 | 82,289 (94 %) | 96.0 % (pools 8.8 MB, glibc chunks 5.2 MB) |
| Paramiko client (pid 11635) | 9 / 541 | 88,579 / 255 / 2,349 | 83,218 (94 %) | 96.1 % |
| unattended-upgrade (pid 884) | 5 / 293 | 48,850 / 85 / 2,275 | 46,373 (95 %) | 95.9 % |

The top live types by count are `str`, `tuple`, `bytes`, `function` and
`code` in all three processes.

The capture has nine Paramiko processes (pids 11578, 11635, 11646, 11657,
11668, 11692, 11721, 11751, 11850). In each of them, every Python copy of
the SSH session material is a live `bytes` object. The payload of the
object starts exactly at the key.

- The server has 7 such objects. The IVs A and B are 16-byte `bytes`. The
  keys C to F and H are 32-byte `bytes`. H is also the session id.
- Each client has 6 such objects: the IVs, the cipher keys and the MAC keys
  of the two directions.

The OpenSSL copies are in in-use glibc chunks. The shared secret K stays
once in each client in mpint encoding. It is in a freed (tcache) glibc
chunk of 288 to 912 bytes, not in a Python object.

The freed `bytes` objects hold no ground-truth key. There are 39 in the server and 22 in
client 11635. By chunk bytes, a ptmalloc2 walk alone covers about 37 % of
the server's captured anonymous memory. The pymalloc pools cover about
63 %.

## Automatic detection

A CPython process is also a glibc process. Before 2026-11-20, the
descriptor had `opt_in=True`, so automatic detection never selected
`cpython`. Now `cpython` is a normal candidate:

| Process | Probe score | Result |
|---|---|---|
| No interpreter image mapped | 0. The probe reads no memory. | Detection is the same as before. |
| Interpreter mapped, no valid pool | 0. The evidence lists the interpreter and the missing pools. | The process falls back to its malloc allocator. |
| A confirmed pymalloc arena | 1.0 | The score ties glibc. The higher priority (55 vs 50) selects `cpython`. |

The verdict did not change on real OpenSSH sshd, Dropbear, gocryptfs,
wireguard-go, libssh and wolfSSH slices. The chunks did not change either.
On the Ubuntu capture, all nine Paramiko processes and `unattended-upgrade`
detect as `cpython`. They give about 100,000 chunks, not about 12,000
ptmalloc2 chunks. The parse takes about 4.5 s, not 2.4 s, for each 30 MB
slice.

A plugin that needs the old behavior can register the descriptor again with
`opt_in=True`. Because `cpython` is reduce-ready, an incremental session
(`consensus-begin --size N --allocator auto`) on a Python process keeps its
heap roles. It does not get the status `unsupported_allocator`.

## user_data on a CPython heap

On a `cpython` layout, `heap_policy="user_data"` keeps the same roles as on
ptmalloc2:

| Kept | Removed |
|---|---|
| Live pymalloc objects and live malloc chunk payloads (`user_data`) | Pool headers (`allocator_meta`) |
| Freed pymalloc blocks (residue) and freed or tcache malloc chunks, as `free_data` with the flag `freed` | The first word of a freed block (`free_link`, like the ptmalloc2 `fd`) |
| The unused end of a pool (`pymalloc_virgin`, `free_data`) | Malloc chunk headers and the top chunk |
| `mixed` bytes | Each byte outside a parsed pool or chunk, also pools with a header that is not valid |

Freed blocks stay because they keep their payload until pymalloc uses them
again. Only the first word changes. The unused end of a pool stays for the
same reason: a reused pool can hold bytes of an earlier size class there.

This policy was validated on the same Ubuntu capture on 2026-11-20:

- In each of the nine Paramiko processes, the 12 key hits lie in
  user-data roles of the `cpython` layout. The hits are A to F, H (the
  session id) and K in three encodings, 108 in total.
- A ptmalloc2 layout of the same slice drops the keys in pymalloc blocks.
  It drops 8 of 12 in the server and 6 of 12 in each client.
- An `analyze-candidates` run on the eight client slices used
  `--align-by file_offset`. Only this mode maps their heap bytes.
  `module_relative` and `virtual_address` compare no heap byte that holds
  a key.
- In that run, `user_data` removed 4,969,330 of 15,586,188 variance
  survivors. The regions went from 23,053 (575,262 bytes) to 7,393
  (181,260 bytes). All 96 key hits stayed in the kept bytes. Each key hit
  that the `off` run had in a region stayed too.
- The same run with `--allocator ptmalloc2` (the old automatic verdict)
  dropped 48 of the 96 key hits and each region with a key.

## Use it

### Web UI

1. Open the dump of the Python process.
2. Select the Heap mode.
3. In the allocator selector, keep "Auto-detect" or select
   "CPython (pymalloc + malloc)".
4. Use the Heap panel and the heap layer in the hex toolbar to inspect the
   blocks.

### CLI

```bash
memdiver heap summary dump.msl --allocator cpython --json   # census in coverage.cpython
memdiver heap chunks dump.msl --allocator cpython --state free
memdiver heap at dump.msl --allocator cpython --va 0x7502b06ee350
memdiver heap free-lists dump.msl --allocator cpython --kind pymalloc_pool
```

`--allocator auto` is the default. It gives `cpython` for a Python process
with valid pools. `--allocator cpython` forces the parser.

The consensus commands accept `--allocator cpython` for the heap-role
annotation. `consensus-begin` and `search-reduce` accept it too, because
`cpython` is reduce-ready. The `user_data` heap policy is available. See
[Consensus integration](consensus_integration.md).

### MCP and REST

- The MCP heap tools (`heap_detect`, `heap_summary`, `heap_chunks`,
  `heap_chunk_at`, `heap_free_lists`, `heap_roles`) take
  `allocator="cpython"`.
- The REST routes `/api/heap/*` take `?allocator=cpython`.

### Library

```python
from memdiver.heap import analyze_heap

layout = analyze_heap(dump, "cpython")
census = layout.coverage["cpython"]
```

For sibling alignment, `pointer_alignment.member_from_source(source)` pairs
Python objects at their exact object extent. It uses automatic detection.
Before, only `"cpython"` did this.

The layout core is the standard-library module
`vol3plugins/linux/secrets/cpython_heap.py`. It provides `scan_pymalloc`,
`TypeResolver`, `iter_typed_blocks`, `decode_bytes`, `decode_int` and
`census`. The Volatility plugins can use it on `(va, bytes)` segments of a
process.

## Limits

- Only 64-bit little-endian builds are supported. Free-threaded builds
  (`python3.13t`) use mimalloc and are not supported.
- A pool with a header page that is not in the capture is not found. A
  pool with a missing end keeps the blocks that are in the capture.
- The parser does not find the `arena_object` table (`address`,
  `nfreepools`) or the interpreter's `usedpools`. The valid pools set the
  extent of an arena.
- Type names that are not printable ASCII are not resolved. These objects
  have no type. An object in a malloc chunk gets a type only when it starts
  at the chunk's user data.
- Debug builds (`PYTHONMALLOC=debug`, `pymalloc_debug`) add guard bytes
  around each block and fill freed memory. `PYTHONMALLOC=malloc` disables
  pymalloc. Then all blocks are glibc chunks.

## Related pages

- [Heap analysis](index.md)
- [Consensus integration](consensus_integration.md)
- [Troubleshooting](troubleshooting.md)
- [Linux allocators](glibc_allocators.md)

## Sources and further reading

- **Allocator documentation.** The Python C API documents allocation
  domains, the small-object threshold, arena sizes, and allocator settings.
  [Python 3.12 memory management](https://docs.python.org/3.12/c-api/memory.html#the-pymalloc-allocator).
- **Allocator source.** Compare the structures and constants in
  `obmalloc.c` for the interpreter release in your capture. The 3.9 and
  3.12 sources illustrate the older and newer arena and pool layouts.
  [CPython 3.9.0 allocator source](https://github.com/python/cpython/blob/v3.9.0/Objects/obmalloc.c),
  [CPython 3.12.0 allocator source](https://github.com/python/cpython/blob/v3.12.0/Objects/obmalloc.c).
