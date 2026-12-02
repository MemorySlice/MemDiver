# Windows NT heap

The NT heap (`_HEAP`) is the classic Windows heap allocator. MemDiver parses
its backend entries, its low-fragmentation heap (LFH) blocks and its large
blocks without symbols. This page also describes the `windows_heap` heap
method. The method pairs Windows heap blocks across process dumps and finds the
OpenSSH session keys in NT heap LFH blocks.

```{contents} On this page
:local:
:depth: 2
```

## Overview

A Windows process has one default process heap (`PEB.ProcessHeap`). The PEB
also lists further heaps in `PEB.ProcessHeaps`. Each heap is an NT heap or a
[segment heap](windows_segment_heap.md).

The NT heap is the process heap of a process that does not use the segment
heap. On the Windows 10 22H2 x64 `ssh.exe` dumps, the process heap is an NT
heap with an active LFH. A process whose process heap is a segment heap can
also have private NT heaps.

| Property | Value |
|---|---|
| Allocator name | `nt_heap` (`AllocatorKind.NTHEAP`) |
| Parser | `heap/allocators/ntheap*.py` |
| Shared code with the segment heap | `heap/allocators/winheap_common.py` (target check, reads, signature scan, PEB walk) |
| Levels | L0 to L3 (L3 is the free-list cross-check) |
| Detection priority | 45 (the segment heap has 50) |
| OS family | Windows only |
| Session reduce and `user_data` policy | supported |

## Detection

MemDiver detects an NT heap in three steps.

1. **Target check.** The parser needs a 64-bit little-endian target. The
   target must map `ntdll.dll` or have the platform `windows`. Otherwise the
   score is 0, and MemDiver reads no memory.
2. **Discovery.** Every 64 KiB-aligned captured page with `0xFFEEFFEE` at
   `+0x10` and `0xEEFFEEFF` at `+0x98` is a candidate. When the `.msl` stores
   a thread context, MemDiver also reads `PEB.ProcessHeaps` through the TEB
   (`gs_base` on x64, `x18` on ARM64).
3. **Validation.** A candidate becomes a heap only when its self-pointers
   hold, for example `Segment.Heap == self`. MemDiver never selects a layout
   by build number. A refused candidate is listed in
   `coverage.ntheap.refused` and gives no chunk.

The score follows these rules:

- When the PEB is readable, the PEB alone decides. An NT heap scores 1.0 only
  if it is `PEB.ProcessHeap`. Otherwise it scores 0.5.
- Without a readable PEB, a heap with an active LFH or at least 256 KiB
  committed scores 1.0. A validated segment heap then also scores 1.0, and
  the segment heap wins by priority.
- Smaller NT heaps score 0.5.

On the real Windows 10 dumps, this check refuses the read-only shared heap.
The layout diagnostics name the failed checks.

## Segments and backend entries

:::{figure} ../_static/figures/heap/win_nt_layout.svg
:alt: Field boxes for _HEAP, _LFH_HEAP, _LFH_BLOCK_ZONE and _HEAP_SUBSEGMENT with their offsets. UserBlocks points into a busy backend entry. Below, the UserBlocks area with its header, bitmap and blocks of one stride, and one LFH block from entry e with its encoded header and user bytes.
:width: 100%
:align: center

The NT heap structures that MemDiver walks, with the offsets of Windows 10 1903 and later (`nt_1903plus`).
:::

An NT heap starts with `_HEAP`, which is also its first segment. Further
segments are in the `SegmentList` ring at `+0x120`. Each segment holds
backend entries from `FirstEntry` (`+0x40`) to `LastValidEntry` (`+0x48`).
MemDiver skips the uncommitted ranges in `UCRSegmentList` (`+0x60`). The
figure above shows these structures.

Each entry starts with a 16-byte `_HEAP_ENTRY`:

- Bytes `[0, 8)` belong to the previous block.
- Bytes `[8, 16)` are the header. They are XOR-encoded when `EncodeFlagMask`
  (`+0x7C`) has bit `0x100000` set.
- The mask is `_HEAP.Encoding` bytes `[8, 16)` at `_HEAP+0x88`. The heap
  stores the mask, so MemDiver reads the mask and applies the XOR.

:::{figure} ../_static/figures/heap/win_nt_decode.svg
:alt: Panel a shows eight stored header bytes XORed with the heap Encoding mask, which gives Size, Flags, SmallTagIndex, PrevSize, SegmentOffset and UnusedBytes. Panel b shows an LFH block header, where the stored SubSegmentCode XOR the LFH key, the heap address and the entry address gives the block offset inside UserBlocks.
:width: 100%
:align: center

The decode of a backend `_HEAP_ENTRY` and of an LFH block header, with invented values that agree with each other.
:::

The figure above shows the decode with example values. The decoded header is
the little-endian u64 `p = u64(entry[8:16]) XOR mask`:

| Bits | Field | Use |
|---|---|---|
| `p[0:16]` | `Size` | entry size in 16-byte units, header included. The next entry is at `e + Size·16`. |
| `p[16:24]` | `Flags` | `0x01` busy, `0x02` extra present, `0x08` VirtualAlloc'd |
| `p[24:32]` | `SmallTagIndex` | checksum: `byte0 ^ byte1 ^ Flags == SmallTagIndex` |
| `p[32:48]` | `PreviousSize` | compared with the previous entry. MemDiver counts the mismatches. |
| `p[48:56]` | `SegmentOffset` | recorded |
| `p[56:64]` | `UnusedBytes` | kept raw in `extra.unused_bytes_raw` |

The walk stops with a named reason on a failed checksum or a zero size. It
also stops on an uncaptured entry or an entry that goes past its committed
range. It also
stops at a budget of 2^20 entries per segment. The walk never tries to
resynchronize.

## LFH front end

When `FrontEndHeapType` is 2, `FrontEndHeap` points to an `_LFH_HEAP`.
MemDiver selects the offset profile by a self-check: `_LFH_HEAP.Heap` at
`+0x18` must point back to the heap.

| Profile | Builds | `FrontEndHeap` | `FrontEndHeapType` |
|---|---|---|---|
| `nt_1903plus` | Windows 10 1903 to Windows 11 25H2 | `+0x198` | `+0x1A2` |
| `nt_1507` | Windows 10 1507 | `+0x170` | `+0x17A` |

No source covers builds 1511 to 1809. The LFH gives small allocations from
subsegments:

1. `_LFH_HEAP.SubSegmentZones` (`+0x08`) is a list of `_LFH_BLOCK_ZONE`
   records. The `NextIndex` field (`+0x10`) of each zone counts the used
   `_HEAP_SUBSEGMENT` records (0x40 bytes each).
2. A `_HEAP_SUBSEGMENT` gives `UserBlocks` (`+0x08`), `BlockSize` (`+0x24`)
   and `BlockCount` (`+0x28`). `BlockSize` is the stride in 16-byte units,
   header included.
3. `UserBlocks` is a `_HEAP_USERDATA_HEADER`. It must point back to its
   subsegment and carry the signature `0xF0E0D0C0` at `+0x14`. MemDiver
   refuses and counts records that fail these checks.
4. `UserBlocks` holds `EncodedOffsets` (`+0x18`) and the `BusyBitmap`. When
   `SizeOfBitMap` is not `BlockCount`, MemDiver places the subsegment but sets
   the block states to `unknown`.
5. `UserBlocks` lives inside one busy backend entry, its host. The host gives
   the span that the blocks must fit in.
6. Block `i` has its `_HEAP_ENTRY` at
   `e = UserBlocks + FirstAllocationOffset + i·stride`. Its state is bit `i`
   of `BusyBitmap`.

Each LFH block header holds an encoded `SubSegmentCode` (u32 at `e + 8`) and
a plain `UnusedBytes` byte at `e + 0x0F`. The value is `0x80` for a free
block and `0x80 | n` for a busy block with `n` unused bytes. When the bitmap
and `UnusedBytes` do not agree, the block state is `unknown`.

If MemDiver refuses the front end, it walks no subsegments. The `UserBlocks`
areas then stay inside their busy host entries and count as large backend
blocks.

### Recovering `RtlpLFHKey`

`FirstAllocationOffset` (FAO) is encoded. ntdll stores it as:

```text
EncodedOffsets = ((stride << 16) | FAO) ^ (u32)UserBlocks ^ (u32)_LFH_HEAP ^ RtlpLFHKey
```

`RtlpLFHKey` is a 32-bit value for each process in the data of ntdll.
MemDiver recovers it from known plaintext. It uses no symbols and no search
over 2^32 keys.

:::{figure} ../_static/figures/heap/win_lfh_key.svg
:alt: Five steps of the key recovery. Remove the known terms, get the high 16 bits from the known stride, intersect the low 16 bits over the legal offsets of every subsegment, select one key, then use it to place the blocks. An example with three invented subsegments leaves one key.
:width: 100%
:align: center

Recovery of `RtlpLFHKey` from known plaintext. The parser's own functions produced the example numbers from invented inputs.
:::

The figure above shows the steps:

1. **Plain check.** When all subsegments hold the stride in the high half and
   a legal FAO in the low half, the offsets are plain (`offsets_mode = plain`).
2. **Remove the known terms.** For each subsegment `s`,
   `x_s = EncodedOffsets_s ^ UserBlocks_s ^ _LFH_HEAP` leaves
   `((stride_s << 16) | FAO_s) ^ K`.
3. **High 16 bits.** The stride is known, so `hi16(x_s) ^ stride_s` is
   `K_hi`. All subsegments must give the same value.
4. **Low 16 bits.** A legal FAO is 16-aligned and starts after the header and
   bitmap. The blocks must fit the host entry, and the tail must be shorter
   than two strides. `K_lo` must be in the intersection of the candidate sets
   of all subsegments.
5. **Select.** One surviving key is the key. When several keys survive, the
   block headers select the key with the most matches.
6. **Use.** With the key, MemDiver places every subsegment
   (`offsets_mode = key`) and checks every block header (`header_ok`).

MemDiver never reports the key. `coverage.ntheap.heaps[].lfh` reports
`offsets_mode`, `headers_checked`, `headers_ok`, `state_conflicts` and
`key_in_ntdll`. The last field counts the aligned copies of the key in the
writable data of ntdll. This count only confirms the result. The recovery
never reads ntdll.

### Without a key

When MemDiver cannot derive the key (`offsets_mode = per-subsegment`), it
places each subsegment alone:

1. It uses the one legal FAO that makes every `UnusedBytes` agree with its
   `BusyBitmap` bit.
2. If no such FAO exists, it uses the only legal FAO, when there is exactly
   one.
3. Otherwise the host entry becomes one metadata chunk with bin
   `nt_lfh_subsegment_opaque` and `user_len = 0`.

### Observed on Windows 10

The parser does not rely on these facts, but the 19045 dumps show them:

- `FirstAllocationOffset` is `align16(0x38 + bitmap bytes)`. This is 0x40,
  0x50 or 0x60 for 8, 16 or 32 bitmap bytes, on every subsegment.
- Up to one spare stride follows the last block.
- `BusyBitmap` bits after `SizeOfBitMap` are not zero. `SizeOfBitMap` equals
  `BlockCount`.
- A busy block has `UnusedBytes = 0x80 | n` with `n` from 8 to 23. A free
  block has `0x80`.

## Chunks

`extra.component` is `backend`, `lfh` or `large`.

| Component | Chunk span | User data | Notes |
|---|---|---|---|
| `backend` | `[e + 8, e + 8 + Size·16)` | from `e + 0x10` | `user_len` is an upper bound. A free entry carries its free-list links as `FREE_LINK` and `extra.residue = true`. |
| `lfh` | `[e + 8, e + 8 + stride)` | from `e + 0x10` | `user_len = stride − 8`, an upper bound. Bin `nt_lfh_<stride>`, for example `nt_lfh_80`. |
| `large` | `VirtualAllocdBlocks` entry | after a 0x40-byte header | Tested on synthetic data only. |

For a busy LFH block, `extra.requested_size` is `stride − (UnusedBytes & 0x7f)`.
The bytes before the first block become an `nt_lfh_userdata_header` metadata
chunk. The bytes after the last block become an `nt_lfh_tail` chunk.

### One layout for each process

The winning Windows heap kind also carries the chunks of the other kind
(`heap/allocators/winheap_composite.py`). Each foreign chunk has
`extra.allocator` set to its own kind (`segment_heap` or `nt_heap`).
MemDiver drops a foreign chunk that overlaps a chunk of the winning layout.
`coverage.windows_heaps` records this composition.

`memdiver heap summary` prints the NT heap census and a
`Windows heaps (composed)` block. The census shows the heaps, role, front
end, segments, entries, busy entries, LFH blocks, large blocks and committed
bytes.

## Results on Windows 10

Four `ssh.exe` minidumps (Windows 10 22H2 build 19045, x64, OpenSSH for
Windows 9.5p1) have an NT heap as `PEB.ProcessHeap`. Automatic detection
selects `nt_heap`. Each process has three valid NT heaps, and the process
heap has an active LFH.

| Check | Result |
|---|---|
| LFH subsegments placed | 178 of 178 (`offsets_mode = key`). 5 stale zone records refused. |
| Block headers | 11,719 blocks, 11,719 valid header codes |
| `BusyBitmap` and `UnusedBytes` | 0 conflicts (9,809 busy, 1,910 free) |
| `RtlpLFHKey` in ntdll data | 1 aligned copy in each process |
| Explained bytes | equal to the committed bytes on all four dumps |
| Session keys | 8 ChaCha20-Poly1305 keys, each at offset 0 of a busy 0x50-byte LFH block, requested size 64 |

On Windows 11 dumps, six `ssh.exe` client dumps give a `segment_heap`
layout with about 3,500 to 3,800 segment heap chunks and 3 NT heap chunks.
A Notepad dump gives about 101,700 segment heap chunks and 154 NT heap
chunks. Windows 11 ARM64 dumps whose process heap is a segment heap have no
NT LFH subsegments.

Before the LFH decoder, the process heaps of the four Windows 10 dumps had
0.16 to 0.17 MB of opaque bytes. With the decoder, they have 1.01 to 1.03 MB
of user data and 0 opaque bytes.

## Session reduce and the user_data policy

A session reduce compares the dumps at the same flat offset. It uses the
heap parser only to label bytes. Start it with `consensus-begin --size N
--allocator auto` or `--allocator nt_heap`. With `auto`, a process whose
detected heap is `nt_heap` records an NT heap projection for each dump.

Under `--heap-policy user_data`, MemDiver keeps busy block payloads as
`user_data`, and freed blocks as `free_data`. It drops the `_HEAP` and
segment headers, the `HEAP_ENTRY` headers, the free-list links, the LFH
`UserBlocks` headers and the slack. One composite layout carries both heap
kinds, so the policy applies to both.

On the four Windows 10 x64 `ssh.exe` dumps, each dump was the reference once.
The runs used the default floor and `--min-variance 1`. In all 16 runs,
`user_data` kept the same keys as `--heap-policy off`. At the default floor,
all 8 keys stayed whole. The surviving bytes went from about 86,000 regions
and 5.2 MB to 174 to 192 regions and about 13 KB.

The `virtual_address` alignment does not apply across separate Windows
processes. Their heap addresses differ, so the policy reports "no user data
mapped". For blocks across processes, use the `windows_heap` method below.

## Private memory across processes

A virtual-address or module-relative consensus drops heap memory that does
not line up. The `.msl` region-key alignment of the positional pipeline does
the same. These paths then warn `alignment.private_memory_not_comparable`.
The warning fires when a dump lost all its captured heap pages, or when the
dropped private bytes reach 5 % of all captured bytes.

The warning has a remedy in `details.remedy` and `details.remedy_code`.
Outside a pipeline run, the code is `heap_method`. It names the
`windows_heap` method for Windows `.msl` dumps. In a pipeline run, the remedy
follows how the run selected its method:

| `remedy_code` | When | Suggests |
|---|---|---|
| `explicit_positional` | `--method positional` was given | `--method auto` or `--method windows_heap` |
| `positional_options` | `auto` selected positional because of a positional-only option | remove the options in `remedy_params.options`, then use `auto` or `windows_heap` |
| `no_heap_method` | `auto` found no heap method for the dumps | the anchor or keylog route. `remedy_params.reason` gives the cause. |

The warning is not always present. When two heaps have equal size, they share
a region key and the positional pipeline compares them at the same page
offset. This still compares unrelated bytes, but no warning fires.

## Windows heap consensus (windows_heap method)

The `windows_heap` heap method reduces a set of Windows process dumps to a
small set of candidates for brute force. It works over both the NT heap and
the segment heap. It uses the shared
[block consensus engine](block_consensus.md).

### Why positions do not work

Each `ssh.exe` session is a separate process. ASLR moves the heap bases, and
the allocator puts the same object into a different slot in each run. A
positional consensus compares unrelated bytes on private heap memory. It
warns `alignment.private_memory_not_comparable` when it drops heap memory.

:::{figure} ../_static/figures/heap/win_overview.svg
:alt: Panel a shows two dumps with the session key block in different LFH slots. A crossed red arrow at the same offset lands on unrelated bytes. A green arrow links the two key blocks, which have the same block signature. Panel b shows the seven steps of the method, from parsing the heaps to brute force with a memory oracle.
:width: 100%
:align: center

The key block moves between runs. The block signature finds it again, but a positional comparison does not.
:::

The method parses first and compares second, as the figure above shows.
Each busy block becomes a record with a block signature:

```text
win:<heap kind>:<heap role>:<component>:<bucket>:s<user length>
```

| Field | Values |
|---|---|
| heap kind | `nt_heap`, `segment_heap` |
| heap role | NT heap: always `heap`. Segment heap: `process`, `unlisted` or `unknown`. |
| component | `lfh`, `vs`, `backend`, `large` |
| bucket | `b<block size>` for LFH, else the component name again |
| user length | the `user_len` of the parser |

For the NT heap, `s<len>` is an upper bound. Thus all busy `b80` blocks are
`s72`, whatever size the program requested. Content pairing must separate
them.

### Pairing and verdicts

1. Blocks with a signature that occurs exactly once in every dump are paired
   directly.
2. Blocks with a signature that occurs several times in a dump are paired by
   their pointer-masked content.
3. A block with content that occurs in no other dump is a per-run value. It
   becomes a `dynamic_candidate`.
4. Paired blocks form an N × L byte matrix with a per-byte variance.
5. Each block of the reference dump gets one verdict.

:::{figure} ../_static/figures/heap/win_matrix.svg
:alt: Panel a shows the busy blocks of three dumps in different orders. Panel b shows the reduced slab with three dump rows and six segments, a variance strip and a verdict strip. A side table lists the reference blocks outside the slab, where the two key blocks are dynamic candidates.
:width: 100%
:align: center

A worked example: the blocks of three dumps, the reduced 3 × 1,472 slab with its variance, and the verdicts for dump 0.
:::

| Verdict | Condition | Kept |
|---|---|---|
| `signature_unique` | unique signature, mean variance above 0 | yes |
| `dynamic_residue` | in a `#dynamic` row | yes |
| `dynamic_candidate` | content in no other dump | yes |
| `signature_unique_invariant` | unique signature, variance 0 | no |
| `content_invariant` | in a `#content` row | no |
| `content_shared` | shared content, not paired | no |
| `missing` | signature absent from a dump | not judged |
| `empty` | no user bytes | no |

The figure above shows a worked example. The
[block consensus engine](block_consensus.md) page describes the pairing
rules in full. Only busy blocks become blocks of the method. A key in a free
block is never a candidate of this method.

### Where the keys were

On all ten real `ssh.exe` dumps, each session key was at offset 0 of a busy
LFH block. Each key came out as a `dynamic_candidate`, never through a
variance row.

| Set | Signature of the key block | Verdict |
|---|---|---|
| Windows 10 x64 ChaCha20-Poly1305 (4 dumps) | `win:nt_heap:heap:lfh:b80:s72` | `dynamic_candidate` |
| Windows 11 ARM64 ChaCha20-Poly1305 (3 dumps) | `win:segment_heap:process:lfh:b64:s64` | `dynamic_candidate` |
| Windows 11 ARM64 AES (3 dumps) | `win:segment_heap:process:lfh:b32:s32` | `dynamic_candidate` |

On the Windows 10 x64 AES set, the AES-256 key and the raw HMAC-SHA2-256 key
are in `win:nt_heap:heap:lfh:b48:s40` blocks. The AES key schedule is in a
`win:nt_heap:heap:lfh:b272:s264` block. Its first 32 bytes are a second copy
of the key. The HMAC inner and outer midstates are in 128-byte backend
chunks, for example `win:nt_heap:heap:backend:backend:s120`.

In the first run
on that set, brute force with the `derived-state` oracle found both
encryption keys twice. One copy was in a `b48:s40` block and one in a
`b272:s264` block, all four as `dynamic_candidate`. A second run with the
`hmac-sha256` chain found both raw MAC keys in `b48:s40` blocks.

On the Windows 11 ARM64 AES set, the oracle also found a word-swapped copy of
each key in the AES key schedule. This copy is in a
`win:segment_heap:process:vs:vs:s264` block, again as a `dynamic_candidate`.

:::{figure} ../_static/figures/heap/win_key_sites.svg
:alt: Blocks drawn to scale. NT heap LFH blocks on Windows 10 x64 have 8 header bytes, then the key, then unused bytes. Segment heap LFH blocks on Windows 11 ARM64 have no header, and the key fills the block.
:width: 100%
:align: center

The session keys were always at user offset 0 of a busy LFH block.
:::

The figure above shows the key blocks to scale. Each dump holds many blocks
of the same signature. The key content occurs in no other dump. Thus the key
stays an unpaired `dynamic_candidate`, and its region in `candidates.json` has
no `row` and no `mean_variance`.

### Coverage warning

When nothing was compared, or more than 10 % of the block bytes were not
compared, MemDiver logs a coverage warning. On the Windows 10 x64 ChaCha set
the warning was:

```text
compared 399896 bytes per dump; 2195024 chunk bytes (57.8% of the input) were
not compared: 2186272 bytes in 56 ambiguous signature(s) …; 8752 bytes in 5
missing signature(s)
```

Large ambiguous signatures cause this. For example, many NT blocks of one
bucket share one `s<len>`. Their per-run blocks stay as dynamic candidates.
Only the shared blocks are dropped.

### Measured results

Each dump of the real `ssh.exe` sets was the reference in turn. Reduce and
brute force used the built-in memory oracle: `packet-residue` for ChaCha and
`derived-state` for AES. The ranges are over the references.

| | Win10 x64 ChaCha | Win11 ARM64 ChaCha | Win11 ARM64 AES | Win10 x64 AES |
|---|---|---|---|---|
| Dumps (N) | 4 | 3 | 3 | 4 |
| Reference layout | `nt_heap` | `segment_heap` + `nt_heap` | `segment_heap` + `nt_heap` | `nt_heap` |
| References measured | 4 | 3 | 3 | 1 |
| Busy blocks of the reference | 2,792–2,794 | 2,709–2,731 | 2,742–2,757 | 2,801 |
| Aligned rows | 1,515 | 1,481 | 1,551 | 1,511 |
| Bytes compared for each dump | 399,896 | 363,224 | 580,053 | 472,800 |
| Block bytes not compared | 57.8 % | 59.0 % | 34.5 % | 47.8 % |
| Opaque areas | 0 | 0 | 0 | 0 |
| Kept regions | 252–304 | 274–355 | 289–302 | 274 |
| Kept bytes | 750,144–765,760 | 623,849–735,640 | 628,330–629,590 | 618,672 |
| Brute-force windows (stride 1) | 734,601–749,492 (k = 64) | 607,864–717,245 (k = 64) | 619,541–620,460 (k = 32) | 610,671 (k = 32) |
| Kept of reference memory | about 2.7 % of 27.6 MB | about 1.2–1.4 % of 52 MB | about 1.2 % of 52 MB | about 2.2 % of 27.6 MB |
| Keys found | 8/8 | 6/6 | 6/6 | 2/2 encryption keys, 2/2 MAC keys in a second run |
| Reduce and brute force for each run | 0.9–1.2 s | 1.1–5.8 s | 10.3–15.5 s | 5.3 s. MAC run 612.7 s. |

The reduce stage alone took 0.2 to 0.4 s for each run on the two ChaCha
sets. The `hmac-sha256` chain has no fast pre-screen, so the MAC run verifies
every window with a full memory search.

The verdict funnel for reference 1 of the Windows 10 x64 ChaCha set:

| Verdict | Blocks | Bytes |
|---|---|---|
| `signature_unique` | 9 | 303,816 |
| `dynamic_residue` | 4 | 12,688 |
| `dynamic_candidate` | 291 | 433,832 |
| `signature_unique_invariant` | 2 | 4,240 |
| `content_invariant` | 1,500 | 79,152 |
| `content_shared` | 985 | 108,016 |
| `missing` | 1 | 248 |

A few large signature-unique blocks and the dynamic candidates make up most
of the kept bytes. Inside the heap, the method keeps most block bytes of the
reference (750 of 942 KB here). It removes everything outside the heap.

On the same dumps, the positional pipeline found no session key. On the
Windows 10 x64 ChaCha set it kept 86,115 regions and 5,200,642 bytes in
34.2 s. On the Windows 11 ARM64 ChaCha set it kept 203,982 regions and
14,379,953 bytes in 89.3 s. On the Windows 10 x64 AES set it ended `ABSENT`
after 306 s. These numbers come from private run artifacts, not from a test.

### Output

The method writes `candidates.json` with the kept blocks as regions in the
`vas` view of the reference dump. The summary has a `funnel` with the block
count and bytes for each verdict. A pipeline run also records five method
fields: `method_effective`, `method_source`, `method_reason`,
`method_reason_code` and `method_reason_params`.

The summary has `source = "search-reduce:winheap"` and
`method = "windows_heap"`. `region_scope` describes the heap scan of the
reference. Each region has `offset`, `length`, `va`, `signature` and
`selected_as` (the verdict). Only a paired block has `row` and
`mean_variance`. `totals.windows` is the number of key-sized windows that
brute force tests at stride 1.

MemDiver translates each kept block to the `vas` view of the reference. The
block must be captured and contiguous in that view, and its bytes must match.
Blocks that fail are counted as `not_captured`, `not_contiguous` or
`bytes_mismatch`. The memory oracles `packet-residue` and `derived-state`
need no traffic capture.

## Use it

### Automatic selection

Every surface uses `method = auto` by default. With at least two dumps,
`auto` probes the first dump. If it is a Windows `.msl`, `auto` probes every
dump. It selects `windows_heap` only when every dump is a native `.msl` with
`os = windows` and at least one parsed heap block. Otherwise it selects
`positional`.

- A positional-only option always gives `positional`. These options are the
  N-sweep, a plugin, explicit escalation, a region filter and the reduce
  settings, including `heap_policy`.
- Automatic detection uses the key material to read encrypted dumps.
  Without it, an encrypted Windows reference gives `positional` with the
  reason `method.encrypted`.
- An explicit `method` always has priority.

### Web UI

1. Open a Windows `.msl` dump.
2. Select the Heap mode.
3. In the allocator selector, select "Windows NT heap". "Auto-detect" also works,
   because the segment heap layout carries the NT heap chunks.
4. Use the Heap panel and the heap layer in the hex toolbar to inspect the
   chunks.

To run the heap method:

1. Open the "Key hunt runs" tab.
2. Add `.msl` dumps from at least two processes.
3. Under "Reduction method", select "Windows heap (processes)", or keep
   "Automatic (recommended)".
4. In the parser picker, keep "Detect segment heap or NT heap per dump", or
   select "NT heap".
5. Provide the key material if the dumps are encrypted. Automatic detection
   uses it to read the dumps.

### CLI

Inspect the heap:

```bash
memdiver heap detect notepad.msl
memdiver heap summary notepad.msl --allocator nt_heap --json
memdiver heap chunks notepad.msl --allocator nt_heap --state in_use
memdiver heap at notepad.msl --va 0x20000123c0
```

Run the heap method as a pipeline. The first dump is the reference:

```bash
memdiver pipeline suggest-method ssh_session{1,2,3,4}.msl
memdiver pipeline run ssh_session{1,2,3,4}.msl --output-dir run_win \
    --method windows_heap --heap-allocator nt_heap \
    --oracle-kind packet-residue --key-sizes 64
```

`--heap-allocator` accepts `auto`, `segment_heap` and `nt_heap`. A value
other than `auto` needs an explicit `--method windows_heap`. `--key-sizes`
defaults to 32, which misses a 64-byte ChaCha20-Poly1305 key.

Run the heap method as a collect session:

```bash
memdiver consensus-begin --state win.json --allocator windows_heap
for d in ssh_session{1,2,3,4}.msl; do memdiver consensus-add --state win.json "$d"; done
memdiver search-reduce --state win.json --reference-dump ssh_session1.msl \
    --key-sizes 64 -o cand.json
```

`consensus-begin --allocator windows_heap` takes no `--size`. With
`--allocator auto` and no `--size`, MemDiver selects the heap method at
`search-reduce`. A positional session uses `consensus-begin --size N
--allocator nt_heap` and compares the dumps at the same flat offset. See
[Consensus integration](consensus_integration.md).

### MCP

| Tool | Use |
|---|---|
| `heap_detect`, `heap_summary`, `heap_chunks`, `heap_chunk_at` | inspect the heap with `allocator="nt_heap"` |
| `suggest_pipeline_method` | show the method that `auto` selects |
| `search_reduce_windows_heap` | run the block consensus. `allocator` is `auto`, `segment_heap` or `nt_heap`. |
| `pipeline_run` | run the pipeline with `method="windows_heap"` and `heap_allocator` |

### REST

- `POST /api/pipeline/method-suggestion` shows the method that `auto` selects.
- `POST /api/pipeline/run` with `"method": "windows_heap"` runs the method.
  The optional `"windows_heap": {"allocator": "auto"}` object
  (`WindowsHeapParams`) accepts `auto`, `segment_heap` or `nt_heap`.
- The `windows_heap`, `scudo` and `go_heap` objects are mutually exclusive.
  The run stores `search_reduce/candidates.json`.

### Python library

```python
from memdiver import services

result = services.search_reduce_windows_heap(
    dump_paths=["s1.msl", "s2.msl", "s3.msl", "s4.msl"],
    reference_path="s1.msl", output_dir="out", key_sizes=(64,),
    allocator="auto")
print(result["funnel"], result["totals"])

run = services.pipeline_run(
    dump_paths=["s1.msl", "s2.msl", "s3.msl", "s4.msl"], output_dir="run",
    oracle_kind="packet-residue", key_sizes=(64,),
    method="windows_heap", heap_allocator="auto")
```

### Refusals

| Code | When |
|---|---|
| `winheap.too_few_dumps` | fewer than 2 dumps |
| `winheap.invalid_key_sizes` | a key size of 0 or less |
| `winheap.dump_not_found`, `winheap.duplicate_dumps` | a path is missing, or a dump is given twice |
| `winheap.not_msl` | a dump is not a native `.msl` |
| `winheap.reference_not_in_dumps` | the reference is not one of the dumps |
| `cohort.mixed` | the dumps come from different cohorts. Override with `mixed_ok`. |
| `winheap.wrong_allocator` | an unknown parser hint, or a dump whose heap is not a Windows heap |
| `winheap.reference_truncated` | the reference has a short captured run |
| `winheap.plugin_unsupported` | a plugin request, for example `--emit` or `--template` |
| `winheap.unsupported_option` | an explicit N-sweep, escalation, region filter or reduce option |
| `consensus.size_allocator_xor` | `consensus-begin` with `--size` and `--allocator windows_heap` |
| `EncryptedDumpLockedError` | an encrypted dump without its key |

`emit=false` and `--no-emit` are accepted.

### Diagnostics

| Code | Severity | Meaning |
|---|---|---|
| `winheap.opaque` | warning | heap areas of the reference were not decoded and not judged |
| `winheap.uncaptured_blocks` | info | busy blocks with uncaptured user bytes were left out |
| `winheap.scan_truncated` | warning | the parser reached its chunk limit |
| `winheap.candidates_skipped` | warning | kept blocks failed the translation to flat offsets |
| `winheap.not_judged` | info | reference blocks whose signature is missing from a dump |
| `winheap.candidates_empty` | info | nothing was kept |

### Troubleshooting

- **`RtlpLFHKey` not derived.** The layout diagnostic is
  `LFH: RtlpLFHKey not derived: …`. MemDiver places what it can without the
  key. The other subsegments become `lfh_subsegment_undecoded` opaque areas,
  and a key in them is not a candidate.
- **Mixed allocators.** A dump whose layout is not a Windows heap refuses the
  run (`winheap.wrong_allocator`). Inside a Windows dump, both heap kinds are
  judged. A forced `--heap-allocator` changes which parser builds the layout
  and which kind wins an overlap.
- **`alignment.private_memory_not_comparable`.** This warning is expected on
  Windows process sets. Use `windows_heap` or `auto`.

## Pointer paths on minidump .msl

`member_from_source(source)` in `engine/pointer_alignment.py` searches
pointer hops in a fixed 0x800-byte window. `windows_heap_bounded_member(source)`
bounds the hops by the real blocks of the parsed segment and NT heaps. It
returns `None` when the source is not a minidump `.msl` with a parsed heap. [Pointer paths](../vol3/POINTER_PATHS.md#the-graph-memdiver-searches) explains the search.
Plugin synthesis uses it first and then falls back to the window.

On the Windows OpenSSH captures, the bounded search found no common
module-rooted path to the keys. The synthesis results include static-data and
thread-rooted paths. The window fallback can find paths that cross block
boundaries. Check which path kind the recipe records before you use it on a
different capture. See [Plugin synthesis](../vol3/SYNTHESIS.md#recipe-v2).

## Limits

- Large blocks (`VirtualAllocdBlocks`) are tested on synthetic data only. No
  NT heap in the available dumps had one.
- No source covers the front-end offsets of builds 1511 to 1809.
- For backend entries and LFH blocks, `user_len` is an upper bound.
- The heap method ignores free blocks. A key in a freed LFH slot is not a
  candidate.
- A block with a signature that is absent from any dump is `missing` and is
  not judged.
- Pointer masking does not find encoded pointers, 32-bit pointers or
  unaligned pointers.
- The opaque reasons `lfh_subsegment_undecoded` and
  `allocation_state_unknown` are tested on synthetic data only. All real
  Windows sets have 0 opaque areas.
- The heap method cannot generate a Volatility 3 plugin
  (`winheap.plugin_unsupported`). It refuses the N-sweep, region filters and
  explicit escalation (`winheap.unsupported_option`).

## Related pages

- [Heap analysis](index.md)
- [Block consensus engine](block_consensus.md)
- [Consensus integration](consensus_integration.md)
- [Windows segment heap](windows_segment_heap.md)

## Reference

| Module | Role |
|---|---|
| `heap/allocators/winheap_common.py` | target check, page-signature scan, PEB and TEB walk, heap roles |
| `heap/allocators/ntheap.py` | NT heap discovery, chunks, layout, `probe_ntheap` |
| `heap/allocators/ntheap_backend.py` | `_HEAP` validation, Encoding mask, `decode_entry`, segment walk |
| `heap/allocators/ntheap_lfh.py` | LFH zones and subsegments, `offset_candidates`, `key_candidates`, `_place_blocks`, `_place_without_key` |
| `heap/allocators/ntheap_layouts.py` | NT structure offsets, front-end profiles, `lfh_header_code` |
| `heap/allocators/winheap_composite.py` | one layout for each process, `with_nt_heap_chunks` |
| `heap/builtin.py` | registration, priority 45, OS family |
| `engine/winheap_block_consensus.py` | `extract_blocks`, `blocks_from_layout`, block signature, `build_winheap_consensus` |
| `engine/heap_block_consensus.py` | shared engine: `align_blocks`, `content_align`, pointer mask |
| `engine/object_consensus.py` | `build_object_vector`: slab layout and per-byte variance |
| `engine/heap_block_verdicts.py`, `engine/winheap_candidates.py` | `classify_blocks`, `classify_winheap_blocks`, funnel |
| `app/tools_pipeline_windows.py` | `search_reduce_windows_heap`, refusals, diagnostics, `suggest_pipeline_method` |
| `app/heap_block_reduce.py` | input checks, `translate_regions`, window count |
| `app/heap_block_options.py`, `app/pipeline_method.py` | refused options, automatic method selection |
| `app/_pipeline_heap.py` | `USER_DATA_ALLOCATORS` for the `user_data` policy |
| `cli/pipeline_run.py`, `cli/consensus.py`, `cli/pipeline.py`, `cli/heap.py` | CLI commands |
| `mcp_server/tool_families/pipeline_stages.py`, `mcp_server/tool_families/heap.py` | MCP tools |
| `api/routers/pipeline.py` | REST parameters (`WindowsHeapParams`) |

## Sources and further reading

- **Debugger and symbols.** The WinDbg heap command identifies heap types
  and inspects allocations. Use symbols for the target Windows build when
  comparing structure layouts.
  [WinDbg heap command](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-heap),
  [Microsoft public symbol server](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/microsoft-public-symbols).
- **Research.** Daniel Uroz, Abraham Díaz-Campo Pinilla, and Ricardo J.
  Rodríguez (2026) describe forensic NT heap traversal, including the
  back end and low-fragmentation heap, and evaluate their Volatility 3
  HeapList plugin.
  [Structural analysis of the Windows NT heap for memory forensics](https://doi.org/10.1016/j.fsidi.2026.302060).
