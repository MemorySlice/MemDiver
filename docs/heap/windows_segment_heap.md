# Windows segment heap

The segment heap (`_SEGMENT_HEAP`) is the newer Windows heap allocator. In
the examined Windows 11 build 26200 captures, every process heap was a
segment heap. MemDiver parses its LFH blocks, VS chunks, backend blocks and
large allocations without symbols, and it recovers the two heap keys from
known plaintext.

```{contents} On this page
:local:
:depth: 2
```

## Overview

| Property | Value |
|---|---|
| Allocator name | `segment_heap` (`AllocatorKind.SEGMENT_HEAP`) |
| Parser | `heap/allocators/segheap*.py` |
| Shared code with the NT heap | `heap/allocators/winheap_common.py` (target check, reads, signature scan, PEB walk) |
| Levels | L0 to L2 |
| Detection priority | 50 (the NT heap has 45) |
| OS family | Windows only |
| Session reduce and `user_data` policy | supported |

A process with a segment heap as its process heap can also have private
[NT heaps](windows_nt_heap.md). The segment heap layout then also carries
the NT heap chunks.

## Detection

1. **Target check.** The parser needs a 64-bit little-endian target. The
   target must map `ntdll.dll` or have the platform `windows`. Otherwise the
   score is 0, and MemDiver reads no memory.
2. **Discovery.** MemDiver scans the captured pages for `0xDDEEDDEE` at
   `+0x10`. If a captured TLS register leads to a readable Thread Environment
   Block (TEB), MemDiver also reads `PEB.ProcessHeaps`. The register is `x18`
   on ARM64 and `gs_base` on amd64.
3. **Validation.** A header becomes a heap only when all self-pointers of one
   layout profile hold. Both `SegContexts[i].Heap` must point back to the
   heap. `SegContexts[0].LfhContext` and `.VsContext` must point to members of
   the heap. `LfhContext.BackendCtx` must point to `SegContexts[0]`.

MemDiver never selects a profile by build number.

| Profile | Builds | `_SEGMENT_HEAP` size | SegContexts / VsContext / LfhContext | LFH bitmap | Source |
|---|---|---|---|---|---|
| `seg_26100plus` | Windows 11 24H2 and 25H2 | 0xa00 | 0x140 / 0x2c0 / 0x340 | `+0x40`, one u64 for each 32 blocks | ntdll.pdb ARM64 26200 and real 26200 dumps |
| `seg_19h1_22h2` | Windows 10 1903 to 22H2 | 0x800 | 0x100 / 0x280 / 0x340 | `+0x30`, 2 bits for each block | public x64 type listings only |

A validated heap scores 1.0. When the PEB names a different process heap,
the score is 0.5. When a segment heap and an NT heap both score 1.0, the
segment heap wins by priority.

## Structures

### Heap roles

| Role | Rule | Chunk confidence |
|---|---|---|
| `process` | listed in `PEB.ProcessHeaps` | 1.0 |
| `metadata` | `GlobalFlags == 0x2400000`. Every byte is `ALLOCATOR_META`. | 1.0 |
| `unlisted` | not listed in the PEB | 0.8 |
| `unknown` | no PEB is readable | 0.8 |

### Page segments

Each of the two segment contexts chains its page segments. Context 0 uses
1 MiB segments of 4 KiB units. Context 1 uses 16 MiB segments of 64 KiB
units. MemDiver walks the 256 page-range descriptors from
`FirstDescriptorIndex`. The flags of a range head give its kind:

| Flags | Range kind |
|---|---|
| `0x0f` | VS subsegment |
| `0x0b` | LFH subsegment |
| `0x03` | backend block |
| `0x02` | free range |

### VS chunks

MemDiver checks a `_HEAP_VS_SUBSEGMENT` with
`(Signature & 0x7fff) ^ Size == 0x2BED`. Each 16-byte chunk header decodes as
`u64 ^ chunk_va ^ HeapKey` into `UnsafeSize`, `UnsafePrevSize` and
`Allocated`.

The walk checks these conditions:

- `Allocated` is 0 or 1.
- The top byte is zero.
- The previous-size chain agrees.
- The chunk stays inside the area, and the walk uses the area exactly.

On a failed check the walk stops. It never tries to resynchronize. The rest
of the area becomes one `unknown` chunk with bin `seg_vs_unwalked`. The
`UnusedBytes` tail of a busy chunk is `SLACK`. Bytes `[8, 0x20)` of a free
chunk are its red-black node (`FREE_LINK`).

### LFH blocks

LFH blocks have no header. Block `i` is at
`sub + FirstBlockOffset + i * BlockSize`, and its user data starts at the
block. `BlockOffsets` decodes as `Encoded ^ LfhKey32 ^ (u32)(sub >> 12)`.

The block states come from the bitmap. MemDiver selects the bitmap layout by
a self-check: `BlockCount - busy == FreeCount` on every subsegment. Active
subsegments with `FreeCount` 0 are the only exception. If no layout fits, the
block states are `unknown`. A freed LFH block is `free` with
`extra.residue = true`, because its bytes are from the previous allocation.

A busy block has `user_len = BlockSize - UnusedBytes`. Thus `user_len` is the
requested size.

### Backend blocks, free ranges and large allocations

- **Backend blocks** (`0x03`) have their user data at the range start. The
  `UnusedBytes` of the descriptor is `SLACK`.
- **Free ranges** (`0x02`) are `free` residue.
- **Large allocations** come from the `LargeAllocMetadata` red-black tree.
  No large allocation occurred in the data, so the node-pointer encoding is
  not measured. Each large chunk carries `extra.unverified = true`. MemDiver
  refuses the whole tree on a cycle, an unreadable node, or a VA that is not
  a mapping base.

### Chunk fields

| Field | Values |
|---|---|
| `extra.component` | `lfh`, `vs`, `backend`, `large`, `meta` |
| other `extra` fields | `heap_va`, `heap_role`, `block_size`, and `subsegment_va` and `index` for LFH blocks, `unused_bytes` where the allocator records it |
| `bin` | `seg_lfh_<size>`, `seg_vs`, `seg_backend`, `seg_free_range`, `seg_large`, or a `seg_*_header` metadata chunk |
| arena | one for each heap (`arena_id` is the heap VA) |

The winning Windows heap kind also carries the chunks of the other kind
(`heap/allocators/winheap_composite.py`). Each foreign chunk has
`extra.allocator` set to its own kind. MemDiver drops a foreign chunk that
overlaps a chunk of the winning layout. `coverage.windows_heaps` records this
composition.

## Heap keys without symbols

MemDiver derives both process-wide keys from known plaintext, without ntdll
symbols. The census reports only the result of the derivation, never a key
value.

- **HeapKey.** Every page segment stores
  `Signature = segment ^ &SegContext ^ HeapKey`. On 26200 user mode there is
  no other constant. The kernel and older builds add `0xA2E64EADA2E64EAD`.
  Both variants give one candidate on every segment, so MemDiver selects the
  variant under which the VS chunk headers decode. The candidate must be the
  same on every page segment of every segment heap of the process.
- **LfhKey** (low 32 bits). For each LFH subsegment, each
  `(BlockSize, FBO)` that packs the range tightly gives a candidate key. FBO
  must be 16-aligned and after the bitmap. `FBO + BlockCount * BlockSize`
  must fit the range, and the tail must be smaller than `BlockSize`. MemDiver
  keeps the one key under which every subsegment of the process packs
  tightly. It accepts the key only when it is unique.

## Results on Windows 11

On Windows 11 25H2 (26200.9711) ARM64, MemDiver ran `memdiver heap summary`
with automatic detection on six OpenSSH `ssh.exe` dumps and one Notepad dump:

| Dumps | Heaps | Page segments | HeapKey | LfhKey | VS chunks (walked to end) | LFH subsegments / blocks | Backend / free ranges | Large |
|---|---|---|---|---|---|---|---|---|
| ssh × 6 | 3 (1 process, 1 metadata, 1 unlisted) | 4 | plain variant, 1 candidate | unique | 361–376 (7/7) | 34–35 / 3,081–3,407 | 1 / 4–5 | 0 |
| Notepad | 6 (1 process, 1 metadata, 4 unlisted) | 26 | plain variant, 1 candidate | unique | 1,860 (68/68) | 528 / 99,204 | 6 / 22 | 0 |

- The `FreeCount` self-check fails only on active subsegments with
  `FreeCount == 0`: 1 to 6 for each ssh dump and 8 in Notepad.
- Notepad has one context-1 page segment with 2 backend blocks and 1 free
  range.
- The heaps explain 60.9 % (Notepad) and 66 to 68 % (ssh) of the captured
  private memory. The rest is thread stacks, TEB, PEB and VirtualAlloc
  regions.
- All 12 OpenSSH session keys sit at offset 0 of a busy LFH block of exactly
  the key length. The keys are 64 bytes for ChaCha20-Poly1305 and 32 bytes
  for AES-256-CTR.

Thus the parser gives exact object bounds, where a window search has none.
The six `ssh.exe` dumps give about 3,500 to 3,800 segment heap chunks and 3
NT heap chunks each. Notepad gives about 101,700 segment heap chunks and 154
NT heap chunks.

Synthetic tests (`tests/test_heap_segheap_*.py`) cover the parts that no
real data shows. See [Limits](#limits).

## Refusals

A refusal gives an empty or opaque result with a named diagnostic. It never
gives a wrong parse.

| Condition | Result |
|---|---|
| pointer size is not 8, or big endian | score 0, no memory read |
| no `ntdll.dll` and the platform is not `windows` | score 0, no memory read |
| no profile accepts a `0xDDEEDDEE` header, or several do | the candidate is listed in `coverage.segment_heap.refused_candidates`. The other heaps continue. |
| HeapKey candidates differ, no VS subsegment selects the variant, or VS headers decode under neither or both variants | VS ranges become opaque `unknown` chunks at confidence 0.3. Backend ranges stay `seg_backend` blocks at confidence 0.3. |
| no unique LfhKey | LFH ranges become opaque `unknown` chunks (`bin = seg_lfh_range`) with no blocks |
| no bitmap layout fits | LFH block states are `unknown` |
| an uncaptured header or descriptor page, a cycle, or an exhausted budget | the walk stops, and the diagnostic names the cause |

## Session reduce and the user_data policy

A session reduce compares the dumps at the same flat offset. It uses the heap
parser only to label bytes.

1. Run `consensus-begin --size N --allocator auto`. `--allocator
   segment_heap` forces the parser and gives the same result.
2. Run `consensus-add` for each dump. MemDiver records a segment heap
   projection for each dump.
3. Run `search-reduce` with any `--heap-policy`.

```bash
memdiver consensus-begin --state s.json --size 52506624 --allocator auto
for d in ssh_session{1,2,3}.msl; do memdiver consensus-add --state s.json "$d"; done
memdiver search-reduce --state s.json --reference-dump ssh_session1.msl \
    --heap-policy user_data -o candidates.json
```

Under `--heap-policy user_data`, MemDiver keeps busy block payloads (LFH, VS,
backend, large) as `user_data`. It keeps freed LFH and VS blocks and free
page ranges as `free_data`, flagged `freed`. It drops these bytes:

- the segment heap header and the page-segment descriptors
- the VS and LFH subsegment headers
- the whole metadata heap
- the VS chunk headers and the free-tree links

### Measured results

The measurements used two three-dump Windows 11 `ssh.exe` sets (AES-CTR and
ChaCha20-Poly1305). At that time the default variance floor was a fixed 3000.
The current default floor scales with N and is 0 for three dumps, so the
default-floor counts below do not carry over.

- Every dump resolved to `segment_heap` with confidence 1.0.
- Every session count equals the batch `--align-by file_offset` count. This
  is true for each stage, the regions, the region bytes and the key hits,
  under `off`, `annotate`, `mask` and `user_data`.
- At the floor of 3000, `user_data` cut the regions from 1,795 to 10 (AES)
  and from 1,982 to 12 (ChaCha).
- At `--min-variance 1`, `user_data` cut the regions from about 236,000 to
  149 and 129. The keys of the reference dump were found as under `off`.
- All six key spans of each set lie inside the kept user data (about 2.9 MB
  and 2.0 MB).

The session has no ASLR correction, like the batch `file_offset` alignment.
A session begun with `--allocator off` falls back to the heap of the
reference dump (`fallback_reason` in the report). Its counts can differ a
little. For example, ChaCha `user_data` at `--min-variance 1` gave 130
regions instead of 129, with the same key hits.

The `virtual_address` alignment does not apply across separate Windows
processes. Their heap addresses differ, so the policy reports "no user data
mapped".

## Windows heap consensus

The `windows_heap` heap method pairs heap blocks across process dumps. It
works over the segment heap and the NT heap in one layout. The full
description, the measured results and the refusals are on the NT heap page:
[Windows heap consensus](windows_nt_heap.md#windows-heap-consensus-windows_heap-method).

For the segment heap, these points are different:

| Point | Segment heap | NT heap |
|---|---|---|
| Heap role in the signature | `process`, `unlisted` or `unknown`. A `metadata` heap gives no blocks. | always `heap` |
| `s<len>` | the requested size | an upper bound (`stride − 8`) |
| Bucket | the LFH block size, for example `b64` | the LFH stride, for example `b80` |
| Components | `lfh`, `vs`, `backend`, `large` | `lfh`, `backend`, `large` |
| Opaque reason | `opaque_range` (`seg_*_range`, `seg_vs_unwalked`) | `lfh_subsegment_undecoded` |

On the Windows 11 ARM64 sets, the ChaCha20-Poly1305 keys are in
`win:segment_heap:process:lfh:b64:s64` blocks. The AES-256 keys are in
`win:segment_heap:process:lfh:b32:s32` blocks. Each key fills its block and
comes out as a `dynamic_candidate`, never through a variance row. A
word-swapped copy of each AES key is in a
`win:segment_heap:process:vs:vs:s264` block, also as a `dynamic_candidate`.

Key refusals change what the method sees:

- Without a `HeapKey`, VS ranges become opaque (`winheap.opaque`, reason
  `opaque_range`) and are not judged. Backend blocks are still judged.
- Without a unique `LfhKey`, every LFH range becomes an `opaque_range` area.
  Small objects, keys included, are then not judged.

Use `memdiver heap summary` to see the named refusal.

## Use it

### Web UI

1. Open a Windows `.msl` dump.
2. Select the Heap mode.
3. In the allocator selector, select "Windows segment heap", or keep "Auto-detect".
4. Use the Heap panel and the heap layer in the hex toolbar to inspect the
   chunks. The chunk inspector shows the Windows fields of both heap kinds.

To run the heap method:

1. Open the "Key hunt runs" tab.
2. Add `.msl` dumps from at least two processes.
3. Under "Reduction method", select "Windows heap (processes)", or keep
   "Automatic (recommended)".
4. In the parser picker, keep "Detect segment heap or NT heap per dump", or
   select "Segment heap".

### CLI

```bash
memdiver heap detect ssh.msl
memdiver heap summary ssh.msl
memdiver heap summary ssh.msl --allocator segment_heap --json
memdiver heap at ssh.msl --va 0x20000123c0
memdiver pipeline run ssh_session{1,2,3}.msl --output-dir run_win \
    --method windows_heap --heap-allocator segment_heap \
    --oracle-kind packet-residue --key-sizes 64
```

`heap at` reports the component and the block of a VA, for example a key VA.
`--heap-allocator` accepts `auto`, `segment_heap` and `nt_heap`.

### MCP

| Tool | Use |
|---|---|
| `heap_detect`, `heap_summary`, `heap_chunks`, `heap_chunk_at` | inspect the heap with `allocator="segment_heap"` |
| `search_reduce_windows_heap` | run the block consensus with `allocator="segment_heap"` |
| `pipeline_run` | run the pipeline with `method="windows_heap"` and `heap_allocator` |

## Limits

These parts are not verified on real data. Synthetic tests cover each of them
byte for byte.

- the `seg_19h1_22h2` profile and its 2-bit bitmap
- the legacy HeapKey variant with `0xA2E64EADA2E64EAD`
- large allocations
- x64 user mode. ARM64 26200 matches the x64 25H2 type listings field for
  field.
- builds 21H2 to 23H2

Other limits:

- A freed LFH or VS block is never a candidate of the `windows_heap` method.
- When the LfhKey is not unique, the method does not judge any LFH block.

## Related pages

- [Heap analysis](index.md)
- [Block consensus engine](block_consensus.md)
- [Consensus integration](consensus_integration.md)
- [Windows NT heap](windows_nt_heap.md)

## Reference

| Module | Role |
|---|---|
| `heap/allocators/winheap_common.py` | target check, page-signature scan, PEB and TEB walk, heap roles |
| `heap/allocators/segheap.py` | detection (`probe_segment_heap`), chunks, layout |
| `heap/allocators/segheap_layouts.py` | layout profiles and structure offsets |
| `heap/allocators/segheap_walk.py` | heap discovery, PEB heap list, walk of one capture |
| `heap/allocators/segheap_keys.py` | HeapKey and LfhKey derivation |
| `heap/allocators/segheap_vs.py` | VS subsegment and chunk walk |
| `heap/allocators/segheap_lfh.py` | LFH subsegments, bitmap and blocks |
| `heap/allocators/segheap_backend.py` | page segments, page-range descriptors, large allocations |
| `heap/allocators/segheap_census.py` | census in `coverage.segment_heap` |
| `heap/allocators/winheap_composite.py` | one layout for each process (both heap kinds) |
| `heap/builtin.py` | registration, priority 50, OS family |
| `app/_pipeline_heap.py` | `USER_DATA_ALLOCATORS` for the `user_data` policy |
| `engine/winheap_block_consensus.py` | blocks and opaque areas for the `windows_heap` method |

## Sources and further reading

- **Debugger and symbols.** WinDbg can identify Segment Heaps. The symbol
  server provides symbols for matching Windows builds. Use the profile
  table above for the provenance of MemDiver's build-specific offsets.
  [WinDbg heap command](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-heap),
  [Microsoft public symbol server](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/microsoft-public-symbols).
- **Independent analysis.** Mark Vincent Yason's 2016 description of
  Windows 10 covers the back end, variable-size allocator,
  low-fragmentation heap, and large allocations. Read section 2 for the
  architecture of that generation.
  [Windows 10 Segment Heap Internals, section 2](https://www.blackhat.com/docs/us-16/materials/us-16-Yason-Windows-10-Segment-Heap-Internals-wp.pdf#page=6).
