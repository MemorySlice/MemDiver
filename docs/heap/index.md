---
myst:
  html_meta:
    "description lang=en": "Heap analysis in MemDiver: parse the allocator of one dump, and compare heap blocks across N dumps (heap consensus) to reduce the key search."
---

# Heap analysis and heap consensus

MemDiver uses the heap of a process in two ways. First, it parses the
allocator of one dump. It finds the blocks, their allocation state and the
role of each byte it can classify. Second, it compares the same heap blocks
across N dumps of the same program. This comparison is the **heap consensus**,
and it reduces the byte ranges that brute force must test for a key.

## The concept

:::{figure} ../_static/figures/heap/heap_consensus_concept.svg
:alt: Five stages from left to right. N dumps of the same program from separate runs. An allocator parser finds the blocks in each dump. The blocks are paired by kind and size, not by address. Each block of the reference dump gets one verdict. Only the kept blocks remain as candidates. A bottom row shows the automatic heap method order: windows_heap for a Windows process, go_heap for a Go program, scudo for an Android Scudo heap, else positional.
:width: 100%
:align: center

Heap consensus: MemDiver pairs blocks by what they are, gives each reference block a verdict, and keeps only the blocks that can hold a key.
:::

The figure reads from left to right. MemDiver opens N dumps of the same
program and runs the allocator parser on each dump. It pairs the blocks across
the dumps by kind and size, not by address. Each block of the reference dump
then gets one verdict.

The verdicts `signature_unique`, `dynamic_residue` and
`dynamic_candidate` keep the block as a candidate. The verdicts `empty`,
`signature_unique_invariant`, `content_invariant` and `content_shared` drop
it. The verdict `missing` means that MemDiver could not compare the block, so
the block is "not judged". The [block consensus engine](block_consensus.md)
gives the details.

## Positional or block consensus

The default reduction is a **positional consensus**. MemDiver aligns the N
dumps so that byte i is the same location in each dump. It aligns by module
and offset, by virtual address, or by raw file offset as a fallback. The
variance of each byte across the dumps then separates constant bytes from
bytes that change in each run. A uniformly random byte has a variance of
5461.25. The high-variance, high-entropy runs of key size are the candidates.

This works for module images, `.data`, `.bss` and other memory at the same
location in each run. On the heap, it fails in one of two ways:

- **The heap is dropped.** An alignment by address or by module keeps only
  pages that all dumps have in common. Heaps of separate processes almost
  never share addresses. MemDiver reports the dropped bytes with the warning
  `alignment.private_memory_not_comparable`.
- **The heap aligns by accident.** Heap pages can be at the same offset in
  each dump, but the allocator put different objects there. The comparison
  then puts a key in one dump against an unrelated object in another dump.

:::{figure} ../_static/figures/heap/positional_vs_block.svg
:alt: Left, two dumps whose heap block A sits at offset 0x10 in dump 0 and at 0x50 in dump 1, so a same-offset comparison pits block A against an unrelated block B. Right, block A matched by signature in three dumps and stacked into a matrix whose columns are byte offsets within the block. Constant columns are invariant and the columns that vary per run are key candidates.
:width: 100%
:align: center

Positional comparison puts unrelated heap objects against each other. Block consensus pairs the block itself, so its bytes align.
:::

The figure shows the difference. MemDiver has two answers to the problem:

| Approach | What it does | Use it when | Page |
|---|---|---|---|
| Heap roles in a positional run (`heap_policy`) | Keeps the positional comparison and gives each byte a heap role. The policy can mask allocator metadata or keep only user data. | The heap aligns, for example one long-running process dumped N times. | [Consensus integration](consensus_integration.md) |
| Heap method (`scudo`, `windows_heap`, `go_heap`) | Makes no positional consensus. It pairs blocks across the dumps and keeps the blocks with a keep verdict. | The heaps cannot align: separate processes or cold boots. | [Block consensus engine](block_consensus.md) |

A heap method has no `heap_policy`. It works on allocator blocks from the
start.

## Choose a heap method

| Method | Use it for | Page |
|---|---|---|
| `positional` | Memory at the same location in each dump, and dumps that no heap method reads | [Consensus integration](consensus_integration.md) |
| `windows_heap` | Separate Windows processes (segment heap and NT heap) | [Windows NT heap](windows_nt_heap.md), [Windows segment heap](windows_segment_heap.md) |
| `go_heap` | Separate runs of a Go program | [Go runtime allocator](go_allocator.md) |
| `scudo` | Android cold boots (Scudo primary chunks) | [Scudo allocator](scudo_allocator.md) |

A pipeline run names its method or uses `auto`. `auto` is the default on each
surface. The figure shows how `auto` selects the method.

:::{figure} ../_static/figures/heap/common_method_chooser.svg
:alt: Decision diagram. An explicitly named method (positional, windows_heap, go_heap or scudo) is used as named. Under auto, any positional-only option gives positional. Fewer than two dumps or a first dump that is not a native .msl gives positional. A first dump from a Windows process leads to windows_heap if every dump is a Windows .msl whose segment or NT heap parses with at least one allocated block, else positional. Otherwise, a first dump with a validated Go heap leads to go_heap if its runtime metadata is readable and every other dump is a native .msl of the same OS with an anonymous rw- mapping at a Go arena-hint address, else positional. Otherwise, a first dump that names a writable anon:scudo:primary mapping leads to scudo if its heap is detected as Scudo and every other dump is a readable .msl of the same OS naming such a mapping, else positional. Every other path gives positional.
:width: 100%
:align: center

How a pipeline run resolves `--method auto`: the first question that decides is used, and every other path ends in `positional`.
:::

The decision order is:

1. An explicit method is always used (`method_source` is `explicit`).
2. An option that only a positional run uses selects `positional`. These
   options are an N-sweep, an explicit escalation, a region filter, a reduce
   setting (`heap_policy` included) and a plugin request. `emit: false` is
   not a plugin request.
3. Fewer than two dumps, or a first dump that is not a native `.msl`, select
   `positional`.
4. `windows_heap`, when each dump is a Windows `.msl` whose segment heap or
   NT heap parses with at least one allocated block. A Windows first dump
   that fails this check selects `positional`.
5. `go_heap`, when the first dump has a validated Go heap and readable Go
   runtime metadata. Each other dump must be a native `.msl` of the same OS
   with an anonymous `rw-` mapping at a Go arena-hint address. A Go first dump that fails this check selects
   `positional`, never `scudo`.
6. `scudo`, when each dump is a readable `.msl` of the same OS with a
   writable `[anon:scudo:primary*]` mapping. Allocator detection must also
   find Scudo on the first dump.
7. All other cases select `positional`.

For a Windows set, MemDiver scans the heap metadata of every dump, without
reading block bytes. Otherwise it parses only the first dump fully. For the
other dumps it checks only the mapping table (a Go arena-hint mapping or a
named Scudo primary mapping) and the encryption status.

The detection uses key material. Give `--key-file`,
`--passphrase` or `--kem-key-file` on the CLI, or `key_file`, `passphrase` or
`kem_key_file` on the other surfaces. MemDiver then reads an encrypted `.msl`
set decrypted. Without key material, an encrypted first dump selects
`positional` with the reason code `method.encrypted`.

The `heap_auto` collect session also gives its key material to the detection
at `search-reduce`. See
[Collect sessions and heap_auto](consensus_integration.md#collect-sessions-and-heap_auto).

Each run records five method fields: `method_effective`, `method_source`,
`method_reason`, `method_reason_code` and `method_reason_params`. A
heap-method run writes them at the top level of `candidates.json` (see
[Method fields](block_consensus.md#method-fields)). To see the choice without
a run, use one of these entry points:

- CLI: `memdiver pipeline suggest-method DUMP...`
- MCP: `suggest_pipeline_method`
- REST: `POST /api/pipeline/method-suggestion`

### What a heap method refuses

A heap method makes no positional consensus. Thus it refuses all options that
need one. The library, CLI, MCP and REST give the same refusal codes.

| Option | Positional | Heap method |
|---|---|---|
| Volatility 3 plugin (`emit`) | On by default | Off by default. Scudo supports plugin generation: a request writes the [Scudo plugin](scudo_allocator.md#volatility-3-plugin), on template `auto` only. The Windows heap and Go heap methods refuse a request with `<method>.plugin_unsupported`. |
| Escalation (`escalate`) | On by default | Off by default. A request is refused with `<method>.unsupported_option`. |
| N-sweep, region filter, reduce settings | Available | Refused with `<method>.unsupported_option` |
| Pipeline `consensus` stage | Runs | Skipped. The pairing occurs in `search_reduce`. |

The prefix is `scudo`, `winheap` or `goheap`. A REST run that names two
methods is refused with `pipeline.method_conflict`.

### The three heap methods compared

| | `scudo` | `windows_heap` | `go_heap` |
|---|---|---|---|
| Blocks | Allocated Scudo primary chunks | Allocated segment heap and NT heap blocks, LFH included | Live and freed Go heap slots |
| First pairing | Signature from the chunk header | Signature from heap kind, role, component, bucket and user length | Whole spans, then anchor labels from runtime metadata |
| Duplicate signatures | Content with pointers masked | Content with pointers masked | The shared engine, for the slots that are left |
| Output | Each kept chunk | Each kept block | Regions inside the kept slots, ranked |
| Measured | No real-data result yet | Windows `ssh.exe` dumps: each proven session key was kept | gocryptfs, N = 3 to 20: the master key was verified in 18 of 18 runs |

Each heap method writes the same `candidates.json` contract as the positional
`search-reduce`. Brute force reads it unchanged, on the reference dump.

(supported-allocators)=
## Allocator internals

The analysis levels show what a parser reports. **L0** identifies the
allocator. **L1** attributes regions. **L2** reports blocks or slots. **L3**
walks the free lists.

A **partial** status covers a subset of the allocator structures. A
**heuristic** status uses inferred block boundaries.

| Allocator | OS | Levels | Status | Heap consensus method | Page |
|---|---|---|---|---|---|
| `ptmalloc2` | Linux (glibc) | L0-L3 | Full | `positional` with `heap_policy` | [Linux allocators](glibc_allocators.md) |
| `dlmalloc` | Linux, embedded, older Android | L0-L2 | Full | `positional` | [Linux allocators](glibc_allocators.md) |
| `mallocng` | Linux (musl) | L0-L2 | Full | `positional` | [Linux allocators](glibc_allocators.md) |
| `jemalloc` | Linux, FreeBSD | L0-L1 | Partial | `positional` | [Linux allocators](glibc_allocators.md) |
| `scudo` | Android | L0-L2 | Partial | `scudo` | [Scudo allocator](scudo_allocator.md) |
| `golang` | Any | L0-L2 | Partial | `go_heap`, or `positional` with `heap_policy` | [Go runtime allocator](go_allocator.md) |
| `cpython` | Any | L0-L3 | Full | `positional` with `heap_policy` | [CPython allocator](cpython_allocator.md) |
| `segment_heap` | Windows | L0-L2 | Full | `windows_heap`, or `positional` with `heap_policy` | [Windows segment heap](windows_segment_heap.md) |
| `nt_heap` | Windows | L0-L3 | Full | `windows_heap`, or `positional` with `heap_policy` | [Windows NT heap](windows_nt_heap.md) |
| `libmalloc` | macOS | L0-L2 | Partial | `positional` | [macOS libmalloc](libmalloc_allocator.md) |
| `generic` | Any | L0-L1 | Heuristic | `positional` | [Linux allocators](glibc_allocators.md) |

"`positional` with `heap_policy`" means that the allocator supports the
`user_data` heap policy. The other allocators do not support it.
The Linux allocators get a zero detection score on a Windows process.

## Roles and states

### Block states

Each block has one allocation state:

| State | Web UI label | Meaning |
|---|---|---|
| `in_use` | In use | Allocated and given to the program |
| `free` | Free | Released to a bin or a free list, or marked free in a mask |
| `cached` | Cached (tcache/fastbin) | Kept in a fast cache (glibc tcache or fastbin). Its in-use bit still says *allocated*, but the program freed it. |
| `quarantined` | Quarantined | Held back from reuse (Scudo quarantine) |
| `unknown` | Unknown | The parser knows the boundary of the block but not its allocation state. |

The heap annotations count `free`, `cached` and `quarantined` as **freed**.
These blocks can keep bytes of earlier allocations.

### Byte roles

The role map gives one role to each classified byte. A byte that the parser
did not classify has role `none` (value 0). Role maps and `heap_roles.npz`
store the numeric values.

| Value | Role | Web UI label | Meaning |
|---|---|---|---|
| 1 | `chunk_header` | Chunk header | The allocator header in front of the user bytes, and the in-band slot header of musl mallocng |
| 2 | `user_data` | User data | Block payload that the parser did not classify as freed |
| 3 | `free_link` | Free-list link | fd and bk pointers, tcache `next` and `key`, fastbin `fd` |
| 4 | `free_data` | Freed data | Payload of a block classified as freed |
| 5 | `allocator_meta` | Allocator metadata | `tcache_perthread_struct`, mallocng `meta` and group headers |
| 6 | `top` | Top chunk | The glibc top chunk (the unallocated end of the heap) |
| 7 | `slack` | Slack | Bytes of a block after its user data |
| 254 | `mixed` | Mixed (dumps disagree) | Consensus only: the dumps do not agree on this byte |
| 255 | `uncovered` | Not covered | Consensus only: no heap coordinate is known here |

Bytes outside all blocks have role `none`. Role runs do not include them.

## Where to go next

- [Heap workflows](workflows.md): step-by-step tasks on the CLI, the web UI
  and the library.
- [Consensus integration](consensus_integration.md): heap roles in a
  positional consensus, heap policies and collect sessions.
- [Heap troubleshooting](troubleshooting.md): refusal codes, a wrong
  allocator and dropped heap memory.

```{toctree}
:maxdepth: 1
:hidden:

workflows
consensus_integration
troubleshooting
```

(reference)=
## Heap method interfaces

Entry points for each heap method (library functions are in `memdiver.services`):

| Method | Library | CLI | MCP | REST and web |
|---|---|---|---|---|
| Choose | `suggest_pipeline_method` | `pipeline suggest-method` | `suggest_pipeline_method` | `POST /api/pipeline/method-suggestion` |
| Full run | `pipeline_run(method=...)` | `pipeline run --method {auto,positional,windows_heap,go_heap,scudo}` | `pipeline_run` | `POST /api/pipeline/run` with `method` or a parameter object |
| `scudo` | `search_reduce_android` | `consensus-begin --allocator scudo`, `consensus-add`, `search-reduce` | `search_reduce_scudo` | `method: "scudo"`, web **Android Scudo (cold boots)** |
| `windows_heap` | `search_reduce_windows_heap` | `consensus-begin --allocator windows_heap`, `consensus-add`, `search-reduce` | `search_reduce_windows_heap` | `windows_heap: {allocator}` |
| `go_heap` | `search_reduce_go_heap` | `consensus-begin --allocator go_heap`, `consensus-add`, `search-reduce` | `search_reduce_go_heap` | `go_heap: {allocator}` |

`pipeline run --heap-allocator` accepts only `auto`, `segment_heap` and
`nt_heap`. It is a parser hint for `windows_heap`. The reduce functions share
one parameter set and one return shape. `key_sizes` only sizes the window
estimate. It never filters a region, except under the window refinement of
`scudo` (see [Window refinement](scudo_allocator.md#window-refinement)).

## Heap internals

The pages below describe the block consensus engine and each allocator
parser in detail.

- [Block consensus engine](block_consensus.md)
- [Go runtime allocator](go_allocator.md)
- [Windows NT heap](windows_nt_heap.md)
- [Windows segment heap](windows_segment_heap.md)
- [Scudo allocator (Android)](scudo_allocator.md)
- [Linux allocators](glibc_allocators.md)
- [CPython allocator (pymalloc)](cpython_allocator.md)
- [macOS libmalloc](libmalloc_allocator.md)

Pointer paths use these allocator parsers to check each hop. See
{ref}`the backward pointer-path search <fig-pointer-path-search>` on the
[Pointer paths](../vol3/POINTER_PATHS.md) page.

```{toctree}
:maxdepth: 1
:hidden:

block_consensus
go_allocator
windows_nt_heap
windows_segment_heap
scudo_allocator
glibc_allocators
cpython_allocator
libmalloc_allocator
```
