# Block consensus engine

The three heap methods `scudo`, `windows_heap` and `go_heap` use one shared
engine. The engine does all the work that does not depend on how a parser
found the blocks. It pairs the blocks across the dumps and builds the
**reduced heap consensus matrix** from the paired blocks. It then gives each
block of one reference dump a verdict. Last, it changes the kept blocks into
offsets that brute force can read in the reference dump.

Only two parts are specific to an allocator: the extractor that makes the
block lists, and the format of the block signatures. The allocator pages
describe these parts:

- [Scudo allocator](scudo_allocator.md) (`scudo` method)
- [Windows NT heap](windows_nt_heap.md) and
  [Windows segment heap](windows_segment_heap.md) (`windows_heap` method)
- [Go allocator](go_allocator.md) (`go_heap` method)

:::{figure} ../_static/figures/heap/common_flow.svg
:alt: Flow diagram in two rows. Top row, left to right: N native .msl dumps of the same program; an allocator-specific extractor (Scudo, Windows heap, or for Go the slots left after span and anchor pairing); per-dump block lists of signature, user address and user bytes; align_blocks counting signatures into unique, ambiguous and missing; content_align splitting ambiguous signatures by masked content. Bottom row, right to left: assemble_vector laying the paired rows end to end into an N by L slab with np.var; classify_blocks giving one verdict per block of the reference dump; translate_regions mapping kept block addresses to reference vas offsets; candidates.json; brute force on the reference dump.
:width: 100%
:align: center

From N dumps to brute-force candidates: yellow steps are specific to an allocator, plain steps are the shared engine, and outlined steps are its output.
:::

The figure above shows the full chain. The `scudo` and `windows_heap` methods
run all of it. The `go_heap` method pairs most slots itself, first by span and
then by anchor label. It calls the engine pairing only for the slots that are
left. After that, it uses the shared verdicts and the shared translation.

## Inputs

### Blocks

A block is any object with three attributes. The engine does not read
allocator structures. It reads only these attributes.

| Attribute | Meaning |
|---|---|
| `sig` | The allocator signature. It names the kind of block, not its location. |
| `user_va` | The virtual address of the user bytes of the block in its dump. |
| `data` | The user bytes of the block. |

Each signature format in MemDiver contains the user length. Thus blocks with
the same signature have the same length.

| Method | Signature format |
|---|---|
| `scudo` | `scudo:c<class>:o<origin>:s<size>` |
| `windows_heap` | `win:<heap kind>:<heap role>:<component>:<bucket>:s<user length>` |
| `go_heap` | `go:sc<spanclass>:s<size>` |

### Pointer ranges

For each dump, `pointer_ranges(reader)` collects the mapped address ranges
that the pointer mask uses. The ranges come from all entries of the VAS map of
the dump, also entries that are not readable. A pointer can point into a
`PROT_NONE` reserve. If the dump has no VAS map, the ranges come from its
stored memory regions. The result records the source as `mask_source` `vas` or
`regions`.

### Input checks

`validate_block_dumps` checks the input before the engine reads a heap. The
refusal code has the method prefix: `scudo`, `winheap` or `goheap`.

| Check | Refusal code |
|---|---|
| At least 2 dumps | `<prefix>.too_few_dumps` |
| Each dump is a file | `<prefix>.dump_not_found` |
| Each dump is a native `.msl` (an imported minidump or ELF core is also a `.msl`) | `<prefix>.not_msl` |
| No dump is named two times | `<prefix>.duplicate_dumps` |
| The reference is one of the dumps | `<prefix>.reference_not_in_dumps` |
| Key sizes are positive | `<prefix>.invalid_key_sizes` |

The dumps must also come from one experiment cohort, unless you set
`mixed_ok`. A dump that you name two times is refused because the engine
compares it with itself. Its per-run values then look shared and the engine
drops them.

## Step 1: pair by signature

`align_blocks` counts each signature in each dump. Each signature goes into
one class.

| Class | Rule | Result |
|---|---|---|
| unique | Exactly one time in each dump | Paired immediately as one row of N blocks |
| ambiguous | In each dump, more than one time in at least one dump | Goes to step 2 |
| missing | Not in at least one dump | Not compared |

If a unique signature has no user bytes in the first dump, the engine does not
add a row for it. It reports the signature as `empty`.

## Step 2: pair duplicates by masked content

A signature that occurs many times in each dump cannot be paired by name. The
engine cannot tell which copy in dump 0 agrees with which copy in dump 1.
`content_align` splits each ambiguous signature by the **content** of its
blocks. It first removes the pointers from the content. A pointer is the part
of an otherwise identical object that changes with the address layout of each
run.

### Pointer mask

`mask_pointer_words` reads each 8-byte aligned word of a block (offsets 0, 8,
16, ...) as a little-endian `u64`. The word is a pointer when both conditions
are true:

- The value is at least `MASK_MIN_POINTER` (`0x10000`). Smaller values are
  usually counters and lengths.
- The value is in one of the mapped ranges of the dump. The end of a range is
  included, so a pointer one byte past the end also counts.

The masked copy has zero bytes in place of each pointer word. Trailing bytes
that do not fill a word stay as they are.

### Grouping

For each ambiguous signature, the engine groups the blocks of each dump by
their masked bytes. Then it examines how often each masked content occurs and
in which dumps.

| Masked content occurs | Result |
|---|---|
| One time in each dump | Paired as a **content-invariant** row, key `<sig>#content:<16 hex>` (a blake2b-8 label of the masked bytes) |
| In each dump, more than one time in some dump | Counted as `content_invariant_repeated`, not paired |
| In 2 to N-1 dumps | Counted as `partial`, not paired |
| In one dump only | A **dynamic** block: no other dump has this content |

If each dump has exactly one dynamic block for the signature, and N is 2 or
more, the engine pairs these N blocks. The result is the **dynamic residue**
row `<sig>#dynamic`. Otherwise the engine makes no dynamic row. It lists the
dynamic blocks of each dump as `dynamic_candidates` (`{"va", "size"}`) in the
provenance of the signature.

The mask is used **only to find pairs**. A paired row holds the **raw** bytes
of each dump. Thus a pointer word still shows as variance in the matrix.

### Provenance

The `ContentAlignment` record keeps these counts for each ambiguous signature:
`chunks_per_dump`, `content_invariant_paired`, `content_invariant_repeated`,
`partial`, `dynamic_per_dump`, `dynamic_candidates`, `dynamic_paired`,
`paired_chunks` and `unpaired_chunks`. It also sorts the signatures into three
lists:

- `fully_resolved`: all blocks are paired.
- `partially_resolved`: some blocks are paired.
- `still_ambiguous`: at least one block is not paired. A partially resolved
  signature is also in this list.

:::{figure} ../_static/figures/heap/common_pairing.svg
:alt: Three panels. (a) A table of block counts per signature in dumps 0 to 2: sigA 1,1,1 and sigB 1,1,1 are unique; sigK 2,2,2 and sigL 3,3,2 are ambiguous; sigM 1,0,1 is missing. (b) The blocks of sigK and sigL per dump: a block P holding one pointer appears once in every dump and pairs as a content row; blocks r0, r1, r2 are the single dynamic block per dump and pair as the dynamic row; sigL has two dynamic blocks per dump, so no row forms and dump 0's two become dynamic candidates; block Z appears in dumps 0 and 1 only and becomes content_shared. (c) The 8-byte word 40 a1 5c 3f f6 7f 00 00, the little-endian value 0x7ff63f5ca140, is at least 0x10000 and inside a mapping, so its masked copy is eight zero bytes.
:width: 100%
:align: center

The two pairing steps on the worked example: first the signature counts, then the pointer-masked content of the ambiguous signatures.
:::

The figure above shows both pairing steps on the [worked example](#worked-example).

## Step 3: the reduced heap consensus matrix

`assemble_vector` puts the paired rows end to end into one synthetic **slab**.
The order is as follows:

1. The signature-unique rows, sorted by signature. Their offsets thus do not
   change when step 2 runs.
2. The content rows, in signature order. The `#content` rows of a signature
   come before its `#dynamic` row.

The result is an **N × L byte matrix**. It has one row for each dump and one
column for each byte of a paired block. L is the sum of the lengths of all
paired rows. The slab is not an address range of a dump. Each paired row
records where its N blocks are, as one layout row
`(slab_offset, user_length, [user_va in dump 0, ..., user_va in dump N-1])`.
This is the same `msl_layout` shape that a positional `.msl` consensus uses.

For each column, the engine calculates the **population variance** across the
N dumps. It stacks the N blocks of a row as a float32 array and uses
`np.var(axis=0)` (ddof 0). Each row also gets a `mean_variance`, the mean of
its columns.

The engine keeps a `ConsensusVector` with these items:

- The variance of each column.
- The bytes of the first input dump, as `reference_bytes`.
- The layout rows.
- A byte class for each column (invariant, structural, pointer or key
  candidate), from the usual thresholds.

The engine does not store the full N × L matrix. The N × length block of a row
exists only while the engine calculates its variance.

:::{figure} ../_static/figures/heap/common_matrix.svg
:alt: A 3 by 28 byte matrix, rows dump 0 to dump 2, four paired rows laid end to end. sigA at slab offset 0, length 8, constant in its first four bytes and varying in the last four. sigB at offset 8, length 4, identical in all dumps. sigK#content at offset 12, length 8, one little-endian pointer word that differs in bytes 1 to 4. sigK#dynamic at offset 20, length 8, different random bytes in every dump. Below, a bar chart of the per-byte variance with a dashed line at 5461.25, the mean variance per row (2652.7, 0.0, 1551.7, 5145.7), and the verdict of the reference block: signature_unique kept, signature_unique_invariant dropped, content_invariant dropped although its pointer bytes vary, dynamic_residue kept.
:width: 100%
:align: center

The reduced heap consensus matrix of the worked example, with the byte variance and the verdict of each reference block.
:::

The figure above shows the matrix of the worked example. The vector also has
an alignment report in block bytes:

- `bytes_compared`: the value of L.
- `bytes_discarded`: the user bytes of all blocks that are not paired, in all
  dumps.

A warning occurs when the engine compared no bytes, or when more than 10 % of
the input was not compared. The warning gives the number of bytes in
ambiguous signatures and in missing signatures.

## Step 4: one verdict for each reference block

`classify_blocks` gives each block of the reference dump exactly one verdict.
The verdict counts thus add up to the number of blocks in the reference. The
engine applies the rules in this order:

| Verdict | Rule | Result |
|---|---|---|
| `empty` | The block has no user bytes. | Dropped |
| `signature_unique` | The block is in a signature-unique row with a mean variance above 0. | **Kept** |
| `signature_unique_invariant` | The block is in a signature-unique row with a mean variance of 0. | Dropped |
| `content_invariant` | The block is in a `#content` row, at any variance. | Dropped |
| `dynamic_residue` | The block is in a `#dynamic` row. | **Kept** |
| `dynamic_candidate` | The block is not paired, and no other dump has its masked content. | **Kept** |
| `missing` | Its signature is not in some dump. | Not judged |
| `content_shared` | The block is not paired, its signature is ambiguous, and another dump has its masked content. | Dropped |

The three groups are constants in the code:

- `KEEP_VERDICTS`: `signature_unique`, `dynamic_residue`, `dynamic_candidate`.
- `NOT_JUDGED_VERDICTS`: `missing`. The engine could not compare these blocks.
  Thus it reports them separately in `not_judged` (block count, bytes and
  signatures). It does not count them as ruled out.
- All other verdicts are dropped: `empty`, `signature_unique_invariant`,
  `content_invariant`, `content_shared`.

The verdict strings do not change between versions, because `candidates.json`
contains them. `verdict_funnel` reports `{verdict: {"chunks": n, "bytes": b}}`
for all eight verdicts. It puts the kept verdicts first and includes zero
counts.

`classify_blocks` refuses a build that did not run step 2 while some
signatures were ambiguous. Without step 2, it cannot honestly call those
blocks dynamic, invariant or shared. A block that agrees with no rule causes
an "inconsistent consensus" error. The engine never drops such a block
silently.

### Variance rows and dynamic candidates

The engine keeps a block for one of two reasons:

- **Variance.** A paired row (`signature_unique`, `dynamic_residue`) has a
  real variance across the dumps. `signature_unique` keeps the full block when
  its mean variance is above 0. One changing byte is sufficient.
- **Uniqueness.** A `dynamic_candidate` has no row and no variance. The engine
  keeps it because no other dump has its pointer-masked content. A new secret
  for each run has this property. Its region in `candidates.json` has no `row`
  and no `mean_variance`.

Do not read the matrix as "the keys are the high-variance columns". The
project tested Windows `ssh.exe` dumps from a Windows 10 x64 NT heap and a
Windows 11 ARM64 segment heap. In these dumps, the session keys were at offset
0 of a busy LFH block. The signature of that block occurred many times in each
dump. After the mask, more than one block in each dump had content that no
other dump had. Thus no `#dynamic` row formed, and each key stayed as a
**`dynamic_candidate`**, not as a variance row.

In this case, the main job of the matrix is to remove blocks: invariant rows,
content rows and shared content.

## Step 5: back to the reference dump

Brute force reads bytes, not blocks. `translate_regions` thus changes each kept
block into a region of the flat **`vas` view** of the reference dump. The
`vas` view is the captured memory of the dump, joined without gaps. See
[coordinate spaces](../architecture/heap.md#coordinate-spaces).

For each kept block, the engine does these checks:

1. It calculates `offset = va_to_vas_offset(user_va)`. If there is no offset,
   it skips the block as `not_captured`.
2. The last byte of the block must map to `offset + length - 1`. If not, the
   pages of the block are not contiguous in the view, and it skips the block as
   `not_contiguous`.
3. The `length` bytes at `offset` must be equal to the user bytes of the block.
   If not, it skips the block as `bytes_mismatch`.

These checks do not fail on an intact capture. A count that is not zero shows
in `skipped`. The `scudo` method can replace a kept block by the runs that
[window refinement](scudo_allocator.md#window-refinement) keeps. The engine
then checks the full block and writes one region for each run. The engine
sorts the regions by offset. The `go_heap` method
then sorts its regions again by rank.

The `scudo` and `windows_heap` methods refuse a reference with a truncated
captured run (`<prefix>.reference_truncated`). In such a run, the captured
bytes are fewer than the bytes of its pages. All offsets after the short run
then point at the wrong bytes. The `go_heap` method keeps the regions before
the short run. It counts the other regions as `behind_truncated_run`.

`totals.windows` gives the full brute-force cost. It is the number of key-size
windows at stride 1 over the regions. `count_windows` calculates it with the
same formula that brute force uses.

## Outputs

### candidates.json

The file has the same name and the same `regions` contract as the positional
`search-reduce` output. This constructed example shows its shape for the
worked example (`windows_heap` method, two of four regions):

```json
{
  "source": "search-reduce:winheap",
  "method": "windows_heap",
  "version": "0.1.0",
  "consensus": {"method": "winheap_block_signature", "version": "0.1.0",
                "aligned_rows": 4, "ambiguous_signatures": 1,
                "missing_signatures": 1, "empty_signatures": 0},
  "N": 3,
  "dumps": ["run0.msl", "run1.msl", "run2.msl"],
  "reference_dump": "run0.msl",
  "reference_index": 0,
  "cohort": null,
  "region_scope": {"...": "the heap-scan record of the reference"},
  "opaque": {"areas": 0, "bytes": 0, "by_reason": {}},
  "funnel": {"signature_unique": {"chunks": 1, "bytes": 8}, "...": "all 8 verdicts"},
  "not_judged": {"chunks": 1, "bytes": 8, "signatures": ["sigM"]},
  "skipped": {"not_captured": 0, "not_contiguous": 0, "bytes_mismatch": 0},
  "totals": {"regions": 4, "bytes": 32, "key_sizes": [8], "stride": 1, "windows": 4},
  "diagnostics": [{"code": "winheap.not_judged", "severity": "info",
                   "...": "1 block(s) (8 bytes) in 1 signature(s) ... never compared"}],
  "method_effective": "windows_heap",
  "method_source": "explicit",
  "method_reason": "requested",
  "method_reason_code": "method.requested",
  "method_reason_params": {},
  "regions": [
    {"offset": 4096, "length": 8, "va": "0x1a2b3c0", "signature": "sigA",
     "selected_as": "signature_unique", "row": "sigA", "mean_variance": 2652.67},
    {"offset": 4200, "length": 8, "va": "0x1a2b428", "signature": "sigL",
     "selected_as": "dynamic_candidate"}
  ]
}
```

Each region has these fields:

- `offset` and `length`. Brute force needs only these two.
- `va`, `signature` and `selected_as` (the verdict).
- For a paired block: `row` (the row key) and `mean_variance` (rounded to 2
  decimals).

Some fields are specific to a method:

| Method | `source` | Other fields |
|---|---|---|
| `scudo` | `search-reduce:scudo` | No `method` key |
| `windows_heap` | `search-reduce:winheap` | `method` `windows_heap`, and `opaque` (the heap areas of the reference that the parser did not decode) |
| `go_heap` | `search-reduce:goheap` | `method` `go_heap`, the pairing report, the reduce record, and ranked regions with `rank`, `score`, `pairing`, `slot_va`, `slot_state`, `reachable` and optionally `type_name` |

### Method fields

These producers record which heap method reduced the dumps:

- `search-reduce` on a heap collect session (`consensus-begin --allocator
  auto|scudo|windows_heap|go_heap` without `--size`).
- `pipeline run` with a heap method, in `search_reduce/candidates.json`.
- The stand-alone heap reductions: the MCP tools `search_reduce_scudo`,
  `search_reduce_windows_heap` and `search_reduce_go_heap`, and the library
  functions `search_reduce_android`, `search_reduce_windows_heap` and
  `search_reduce_go_heap`.

They write **five** fields at the top level, before `regions`. The fields have
the same keys and values as the run summary:

| Field | Value |
|---|---|
| `method_effective` | `scudo`, `windows_heap` or `go_heap`. |
| `method_source` | `auto` when MemDiver chose the method (a `heap_auto` session or `pipeline run --method auto`). `explicit` when the caller named it (a forced `--allocator`, `--method <name>`, or a stand-alone heap reduction). |
| `method_reason` | The English reason. For `auto`, it is the same text as the stderr line `memdiver: heap method <method> (auto): <reason>`. For `explicit`, it is `requested`. |
| `method_reason_code` | The stable reason code, for example `method.windows_heap` or `method.requested`. |
| `method_reason_params` | The values of the reason, for example `{"heap_kinds": [...]}`. `{}` for `method.requested`. |

The fields are additive. A field with no value is left out. For example, the
Scudo fallback of a `heap_auto` session has no reason code. It writes
`method_effective`, `method_source`, `method_reason` and an empty
`method_reason_params`. A stand-alone heap
reduction also returns the fields in its summary. The positional (Welford)
`search-reduce` output does not have these fields.

### What the engine does not write

- The synthetic variance vector and its layout. There is no `variance.npy` and
  no consensus state, so brute force runs without neighbourhood variance.
- The content provenance of each signature, including the dynamic candidates
  of the other dumps.
- Verdicts for dumps other than the reference. Only the kept blocks of the
  reference become regions.

### Web UI

In the **Key hunt runs** tab, a run that used a heap method shows the
**Reduction funnel** chart in the **Localize** phase. The **Method** line
above it gives the method and its reason.

## Worked example

This constructed example has three dumps (N = 3), reference dump 0 and five
signatures. The figures on this page show the same data.

| Signature | Blocks in dump 0 / 1 / 2 | Step 1 | Step 2 | Verdicts of the blocks of dump 0 |
|---|---|---|---|---|
| `sigA` (8 bytes) | 1 / 1 / 1 | unique | none | `signature_unique` (mean variance 2652.7), kept |
| `sigB` (4 bytes) | 1 / 1 / 1 | unique | none | `signature_unique_invariant` (0.0), dropped |
| `sigK` (8 bytes) | 2 / 2 / 2 | ambiguous | P: one pointer word, masked to zero, one time in each dump, gives `sigK#content:<hex>`. r: one dynamic block in each dump, gives `sigK#dynamic`. | P: `content_invariant` (mean variance 1551.7, from the raw pointer bytes), dropped. r: `dynamic_residue` (5145.7), kept. |
| `sigL` (8 bytes) | 3 / 3 / 2 | ambiguous | Two dynamic blocks in each dump, so no row. Z is in dumps 0 and 1 only, so it is `partial`. | k1, k2: `dynamic_candidate`, kept. Z: `content_shared`, dropped. |
| `sigM` (8 bytes) | 1 / 0 / 1 | missing | none | `missing`, not judged |

The matrix has four rows and L = 8 + 4 + 8 + 8 = 28 columns. The rows start
at slab offsets 0, 8, 12 and 20. Dump 0 has 8 blocks. The funnel is:

| Verdict | Blocks |
|---|---|
| `signature_unique` | 1 |
| `dynamic_residue` | 1 |
| `dynamic_candidate` | 2 |
| `signature_unique_invariant` | 1 |
| `content_invariant` | 1 |
| `content_shared` | 1 |
| `missing` | 1 |
| `empty` | 0 |

Four blocks (32 bytes) become regions. The example shows two traps:

- The `content_invariant` row has a mean variance well above 0, because its
  pointer bytes change. The engine still drops it.
- The two blocks that are most probably keys (k1, k2) are kept with no
  variance.

## Pseudo-code

```text
block_consensus(dumps, reference):            # dumps: N >= 2 native .msl
    blocks[d]  = extractor(dumps[d])          # [(sig, user_va, data)], allocator-specific
    ranges[d]  = pointer_ranges(dumps[d])     # VAS map, else stored regions

    # step 1: align_blocks
    unique    = sigs with count == 1 in every dump
    ambiguous = sigs in every dump, count > 1 in some
    missing   = sigs absent from some dump
    rows      = [row(sig, one block per dump) for sig in sorted(unique) if block in dump 0 non-empty]

    # step 2: content_align
    for sig in sorted(ambiguous):
        groups[d] = group dump d's blocks of sig by mask_pointer_words(data, ranges[d])
        for content in sorted(all contents):
            if content occurs exactly once in every dump:
                rows += row(f"{sig}#content:{blake2b8(content)}", raw blocks)
        dynamic[d] = dump d's blocks whose content occurs in no other dump
        if every len(dynamic[d]) == 1:
            rows += row(f"{sig}#dynamic", raw blocks)

    # step 3: assemble_vector
    slab = concat(rows)                       # L columns; layout row per pair
    for row in rows:
        var[row.cols] = np.var(stack(row.raw_blocks).astype(float32), axis=0)
        row.mean_variance = mean(var[row.cols])

    # step 4: classify_blocks (reference only), first rule that matches
    for b in blocks[reference]:
        verdict = empty if not b.data
             else row verdict if b is in a row       # signature_unique(_invariant),
                                                     # content_invariant, dynamic_residue
             else dynamic_candidate if b in dynamic[reference]
             else missing if b.sig in missing
             else content_shared

    # step 5: translate_regions
    for b in kept(verdicts):
        off = va_to_vas_offset(b.user_va)     # guards: captured, contiguous, same bytes
        regions += {offset: off, length: len(b.data), selected_as: verdict, ...}
    write candidates.json
```

## Limits

- **A missing block is not compared.** If the signature of a block is not in
  each dump, the engine does not compare the block. If the block size or the
  requested size of the key changes between runs, the key goes into
  `not_judged`, not into the candidates. When brute force finds nothing, look
  at `not_judged` first.
- **The pointer mask is a heuristic.** It tests only 8-byte aligned 64-bit
  values. It does not mask 32-bit references, unaligned pointers, or encoded
  or relative pointers (for example Windows heap-encoded headers or
  `EncodePointer` values). Identical objects can then look different and
  become dynamic, which gives more candidates.
- **The mask can also hide differences.** The engine masks an integer that
  falls into a mapped range as if it were a pointer. Different objects can
  then look the same. The engine does not remove the tag of ARM64 tagged
  pointers (top-byte-ignore).
- **Uniqueness is not secrecy.** `dynamic_candidate` keeps each block whose
  content is unique to its run: random IDs, timestamps and buffers for each
  run. With N = 2, each block of an ambiguous signature is dynamic when the
  other dump does not have its content. More dumps make "no other dump has it"
  a stronger statement, but only for the blocks that occur again.
- **The engine keeps full blocks.** The `scudo` and `windows_heap` methods
  write each kept block in full, with no variance floor in the block.
  `signature_unique` keeps a block at any variance above 0. A small number of
  large unique blocks can thus be most of the candidate bytes. Only `go_heap`
  reduces the bytes in its kept slots.
- **There is one reference.** Only the blocks of the reference dump become
  candidates, and brute force reads only its bytes. The oracle (or capture,
  pcap or sample) must come from the reference run. A different reference
  needs a new reduction.
- **There is no escalation.** You cannot lower the verdicts like a threshold.
  A miss means that the key was not kept, not judged, or not in a parsed
  block.
- **The same run two times is refused.** Its per-run values would look shared,
  and the engine would drop them.
- **The cost follows the block count.** A heap with many small blocks uses
  more memory in Python objects than its own size. Each method calculates the
  peak memory from the first scanned dump (`block_consensus_estimate`). It
  compares this value with the memory budget. `force_memory` overrides the
  check. The CLI `search-reduce` of a collect session applies no budget
  check.

## Related pages

- [Heap analysis](index.md): the heap methods and how MemDiver chooses one.
- [Consensus integration](consensus_integration.md): how heap roles enter the
  positional consensus and the pipeline.
- [Consensus projection](../architecture/heap.md#consensus-projection): the
  architecture of the heap-role projection.

## Reference

| Module | Contents |
|---|---|
| `memdiver.app.heap_methods` | The heap-method registry: one `HeapMethodSpec` for each of `scudo`, `windows_heap` and `go_heap` (labels, refusal prefix, producer, validator), `HEAP_METHODS`, `heap_method_spec` |
| `memdiver.engine.heap_block_consensus` | `align_blocks`, `pointer_ranges`, `mask_pointer_words`, `MASK_MIN_POINTER`, `content_align`, `ContentAlignment`, `assemble_vector`, `align_and_assemble`, `coverage_report`, `block_consensus_estimate`, and the base class `BlockConsensus` |
| `memdiver.engine.object_consensus` | `build_object_vector`: puts the paired slices into the slab and calculates the variance of each byte |
| `memdiver.engine.heap_block_verdicts` | `classify_blocks`, the eight `VERDICT_*` strings, `KEEP_VERDICTS`, `NOT_JUDGED_VERDICTS`, `verdict_funnel` |
| `memdiver.app.heap_block_reduce` | `validate_block_dumps`, `refuse_truncated`, `translate_regions`, `region_row`, `count_windows`, `CANDIDATES_FILENAME` |
| `memdiver.app.heap_block_options` | The options that a heap method refuses, and the escalate and emit defaults |
| `memdiver.app.pipeline_method` | `detect_pipeline_method`, `resolve_pipeline_method` (`--method auto`), `detect_heap_method` (the `heap_auto` session), the method fields |
| `memdiver.engine.scudo_chunk_consensus`, `memdiver.engine.scudo_candidates`, `memdiver.app.tools_pipeline_android` | Scudo: extractor and `ScudoChunkConsensus`, verdict wrapper, producer `search_reduce_android` |
| `memdiver.engine.winheap_block_consensus`, `memdiver.engine.winheap_candidates`, `memdiver.app.tools_pipeline_windows` | Windows: extractor and `WinHeapBlockConsensus`, verdict wrapper, producer `search_reduce_windows_heap` and `suggest_pipeline_method` |
| `memdiver.engine.goheap_block_consensus`, `memdiver.app.goheap_reduce` | Go: span and anchor pairing, `GoHeapConsensus`, block fallback, reduction in the slot, producer `search_reduce_go_heap` |

`BlockConsensus` holds the fields that the verdict rule reads: `signatures`,
`ambiguous`, `missing`, `empty`, `per_dump_chunks`, `content` and
`dump_paths`. Its three subclasses are `ScudoChunkConsensus`,
`WinHeapBlockConsensus` and `GoHeapConsensus`.

See [Allocator internals](index.md#allocator-internals) for layout details and sources by allocator.
