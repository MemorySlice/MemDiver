# Scudo allocator (Android)

Scudo is the default `malloc` on Android 11 and later. MemDiver reads Scudo
heaps in two ways: a heap-mode parser for the heap viewer, and the `scudo`
heap method for key hunts. The `scudo` heap method pairs
heap blocks by their chunk header, not by their address. It keeps the blocks
whose bytes change from run to run.

**Use the `scudo` heap method when** you have two or more native `.msl` dumps
of the same Android app, taken on separate cold boots. The secret (for
example a TLS traffic secret) must be new and random in each run. The dumps
must carry their region tables and VAS maps. Native `.msl` dumps have both.

## How Scudo is organized

Scudo is the hardened allocator from the LLVM project. MemDiver uses two of
its parts: the primary allocator and the chunk header. Large allocations go
to the secondary allocator, which the `scudo` heap method does not read.

### Primary allocator

The primary allocator serves requests of up to 65,536 bytes. On 64-bit
Android it reserves one region for each **size class**. All blocks in one
region have the same size, so a region is a regular grid of blocks. The class
number is the **ClassId**. Class 0 is the internal `BatchClass` and holds no
user data, so user blocks have ClassId 1 to 32.

The kernel names these regions in `/proc/<pid>/maps`. memslicer copies the
names into the `.msl` VAS map:

| Mapping name | Content | Scanned by the `scudo` heap method |
|---|---|---|
| `[anon:scudo:primary]` | The readable and writable primary regions | Yes |
| `[anon:scudo:primary_reserve]` | The `PROT_NONE` reserve behind them | No |
| `[anon:scudo:secondary]` | Large (secondary) allocations | No |

Scudo puts a block in a random slot of its region. After a cold boot, the
same `malloc` call returns a block at a different address. For this reason,
a comparison at the same offset in each dump compares unrelated blocks (see
[Heap analysis](index.md)).

:::{figure} ../_static/figures/heap/scudo_primary_region.svg
:alt: Panel a lists the mappings of one dump. Only [anon:scudo:primary] is scanned. The reserve, the secondary mappings, dalvik spaces and stacks are skipped while a primary mapping is named. Without such a mapping every writable region is scanned (all_rw_fallback, diagnostic scudo.scope_fallback). Panel b shows one region per size class, from class 1 (block 0x20) to class 32 (block 0x10010). Panel c shows eight 0x40-byte blocks of a class-3 region. The allocated blocks become signatures such as scudo:c3:o0:s40. Available, quarantined and never-used blocks are skipped.
:width: 100%
:align: center

The regions that the `scudo` heap method scans in one dump, and the blocks of a class-3 region that become chunks.
:::

The `scudo` heap method uses the block sizes of the Android configuration in
AOSP `platform/external/scudo` at tag `android-17.0.0_r1`
(`AndroidNormalSizeClassConfig`, 64-bit). Each size includes the 16-byte
header area:

```text
class  1..8   0x20  0x30  0x40  0x50  0x60  0x70  0x90  0xb0
class  9..16  0xc0  0xe0  0x120 0x160 0x1c0 0x250 0x320 0x450
class 17..24  0x670 0x830 0xa10 0xc30 0x1010 0x1210 0x1bd0 0x2210
class 25..32  0x2d90 0x3790 0x4010 0x4810 0x5a10 0x7310 0x8210 0x10010
```

A request of `s` bytes needs `roundUp(s, 16) + 16` bytes. Scudo picks the
smallest class whose block is large enough. For example, a 32-byte AES-256
key needs 48 bytes and goes to class 2 (block 0x30). A 48-byte TLS 1.3
SHA-384 secret needs 64 bytes and goes to class 3 (block 0x40).

### Grown heap regions

Scudo maps a size-class region in steps. On some devices, for example a Galaxy
S20+, each step is a separate `[anon:scudo:primary]` mapping. The block scan
reads adjacent primary mappings as one block grid. Thus it finds the blocks in
the later mappings and a block that crosses from one mapping into the next.
Before this fix (chunk consensus 0.2.0), the scan found only about one sixth of
the block bytes on such a device. The provenance counts the joined mappings in
`region_scope.joined_regions`.

Dumps without a VAS map use the all-RW fallback. This scan still reads each
region on its own grid.

### Chunk header

Each block starts with a 16-byte header area. The pointer that `malloc`
returns is `block + 16`. The first 8 bytes of the area are the **packed
header**, a little-endian 64-bit word:

| Bits | Field | Meaning |
|---|---|---|
| 0–7 | `ClassId` | Size class, 1 to 32 for user blocks |
| 8–9 | `State` | 0 = available, 1 = allocated, 2 = quarantined |
| 10–11 | `OriginOrWasZeroed` | How the block was allocated: 0 = `malloc`, 1 = `new`, 2 = `new[]`, 3 = `memalign` |
| 12–31 | `SizeOrUnusedBytes` | For a primary block, the requested size in bytes |
| 32–47 | `Offset` | Realignment distance in 16-byte units, 0 for most blocks |
| 48–63 | `Checksum` | A checksum keyed with a per-process random cookie |

The user data follows the header area and is as long as the requested size.
The rest of the block is tail padding. MemDiver does not read bytes 8 to 15
of the header area.

:::{figure} ../_static/figures/heap/scudo_chunk_header.svg
:alt: Panel a shows the eight header bytes 02 01 02 00 00 00 27 7f, read as the little-endian word 0x7f27000000020102. Panel b splits the word into fields: Checksum 0x7f27, Offset 0, SizeOrUnusedBytes 32, Origin 0, State 1 and ClassId 2. ClassId, Origin and size form the signature scudo:c2:o0:s32. Panel c shows a 64-byte class-3 block: 8 bytes packed header, 8 unused bytes, 40 bytes of user data that the method compares, and 8 bytes of tail padding that it does not compare.
:width: 100%
:align: center

A packed chunk header, decoded from a `malloc(32)` block in an Android 17 emulator dump, and the bytes of a block that the method compares.
:::

The header word in the figure comes from a real device dump. It is the only
real-device value in the tests, where it is the decoding reference.

The checksum needs a random cookie that exists only in the running process.
A dump does not contain that cookie. For this reason, MemDiver never
verifies the checksum. It checks the structure of the header instead.

## Two parsers

MemDiver reads Scudo headers in two independent places. Only the second one
supplies the `scudo` heap method.

:::{figure} ../_static/figures/heap/scudo_two_parsers.svg
:alt: Two boxes side by side. Left, the heap-mode parser in heap/allocators/scudo.py. It scans regions named [anon:scudo:primary* or anonymous writable regions, infers the block stride from the bytes, reports every block state with a confidence, and lists secondary regions without decoding them. It supplies allocator detection and the heap viewer. Right, the consensus extractor in engine/scudo_chunk_consensus.py. It scans writable regions inside [anon:scudo:primary] or else every writable region, uses the fixed Android 17 size-class table, and keeps allocated blocks of the most common on-grid class only. It supplies the heap consensus matrix. A dashed arrow from allocator detection to the matrix shows that detection only decides if the method runs.
:width: 100%
:align: center

The heap-mode parser detects Scudo and supplies the heap viewer. The consensus extractor alone supplies the matrix.
:::

| | Heap-mode parser | Consensus extractor |
|---|---|---|
| Code | `heap/allocators/scudo.py` | `engine/scudo_chunk_consensus.py` |
| Used by | Allocator detection (`--allocator auto`), the heap viewer and its chunk inspector | The `scudo` heap method only |
| Regions | Names that start with `[anon:scudo:primary`, else anonymous writable regions | Writable regions inside a mapping named exactly `[anon:scudo:primary]`, else every writable region |
| Size classes | Inferred from the bytes: the most common gap between headers of one class is the block stride | The fixed Android 17 table of 32 classes |
| States | Available, allocated and quarantined | Allocated only |
| Result | Every block with a confidence from 0.1 to 1.0. Below 0.6 the block is `unknown`. | A plausible header on the class grid, or nothing |
| Secondary | Listed as regions, header not decoded | Not read |

The heap-mode parser has the status "partial" in the list of supported
allocators. It does not decode secondary headers and does not walk free
lists. A ClassId needs at least two headers on its stride before the parser
walks it.

The consensus extractor keeps a header only when all of these conditions
are true:

- The ClassId is between 1 and 32.
- The state is 1 (allocated).
- The `Offset` field is 0.
- The requested size is at most 65,536 bytes.
- The smallest class that fits the requested size is the ClassId of the header.
- The header sits on the block grid of its class.

In each region, the class with the most on-grid headers names the region.
The extractor keeps only blocks of that class. For each block it takes the
user bytes from `block + 16` to `block + 16 + size`. It drops a block when a
page under those bytes was not captured.

If no `[anon:scudo:primary]` mapping is named, the extractor scans every
writable region (`all_rw_fallback`). The output then carries the diagnostic
`scudo.scope_fallback`. In this mode, header-shaped words in stacks or other
heaps can look like blocks.

## Scudo heap consensus (scudo method)

The `scudo` heap method finds candidates in Android app heaps that were
captured across cold boots. It uses the shared block-consensus engine (see
[Block consensus engine](block_consensus.md)). This section describes the
Scudo parts.

### Pairing by signature

Each extracted block gets a **signature** of the form
`scudo:c<ClassId>:o<origin>:s<requested size>`, for example
`scudo:c3:o0:s40`. The signature is the only pairing key. MemDiver never
pairs blocks by address or slot number.

For each signature, MemDiver counts the blocks in each dump:

| State | Condition | Result |
|---|---|---|
| Unique | Exactly one block in every dump | The N blocks are paired directly |
| Ambiguous | In every dump, but more than one block in at least one dump | Paired by content (below) |
| Missing | Not in at least one dump | Not compared |
| Empty | Unique, but no user bytes (`malloc(0)`) | Paired, but nothing to compare |

For an ambiguous signature, MemDiver sets pointer-shaped words to zero before
it compares block content. A group of equal masked content that occurs
exactly once in every dump becomes a content-paired row. A block whose
masked content occurs in no other dump is a per-run candidate.

### The matrix

The paired rows are laid end to end into one synthetic strip, with one row
for each dump. For each byte of the strip, MemDiver stores the variance
across the N dumps. The header area and the tail padding never enter the
strip.

:::{figure} ../_static/figures/heap/scudo_matrix.svg
:alt: Panel a shows the allocated blocks of three dumps in address order. Each dump has one c3:o0:s40 block at a different address, two blocks with 36-byte signatures, two c3:o0:s48 blocks, and a c1:o0:s8 block that dump 2 does not have. Panel b shows the matrix with three rows and three segments at strip offsets 0, 36, 76 and 112. The variance is 0 for the two 36-byte segments and has a mean of 2356.22 for the 40-byte segment. The verdicts are drop, keep, drop. Side notes show that the s48 blocks end as content_shared and that the missing s8 block is not judged.
:width: 100%
:align: center

Blocks of three dumps paired by signature and laid end to end. Only the segment whose bytes vary between runs is kept.
:::

### Verdicts

`search-reduce` gives one verdict to each block of the reference dump. The
first rule that applies sets the verdict:

| Verdict | Condition | Kept |
|---|---|---|
| `empty` | No user bytes | No |
| `signature_unique` | Unique row with mean variance above 0 | Yes |
| `signature_unique_invariant` | Unique row with variance 0 | No |
| `dynamic_residue` | The one per-run block of an ambiguous signature in every dump | Yes |
| `content_invariant` | Content-paired row | No |
| `dynamic_candidate` | Its masked content occurs in no other dump | Yes |
| `missing` | Its signature is not in every dump | Not judged |
| `content_shared` | Ambiguous, not paired, content also in other dumps | No |

The rule expects the target value to change between runs. A block with one
changed byte is kept.

### Window refinement

Window refinement is on by default. Most kept blocks differ from the other runs
in one field only. Thus most windows of a kept block cannot hold a per-run key,
and a test of all windows is slow. On a real app heap (Snapchat, ten runs), a
reference has about 19 million windows. Refinement cuts each kept block down to
the runs of windows that can hold a per-run key. It tests every offset, with no
8-byte grid.

A window stays when both of these conditions are true:

- Each 8-byte word that the window fully covers occurs in no block of another
  dump (word novelty).
- The entropy of the window reaches the key-material threshold for its size
  (entropy check). The threshold is 4.5 bits per byte at 32 bytes and 4.985
  at 48 bytes.

About 70,000 to 100,000 windows remain. Thus brute-force takes minutes instead
of hours. The `refinement` block in `candidates.json` and the funnel on stderr
show each step. Refinement can drop a fresh random key with these
probabilities:

| Step | Probability that a fresh random key is dropped |
|---|---|
| Word novelty | About 1e-11 for a 32-byte key. A word of the key must be equal to one of about 1e8 words of the other dumps by chance. |
| Entropy check | 1.42e-4 for a 32-byte key, 8.7e-6 for a 48-byte key (Monte Carlo, 1e7 keys) |

The method looks for values that are new in each run. Thus it drops a key that
another run also holds. The verdicts drop such a key only when its full block
is unchanged. Refinement also drops it when other fields of its block change.
OpenVPN (Galaxy S20+ and emulator, ten runs each) shows this. Its static
tls-crypt key is the same in each run: it was in kept blocks before, and
refinement drops it now.

Each per-run key of OpenVPN (data-channel epoch keys, dynamic tls-crypt keys)
stayed in the refined regions for each choice of reference.

With refinement, `--key-sizes` selects the windows, not only the estimate. The
runs are cut for these sizes. Thus `brute-force` must use the same
`--key-sizes`, and it refuses other sizes with `scudo.refine_key_sizes`. Two
`search-reduce` flags turn refinement off:

- `--no-entropy-filter` keeps word novelty and removes the entropy check. The
  entropy check then drops no key, but there are about 15 times more windows.
- `--no-window-refine` writes each kept block whole, as before. Then
  `brute-force` accepts any key size.

The MCP tool `search_reduce_scudo` has the same two switches: `window_refine`
and `entropy_filter`. The full pipeline run (web UI, `pipeline run`, MCP
`pipeline_run`) always refines with its brute-force key sizes. A heap method
takes no reduce options in a pipeline run.

### Outputs

Each kept block is translated to an offset in the flat `vas` view of the
reference dump. `brute-force --dump <reference>` reads that view. A block is
skipped when its address is not captured, its bytes are not contiguous, or
the bytes at the offset do not match. A reference with truncated captured
runs is refused with `scudo.reference_truncated`.

The result is a `candidates.json` with the same contract as every
`search-reduce` output. It also carries Scudo data:

| Field | Content |
|---|---|
| `source` | `search-reduce:scudo` |
| `consensus` | `method` (`scudo_chunk_signature`), `version`, `aligned_rows` and the counts of ambiguous, missing and empty signatures |
| `region_scope` | The scan scope of the reference dump |
| `funnel` | Blocks and bytes for each verdict |
| `refinement` | What window refinement did: the key sizes, the entropy thresholds, and the blocks, bytes, words and windows before and after each step. Without refinement: `{"enabled": false}` |
| `not_judged` | Blocks, bytes and signatures with the `missing` verdict |
| `skipped` | Counts of the three translation checks |
| `diagnostics` | `scudo.scope_fallback`, `scudo.candidates_skipped`, `scudo.not_judged`, `scudo.candidates_empty`, `scudo.refine_empty` |
| `regions` | One entry for each kept block, or for each refined run of a kept block: `offset`, `length`, `va`, `signature`, `selected_as` (the verdict). A refined run also has `chunk_va`, `chunk_offset` and `chunk_length`, which give its position in the block. A run that the entropy check scored also has `mean_entropy` |

The file also records how the heap method was chosen, in five fields:
`method_effective`, `method_source`, `method_reason`, `method_reason_code`
and `method_reason_params`.

The `regions` list is sorted by offset. The method does not rank the
regions. `brute-force` uses `mean_variance` only to rank its zero-hit
`top_k`. `totals.windows` estimates the number of windows that `brute-force`
tests at stride 1: `max(0, length - k + 1)` for each region and key size `k`.
Without window refinement, `--key-sizes` changes only this estimate. With
refinement, the regions are cut for these key sizes (see
[Window refinement](#window-refinement)).

### Worked example

The test fixture `tests/fixtures/generate_scudo_msl_fixtures.py` writes three
runs. Each run has one class-3 region (block 0x40) at a different base
address. Each run holds these blocks:

- One 40-byte block `scudo:c3:o0:s40` whose bytes are different in each run.
- Two 48-byte blocks `scudo:c3:o0:s48` with the same constant bytes.
- In runs 1 and 2 only, one 8-byte block `scudo:c1:o0:s8`.

The fixture has no VAS map. Thus, each dump is scanned under
`all_rw_fallback`, and the output carries `scudo.scope_fallback`. The heap
of the fixture is detected as `generic`, so the run needs `allocator`
`scudo`.

| Signature | Blocks per dump | Result |
|---|---|---|
| `scudo:c3:o0:s40` | 1, 1, 1 | Unique: one row of 40 bytes |
| `scudo:c3:o0:s48` | 2, 2, 2 | Ambiguous: equal content twice in each dump, so not paired |
| `scudo:c1:o0:s8` | 1, 1, 0 | Missing |

The strip is 40 bytes long, with a mean variance of 2356.22. The log says
that 304 block bytes (71.7 % of the input) were not compared. With run 1 as
the reference, the funnel is:

| Verdict | Blocks | Bytes |
|---|---|---|
| `signature_unique` (kept) | 1 | 40 |
| `content_shared` | 2 | 96 |
| `missing` (not judged) | 1 | 8 |

The output has one region: offset 4304 in the flat `vas` view, VA
`0x7f00000000d0`, `selected_as` `signature_unique`. With `--key-sizes 40,32,8`
the window estimate is 43 (1 + 9 + 33). Window refinement keeps the full
block. None of its 5 words occurs in another dump, and each window passes the
entropy check. With run 3 as the reference, no
block is `missing`, because run 3 has no `s8` block.

## Use it

### Web UI

1. Open the **Key hunt runs** tab.
2. Select the **Android Scudo (cold boots)** recipe, or set **Reduction method** to **Android Scudo (cold boots)**.
3. Add two or more `.msl` dumps. Dump 1 is the reference.
4. Set **Allocator** to **Detect on dump 1 and require Scudo** or **Force Scudo (skip detection)**.
5. Give an oracle or a capture that belongs to the run of dump 1.
6. Optional: select **Emit a Volatility 3 plugin from the best hit**. On a run with a capture, choose the capture of each dump with **Choose capture…**.
7. Start the run.

The **Scudo chunk verdicts** table shows the verdict funnel. The region
filter that you select when you open a dump does not apply to this method.
See the
[web UI tour](../user_guide/web_ui_tour.md#android-scudo-heaps-across-cold-boots).

### CLI: full pipeline

```bash
memdiver pipeline run rnd-1.msl rnd-2.msl rnd-3.msl --method scudo \
  --pcap rnd-1.pcap --key-sizes 48 --output-dir out
```

The first dump is the reference. The run has no N-sweep, region filter,
reduce flags or escalation. It always refines the kept blocks with its
`--key-sizes`. With `--method auto` (the default), the
run selects `scudo` for a Scudo cohort.
Add `--emit` to write the [Volatility 3 plugin](#volatility-3-plugin) of the run.

### CLI: collect session

```bash
memdiver consensus-begin --state scudo.json --allocator scudo
for run in rnd-*.msl; do memdiver consensus-add --state scudo.json "$run"; done
memdiver search-reduce --state scudo.json --reference-dump rnd-1.msl \
  --key-sizes 48 -o cand.json
memdiver brute-force --candidates cand.json --dump rnd-1.msl --pcap rnd-1.pcap \
  --key-sizes 48 --stride 1 -o hits.json
```

- `--allocator scudo` forces the `scudo` heap method and skips allocator detection.
- `--allocator auto` without `--size` starts a heap-auto session. `search-reduce` then selects the heap method from the collected dumps.
- `--size` together with `--allocator scudo` is refused (`consensus.size_allocator_xor`).
- `--reference-dump` must be one of the collected dumps.
- `--mixed-ok` allows dumps from more than one experiment cohort.
- `--no-window-refine` writes each kept block whole.
- `--no-entropy-filter` keeps window refinement without its entropy check.
- After a refined `search-reduce`, `brute-force` must use the same `--key-sizes`.
- `--key-file`, `--passphrase` and `--kem-key-file` open encrypted dumps.
- For a collect session, `search-reduce` ignores `--allocator`.

The heap workflows show the same chain:
[Reduce a heap collect session on the CLI](workflows.md#reduce-a-heap-collect-session-on-the-cli).

### MCP

The tool `search_reduce_scudo` runs the reduce step alone. It takes
`dump_paths`, `reference_path`, `output_dir`, `key_sizes`, the key material
fields, `allocator` (`auto` or `scudo`), `mixed_ok`, `window_refine` and
`entropy_filter`. It writes `output_dir/candidates.json` in the `vas` view of
the reference. By default, window refinement cuts the regions for `key_sizes`.
`window_refine` and `entropy_filter` turn refinement or its entropy check off.
The tool `brute_force` reads that file with the same reference and the same
`key_sizes`. `pipeline_run` with
`method="scudo"` runs the full chain.

### REST

`POST /api/pipeline/run` selects the method with
`"scudo": {"allocator": "auto"}` (or `"scudo"`), or with `"method": "scudo"`.
See the [API reference](../architecture/api.md).

- The first entry of `source_paths` is the reference.
- The run has only the `search_reduce` and `brute_force` stages.
- Escalation is off. Plugin generation is off unless the request has `emit`.
- An `emit` object adds the `emit_plugin` stage with the [Volatility 3 plugin](#volatility-3-plugin). `emit.test_pcaps` gives one capture or `null` for each dump.
- Plugin generation is supported on template `auto` only. An `emit.template` of `anchor` or `proven` is refused with `scudo.plugin_unsupported`.
- `nsweep`, `escalate: true`, a region filter or a `reduce` field is refused with `scudo.unsupported_option`.
- A `method` that names a different method than the parameter object is refused with `pipeline.method_conflict`.

### Library

```python
from memdiver.app.tools_pipeline_android import search_reduce_android

summary = search_reduce_android(
    dump_paths=["rnd-1.msl", "rnd-2.msl", "rnd-3.msl"],
    reference_path="rnd-1.msl",
    output_dir="out",
    key_sizes=(48,),
    allocator="scudo",          # or "auto"
)
print(summary["candidates_path"], summary["funnel"])
```

For the matrix itself, use
`memdiver.engine.scudo_chunk_consensus.build_chunk_consensus`. For the
verdicts of one dump, use `memdiver.engine.scudo_candidates.classify_chunks`.

## Automatic selection and the Scudo fallback

Automatic selection tries the heap methods in this order: `windows_heap`,
`go_heap`, `scudo`, then `positional`. It selects `scudo` when all of these
conditions are true:

- Every dump is a readable `.msl` of the same operating system.
- Every dump has a writable mapping whose name starts with
  `[anon:scudo:primary` (the pattern `[anon:scudo:primary*]`). The chunk
  consensus that follows scans only a mapping with the exact name
  `[anon:scudo:primary]`. Without one, it scans all writable regions.
- The heap of the reference dump is detected as Scudo.

A Go process is checked for `go_heap` first and never gets `scudo`, also
when it names Scudo mappings.

The heap-auto session (`consensus-begin --allocator auto` without `--size`)
gives its detection the key material of `search-reduce`. Thus, detection
opens an encrypted cohort decrypted when you give `--key-file`,
`--passphrase` or `--kem-key-file`.

When detection finds no heap method, the session falls back to a Scudo
session for three reason codes only:

| Reason code | Meaning |
|---|---|
| `method.encrypted` | The reference dump is encrypted and detection cannot read it |
| `method.no_heap_fits` | The reference has no parsed Windows heap, no validated Go heap and no writable `[anon:scudo:primary*]` mapping |
| `method.scudo_mixed_cohort` | Not every dump is a readable Scudo `.msl` with a writable `[anon:scudo:primary*]` mapping |

In the fallback, the Scudo session detects the allocator on the reference
dump, opened with the key flags. This detection also finds a Scudo primary
through anonymous mappings. If the reference is not Scudo, `search-reduce`
refuses with `consensus.no_heap_method`. For all other reason codes, the
session refuses with `consensus.no_heap_method` immediately.

## Volatility 3 plugin

The Scudo method writes its own Volatility 3 plugin. The plugin uses the
`scudo_block` locator. It needs no capture at run time.

### What the plugin does

The plugin works in three layers. Only the last layer decides.

| Layer | At run time | Learned from |
|---|---|---|
| Allocator | Scan `[anon:scudo:primary]` in 16-byte steps for the 6 header bytes of a learned signature: class, state "allocated", origin, size, offset 0. | The signature of the reference hit |
| Structure | Read the key at the learned offset in each block that matches. | The offset of the reference hit |
| Proof | Look for the derived state of the candidate in the same dump. A hit gives `oracle:derived-state`. No hit gives `unverified`. | The chain that proves the reference key |

- The scan needs no size-class table and no region grid. A block that the grid scan misses is still found.
- A byte mask ranks the blocks in the `StaticRatio` column. The mask never removes a block.
- The plugin never rejects a candidate. A candidate without a proof is `unverified`.
- The plugin reads no key from the recipe. The recipe holds signatures, offsets and chains, and `key_id_sha256` only.

The proof chains of the plugin read memory only:

| Chain | Candidate | Derived state that proves it |
|---|---|---|
| `aes` | AES-128/256 key | The AES key schedule |
| `tls13-sha256` | 32-byte TLS 1.3 traffic secret | The record key (16 or 32 bytes, raw or as a schedule) or the IV |
| `tls13-sha384` | 48-byte TLS 1.3 traffic secret | The record key or the IV |
| `ovpn-epoch` | 32-byte OpenVPN epoch secret | The data key, the data IV or the secret of the next epoch |

A 48-byte candidate that ends in 16 zero bytes is not a SHA-384 secret.
The `tls13-sha384` chain refuses it.

The proof reads at most 1 GiB of the dump (`FIND_MAX_BYTES`).
The learner and the plugin read the memory in this order:

1. The mappings where the learner found the derived state (`proof_mappings`)
2. The Scudo heap: `[anon:scudo:primary]` and the other `[anon:scudo:` mappings
3. The other anonymous memory, for example the ART heap
4. File-backed memory, for example the apk, odex files and libraries

A large app can have more than 1 GiB of ART heap and apk before the Scudo heap in address order.
The derived state of a TLS key is on the Scudo heap.
When the cap stops the learner's read, the learner adds `scudo.plugin.proof_read_capped`.
The plugin warns "read stopped after N bytes (size cap)".

### Training and test

1. **Training.** The plugin is learned from the `hits.json` and `candidates.json` of the run. The run already verified these hits with its oracle. The learner reads the header of each hit block in the reference dump again.
2. **Test.** The plugin runs on each dump of the run. Each candidate is checked with the oracle of that dump. The other dumps are held-out data, because signature, offset and chain come from the reference only.
3. **Mask.** Blocks with an oracle-proven key give the byte mask. Keys, pointers and key-derived bytes are wildcards. The mask needs blocks from two dumps or more.
4. **Final test.** The plugin is written again with the mask. The test runs again.

The oracle of each dump:

- A BYO oracle is used for each dump.
- A pcap run uses `test_pcaps`, one capture or `null` for each dump.
- Without `test_pcaps`, a dump uses the capture with the same stem: `run-3.msl` uses `run-3.pcap`.
- A dump without a capture is `untested`.

### The test report

The emit stage writes `<name>.py`, `<name>.recipe.json` and `<name>_test.json`.
The test report has one row for each dump:

| Field | Meaning |
|---|---|
| `both` | Keys that the plugin proved from memory and that the oracle proved |
| `pcap_only` | Keys that the oracle proved and the plugin did not prove: a false negative of the proof |
| `memory_only` | Keys that the plugin proved and the oracle cannot check, for example a later OpenVPN epoch |
| `unverified` | Candidates that neither proved |
| `mask_ranks` | For each label, the worst rank of an oracle-proven key |

`summary["emit"]["test"]` holds the totals. `held_out_recall` counts the held-out dumps only.

### Measured on OpenVPN

Two cohorts of 10 OpenVPN runs: Galaxy S20+ (Scudo, arm64) and an x86_64 AVD.

- The learner found two sites: `scudo:c16:o0:s960` (key at offset 0x2c0, chain `aes`) and `scudo:c26:o0:s12736` (key at offset 0xf50, chain `ovpn-epoch`).
- 30 of 30 oracle-proven keys were also proven from memory. `pcap_only` was 0 on each dump.
- 60 keys were `memory_only`: later epoch keys of the data channel.
- On the AVD cohort, the server log gives the ground truth. 0 keys were missed.
- The 20 proven keys that the server log does not name come from TLS 1.3 SHA-384 secrets in the same dump. These are the keys of the OpenVPN control channel.
- Stock `vol` gave the same rows as the in-process test.

### Run it

```bash
# In the pipeline:
memdiver pipeline run run-*.msl --method scudo --oracle my_oracle.py --emit \
  --name my_app_scudo --output-dir out
# From a finished run:
memdiver emit-plugin-scudo run-*.msl --hits out/brute_force/hits.json \
  --candidates out/search_reduce/candidates.json --oracle my_oracle.py -o plugins/
# Under stock Volatility 3 (MemDiver's plugin directory adds the .msl layer):
vol -p "$(memdiver vol3 plugin-dir);plugins" -f run-11.msl my_app_scudo.MemDiverSynthMyAppScudo
```

- Volatility separates the `-p` entries with `;`.
- Without the MemDiver plugin directory, Volatility reads the `.msl` as a flat file. The plugin then warns "scanning layer memory".
- `--show-unverified` also prints the candidates without a proof.
- The plugin warns when the dump has another architecture or another executable than the reference. It does not refuse.

The MCP tool is `emit_plugin_scudo`. The library producer is
`memdiver.services.emit_plugin_scudo`.

### Plugin limits

- **One build and one ABI.** A new app version can move the key in its block.
- **Allocated blocks only.** Freed and quarantined blocks are not scanned.
- **A key without derived state stays `unverified`.** The learner warns with `scudo.plugin.no_memory_proof`.
- **`--pid` on a kernel image.** The plugin then scans all anonymous memory of the process, because Volatility does not give the name of an anonymous mapping.

## Limits

- **Few real-data results.** Tests on synthetic fixtures and a browser test
  cover the method. The repository records real cold-boot cohorts only for the
  window refinement: OpenVPN and a toy app. See
  [Adding an allocator](../contributing/adding_allocator.md#9-heap-block-methods-window-refinement).
- **Android version.** The extractor uses the Android 17 size-class table.
  A release with a different table can make valid headers fail the class
  check. These blocks are then not extracted, and no message tells you.
- **Allocated primary blocks only.** Freed and quarantined blocks, secondary
  allocations, the ART heap and stacks are not compared. Freed memory can
  still hold old secrets.
- **Realigned blocks.** Blocks with a non-zero `Offset` (for example from
  `memalign`) are not extracted.
- **No checksum check.** Only the structure check and the class grid reject
  header-shaped data. This is most important under `all_rw_fallback`.
- **ARM64 tagged pointers.** The pointer mask does not remove a pointer tag
  in the top byte. Blocks that differ only in tagged pointers can end as
  `dynamic_candidate`. This makes the kept set larger.
- **Missing signatures.** One run without the target allocation removes that
  signature from the candidates of every reference.
- **No variance plugin, N-sweep, escalation or Refine.** These need per-byte
  variance along the address space of the reference. This method does not make
  it. The method has its own [Volatility 3 plugin](#volatility-3-plugin).
- **Heap-mode parser status is partial.** See the list of limits above in
  [Two parsers](#two-parsers).

## Related pages

- [Heap analysis](index.md)
- [Block consensus engine](block_consensus.md)
- [Consensus integration](consensus_integration.md)

## Reference

| Part | Code |
|---|---|
| Android 17 class table, header check, block extraction, signature, scope | `engine/scudo_chunk_consensus.py` (`CLASSES`, `class_id_by_size`, `_plausible`, `extract_chunks`, `ScudoScanScope`, `build_chunk_consensus`) |
| Signature pairing, pointer mask, content pairing, strip | `engine/heap_block_consensus.py` (`align_blocks`, `mask_pointer_words`, `content_align`, `align_and_assemble`) |
| Strip variance and layout rows | `engine/object_consensus.py` (`build_object_vector`) |
| Verdicts and funnel | `engine/heap_block_verdicts.py`, Scudo wrapper `engine/scudo_candidates.py` (`classify_chunks`) |
| Producer, allocator check, `candidates.json`, refusal codes | `app/tools_pipeline_android.py` (`search_reduce_android`, `_require_scudo`) |
| Input checks, `vas` translation, window estimate | `app/heap_block_reduce.py` |
| Options refused for heap-block methods | `app/heap_block_options.py` |
| Heap-mode parser and detection probe | `heap/allocators/scudo.py` (`ScudoHeader`, `probe_scudo`, `parse_scudo`), `heap/detect.py` |
| Automatic selection and reason codes | `app/pipeline_method.py` |
| CLI session and `search-reduce` dispatch | `cli/consensus.py`, `cli/pipeline.py`, `cli/_scudo_report.py` |
| REST parameters | `api/routers/pipeline.py` (`ScudoParams`) |
| Web method panel and verdict table | `frontend/src/components/pipeline/stages/ScudoMethodPanel.tsx`, `frontend/src/components/pipeline/run/ScudoFunnel.tsx` |
| MCP tool | `mcp_server/tool_families/pipeline_stages.py` (`search_reduce_scudo`) |
| Tests and fixtures | `tests/test_scudo_chunk_consensus.py`, `tests/test_search_reduce_scudo.py`, `tests/test_pipeline_runner_scudo.py`, `tests/fixtures/generate_scudo_msl_fixtures.py`, `tests/e2e/specs/pipeline-scudo.spec.ts` |

## Sources and further reading

- **Design and Android integration.** LLVM explains the primary and
  secondary allocators, chunk headers, and quarantine. Android documents
  how it integrates Scudo into the platform.
  [LLVM Scudo Hardened Allocator](https://llvm.org/docs/ScudoHardenedAllocator.html),
  [Android Scudo documentation](https://source.android.com/docs/security/test/scudo).
- **Allocator source.** LLVM's standalone chunk header is a source for the
  field definitions and checksum handling. For the size-class values
  MemDiver applies to Android 17 captures, see the implementation reference
  above.
  [LLVM Scudo standalone chunk header](https://github.com/llvm/llvm-project/blob/main/compiler-rt/lib/scudo/standalone/chunk.h).
