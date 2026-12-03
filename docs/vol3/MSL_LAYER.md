# The .msl Layer

A Memory Slice (`.msl`) is MemDiver's container for a live-process capture: regions with per-page states, a module list, thread contexts, key hints and a hash chain. Load the MemDiver stacker to read the capture in Volatility 3. Use plugins that can work with a process memory layer. Plugins that require a kernel layer still need a full memory image. The format itself is specified in [MSL v1.1.0](../file_formats/msl_v1_1_0.md).

## Why a layer

A synthesized plugin can learn from process slices and run on compatible full
images. For a slice, Volatility's `MslVasLayer` uses the same captured-byte
offsets as MemDiver's `vas` view. The process's virtual addresses are available
in `MslLayer`.

## Stacking

```bash
vol -p "$(memdiver vol3 plugin-dir)" -f capture.msl regexscan.RegExScan --pattern <hex-or-regex>
```

`MslStacker` (stacking order 10) recognises the 8-byte `MEMSLICE` magic and stacks three layers on the file:

| Layer | Content |
|---|---|
| `FileLayer` | the `.msl` container on disk |
| `MslVasLayer` | the flat "vas" stream: the CAPTURED page runs concatenated in region base-address order, followed by one zero region that backs NotResident pages. Offsets equal MemDiver's own `view="vas"` offsets byte for byte |
| `MslLayer` | the captured process's virtual address space: one segment per CAPTURED run mapped at its virtual address, NotResident pages mapped onto the zero region |

## Follow an address

Suppose the first captured page in a process slice starts at virtual address
`0x401000`. In the source image, its physical address is `0x21000`. The table
shows three ways to refer to the byte at offset `0x34` within that page.

| Coordinate | Address or offset | Where it applies |
|---|---|---|
| Physical address | `0x21034` | Physical memory in the source image |
| Virtual address | `0x401034` | The process in the source image and `MslLayer` in the slice |
| `vas` offset | `0x34` | The packed stream of captured bytes in the slice |

Assume the pages are 4 KiB and the page at virtual address `0x402000` is
`NotResident`. If the next captured page starts at `0x403000`, it starts at
`vas` offset `0x1000`. The `vas` stream skips the absent page.
Volatility can map that page to a separate region of synthetic zeros. MemDiver
key finders scan only captured bytes.

The figure shows how the one byte moves through the three address spaces.

:::{figure} ../_static/figures/vol3/msl_byte_trace.svg
:name: fig-msl-byte-trace
:alt: Three horizontal strips, top to bottom. Strip 1 is physical memory in the source image. It shows the captured frame 0x21000 with the traced byte 0x21034, other physical frames, and another frame that holds virtual page 0x403000. Strip 2 is the virtual address space of one process, selected with --pid N in the image and available as MslLayer in the slice. It shows the captured page at virtual address 0x401000 with the traced byte 0x401034, a dotted, dashed page at 0x402000 marked NotResident and not captured, and the captured page at 0x403000. A thick arrow labelled "page tables, image translate" leads the byte from 0x21034 to 0x401034. A thin arrow leads from the other frame to page 0x403000. Strip 3 is the packed vas stream, MslVasLayer in Volatility and view="vas" in MemDiver. A thick arrow labelled "offset 0x34 in captured run 0" leads the byte to vas offset 0x34. The run for page 0x403000 starts directly after it at offset 0x1000, so the stream has no space for the missing page. A note marks the end of the captured bytes, where view="vas" stops, and a brace says that MemDiver key finders scan only these captured bytes. After a gap, a dash-dotted box shows Volatility's synthetic zero backing: one zero region after the captured runs, not captured bytes. A dashed link labelled "Volatility reads zeros" leads from the NotResident page to this box. A legend names captured bytes, missing page, synthetic zeros and the traced byte.
:width: 100%
:align: center

One byte in three address spaces, and a NotResident page that gets no space in the `vas` stream.
:::

Record the process ID and address space with each address in your case notes.
An offset into the source image file or into the `.msl` container uses a
different coordinate. See [Memory images in five minutes](../quickstart/image.md)
for how to translate a virtual address in the source image.

### Page-state semantics

| State | Reads | Scans |
|---|---|---|
| Captured | the bytes | found |
| NotResident | zeros | found, in zeros |
| Failed, Unmapped | `InvalidAddressException` | never reported: a scan cannot find a hit in bytes the capture did not hold |

The layer's metadata carries `msl`, `msl_os`, `msl_arch`, `architecture` and `pid`, and deliberately **no `os` key**. A process slice is not a kernel image, so the Windows stacker and the OS symbol automagic must leave it alone.

### Known limitation

Volatility's scanners do not carry their overlap across a segment whose stream offsets are not contiguous with the previous one. A captured run and the NotResident pages that follow it are adjacent in virtual address but not in the stream. So a scan misses a match that starts in captured bytes and ends in NotResident zeros. Reads across that edge are correct. Abutting CAPTURED runs that are contiguous in the stream are joined and scan as one range. This limit is documented and pinned by a test.

NotResident pages are mapped only up to a cap, so a damaged or hostile file cannot make a scanner walk terabytes of zeros. Pages larger than 1 GiB are not mapped. NotResident bytes stop at 64 GiB per capture (in address order, with a warning).

## Encrypted captures

An encrypted container opens only with key material, taken from the layer options `key_file` and `kem_key_file`, or the environment: `MEMDIVER_MSL_KEY_FILE`, `MEMDIVER_MSL_KEM_KEY_FILE` and `MEMDIVER_MSL_PASSPHRASE`. Nothing is read unless the capture is actually encrypted. A key file path from the environment goes into the layer configuration only after it opened the capture. The passphrase is read from the environment only. So `--save-config` never records a secret. A locked container fails with one log line that names the remedy.

```bash
MEMDIVER_MSL_KEY_FILE=samples/gocryptfs_aes_encrypted.msl.key \
    vol -p "$(memdiver vol3 plugin-dir);samples/plugins" -f samples/gocryptfs_aes_encrypted.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

The demo file uses zstd-compressed regions and AES-256-GCM container encryption (specification section 10, raw key). `make validate` checks that it yields the same rows as the plaintext slice and that without the key no row is proven.

## Without MemDiver: the slim reader

Installing MemDiver into Volatility's Python is the preferred setup. When `import memdiver` fails, `vol3plugins/msl_slim.py` (standard library only, no Volatility import) opens the capture behind the same two layers, with the same layer names, stream offsets, virtual addresses and unreadable pages. One INFO line per capture names the reader (`MSL reader: msl_slim`).

| Slim reader | |
|---|---|
| Supports | plaintext, uncompressed, little-endian containers with format major version 1. It reads all four page states, process identity, the VAS map, continuation blocks, module entries and index, thread contexts, key hints, import provenance and end-of-capture. It also reads the hash chain and extension segments (`hashlib` for SHA-256 and SHA-512/256) |
| Refuses, with `pip install memdiver` | encrypted containers, zstd or lz4 compressed regions (the specification has no stdlib-decodable codec), and BLAKE3 chains (unless a `blake3` module is available) |
| Does not do | integrity verification at stack time (the same as the MemDiver layer path) |

Evidence of equivalence:

- 95 captures and 10,512 regions with identical structure, and 1.78 GB sampled with identical SHA-256, compared against MemDiver's reader.
- 123 tests, including 300 random corruptions.
- JSON output of `msl.info` byte-identical between an environment with MemDiver and one without, on 6 captures.

Under a bare Volatility the in-repo gocryptfs sample still gives `Scope = msl:65219`.

`--parallelism processes` needs MemDiver importable in the workers.

## The msl.* plugins

| Plugin | Purpose |
|---|---|
| `msl.info` | process identity, OS, architecture, region and page-state totals, integrity |
| `msl.vasmap` | region table |
| `msl.pagemap` | page-state runs per region |
| `msl.modules` | module list with base, size, path and disk hash |
| `msl.keyhints` | key hints recorded by the capturing tool, optionally dumped |
| `msl.threads` | thread state, program counter, stack pointer, frame pointer, registers |
| `msl.verify` | per-block hash-chain check and a verdict: `valid`, `tampered`, `invalid structure`, `incomplete` (the chain is intact but the End-of-Capture block is missing: the file was cut on a block boundary or is still being written) or `not verified` (the hash algorithm is unavailable, e.g. BLAKE3 without the `blake3` package) |

Columns and options are in [Usage](plugins/msl.md).

**Parity evidence.** Seven plugins by eleven files by three Volatility trees all exit 0. The 2.27.0 output equals the 2.28.2 output on all 77 outputs. Under the bare Volatility, the table plugins give rows identical to the stock one. `make validate` also compares the plugins' rows with what MemDiver's own reader decodes.

**Tamper demo.** One byte of the first in-memory copy of the gocryptfs key is flipped (offset 778,208, xor 0x01). `msl.info` then reports `Integrity BROKEN`. `msl.verify` ends in `tampered` and names the link that broke: the VAS_MAP block that follows MEMORY_REGION block 13, plus the end-of-capture file hash. The synthesized plugin prints that copy as `rejected` while the intact copy stays `oracle:gocryptfs-gcm`.

The in-repo samples use a SHA-256 chain (HashAlgo `0x01`), so the tamper demo works on a bare Volatility too. `msl.verify` says `valid` on every intact sample and `tampered` on `gocryptfs_aes_tampered.msl`. A BLAKE3 chain (the spec default) still needs MemDiver or the `blake3` package. Without it, the verdict is `not verified`. Limits: No real `KEY_HINT` data exists in the corpus, so `msl.keyhints` is tested on constructed captures only. On a bare Volatility an encrypted file logs a misleading "primary layer is not an MSL capture layer" line next to the install hint.
