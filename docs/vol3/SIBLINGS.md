# Sibling Processes: the Differential Inside One Image

MemDiver can compare several instances of the same program in one memory
image. Examples include sessions from a forking server and separate daemons
from one executable. The comparison reports bytes that differ between the
instances as candidates.

A physical frame shared by several processes has the same bytes in each.
A shared frame can still contain a group secret, such as one loaded before
`fork()`. MemDiver labels shared frames so you can include their evidence
when you interpret the results.

The measurements below use the [test captures](VALIDATION.md#test-captures) v2b with four-level paging and v2c with
five-level paging. See [Validation](VALIDATION.md) for how each
measurement is checked against ground truth.

Follow the three bands from top to bottom. Start by grouping processes, then compare their private memory. The last band shows how MemDiver uses the candidate keys to generate a plugin and tests it on a process excluded from learning.

:::{figure} ../_static/figures/vol3/sibling_diff.svg
:alt: A pipeline in three horizontal bands, plus an example. Band one, Find the siblings with image siblings: one full RAM image (LiME, AVML or raw, with --isf) leads to sibling groups, grouped by build-id, else executable path, else comm. Then the shape of each pair is decided from exe_file and the anon_vma root, giving forked, independent or mixed. Then each page gets a frame class such as private_dirty, shared_lineage or zero. An arrow labelled --frames private leads into band two, Compare the members with image sibling-diff, which runs right to left: align the members with module_relative, then pointers up to depth 5 and Go span signatures; compare every aligned byte across the members; and output ranked regions, each with a label session_secret_candidate, group_tier or per_process_long_term. An arrow labelled candidate keys leads into band three, Learn and prove with vol3 synthesize: learn a pointer_path on N minus 1 members, keeping only paths equal in all of them; prove the held-out member, selected with --prove-pid, with the derived-state or packet-residue oracle; and output a verdict with the key, its role label and held_out true. A dashed box below gives an example of a learned path: a pointer word at sshd+0xe1f90 in the module points to a heap object, whose pointer at +0x0 points to a second heap object, whose pointer at +0x158 or +0x160 points to newkeys, whose pointer at +0x20 (sshenc) or +0x40 (sshmac) points to the key bytes. This one depth-4 path reaches the OpenSSH session keys in all 4 sessions of capture v2b. A legend marks outside MemDiver, a MemDiver step, an output, a pointer word and key bytes.
:name: fig-sibling-diff
:width: 100%
:align: center

The sibling differential inside one RAM image, from sibling groups to a key proven on a held-out member.
:::

See [Pointer paths](POINTER_PATHS.md) for how MemDiver learns and checks the path in the example. The figures {ref}`the backward search <fig-pointer-path-search>` and {ref}`learning across members <fig-pointer-path-learning>` show both steps.

## The claim

What the sibling differential needs:

- At least two live instances of the same program are in the image. To learn a plugin and prove it on a held-out member, you need more, see [How many dumps you need](POINTER_PATHS.md#how-many-dumps-you-need).
- Each instance has its own secret, such as a session key. A secret that all instances share is invariant and does not stand out as "different". The long-term pass can still find it, see [Ranking](#ranking).
- The secret's pages are resident in the image.

On v2b, all 38 ground-truth secret pages of the three sibling groups are present, exclusive to one process, and have a kernel page count of 1. No secret page is shared, not even in the forked dropbear group.

## Frame classes

`memdiver.page_sharing` walks each process's page tables once and labels every resident 4 KiB page with a share class. The walker is [`vol3plugins/memdiver/frames.py`](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/memdiver/frames.py) (standard library and Volatility 3 only).

| Class | Meaning |
|---|---|
| `private_dirty`, `private_clean`, `private_file_cow` | no other compared process maps the frame. This is where a per-instance secret can live |
| `shared_lineage` | shared through fork copy-on-write, or by KSM |
| `shared_file` | a page-cache page of a file, mapped by several processes |
| `shmem` | shared memory |
| `zero` | the zero page or the huge zero page |
| `swapped`, `not_resident` | no frame to compare |

**Two tiers of evidence.**

- **T0, one process.** A writable PTE (`W=1`) in a private VMA proves the page exclusive (PageAnonExclusive, kernel 5.19 and later).
- **T1, the sibling intersection.** A frame mapped by two or more members is shared. A frame that no other member maps is private *relative to the group*.

**Limits of the frame evidence.**

- **`W=0` proves nothing.** A sibling may have exited, or `uffd-wp` or `clear_refs` may have cleared the write bit. A read-only PTE only sets `possibly_shared`.
- **Smear.** Acquisition is not atomic. A frame that two members map while one of them has `W=1` was reused between the two walks. It is flagged `smear_conflict`, and neither label is trusted.
- **Zero page.** The zero page and the huge zero page are their own class, `zero`, and never count as "shared by all".
- **THP.** A 2 MiB or 1 GiB leaf is classified per 4 KiB subpage, each with its own frame number.
- **`[vvar]`.** smaps skips this `VM_PFNMAP` page, so the plugin's `RssKB` is the kernel's Rss plus 4 kB. `PssKB` excludes it, as the kernel does.
- **Kernel versions.** The SavedDirty bit counts as dirty on 6.6 and later only. The soft-dirty bit never counts as dirty.
- **One member per address space.** Two threads of one process passed as two members make every page look shared, so tasks are de-duplicated by `mm`.

**Measured.** On v2b and on v2c, for all 38 ground-truth secret pages, the walked frame number equals the kernel's own pagemap and the class is `private_dirty` (T0). Each member's `Private_Dirty` equals the guest's `smaps_rollup` exactly, for 17 of 17 members. Smear: 0. This holds in MemDiver and in the plugin under stock Volatility 2.27.0 and 2.28.2.

Private pages are a small part of each process:

| Group (v2b) | Private / Rss | Walk time per process |
|---|---|---|
| dropbear | 4.26 % (sessions 4.83 %) | 8 to 60 ms |
| OpenSSH | 7.49 % (sessions about 9 %) | 8 to 60 ms |
| gocryptfs | 55.65 % (Go heap, no fork lineage) | 0.26 to 0.29 s |

## Sibling groups

A sibling group is a set of processes of one program, with a **shape**: how they are related.

**Identity.** The ELF build-id, read through the process layer or from the executable's page cache (a forked child may never have touched its ELF header). Otherwise the executable path, otherwise `comm`.

**Interpreters.** For a known interpreter (python, perl, ruby, node, java, the shells, php), the identity is the executable plus the script from argv. MemDiver handles `-m` and `-c`. On v2b this splits the python3 processes into three groups instead of one pool: unattended-upgrades, the guest's server script, and eight client scripts. MemDiver does not pool `bash -c`.

**The shape rule.** ppid and memory layout point the wrong way too often. A reparented child has ppid 1, and with ASLR off every exec draws the same layout. So the pair relation comes from kernel evidence of fork lineage:

- `mm->exe_file`: fork copies the pointer, and every `execve()` opens the file again.
- The root of `vma->anon_vma`: fork shares it, and an exec does not.
- The 16 `AT_RANDOM` bytes confirm. All zero (the Go runtime leaves them so) is no evidence.

A pair is `same_exec` if `exe_file` is equal or an `anon_vma` root is shared. It is `different_exec` if neither holds, and `conflict` if the two disagree. ppid and layout are diagnostics only. A shared `struct file` survives an exec (an inherited log descriptor), so it only links the family tree.

The shapes are `forked` (every pair `same_exec`), `independent` (none), `mixed` (both), `conflict`, and `single` (fewer than two analysed members).

**Measured.**

- On v2b, over 163 member pairs (45 of them negative controls), `exe_file` and the `anon_vma` root each classify 163 of 163 correctly. `AT_RANDOM` does so only when all-zero counts as no evidence.
- The three planted groups get the guest's shapes: dropbear `forked` (listener plus 4 sessions), OpenSSH `mixed` (re-exec'd monitors, each with a forked session), gocryptfs `independent` (3 daemons). Earlier instances of dropbear and sshd in the image form their own groups.
- On v2c, the four lineage edge cases (ASLR-off unrelated, ASLR-off forked, reparented forked, reparented unrelated) give 36 of 36 pairs as the guest recorded them.

The rules live in one module, [`vol3plugins/memdiver/sibling_shape.py`](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/memdiver/sibling_shape.py) with `sibling_evidence.py`. The plugin and MemDiver's `image.siblings` both run it.

## Alignment

The same type of heap object can have a different address in each sibling.
Alignment pairs corresponding bytes so MemDiver can compare their values.

For example, consider three processes that run the same program build. In each
process, a pointer at the same offset in the program module leads to a session
object. The three objects have different addresses. After alignment, each
object's length field, next pointer, and session value line up with the
corresponding fields in the other objects.

The length can stay the same while both the pointer and the session value
change. The pointer changes if its target moves. Use the changes to choose
which bytes to inspect. Use other evidence to identify their purpose. A value
that all sessions share can stay the same, so the comparison shows no
difference for that value.

The figure shows the three aligned session objects and the result for each field.

:::{figure} ../_static/figures/vol3/sibling_alignment.svg
:alt: Three rows, process 1 to process 3, run the same program build. On the left of each row is the module slot sshd+0xe1f90, drawn as a pointer word. A brace above it says that module_relative aligns this slot by the same module and offset. The slot holds a different address in each process, 0x55a3c2e1f2a0, 0x5601d7a48c30 and 0x562f19b03e50, and an arrow leads from it to a session object. A brace above the objects says that pointer propagation pairs the three targets as one session object, at a different address in each process, so their fields line up in four columns. The length column holds 0x40 in all three rows and is drawn as invariant: same in all three. The next pointer column holds a different address in each row and is drawn as a pointer word: it differs because its target moved. The session value column holds different bytes in each row and is drawn as a key candidate: it varies by process, so it is a candidate. The shared value column holds the same bytes, e7 52 0b d4, in all three rows and is drawn as invariant. A note below it says that the shared value is identical in every instance, so a search for differences misses it, and that the second pass per_process_long_term ranks invariant private regions with high entropy and can still find it. Under the slot column a label says that the slot value differs because the object moved. A legend names the three fills: same in every instance (variance 0), pointer word, and key candidate that varies by process.
:name: fig-sibling-alignment
:width: 100%
:align: center

Alignment by module slot and pointer propagation lines up the fields of three session objects before their bytes are compared.
:::

**`module_relative`.** Bytes inside a mapped module are keyed by (module, offset). An anonymous VMA that starts at the same address in every member is keyed `anon:va:<start>`. This covers the Go arena at `0xc000000000`. Other anonymous memory has no common coordinate.

**Why that is not enough.** Heap objects sit at different addresses in each member, because each one has its own allocation history. Measured on the v2b ground truth:

- The 4 OpenSSH sessions form 2 heap-layout families. Across families the key objects sit at different heap offsets.
- The gocryptfs daemons hold the key at different Go heap addresses (for example `0xc000096220` and `0xc0000ba220`).

With `module_relative` alone, only one of the four OpenSSH key kinds lined up (`enc_c2s`), and the gocryptfs key was not compared at all.

**Pointer propagation.** A pointer stored in aligned memory leads to the same object in every member. MemDiver follows such pointers from aligned slots and pairs the targets. The `image sibling-diff` command uses the consensus propagation, which follows pointers up to depth 5 (`DEFAULT_PROPAGATION_DEPTH`). The command has no option to change the depth. The alignment code alone (`propagate` in `engine/pointer_alignment.py`) defaults to depth 4. The path learner of `vol3 synthesize` also uses depth 5.

The allocator gives each target's extent, so whole objects are paired. A target is paired only if it has the same object size and the same in-object offset in every member. A member address claimed by two different pairings is a conflict, and both are dropped.

On v2b, the same depth-4 path reaches all OpenSSH session keys in all 4 sessions. This holds across both layout families: `sshd+0xe1f90 -> +0x0 -> +0x158|+0x160 -> +0x20|+0x40 -> key` (`newkeys` to `sshenc`/`sshmac`). The `|` shorthand is explained in [Learning across members](POINTER_PATHS.md#learning-across-members). On v2b, each enc label has 4 common paths (from `sshd+0xe1f90` and from `libwrap.so.0.7.6+0xb480`, at depth 4 and 5) and each mac label has 2. The sshd path is one of them.

**Heap extents.**

- **ptmalloc2** (glibc) is walked without symbols. On v2b OpenSSH session 11794 it gives 5,759 chunks, and all 6 ground-truth key copies lie in in-use chunks.
- **Go heap.** The captured gocryptfs binary is stripped and uses Go 1.22.2. See [Go runtime allocator](../heap/go_allocator.md) for capture requirements and coverage diagnostics. MemDiver parses the Go runtime's `mspan` records without symbols. The struct layouts are generated from the Go toolchain's own DWARF, for Go 1.18 to 1.26 on amd64 and arm64, with a drift test. On v2b and v2c, all 12 ground-truth master-key addresses resolve to a **freed** slot of a 128-byte object, at object offset 32. Span coverage is 100 %.

No pointer path reaches the gocryptfs key, so Go objects are paired differently:

- **Span signatures.** A span is paired when its signature occurs exactly once in every member. The signature is the size class, the page count, and per slot the shape of each word: zero, a module pointer, or other. Each object becomes a row, freed slots included, because that is where the keys are.
- **Object rows beat positional rows.** Where a paired object overlaps an `anon:va:` row, the object row wins.
- **Span shift pairing.** On v2c the key spans differ by a shift of 2 slots. Shifted spans are paired by mutual best match, with a margin of at least 4 and a pointer-evidence guard.

Effect on the gocryptfs master key's ranks. Before, the ranks depended on which daemon came first. After, they are the same for every member order:

| Capture | Before these two rules | After |
|---|---|---|
| v2b | 11/12 and 4/9 | 5/6 |
| v2c | 169/170 and 14/19 | 11/12 |

**Regime.** `analysis.sibling_diff` uses `module_relative` plus pointer propagation for every shape. The shape is reported, and `align_by` overrides the regime. For dropbear on v2b, plain virtual-address alignment ranked the MAC keys 6 and 12. `module_relative` ranked them 4 and 5.

## Ranking

The differential classifies every aligned byte and ranks the regions that are not invariant. Two defects were found on real data and fixed:

- **The entropy check read member 0 only**, so a rank depended on the member order. It now takes all members into account. Reversing the member order gives identical ranks.
- **The default query kept a variance floor that found no key.** `sibling_diff` queries the non-invariant classes (structural, pointer, key candidate).

Each candidate gets a taxonomy label: `session_secret_candidate`, `group_tier` (shared) or `unclassified`. A second pass ranks invariant, high-entropy regions that are private in every member (`per_process_long_term`): material each process holds but that does not differ between siblings.

**Measured ranks.** Defaults, ground truth read only to score the finished ranking. Each cell is the best rank of a candidate that overlaps the key, for the worst member of the group.

| Capture | dropbear (4 sessions) | OpenSSH (4 sessions) | gocryptfs (3 daemons) |
|---|---|---|---|
| v2b, 4-level | `mac_s2c` 4, `mac_c2s` 5 | `enc_s2c` 2, `enc_c2s` 6, `mac_s2c` 7, `mac_c2s` 8 | master key 5 |
| v2c, 5-level | `mac_c2s` 6, `mac_s2c` 9 | `mac_s2c` 2, `enc_c2s` 3, `mac_c2s` 5, `enc_s2c` 7 | master key 11 |

This is not a universal top 10. The v2c gocryptfs key ranks 11, because freed residue slots of the key's span outrank it. On v2c the gocryptfs master key ranks 11 when the differential compares the three gocryptfs daemons the capture records (the table above). It ranks 8 when the `memdiver.sibling_diff` plugin selects the group by name with `--comm gocryptfs`, which adds a fourth gocryptfs process. dropbear's encryption keys are not ranked. They are not stored raw in process memory (only the word-swapped AES schedule is), and the reference records page frames only for the MAC keys.

**The private filter saves cost, not precision.** Comparing only private frames cut the compared bytes by 95.2 % (dropbear), 75.8 % (OpenSSH) and 92.1 % (gocryptfs). The number of key-candidate regions stayed the same: 3/3, 183/183, 0/0. No rank changed. A frame shared at the same aligned position is invariant by construction, so removing it cannot change the result. The filter buys lower cost, an explanation per page, and a use with a single process (N=1). The private pages of one process are already a small candidate set.

## Learning plugins from siblings

Ranking proposes candidates, but it proves nothing. The step to proof is synthesis: learn a plugin from some siblings, and prove the key in a sibling it has never seen. See [Plugin synthesis](SYNTHESIS.md) for the recipe format and [Pointer paths](POINTER_PATHS.md) for how the paths are learned and checked.

**The `pointer_path` locator.** Byte anchors did not carry across OpenSSH's two heap-layout families. The `pointer_path` locator learns pointer chains instead: from a module global through allocator-checked hops to the key. Only paths that are identical in every learned sibling are kept. The plugin follows the path in the target process, and the path's label (for example `enc_c2s`) gives the key's role. See [Pointer paths](POINTER_PATHS.md) for the method and [How many dumps you need](POINTER_PATHS.md#how-many-dumps-you-need) for the number of members. The figure {ref}`how synthesis picks a locator <fig-locator-choice>` shows when synthesis uses a pointer path and when a byte anchor.

**Multi-key synthesis.** One plugin can locate and prove several keys. Each key has its own label and its own ordered list of oracles (`keys=[...]`). `keys_kind="ssh"` gives the four SSH labels.

**Held-out mode.** `prove_pids` learns from N-1 process views and proves the remaining member with `--pid` in the full image. The verdict carries `held_out`: true only when the proven process is not one of the learned ones. Capture identity is (image SHA-256, view, pid), so a `.msl` extracted from the image and a process view of the same pid count as the same capture.

**The gocryptfs vault comes from the same image.** Each sibling daemon's encrypted vault has a ciphertext file and `gocryptfs.conf` resident in the page cache. MemDiver finds the daemon's cipher directory (from argv or the FUSE mount source), dumps the file with `linux.pagecache`, and gives it to the `gocryptfs-gcm` oracle. Each vault proves only its own daemon's key.

**Measured.** Each row names its proof class:

| Target | Learn, prove | Proof class | Result |
|---|---|---|---|
| gocryptfs, v2b | 3 rotations, each learned on 2 daemons, proven on the third | artefact (`gocryptfs-gcm`, vault from the page cache) | 3/3 proven, `held_out` true |
| gocryptfs, v2b to v2c | learned on v2b daemons, proven on a v2c daemon | artefact | proven, `held_out` true |
| gocryptfs, v2b, memory only | 3 rotations, each learned on 2 daemons (keys only, no vault), proven on the third | memory only: `derived-state`, chain `hkdf-sha256` | 3/3 proven, `held_out` true |
| gocryptfs, v2b to v2c, memory only | the v2b-learned plugin, proven on a v2c daemon | memory only: `derived-state`, chain `hkdf-sha256` | proven, `held_out` true |
| OpenSSH, v2b | one multi-key plugin learned on 3 sessions, proven on the 4th | memory only: `derived-state` for all 4 labels | 4/4 labels |
| dropbear, v2b | one multi-key plugin learned on 3 sessions, proven on the 4th | memory only: `derived-state` (encryption keys), `packet-residue` (MAC keys) | 4/4 labels |
| OpenSSH and dropbear, v2b to v2c | the v2b plugins, on all 4 v2c sessions each (5-level paging, other ASLR) | memory only | 4 labels x 4 sessions each, every key equal to the v2c reference values |

Over the held-out and cross-image runs, the two SSH plugins proved 40 of 40 key slots from memory alone. Every row passed on stock Volatility 2.27.0 and 2.28.2.

Synthesis reads no source code and no symbols of the target program. The gocryptfs binary is stripped. Learning and proving one SSH plugin took 92 to 174 s. The gocryptfs held-out run took 286 to 305 s, plus 188 s to recover the three vaults. See [Time to plugin](SYNTHESIS.md#time-to-plugin).

## Memory-only proof

Two oracle formats prove a key from the same process's memory, with no artefact and no network traffic. Both are proof class D (key self-consistency) in the [oracle taxonomy](TECHNICAL_DETAILS.md#oracle-taxonomy). Absence of evidence gives `unverified`, never `rejected`: an implementation may keep no derived state.

**`derived-state`.** A live key leaves deterministic state next to it: its AES round-key schedule (natural or word-swapped word order), its HMAC-SHA256 or HMAC-SHA512 inner and outer midstates, or an HKDF chain. The oracle derives that state from the candidate and searches the process for it.

- **What it proves:** a live key of that algorithm is in use in this process.
- **What it does not prove:** the key's role. sshd holds 6 live AES keys, and the AES chain proves any of them. The role (direction, encryption or MAC) comes from the structure the key was found in: the `sshenc` record, or the label of a learned pointer path.

**`packet-residue`.** A received packet often stays in the process buffer with its MAC.

- **Mode A:** a plaintext packet followed by `HMAC(mac key, seq || packet)`. It needs the MAC key only.
- **Mode C:** ciphertext followed by its MAC. It is decrypted with the paired encryption key and the counter block found next to that key's schedule, then the MAC is checked. It proves the encryption key, the counter and the MAC key together.
- **What it proves:** the key authenticated real traffic that this process received. This also binds the key to its direction.
- **What it does not prove:** keys of a direction with no resident packet. On v2b and v2c, the client-to-server encryption keys and the OpenSSH `mac_c2s` keys have no residue. `derived-state` proves them instead.

**What was found in the owning process** (v2b, same on v2c):

| Implementation | Encryption keys | MAC keys |
|---|---|---|
| OpenSSH | AES schedule, 8/8 | HMAC midstates, 8/8 |
| dropbear | word-swapped AES schedule, 8/8 | no midstates (HMAC is recomputed per packet). Packet residue 8/8 |
| gocryptfs | the whole HKDF chain from the master key, 3/3 | |

The OpenSSH monitor processes hold none of their connection's secrets.

**In the hand-written `memdiver.ssh`.** OpenSSH (tier B) and dropbear (tier C) keys on the x86 captures were `unverified`, because `K` and `H` are wiped. With these proofs, 24 rows per capture on v2b and v2c are now `oracle:derived-state`: 8 dropbear AES, 8 OpenSSH AES and 8 OpenSSH HMAC-SHA256. All 24 equal the ground truth, with no new false proof and no row lost.

The key-stream block that their ChaCha20 contexts cache proves ChaCha20-Poly1305 keys (both halves, 10 of 10 per capture). When no block is cached, a leftover packet proves them. IVs stay `unverified`. `memdiver.ssh` does not locate dropbear's MAC keys. Synthesized plugins prove them by packet residue.

## Tools

**`memdiver.page_sharing.PageSharing`** (stock Volatility, no MemDiver). Per-process page accounting by share class, sibling groups with `--group`, pair evidence with `--pairs`, private pages with `--dump`. `PssKB` is computed from each page's `struct page` mapcount, as the kernel's `smaps_rollup` does. `--patched-code` diffs every private copy of a file-backed executable page against the page-cache copy of the same file page. On capture v2d it finds the inline hook (5 bytes) and the `int3` (1 byte) exactly as the guest recorded them, and nothing in any other process. See [Usage](plugins/memdiver_page_sharing.md).

**`memdiver.sibling_diff.SiblingDiff`** (needs MemDiver, imported only when the plugin runs). The Volatility front end of the differential: one row per (candidate, member), with the member's address, the regime, the propagation path and the taxonomy. Without MemDiver it prints one `refused` row and does not fail. `vol -h` stays at about 0.41 s. See [Usage](plugins/memdiver_sibling_diff.md).

**`memdiver image sibling-diff`** and **`analysis.sibling_diff`**. The same differential from MemDiver's command line, library, REST (`POST /api/image/sibling-diff`, a job) and MCP (`image_sibling_diff`). `memdiver image siblings` (`image.siblings`) lists the groups.

```bash
memdiver image siblings capture.lime --isf kernel.isf.json --comm sshd
memdiver image sibling-diff capture.lime --isf kernel.isf.json --comm dropbear
memdiver image sibling-diff capture.lime --isf kernel.isf.json --pids 11970,12011,12056 --frames all
```

**The `.msl` share-class block.** A process extracted from an image to `.msl` can carry its share classes in an extension segment (block type `0x1F5C`, a producer-defined structural type, tag `memdiver.shareclass/1`). This uses the extension mechanism of the Memory Slice specification v1.1.0. The specification is unchanged. The block round-trips the classification page for page, and stock readers skip it. A flipped byte in it is detected while the capture chain stays valid. This was checked on v2b for the OpenSSH and dropbear sibling groups.

**The referee** (`memdiver vol3 referee`). It runs any plugin over every capture that has a file of recorded reference values and prints recall, false rows, runtime and exit status per capture and Volatility tree. It scores `linux.dmcrypt` at recall 1.0 with 0 false rows. It scores a copy of the gocryptfs plugin with its key offset shifted by 8 bytes at recall 0.0, without a crash. See [Usage](USAGE.md#scoring-a-plugin-against-ground-truth-vol3-referee).

## Honest limits

- **A shared frame can hold a group secret.** The private filter cannot see a key loaded before `fork()` as "different". Such a key sits in `shared_lineage` frames and is labelled `group_tier`.
- **`W=0` proves nothing**, and a smeared frame is trusted in neither direction.
- **The private filter saves cost, not precision.** Measured: identical candidate regions and ranks with all frames and with private frames only.
- **Ranks are not a universal top 10.** On v2c the gocryptfs master key ranks 11 when the differential compares the three gocryptfs daemons the capture records. It ranks 8 when the group is selected by name with `--comm gocryptfs`, which adds a fourth gocryptfs process. Ranks are measured on two captures with three groups each. Other programs will differ.
- **A derived-state proof shows "a live key of that algorithm in this process".** The role comes from structure: the struct the key was found in, or the label of a learned pointer path.
- **Not every key has memory-only proof.** IVs keep no derived state. ChaCha20-Poly1305 keys are proven only when a cached key-stream block or a leftover packet is resident. `memdiver.ssh` does not locate dropbear MAC keys. Kernel WireGuard transport keys are proven only when a leftover data message in memory reproduces their tag (`O_pkt`).
- **Siblings are not independent captures.** Forked siblings share ASLR and the parent's pre-fork heap, so pointer bytes look static among them. The cross-image synthesis runs (learned on v2b, proven on v2c with other ASLR and 5-level paging) check that the learned plugins do not depend on this.
- **Ground truth from two captures.** Groups, ranks and proofs were measured on v2b and v2c, three groups each (dropbear, OpenSSH, gocryptfs). The robustness matrix (the six public captures, and 21 more images in [Compatibility](COMPATIBILITY.md)) checks only that the plugins run cleanly and prove nothing false. It measures no recall.
- **`sibling_diff` needs MemDiver.** The plugin refuses to run without it. `memdiver.page_sharing` runs without it.
- **Oracle budget.** `--oracle-budget` applies per scan target. The multi-key Dropbear plugin over v2c with `--comm dropbear` (both listeners and an OpenSSH-client session included) proves all 16 keys with the default budget in 24.6 s (2.27.0) / 26.5 s (2.28.2). Before the fix it took 494 s. The cause was re-checking, in every scan target, the candidates that earlier targets left unproven. Now each target judges only the candidates its own locators found, and large derived-state passes use one memory sweep. Limit: a key is only proven from its own process's memory.
- **Repeated `--comm`.** Volatility keeps only the last value of a repeated option. Give several names after one `--comm`.
