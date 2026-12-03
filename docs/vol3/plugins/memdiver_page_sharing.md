# memdiver.page_sharing

## Description

Labels every resident page of the selected processes by physical frame: `private_dirty`, `private_clean`, `private_file_cow`, `shared_lineage` (fork copy-on-write or KSM), `shared_file`, `shmem`, `zero`, `swapped`, `not_resident`. The three private classes mean that no other compared process maps the frame. This is where a per-instance secret can live. Shared frames are labelled, never dropped, because they can hold a group secret loaded before `fork()`.

With `--group` the selection is split into sibling groups. Several instances of one program inside ONE image can then stand in for the N captures of the differential:

- **Identity:** the ELF build-id (read through the process layer, or from the executable's page cache for a forked child that never touched its ELF header), else the executable path, else `comm`. A member without a readable build-id borrows the one its executable path proved.
- **Pair relation** from kernel evidence of fork lineage. `mm->exe_file` (fork copies the pointer, every `execve()` opens the file anew) and shared `vma->anon_vma->root` decide. The 16 `AT_RANDOM` bytes confirm (all zero, as the Go runtime leaves them, is no evidence). Anonymous frames that both processes map at the same VA (`PageAnon`, not KSM, not the zero page) are consulted only when nothing else is readable. The relation is `same_exec`, `different_exec`, or `conflict` when the evidence disagrees. ppid never decides (a reparented child has ppid 1). A shared `struct file` (inherited even across an exec) only links the family tree.
- **Families:** members linked by ppid, a shared `struct file`, a shared session or a `same_exec` relation form one group. Members without any relative are pooled into one group.
- **Shape** over the members except the `listener`: `forked` (every pair `same_exec`), `independent` (none), `mixed` (both, e.g. OpenSSH re-exec'd monitors with forked sessions), `conflict`, or `single` (fewer than two analysed members, which is kept).
- The layout signature (`start_code`, `start_brk`, `start_stack`, `mmap_base`) is a diagnostic only (`Layout` column). With ASLR off, every exec draws the same layout.

The grouping rules are `vol3plugins/memdiver/sibling_shape.py`, the same code MemDiver's `image.siblings` capability runs, so both give identical groups and shapes.

`PssKB` is the proportional set size as the kernel's `smaps_rollup` computes it. Every resident page (except the zero page and `VM_PFNMAP` pages such as `[vvar]`) counts 4096 / `page_mapcount()`. The mapcount is read from the page's `struct page` (`_mapcount + 1`, plus the folio's `_entire_mapcount + 1` for a compound page). This is the value `/proc/kpagecount` reports. If the ISF has no `vmemmap_base` or `page._mapcount`, the mapcount is approximated by how many PTEs of the analysed processes map the frame (a warning is logged). That approximation undercounts frames shared with processes outside the selection, so Pss comes out too high.

**Code-patch detector (`--patched-code`).** A file-backed `r-x` mapping normally maps the page-cache page of its file. A process that writes to its own text gets a private anonymous copy of that page instead. Examples are an inline hook installed via `mprotect`, a debugger's `int3` via `PTRACE_POKETEXT`, or a text poke. `--patched-code` takes every private copy (class `private_dirty` or `private_file_cow`) inside a file-backed `r-x` VMA. It reads the page-cache copy of the same file page (`vm_file->f_mapping`, index `vm_pgoff + (va - vm_start) / 4096`) and diffs the two. The verdict is one of:

- `patched`: the bytes differ.
- `identical-private`: the private copy holds the file's bytes.
- `private-no-reference`: the file page is not resident in the page cache. With nothing to compare against, this is never reported as a patch.

Shared and clean code pages map the page-cache page itself, so they never produce a row.

## Requirements

A Linux image with its ISF. Standard library and Volatility 3 only.

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to compare (default: every process with an address space) |
| `--comm NAME [NAME ...]` | process names (exact `comm`). Several names follow ONE `--comm`. A repeated `--comm` keeps only its last value (stock argparse) |
| `--group` | split the selection into sibling groups and decide sharing inside each group |
| `--pairs` | one row per member pair: relation and the evidence that decided it (no page walk unless `--dump`) |
| `--per-vma` | one row per VMA instead of one per process |
| `--global` | decide "shared" against every `linux.pslist` process |
| `--dump` | write each member's private pages (`pagesharing.<pid>.private.dmp`) and `pagesharing.json` (page-class runs, `va -> file offset`, role, family and the member's pair verdicts) |
| `--patched-code` | one row per private copy of a file-backed `r-x` page, diffed against the page-cache copy of the same file page (see above) |

## Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.page_sharing --comm dropbear sshd gocryptfs --group
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.page_sharing --comm sshd --group --pairs
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.page_sharing --pid 11642 11653 --group --dump
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.page_sharing --patched-code
```

### Investigate changed code

Use this check when you have a Linux image and want to see if a process
contains changed bytes on an executable page backed by a file. The plugin
compares a private copy of that page with the same file page in the page
cache. Both copies come from the memory image.

The [v2d test capture](../VALIDATION.md#test-captures) contains three
processes of the same program. The test records the changes independently.
The output below gives the two rows from the comparison:

```text
PID    COMM          Path                                            PageVA          FileOffset  Verdict  PatchedRanges                  Bytes  Hexdump
11886  patch_target  /var/lib/memdiver-gt/patched_code/patch_target  0x59b0c0f19000  0x3000      patched  0x59b0c0f19000-0x59b0c0f19005  5      +0x0: f30f1efa55 -> e9fb1f0000
11887  patch_target  /var/lib/memdiver-gt/patched_code/patch_target  0x5e7675feb000  0x4000      patched  0x5e7675feb000-0x5e7675feb001  1      +0x0: f3 -> cc
```

Read `PID` and `Path` to identify the process and file. `PageVA` gives
the start of the page in the process. `FileOffset` gives the start of
that page in the mapped file. `PatchedRanges` gives the changed address
ranges, and `Hexdump` shows bytes from the page cache and the process.

The first row shows a change across five bytes. The second row shows a
change in one byte. The test record identifies the first change as an
inline hook and the second as a debugger breakpoint. The untouched process
has no row. In another image, use the result to locate the changed bytes
and check other evidence for their cause.

Record the image, PID, file path, address range, and both sets of bytes in
your case notes. Record `private-no-reference` when the file page is
unavailable for comparison. An empty table leaves open what happened
outside the pages that this check can compare.

## Output Columns (Table Format)

`Group`, `Shape`, `Layout`, `PID`, `PPID`, `COMM`, `Role`, `BuildId` (16 hex digits), then kB counters `RssKB`, `PrivateDirtyKB`, `PrivateCleanKB`, `SharedLineageKB`, `SharedFileKB`, `ShmemKB`, `ZeroKB`, `SwappedKB`, `PssKB`, `PrivatePct`, and page counts `Smear`, `PossiblyShared`, `PatchedCode`.

With `--pairs`: `Group`, `Shape`, `PID`, `PeerPID`, `InShape`, `Relation`, `DecidedBy` (`E5+E2`, `E1`, `E3`, `none`, or the disagreement of a conflict), `E1`, `E2`, `E3`, `E4`, `E5`. The E columns show `same` or `diff`, a count for E3/E4, and `-` for not available or not consulted.

With `--patched-code`: `PID`, `COMM`, `Path`, `PageVA`, `FileOffset` (of the page in the file), `Verdict`, `PatchedRanges` (`start-end` virtual addresses, end exclusive), `Bytes` (differing bytes). `Hexdump` shows `+page offset: file bytes -> memory bytes`, at most 4 ranges of 16 bytes.
