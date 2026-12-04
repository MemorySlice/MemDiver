---
myst:
  html_meta:
    "description lang=en": "Heap troubleshooting in MemDiver: wrong allocator, empty raw dumps, tagged pointers, heap-method refusal codes and their remedies."
---

# Heap troubleshooting

This page lists the common heap problems, the refusal codes and the
remedies. Find the symptom or the code in the table. The longer cases have
their own section below the table. For the steps of each task, see
[Heap workflows](workflows.md).

A code such as `<method>.too_few_dumps` exists for each heap method. The
prefix is `scudo`, `winheap` or `goheap`.

## Quick reference

| Symptom or code | Cause | What to do |
|---|---|---|
| Detected as `unknown` or `generic` on a glibc or Android dump | The dump has no region or module names | See [Wrong allocator detected](#wrong-allocator-detected). |
| A flat raw dump gives no blocks | `base_va` is 0, so the heap pointers point nowhere | See [No blocks in a flat raw dump](#no-blocks-in-a-flat-raw-dump). |
| arm64 pointers look like `0xb400007a…` | Top-Byte-Ignore tags | See [Tagged arm64 pointers](#tagged-arm64-pointers). |
| **Partial** or **Heuristic** badge | MemDiver parses only part of the allocator, or it infers the block boundaries | Read the diagnostics and the capture coverage. A byte with role `none` is not proof of unused memory. See the [allocator table](index.md). |
| `coverage.analysis.fell_back` is `true` | The selected parser found no blocks. A diagnostic such as `fell back from ptmalloc2 to generic` gives the reason. | Check that the capture contains the heap region. A damaged first header also causes this. |
| `heap.physical_view_unsupported` | The dump is open as a physical image view. Allocator pointers are virtual addresses. | Open a process view of the image. |
| `alignment.private_memory_not_comparable` | A positional consensus dropped the heaps of separate processes | See [Heap memory dropped](#heap-memory-dropped). |
| `consensus.no_heap_method` | A `heap_auto` collect session found no heap method for its dumps | See [No heap method fits](#no-heap-method-fits). |
| `consensus.size_allocator_xor` | `consensus-begin` got `--size` together with `--allocator scudo`, `windows_heap` or `go_heap` | Use `--size` for a positional session. Use the allocator without `--size` for a collect session. |
| `consensus.mode_required` | `consensus-begin` got neither `--size` nor `--allocator` | Add `--size N`, or add `--allocator auto`, `scudo`, `windows_heap` or `go_heap`. |
| `consensus.bad_scudo_allocator` | `consensus-begin` got another allocator name without `--size` | Use `auto`, `scudo`, `windows_heap` or `go_heap`, or add `--size`. |
| `consensus.heap_auto_plugin_unsupported` | `brute-force --state` got a `heap_auto` collect session | Run `brute-force` without `--state`. |
| `<method>.plugin_unsupported` | The Windows or Go heap method got a Volatility 3 plugin request. The Scudo method got the `anchor` or `proven` template. Scudo supports plugin generation on template `auto` only. Or `brute-force --state` got a heap collect session. | Remove the plugin request, or use template `auto` with Scudo. `emit=false` and `--no-emit` are accepted. Run `brute-force` without `--state`. |
| `scudo.plugin.no_hits` | The Scudo run verified no key, so the plugin has nothing to learn | Fix the oracle or the dumps first. The plugin needs one verified hit. |
| `scudo.plugin.hit_not_in_block`, `scudo.plugin.no_sites` | A hit does not lie in a Scudo block of the reference, or no hit does | Give the reference dump first, with the `hits.json` and `candidates.json` of the same run. |
| `scudo.plugin.no_memory_proof` | No memory chain proves the reference key. The plugin shows its candidates as `unverified`. | The app keeps no derived state of the key beside it. Use the run's oracle on the candidates. Also look for `scudo.plugin.proof_read_capped`. |
| `scudo.plugin.proof_read_capped` | The memory proof of the learner stopped at 1 GiB of the reference. As info, it read the whole Scudo heap first. As a warning, it did not. | As info, no action is necessary. As a warning, the Scudo heap is larger than 1 GiB. A key whose derived state was not read stays `unverified`. |
| `scudo.plugin.pcap_only` | The oracle proved a key on a dump that the plugin did not prove from memory | The derived state is missing on that dump. Look at that dump in the test report. |
| `scudo.plugin.peer_missed` | A dump has fewer oracle-proven keys of a site than the reference | The session on that dump can be shorter. Or the app moved the key. Compare the test report rows. |
| `scudo.plugin.peer_untested`, `scudo.plugin.test_oracle_failed` | No oracle for a dump, or its oracle did not load | Give `test_pcaps` (`--test-pcap`) for each dump, or a BYO oracle. |
| `scudo.plugin.oracle_conflict`, `scudo.plugin.invalid_input` | `emit-plugin-scudo` got two oracle sources, or a `test_pcaps` list of the wrong length | Give one oracle source. Give one `test_pcaps` entry for each dump. |
| `<method>.unsupported_option` | A heap method got an N-sweep, escalation, region filter or reduce option | Remove the option, or use `--method positional`. |
| `<method>.wrong_allocator` | A dump does not have the heap that the method reads, or the allocator hint is not valid | Run `memdiver heap detect` on each dump. Remove the dump, or use another method. |
| `<method>.too_few_dumps` | Fewer than 2 dumps | Add dumps. A heap method compares at least 2. |
| `<method>.not_msl` | A dump is not a native `.msl` | Use `.msl` dumps. The heap methods need the region table and the address map. |
| `<method>.dump_not_found`, `<method>.duplicate_dumps` | A path does not exist, or the same dump is given twice | Give each dump once. A dump compared with itself makes its own values look shared. |
| `<method>.reference_not_in_dumps` | The reference dump is not one of the compared dumps | Set `--reference-dump` to one of the dumps. |
| `<method>.invalid_key_sizes` | A key size is 0, negative or not a number | Give one or more positive integers. |
| `scudo.refine_key_sizes` | `brute-force` got key sizes that the refined Scudo candidates were not cut for | Use the `--key-sizes` of `search-reduce`. Or run `search-reduce` again with `--no-window-refine`. |
| `cohort.mixed` | The `meta.json` files of the dumps name different experiment cohorts | Use dumps of one cohort, or add `--mixed-ok` (`mixed_ok`). |
| `pipeline.method_conflict` | A REST run names two methods, for example `method` and a different heap parameter object | Name one method. |
| **Method** line says the dump is encrypted (`method.encrypted`) | `auto` could not read an encrypted `.msl` | Give the key material, or name the method. See [Encrypted dumps under auto](#encrypted-dumps-under-auto). |
| `auto` selects `positional` with `method.positional_options` | A positional-only option is set | Remove the N-sweep, region filter, reduce option, escalation or plugin request. A plugin request alone keeps a Scudo cohort on `scudo`. |
| `consensus.options_need_batch` | `align_by`, `frames` or `propagate` together with `persist_welford` | Use the batch consensus for these options. |
| Heap status `no_va_coordinate` | Raw dumps without a memory map have no virtual addresses | Use `.msl` or core dumps for heap roles in a consensus. |
| Heap status `unsupported_allocator` in `search-reduce` | The detected allocator is not reduction-ready, for example `scudo` | Use the heap method for that allocator, for example `scudo`. |
| `heap_policy='mask' needs consensus heap roles` | The heap annotation is not usable, or `heap_roles.npz` is missing | Use dumps with an address map and an allocator other than `off`. Otherwise use `annotate` or `off`. |
| `heap_policy='user_data' needs chunk user data` | The heap map has no user data, because no block was parsed | Use `annotate` or `off`. |
| `heap_policy='user_data' is enabled for ... only` | The allocator is not one that the `user_data` filter supports | Use `mask` or `annotate`. |
| `--heap-policy mask needs heap roles, but --allocator off ...` | `mask` or `user_data` together with `--allocator off` | Use `--allocator auto`, or use `--heap-policy annotate` or `off`. |
| `memory_budget_exceeded` | The estimated peak memory is larger than the memory budget | Use fewer dumps, or increase `MEMDIVER_MEMORY_BUDGET_MB`. On `pipeline run`, use `--force-memory` (`force_memory`) to continue. |
| `LFH: RtlpLFHKey not derived: …` | MemDiver did not find the LFH key of a Windows 10 NT heap | See [Windows NT heap](windows_nt_heap.md#troubleshooting). |
| Windows heap areas marked `opaque` | MemDiver did not decode these areas, so it did not compare them | See [Windows NT heap](windows_nt_heap.md#diagnostics). |

The CLI exits with status 2 for the heap-policy precondition errors and
argument errors.

## Wrong allocator detected

Detection uses mostly the mapping names and the module names. An `.msl` file
stores region names only when the capture recorded them. A fridump import
without a `.maps` sidecar also has no names.

1. Run `memdiver heap detect DUMP`.
2. Read the evidence lines.
3. If there are no module or region signals, the dump has no names.
4. Capture the dump again with names, or force the allocator, for example
   `--allocator ptmalloc2`.

In the Web UI, change the allocator selector from **Auto-detect** to the
allocator you want.

## No blocks in a flat raw dump

MemDiver reads a raw `.bin` or `.dump` without a memory map with
`offset = va - base_va`. The default `base_va` is 0. Heap pointers are
absolute virtual addresses, so give the address of the first byte of the
dump:

```bash
memdiver heap summary heap.bin --base-va 0x55d0c0a00000 --allocator ptmalloc2
```

Without `--base-va`, the pointers point to no captured byte and the parsers
find nothing.

## Tagged arm64 pointers

Pointers such as `0xb400007a…` on arm64 Android carry Top-Byte-Ignore tags.
The heap layer clears bits 56 to 63 on arm64 before it follows a pointer
(`memdiver.heap.strip_tag`). You do not have to remove the tags.

MemDiver clears the tags only when it detects arm64. It needs an MSL header,
an ELF machine field or `lib64` paths for this. If it does not detect arm64,
use an `.msl` or a core file, which records the architecture.

## Heap memory dropped

The warning `alignment.private_memory_not_comparable` tells you that a
positional consensus dropped heap and private memory. Separate processes put
this memory at different addresses, so the consensus cannot compare it. A
key on the heap is then not a candidate. The message gives the dropped
fraction of the captured bytes.

The message ends with a remedy. A pipeline run selects the remedy from its
method record:

| Run | Remedy |
|---|---|
| `positional` was named | Run again with `auto`, or name a heap method (`scudo`, `windows_heap` or `go_heap`). |
| `auto` selected `positional` because of a positional-only option | Remove the options and run again with `auto` or a heap method. |
| `auto` selected `positional` because no heap method fits | Use a known-key route (anchor or keylog) for keys on the heap. |

Outside a pipeline run, the remedy names the `windows_heap` method for
Windows `.msl` dumps and a known-key route for other dumps. On the CLI, a
`hint:` line follows the warning on stderr:

```text
warning [alignment.private_memory_not_comparable]: Heap and private memory ...
  hint: on the CLI also: consensus-begin --allocator windows_heap (without --size), consensus-add, search-reduce
```

The Web UI shows the same remedy in the comparison warning. On a set of
Windows process dumps this warning is expected. Use `windows_heap` or
`auto`.

## No heap method fits

`search-reduce` on a `heap_auto` collect session refuses with
`consensus.no_heap_method` when the dumps fit no heap method. The message
gives the reason of the detector.

Before it refuses, `search-reduce` tries the Scudo session for three reasons:
`method.encrypted`, `method.no_heap_fits` and `method.scudo_mixed_cohort`. If
the reference is not a Scudo heap, the refusal gives both reasons.

To continue, do one of these steps:

1. Begin the session again with `--size N` for a positional session.
2. Begin the session again with a forced method, for example
   `--allocator scudo`, `windows_heap` or `go_heap`.

See [Collect sessions and heap_auto](consensus_integration.md#collect-sessions-and-heap_auto).

## Encrypted dumps under auto

`auto` reads the dumps to select a method. Without key material it cannot
read an encrypted `.msl`, so it selects `positional` with the reason code
`method.encrypted`.

Give the key material to the run:

- CLI: `--key-file`, `--passphrase` or `--kem-key-file` on `pipeline run`,
  `pipeline suggest-method` and `search-reduce`.
- Library, MCP and REST: `key_file`, `passphrase` or `kem_key_file`.
- Web UI: the **Encrypted .msl dumps** panel on the **Dumps** step.

You can also name the method. MemDiver does not store a passphrase.

## Related pages

- [Heap analysis](index.md)
- [Heap workflows](workflows.md)
- [Consensus integration](consensus_integration.md)
- [Block consensus engine](block_consensus.md)
- [Heap architecture](../architecture/heap.md)
- [Adding an allocator](../contributing/adding_allocator.md)
- [Allocator internals](index.md#allocator-internals) for layout details and sources by allocator.
