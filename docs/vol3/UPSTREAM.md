# Relation to Upstream Volatility 3

## 5-level paging (LA57)

Stock Volatility 3 (2.27.0 and 2.28.2) cannot translate addresses on a Linux image that runs with five-level page tables: `linux.pslist` finds no process. Two upstream pull requests address this:

- [#1939](https://github.com/volatilityfoundation/volatility3/pull/1939) (amebius)
- [#1991](https://github.com/volatilityfoundation/volatility3/pull/1991) (ricardojrdez, with tests)

Our x86_64 reference images include one captured with five-level paging active (`cpuinfo_la57` true, mappings above 2^47). On it:

| Build | `linux.pslist` on the 5-level reference image |
|---|---|
| stock 2.27.0 | 0 rows |
| PR #1991 (head 2b531c77) | 155 rows, 7.2 s |
| stock 2.27.0 with this suite's stacker | 155 rows, 6.8 s. PID and name columns identical to PR #1991 |

Across the 20-image x86_64 LiME corpus, PR #1991 fixes `pslist` on all 10 five-level images. These go from 0 rows before to 75 to 130 rows after, which is 95 to 99 % of the processes in the guests' own `ps` snapshots. The pull request leaves the 10 four-level images identical and crashes on none. A control build of the pull request's merge base also gives 0 on five-level images, so the effect is the pull request's. `proc.Maps --pid 1` goes from 0 to 184 rows on one image. With this suite's stacker 9 of the 10 five-level images match the pull request's counts. The tenth has no `kallsyms`, and Volatility 2.27 builds no kernel layer for it at all.

## What the suite's stacker does

`LinuxLA57IntelStacker` provides five-level paging on stock Volatility 3. It checks for `intel.LinuxIntel32e_LA57` and leaves stacking to Volatility when that class is available. It acts only on the exact stock four-level layer classes, so it cannot change the result on a four-level image. Details are in [Technical details](TECHNICAL_DETAILS.md#stackers-5-level-paging-la57).

This comparison records the two upstream changes evaluated during development.

## Validation data for the pull requests

The corpus check script is [`scripts/la57_corpus_check.py`](https://github.com/MemorySlice/MemDiver/blob/main/scripts/la57_corpus_check.py). Use the script to reproduce the table and the per-image results.

## Other upstream facts the suite relies on

- Stock Volatility 3 has no AArch64 Linux layer (checked on 2.27.0, the development branch at 2.28.3, and PR #1991). Only a third-party fork has one. See [Compatibility](COMPATIBILITY.md).
- Volatility's `-p` option takes several directories separated by `;` on every operating system.
- Without a `--cache-path` per run, concurrent Volatility processes can race on the shared symbol cache.
