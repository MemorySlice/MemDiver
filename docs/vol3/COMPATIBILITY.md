# Compatibility

The tables list the platforms and captures used to test the suite. A tested configuration has a run recorded in the execution log.

## Volatility 3

| Version | Status |
|---|---|
| 2.27.0 (stock release) | tested. This is the version of the main development environment. |
| 2.28.2 (upstream develop at commit fffd844b) | tested. Every `make validate` check runs on both versions when `MEMDIVER_VOL3_ALT_VOL_PY` is set. Exceptions: the committed sample plugin's no-MemDiver check runs on a bare vol, the sibling-differential rank check runs inside MemDiver with no vol, and the referee checks are recorded under 2.27.0, each scoring both trees. The plugin outputs on 2.27.0 equal those on 2.28.2 for all 77 `msl.*` outputs and for the kernel plugins. |
| other 2.x | not tested. `memdiver` requires `volatility3>=2.27,<3` |

All plugins declare `_required_framework_version = (2, 0, 0)`. The plugin directory imports only the standard library and `volatility3` at module level. A test enforces this rule in two ways: it checks the AST, and it checks that importing every plugin the Volatility way leaves no `memdiver` module loaded.

A cold 2.28.2 run on a kernel image takes about 74 s because of ISF schema validation. Warm runs of the same plugins take 7 to 25 s.

## Guest operating systems and kernels

| Target | Status |
|---|---|
| Ubuntu 24.04, kernel 6.8.0-136-generic, x86_64, 4-level paging | tested on a real capture, with all kernel plugins and the mount proof |
| Ubuntu 24.04, kernel 6.8.0-136-generic, x86_64, 5-level paging (LA57) | tested on a real capture (Volatility 2.27.0 and 2.28.2, through this suite's `LinuxLA57IntelStacker`). `linux.pslist` lists the processes. Nine plugins give the verdicts of the 4-level twin and the capture's own ground-truth keys, in about the same time. They are six kernel plugins (`linux.dmcrypt`, `linux.wireguard`, `linux.keyring`, `linux.fscrypt`, `linux.ecryptfs`, `linux.btf_layouts`) and three process plugins (`memdiver.ssh`, `memdiver.page_sharing`, `memdiver.wireguard_go`). This makes ten checks, because `linux.dmcrypt` also runs from in-memory BTF. The mount proof was not run on it. It was also not run on capture v2c (v2b's content on LA57). The checks on v2c cover the sibling-lineage pairs, the page classification, sibling ranks and synthesis, WireGuard transport keys by packet residue, the robustness matrix, the SSH ChaCha20 and server-held AES/HMAC keys, and the packet export ([Validation](VALIDATION.md)) |
| Ubuntu 24.04, kernel 6.8.0-136-generic, AArch64 | development corpus only, through a third-party Volatility fork (see below) |
| Other kernels | WireGuard: exact built-in layouts for 60 x86_64 kernels (below). dm-crypt: exact entry for 6.8.0-136 only. Every other kernel needs trusted in-memory BTF or `--offsets` |

### Layout sources by plugin

| Plugin | Source of module struct offsets |
|---|---|
| `linux.wireguard` | trusted in-memory BTF, then exact table (60 x86_64 entries: Ubuntu 5.15 GA, Ubuntu 6.8 and HWE up to 7.0, Debian 12 6.1 amd64 and cloud, RHEL 9.1 to 9.8 family, Fedora 41 to 45, but not RHEL 9.0, which has no module BTF), then `--offsets`. In-memory BTF parsing equalled the table on 63 of 63 distribution kernels |
| `linux.dmcrypt` | trusted in-memory BTF, then the exact `("x86_64", "6.8.0-136-generic")` entry (and its AArch64 twin), then `--offsets`. Kernel layouts were reviewed against v6.6, v6.7, v6.16 and v6.17. The plugin handles the `used_tag_size` rename (6.11) and `DM_CRYPT_HIGH_PRIORITY` (6.10) |
| `linux.fscrypt` | ISF only, kernel 6.1 or later. Older kernels get an explicit error. The 6.16, 6.17 and 6.18 layouts and hardware-wrapped keys are tested with faked structures only |
| `linux.ecryptfs` | in-memory BTF or ISF. Guessed offsets demote to `unverified` |
| `linux.keyring` | ISF |

Distribution notes: on an Alma 8 image with stock 2.27, `linux.dmcrypt` exits 0 with clear warnings. No 4.18 offsets exist, and 4.18 uses `_name_buckets`. When `dm_mod` is a module (RHEL and Alma ISFs carry no device-mapper types), the core layout comes from the module's symbols and BTF. A silent miss in this case now gives a warning. The wireguard `sizeof(net_device)` fallback depends on the kernel (2512 for Ubuntu 6.8.0-31 to -117, 2544 for -136 and -149). The ISF always wins.

## Architectures and paging

| Mode | Status |
|---|---|
| x86_64, 4-level paging | tested, stock Volatility |
| x86_64, 5-level paging (LA57) | tested with this suite's stacker. Without it, stock 2.27.0 and 2.28.2 fail **silently**: every Linux plugin prints an empty table and exits 0, with no error. Measured on capture v2c (see [Test Captures](VALIDATION.md#test-captures)): `linux.pslist` 0 rows (197 with `-p` this suite), `linux.pagecache.Files` 0 rows (35,040 with `-p` this suite, every planted file listed). See [Upstream](UPSTREAM.md) |
| AArch64 | **stock Volatility 3 has no AArch64 Linux layer** (checked on 2.27.0, the development branch and PR #1991). The only one we know is the third-party `volatility3-arm64` fork of eurecom-s3. The AArch64 capture was used for development with that fork and is not part of `make validate`. The page-cache proof `O3` does not apply on AArch64 |
| Windows x64 full images | read by stock Volatility 3 (2.27.0 and 2.28.2). The process plugins `memdiver.ssh`, `memdiver.keyscan`, `memdiver.extract`, `memdiver.discover`, `memdiver.ssh_hostkeys` and `memdiver.wireguard_go` select processes with `--pid` / `--comm` (processes from `windows.pslist`, sections from the VAD tree, thread registers from each thread's user trap frame), and synthesized pointer-path plugins run on the image too. `memdiver.page_sharing` and `memdiver.sibling_diff` refuse a Windows image by name (`non_linux_kernel`), `--group` of `memdiver.extract` / `memdiver.discover` refuses with `group_needs_linux`, and the `linux.*` plugins are Linux-only. Optional checks on private Windows 11 ARM64 and Windows 10 x64 `ssh.exe` captures ([Validation](VALIDATION.md)). See [Windows targets](USAGE.md#windows-targets) |
| Windows ARM64 full images | not supported: stock Volatility 3 does not read them |
| Windows process dumps | full-memory minidumps (Task Manager, or `MiniDumpWriteDump`) imported with `memdiver import` to `.msl`. The process plugins read them like any `.msl` (Windows 11 ARM64 and Windows 10 x64 validated). See [Windows targets](USAGE.md#windows-targets) and [Windows heap analysis](../heap/windows_nt_heap.md) |
| macOS kernel images | outside the coverage described here. The MemDiver process plugins refuse them by name (`non_linux_kernel`) |

For the process plugins and `msl.*`, the architecture of the captured process is irrelevant to Volatility: they read a `.msl` layer. The samples include arm64 process captures (Docker) of libssh, wolfSSH and wireguard-go.

## Python

| Component | Python |
|---|---|
| `vol3plugins/` and `oracles/` (what runs under a bare Volatility 3) | written for Python 3.8 and later: the import rules (stdlib allow-list that is valid on 3.8) are enforced by test. Actual runs recorded: CPython 3.11.9 |
| `memdiver` (only needed for encrypted or compressed `.msl`, synthesis, the CLI) | 3.11 or later (`requires-python = ">=3.11"`) |
| Documentation build | 3.12 |

## Operating systems of the host

| Host | Status |
|---|---|
| macOS (Apple silicon) | development host for all unit tests, every `make validate` check and the captures (QEMU TCG for x86_64 guests, HVF for AArch64) |
| Ubuntu (x86_64) | see "Fresh-machine runs" below |

## Dependencies

- Required for the kernel and process plugins: Volatility 3 only.
- Optional speed-ups: `cryptography` (AES, X25519), `pycryptodome` (shipped with `volatility3[full]`). A bare Volatility works through pure-Python primitives. Plain `pip install volatility3` brings no `cryptography`.
- `blake3`: needed only to verify BLAKE3 hash chains of `.msl` files (the default chain). MemDiver installs it.
- `pip install memdiver` into a fresh virtual environment takes about 93 s using wheels only (no compiler). `vol -h` takes 0.35 s with MemDiver and Volatility 2.28.2 side by side (measured on 2026-11-06 with PyPI 1.0.6). Re-measured on 2026-11-30 with 1.3.0 (editable install, Apple M1 Max, CPython 3.11), `vol -p "$(memdiver vol3 plugin-dir)" -h` takes:
  - over 10 warm runs: median 0.39 s, max 0.39 s under Volatility 2.27.0, and median 0.39 s, max 0.43 s under 2.28.2.
  - over 5 runs with an empty bytecode cache (every module, the standard library included, compiled on the spot): median 1.38 s, max 1.40 s (2.27.0), and 1.32 s, max 1.37 s (2.28.2). This is under 1.5 s.

  The suite never imports the `oqs` package on its default path, because importing it triggers a git clone and a cmake build of liboqs.

## Fresh-machine runs

Docker `ubuntu:24.04` (24.04.4, aarch64 host), measured 2026-11-13: Python 3.12.3, volatility3 2.28.2, fresh venv, wheel built from the tree. The plugins read the x86_64 images from any host. Results of `make validate CORPUS_FETCH=1` against a local mirror of the data record:

- The fetch verified 32 files (SHA256SUMS) and 4 captures.
- 45 of 45 stock-tree checks passed, 0 failed.
- 53 optional checks skipped (second vol tree and bare vol not configured, the mount proof because the container has no Docker, optional SSH and WireGuard-go corpora not set).
- Exit status 0.
- 1,133 s in total (about 275 s fetch and decompress, 858 s pytest).

Network note: that run was offline, with pre-downloaded wheels. A second run used the stock `ubuntu:24.04` image (24.04.5) with network, measured the same day. It installed every dependency from PyPI (`pip install "<wheel>[vol,dev]"`, 181 s including apt). It listed the MemDiver plugins with `vol -p "$(memdiver vol3 plugin-dir)" -h`. The result was the same: 45 of 45 stock-tree checks passed, 0 failed, exit status 0, 1,062 s for `make validate`.

macOS 26.6.2 (arm64), measured 2026-11-13: CPython 3.11.9, fresh venv, wheel built from the tree. `pip install "<wheel>[vol,dev]"` took 39 s (warm pip cache) and brought volatility3 2.28.2. `vol -p "$(memdiver vol3 plugin-dir)" -h` took 0.33 to 0.36 s. Results of `make validate CORPUS_FETCH=1` against a local mirror of the data record: 46 of 46 stock-tree checks passed, including the mount proof (Docker), 0 failed, 52 optional checks skipped, exit status 0, 888 s in total. Every quick-start command of [README](README.md), [USAGE](USAGE.md) and `samples/README.md` (pip install and bare Volatility 2.27.0) ran with exit status 0. Each printed what the documentation says (`oracle:gocryptfs-gcm` on both slices, six Tier A SSH rows per client, `msl.verify` `valid` and `tampered`, `proven=True` from `memdiver vol3 synthesize`). Every key was equal to the ground truth in `samples/samples.json`.

## Robustness matrix

`scripts/vol3_matrix.py` runs every MemDiver plugin over every image under each vol tree. It runs through `engine/vol3_subproc`, with a private symbols directory and `--cache-path` per image, and at most two vol processes at once. It can resume from its JSON results file. Corpus directories and vol trees come from environment variables only (`MEMDIVER_IMAGE_CORPUS`, `MEMDIVER_SECRETS_CORPUS`, `MEMDIVER_VOL3_VOL`, `MEMDIVER_VOL3_ALT_VOL_PY`).

**Pass rule per cell:** a cell passes when all of these are true:

- The plugin exits 0 or gives a named, explained refusal.
- No Python traceback is on stderr.
- **No `proven` row appears on an image that does not contain the target** (negative control).

There is one exception, status `P`. On the image corpus, a `proven` row of `memdiver.ssh` counts as a positive (a pass) only when its pid is an `sshd` or `sshd-session` process whose parent is also `sshd` or `sshd-session` in the image's own `linux.pslist` run. That is the live SSH session the image was acquired over. Any other `proven` row there, and every `proven` row of any other plugin, is still a failure. A `proven` row on an image that lists no such session is also a failure.

For the reference captures, the `.secrets.json` sidecar says which features exist. So `memdiver.wireguard_go`, absent from every capture, is a negative control there. The image corpus has no planted secrets, so every `proven` row there is a failure unless it is a `P` row or the allowlist (empty) names it. Some plugins must always find something on a Linux image (`PageSharing`, `Keyring`). If such a plugin prints 0 rows with exit 0 and no named refusal, the cell is a `silent empty` failure.

Legend: ✓ pass, P positive (a proven row of the live SSH acquisition session, which counts as a pass), R named refusal, ✗ fail, T timeout. The run was measured 2026-11-13 on a shared, loaded host. It covered 20 x86_64 images and 1 arm64 image (kernels 3.10 to 6.19) under stock Volatility 3 2.27.0 (189 cells). The arm64 image runs Ubuntu 22.04 with kernel 5.15, and Volatility lists no tasks on it. The run also covered the four reference captures (v1, v2b, v2c, v2d) under 2.27.0 and 2.28.2 (72 cells). Result of that run, before the ChaCha memory proofs existed: **0 failed, 0 timed out, 0 `proven` rows on the image corpus**. The refusals are listed under each table. Positive recall is not part of this matrix beyond the `P` cells below. `make validate` checks recall against ground truth ([Validation](VALIDATION.md)).

### Image corpus, stock (Volatility 3 Framework 2.27.0)

| Kernel | page_sharing.PageSharing | ssh.SSHKeys | wireguard_go.WireGuardGo | dmcrypt.DmCrypt | wireguard.WireGuard | keyring.Keyring | fscrypt.Fscrypt | ecryptfs.Ecryptfs | MemDiverSynthGocryptfs |
|---|---|---|---|---|---|---|---|---|---|
| image 1 (CentOS 7, kernel 3.10) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 2 (Ubuntu 18.04, kernel 4.15) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 3 (AlmaLinux 8, kernel 4.18) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 4 (Debian 10, kernel 4.19) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 5 (Ubuntu 20.04, kernel 5.4) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 6 (network OS, kernel 5.10) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 7 (Debian 11, kernel 5.10) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 8 (AlmaLinux 9, kernel 5.14) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 9 (Rocky Linux 9, kernel 5.14) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 10 (Ubuntu 22.04, kernel 5.15) | R | ✓ | ✓ | ✓ | ✓ | R | ✓ | ✓ | ✓ |
| image 11 (network OS, AVML capture, kernel 6.1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 12 (Debian 12, kernel 6.1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 13 (Ubuntu 22.04, custom build A, kernel 6.1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 14 (Ubuntu 22.04, custom build B, kernel 6.1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) | R | R | R | R | R | R | R | R | ✓ |
| image 16 (openSUSE Leap 15.6, kernel 6.4) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 17 (Fedora 40, kernel 6.8) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 18 (Ubuntu 24.04, kernel 6.8) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 19 (Fedora 41, kernel 6.11) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 20 (openSUSE Tumbleweed, kernel 6.14) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 21 (Arch Linux, kernel 6.19) | R | ✓ | ✓ | ✓ | ✓ | R | ✓ | ✓ | ✓ |

- R image 10 (Ubuntu 22.04, kernel 5.15) / Keyring: vol limitation: stock linux.pslist returns 0 rows on this image
- R image 10 (Ubuntu 22.04, kernel 5.15) / PageSharing: vol limitation: stock linux.pslist returns 0 rows on this image
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / DmCrypt: Unable to validate the plugin requirements: ['plugins.DmCrypt.kernel.layer_name', 'plugins.DmCrypt.kernel.symbol_table_name']
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / Ecryptfs: Unable to validate the plugin requirements: ['plugins.Ecryptfs.kernel.layer_name', 'plugins.Ecryptfs.kernel.symbol_table_name']
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / Fscrypt: Unable to validate the plugin requirements: ['plugins.Fscrypt.kernel.layer_name', 'plugins.Fscrypt.kernel.symbol_table_name']
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / Keyring: Unable to validate the plugin requirements: ['plugins.Keyring.kernel.layer_name', 'plugins.Keyring.kernel.symbol_table_name']
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / PageSharing: Unable to validate the plugin requirements: ['plugins.PageSharing.kernel.layer_name', 'plugins.PageSharing.kernel.symbol_table_name']
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / SSHKeys: volatility3.plugins.memdiver.process_scope: memdiver.ssh refused: it needs a .msl process slice or a Linux image with symbol
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / WireGuard: Unable to validate the plugin requirements: ['plugins.WireGuard.kernel.layer_name', 'plugins.WireGuard.kernel.symbol_table_name']
- R image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) / WireGuardGo: lity3.plugins.memdiver.process_scope: memdiver.wireguard_go refused: it needs a .msl process slice or a Linux image with symbol
- R image 21 (Arch Linux, kernel 6.19) / Keyring: vol limitation: stock linux.pslist returns 0 rows on this image
- R image 21 (Arch Linux, kernel 6.19) / PageSharing: vol limitation: stock linux.pslist returns 0 rows on this image

### Reference captures, alt (Volatility 3 Framework 2.28.2)

| Kernel | page_sharing.PageSharing | ssh.SSHKeys | wireguard_go.WireGuardGo | dmcrypt.DmCrypt | wireguard.WireGuard | keyring.Keyring | fscrypt.Fscrypt | ecryptfs.Ecryptfs | MemDiverSynthGocryptfs |
|---|---|---|---|---|---|---|---|---|---|
| 6.8 (v1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2b) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2c) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2d) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

### Reference captures, stock (Volatility 3 Framework 2.27.0)

| Kernel | page_sharing.PageSharing | ssh.SSHKeys | wireguard_go.WireGuardGo | dmcrypt.DmCrypt | wireguard.WireGuard | keyring.Keyring | fscrypt.Fscrypt | ecryptfs.Ecryptfs | MemDiverSynthGocryptfs |
|---|---|---|---|---|---|---|---|---|---|
| 6.8 (v1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2b) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2c) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2d) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

Findings of the first run, both fixed (tests `tests/test_vol3plugins_frames_kernel_gate.py`, `tests/test_vol3plugins_process_scope_refusal.py`):

- `memdiver.page_sharing` crashed with `TypeError: int() ... 'Void'` on kernels 4.15 and 4.18 (the ISF knows `huge_zero_pfn` but not its type). The huge zero page is now left unlabelled.
- `memdiver.ssh` and `memdiver.wireguard_go` printed a traceback on an image without a symbol table. They now log `<plugin> refused: ...` and return no rows.

Not plugin bugs (Volatility limitations): stock `linux.pslist` returns 0 rows on two images. The first is the 5.15 image, the arm64 one: stock Volatility has no AArch64 Linux layer. The second is the 6.19 image (Arch Linux). Its guest had an SSH session, but Volatility 2.27.0 and 2.28.2 list no task. So `PageSharing` and `Keyring` (which start from the process list or find no keys) report a vol-limitation refusal there. Volatility itself refuses the image whose kernel has no kallsyms and no matching ISF (6.1, no symbols) for every kernel plugin ("Unable to validate the plugin requirements").

### Results of 2026-11-15 (all eleven columns, both trees, `P` rule)

Same host and method. The columns are now `PageSharing`, `SSHKeys`, `WireGuardGo`, `DmCrypt`, `WireGuard`, `Keyring`, `Fscrypt`, `Ecryptfs`, the gocryptfs sample, plus the opt-in `SiblingDiff` and `Extract` columns (`--extra`). Each opt-in column gets a `--comm` or `--pid` chosen from the image's own `linux.pslist`. `Extract` writes into a scratch directory that is deleted.

**Six reference captures x 11 columns x 2 trees** (132 cells, captures v1, v1-la57, v2b, v2c, v2d, v2e): 128 pass, 4 named refusals, 0 failed. The 4 refusals are `SiblingDiff` on v2d and v2e (`sibling_diff.no_group`), on both trees. Results on 2.28.2:

| Kernel | page_sharing.PageSharing | ssh.SSHKeys | wireguard_go.WireGuardGo | dmcrypt.DmCrypt | wireguard.WireGuard | keyring.Keyring | fscrypt.Fscrypt | ecryptfs.Ecryptfs | MemDiverSynthGocryptfs | sibling_diff.SiblingDiff | extract.Extract |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.8 (v1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v1-la57) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2b) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2c) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2d) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| 6.8 (v2e) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |

and 2.27.0:

| Kernel | page_sharing.PageSharing | ssh.SSHKeys | wireguard_go.WireGuardGo | dmcrypt.DmCrypt | wireguard.WireGuard | keyring.Keyring | fscrypt.Fscrypt | ecryptfs.Ecryptfs | MemDiverSynthGocryptfs | sibling_diff.SiblingDiff | extract.Extract |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 6.8 (v1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v1-la57) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2b) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2c) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| 6.8 (v2d) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| 6.8 (v2e) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |

**Image corpus on 2.28.2** (21 images x 11 columns = 231 cells): 191 pass, 17 `P`, 23 named refusals, 0 failed, 0 timed out. The refusals are Volatility limitations (no tasks on image 10 and image 21) or a plugin's own named refusal. `SiblingDiff` finds no sibling group of two or more on most images, and `Extract` has no process to select on images 10 and 21:

| Kernel | page_sharing.PageSharing | ssh.SSHKeys | wireguard_go.WireGuardGo | dmcrypt.DmCrypt | wireguard.WireGuard | keyring.Keyring | fscrypt.Fscrypt | ecryptfs.Ecryptfs | MemDiverSynthGocryptfs | sibling_diff.SiblingDiff | extract.Extract |
|---|---|---|---|---|---|---|---|---|---|---|---|
| image 1 (CentOS 7, kernel 3.10) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 2 (Ubuntu 18.04, kernel 4.15) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 3 (AlmaLinux 8, kernel 4.18) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 4 (Debian 10, kernel 4.19) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 5 (Ubuntu 20.04, kernel 5.4) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 6 (network OS, kernel 5.10) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 7 (Debian 11, kernel 5.10) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 8 (AlmaLinux 9, kernel 5.14) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 9 (Rocky Linux 9, kernel 5.14) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 10 (Ubuntu 22.04, arm64, kernel 5.15) | R | ✓ | ✓ | ✓ | ✓ | R | ✓ | ✓ | ✓ | R | R |
| image 11 (network OS, AVML capture, kernel 6.1) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 12 (Debian 12, kernel 6.1) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 13 (Ubuntu 22.04, custom build A, kernel 6.1) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 14 (Ubuntu 22.04, custom build B, kernel 6.1) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 16 (openSUSE Leap 15.6, kernel 6.4) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 17 (Fedora 40, kernel 6.8) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 18 (Ubuntu 24.04, kernel 6.8) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | R | ✓ |
| image 19 (Fedora 41, kernel 6.11) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 20 (openSUSE Tumbleweed, kernel 6.14) | ✓ | P | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| image 21 (Arch Linux, kernel 6.19) | R | ✓ | ✓ | ✓ | ✓ | R | ✓ | ✓ | ✓ | R | R |

**`P` cells.** The 17 images were acquired over an SSH session: a notty `sshd` / `sshd-session` child of the listener's per-connection `[priv]` process, OpenSSH 7.4 to 10.3 on the guests. So the session's ChaCha20-Poly1305 keys really are in memory, and `memdiver.ssh` proves them from that memory alone (`oracle:derived-state` or `oracle:packet-residue`). 34 such rows on the 17 images were re-verified independently with `cryptography`: the key stream and Poly1305 tag were recomputed from the packet bytes found in the process. Two images list a user space but no session child: image 6 (a network OS) and image 11 (a network OS AVML capture). They have no proven row and stay ✓. The two vacuous ✓ cells of the `SSHKeys` column are images 10 and 21. Volatility lists no tasks there (image 10 is arm64, and on image 21 the guest did have a session), so there is nothing to prove. The column passes because `SSHKeys` is not a plugin that must find something. The `silent empty` rule applies to `PageSharing` and `Keyring` only, which the table shows as `R` there.

**Stock 2.27.0, `SSHKeys` and the two opt-in columns on the image corpus** (63 cells): 16 `P`, 4 ✓ (images 6, 10, 11, 21), 1 `R` (image 15). The kernel of image 15 has no kallsyms and no matching ISF, so `memdiver.ssh` refuses it by name. 2.28.2 reads image 15 and gives `P`:

| Kernel | ssh.SSHKeys | sibling_diff.SiblingDiff | extract.Extract |
|---|---|---|---|
| image 1 (CentOS 7, kernel 3.10) | P | R | ✓ |
| image 2 (Ubuntu 18.04, kernel 4.15) | P | R | ✓ |
| image 3 (AlmaLinux 8, kernel 4.18) | P | R | ✓ |
| image 4 (Debian 10, kernel 4.19) | P | R | ✓ |
| image 5 (Ubuntu 20.04, kernel 5.4) | P | R | ✓ |
| image 6 (network OS, kernel 5.10) | ✓ | ✓ | ✓ |
| image 7 (Debian 11, kernel 5.10) | P | R | ✓ |
| image 8 (AlmaLinux 9, kernel 5.14) | P | R | ✓ |
| image 9 (Rocky Linux 9, kernel 5.14) | P | R | ✓ |
| image 10 (Ubuntu 22.04, arm64, kernel 5.15) | ✓ | R | R |
| image 11 (network OS, AVML capture, kernel 6.1) | ✓ | ✓ | ✓ |
| image 12 (Debian 12, kernel 6.1) | P | R | ✓ |
| image 13 (Ubuntu 22.04, custom build A, kernel 6.1) | P | R | ✓ |
| image 14 (Ubuntu 22.04, custom build B, kernel 6.1) | P | R | ✓ |
| image 15 (Ubuntu 22.04, custom build C, no kallsyms, kernel 6.1) | R | R | R |
| image 16 (openSUSE Leap 15.6, kernel 6.4) | P | R | ✓ |
| image 17 (Fedora 40, kernel 6.8) | P | R | ✓ |
| image 18 (Ubuntu 24.04, kernel 6.8) | P | R | ✓ |
| image 19 (Fedora 41, kernel 6.11) | P | ✓ | ✓ |
| image 20 (openSUSE Tumbleweed, kernel 6.14) | P | ✓ | ✓ |
| image 21 (Arch Linux, kernel 6.19) | ✓ | R | R |

### Kernel-gated PTE semantics

`vol3plugins/memdiver/frames.py` reads the kernel release from `linux_banner` and applies **SavedDirty (PTE bit 58) only on kernels 6.6 and later**. On older kernels, bit 58 is a software bit (`_PAGE_DEVMAP`), so it is not dirty. An unknown kernel does not apply it. **Soft-dirty (bit 11) is never dirty.** Each classification logs one line, e.g. `pte rules [6.8.0-136-generic]: saved-dirty(bit58)=on (kernel>=6.6), soft-dirty(bit11)=ignored` (visible with `vol -v`). The v2b and v2c results are unchanged (`tests/test_vol3plugins_sibling_frames_gate.py`: 14 passed).
