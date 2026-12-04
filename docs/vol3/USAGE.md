# Volatility 3 Plugin Usage Guide

This page shows how to load the MemDiver Volatility 3 plugins and how a command looks. Each plugin has its own page with options, examples, output columns and exports.

## Quick Start

### Installation

```bash
pip install "memdiver[image]"                # Volatility 3 plus Linux ISF reconstruction
P="$(memdiver vol3 plugin-dir)"              # the vol3plugins directory

vol -p "$P" -h                               # lists the plugins below
```

From a clone, use `-p MemDiver/vol3plugins` instead. To join several directories, use `;` (`-p "$P;/my/plugins"`) on every OS.

### Run a plugin on a Linux memory image

Use the ISF (Volatility's kernel symbol table) that came with the capture.
In this example, replace `/path/to/unpacked-capture` and `ubuntu` with
the directory and shared filename stem of your image and ISF.

```bash
capture_dir=/path/to/unpacked-capture
stem=ubuntu
work="$PWD/vol3-run"
mkdir -p "$work/symbols/linux" "$work/out"
cp "$capture_dir/$stem.isf.json" "$work/symbols/linux/"

vol -q --offline -p "$P" -s "$work/symbols" \
  -f "$capture_dir/$stem.lime" linux.pslist

vol -q --offline -p "$P" -s "$work/symbols" \
  -f "$capture_dir/$stem.lime" -o "$work/out" linux.dmcrypt
```

If your symbol file still ends in `.isf.json.xz`, use
`xz -dc "$capture_dir/$stem.isf.json.xz" > "$work/symbols/linux/$stem.isf.json"`
in place of `cp`. Pass the parent of `linux/` to `-s`. Volatility selects
the ISF by matching the kernel banner in the image. When `linux.pslist`
lists processes, you can reuse the same image and symbol arguments with
the MemDiver plugin you want to run. This applies to process plugins such
as SSHKeys when reading a full Linux image.

### Run a plugin on a process slice

An `.msl` process slice already contains the process's virtual address
space. You can run a process plugin without a kernel symbol table.

```bash
vol -p "$P" -f capture.msl memdiver.ssh.SSHKeys
```

Always pass a fresh `--cache-path` when several Volatility processes run at the same time. The shared cache can race under concurrency. Volatility accepts a short selector when it identifies one plugin. For example, use `linux.dmcrypt`. Use `memdiver.ssh.SSHKeys` for SSH session keys because `memdiver.ssh` also matches the host key plugin.

### The proof column

All plugins that recover keys print a proof status next to every key: `proven` or an `oracle:<kind>` label, `unverified`, or `rejected`. The [overview](README.md#what-proven-means) gives the meaning. [Technical details](TECHNICAL_DETAILS.md) gives the oracle details. Files written by `--export` go to the directory given by Volatility's `-o` option.

## Plugins

| Plugin | What it recovers | Page |
|---|---|---|
| `linux.dmcrypt` | dm-crypt and LUKS volume keys of active devices | [linux.dmcrypt](plugins/linux_dmcrypt.md) |
| `linux.wireguard` | keys of in-kernel WireGuard interfaces and peers | [linux.wireguard](plugins/linux_wireguard.md) |
| `linux.keyring` | kernel keyring payloads (user, logon, fscrypt v1, cryptsetup, eCryptfs tokens) | [keyring, fscrypt, eCryptfs](plugins/linux_keyring_fscrypt_ecryptfs.md#linuxkeyring) |
| `linux.fscrypt` | fscrypt v1 master keys and v2 HKDF state | [keyring, fscrypt, eCryptfs](plugins/linux_keyring_fscrypt_ecryptfs.md#linuxfscrypt) |
| `linux.ecryptfs` | eCryptfs per-file encryption keys (FEK) | [keyring, fscrypt, eCryptfs](plugins/linux_keyring_fscrypt_ecryptfs.md#linuxecryptfs) |
| `linux.btf_layouts` | layouts of selected structs of one kernel module (default `wireguard`) from the kernel's in-memory BTF (no keys) | [linux.btf_layouts](plugins/linux_btf_layouts.md) |
| `memdiver.ssh` | SSH session keys, IVs and MAC keys of processes | [memdiver.ssh](plugins/memdiver_ssh.md) |
| `memdiver.wireguard_go` | keys of userspace WireGuard (`wireguard-go` and programs built on it) | [memdiver.wireguard_go](plugins/memdiver_wireguard_go.md) |
| `memdiver.page_sharing` | page share classes per process, sibling groups, patched code pages (no keys) | [memdiver.page_sharing](plugins/memdiver_page_sharing.md) |
| `memdiver.sibling_diff` | ranked secret candidates from sibling processes of one image | [memdiver.sibling_diff](plugins/memdiver_sibling_diff.md) |
| `memdiver.extract` | a per-process `.msl` slice from a full image (no keys) | [memdiver.extract](plugins/memdiver_extract.md) |
| `memdiver.keyscan` | AES and ChaCha20 keys found by a protocol-blind sweep | [memdiver.keyscan](plugins/memdiver_keyscan.md) |
| `memdiver.discover` | keys proven from memory alone by a blind run over a sibling group | [memdiver.discover](plugins/memdiver_discover.md) |
| `memdiver.ssh_hostkeys` | OpenSSH host keys and `ssh-agent` identities | [memdiver.ssh_hostkeys](plugins/memdiver_ssh_hostkeys.md) |
| `memdiver.gocryptfs.GocryptfsKeys` | the content key and the filename key of a mounted gocryptfs vault | [memdiver.gocryptfs](plugins/memdiver_gocryptfs.md) |
| `msl.*` | facts about the `.msl` container itself (no keys) | [The msl plugins](plugins/msl.md) |
| synthesized plugins | the key that `memdiver vol3 synthesize` taught the plugin to find | [Synthesized plugins](plugins/synthesized.md) |

```{toctree}
:hidden:
:glob:

plugins/*
```

## Windows targets

MemDiver reads Windows in two forms: a process dump imported to `.msl`, and a Windows x64 full memory image read by stock Volatility 3. The `linux.*` kernel plugins are Linux-only.

### Process dumps (minidumps)

Take a full-memory minidump of the process on the Windows machine:

- Task Manager: **Details**, right-click the process, **Create memory dump file**. Task Manager names the file it wrote.
- From a script: call `MiniDumpWriteDump` (dbghelp) with dump type `0x1826` (`MiniDumpWithFullMemory`, `MiniDumpWithHandleData`, `MiniDumpWithUnloadedModules`, `MiniDumpWithFullMemoryInfo`, `MiniDumpWithThreadInfo`), for example from PowerShell. The thread information is what thread-rooted pointer paths need.

Then import the dump and run the process plugins on the slice like any `.msl`:

```bash
memdiver import ssh_session1.DMP -o ssh_session1.msl
vol -p "$P" -f ssh_session1.msl memdiver.ssh.SSHKeys
memdiver vol3 discover s1.msl s2.msl s3.msl s4.msl --residue --json -o discovered.json   # blind, no key given
```

Optional checks on private OpenSSH for Windows `ssh.exe` client dumps validate this path (see [Validation](VALIDATION.md)):

- `memdiver.ssh` proves the session keys from memory alone on Windows 11 ARM64 (segment heap, ChaCha20-Poly1305, and AES with HMAC-SHA2-256).
- `memdiver.ssh` proves the session keys from memory alone on Windows 10 x64 22H2 (NT heap with LFH, ChaCha20-Poly1305).
- Blind `discover` recovers every key of the Windows 10 set.
- A plugin synthesized from the other dumps proves the keys of the held-out dump on both systems. [Pointer paths](POINTER_PATHS.md#the-held-out-proof) explains this proof.

[Windows segment heap](../heap/windows_segment_heap.md) describes the heap parsers and the `windows_heap` pipeline method.

Separate Windows processes keep their heaps at different addresses, so a positional differential across them does not line up. A virtual-address or module-relative consensus drops heap and other private memory. It reports `alignment.private_memory_not_comparable` with the amount dropped. Use the `windows_heap` method, an anchor or a keylog route instead.

### Windows x64 full images

On a Windows x64 image, use `--pid` with `memdiver.ssh.SSHKeys`, `memdiver.keyscan`, `memdiver.extract`, `memdiver.discover`, `memdiver.ssh_hostkeys`, or `memdiver.wireguard_go`. All except `memdiver.wireguard_go` also accept `--comm`. This option matches the image name with or without `.exe` and ignores letter case. Processes come from `windows.pslist` (EPROCESS). Sections come from the VAD tree (image, heap, stack, and mapped files). Thread registers come from the saved user trap frame of each thread.

```bash
vol -p "$P" -f win10_x64.raw windows.pslist                          # stock: find the PIDs
vol -p "$P" -f win10_x64.raw memdiver.ssh.SSHKeys --pid 1234
vol -p "$P" -f win10_x64.raw memdiver.ssh.SSHKeys --comm ssh          # ssh.exe, any case
vol -p "$P" -f win10_x64.raw memdiver.extract --pid 1234 --threads --out-dir ./slices
vol -p "$P;./plugins" -f win10_x64.raw <synthesized plugin> --pid 1234
```

`memdiver.extract` writes one region per VAD at its real address. Pages that do not translate are marked Failed, never invented. `--threads` adds the `rsp` / `rbp` / `rip` of each thread. `memdiver.discover` extracts the selected processes to temporary slices and discovers over them (`--pid` as one group, else one group per `--comm` name). Synthesized pointer-path plugins scan the own layer of the process and follow their paths over its VAD mappings. They take thread-rooted paths from the trap frames (see [Plugin synthesis](SYNTHESIS.md#thread-rooted-paths)).

These plugins and options refuse a Windows image:

- `memdiver.page_sharing` and `memdiver.sibling_diff` refuse with code `non_linux_kernel` and a message that points to a process dump.
- `--group` of `memdiver.extract` / `memdiver.discover` refuses with `group_needs_linux`, because share classes are a Linux page-frame analysis.

 Stock Volatility 3 does not read Windows ARM64 full images.

Symbols: on first use, Volatility builds the Windows kernel ISF from the PDB of the kernel. It downloads the PDB from the Microsoft symbol server. For an offline run, put the ISF under `symbols/windows/ntkrnlmp.pdb/` (`<GUID>-<age>.json.xz`) and pass `-s symbols --offline`.

## Scoring a plugin against ground truth (`vol3 referee`)

```bash
memdiver vol3 referee --plugin linux.dmcrypt --corpus "$MEMDIVER_SECRETS_CORPUS" [--alt-vol PATH] [--capture STEM] [--spec FILE] [--timeout SECONDS]
```

The referee runs the plugin (a vol plugin name, or a plugin `.py` file) over every capture of the corpus that has a `<stem>.secrets.json` file. It runs under the stock `vol` and the optional alternative tree. For each capture and tree it prints:

- the **recall** (proven rows found / expected)
- the **false rows** (proven rows that no ground truth explains)
- the runtime and the exit status

A plugin that crashes, times out or finds nothing is a row with recall 0, never an error. The exit status is 0 when every run exited ok.

| Option | Effect |
|---|---|
| `--capture TEXT` | keep only captures whose stem contains TEXT (repeatable) |
| `--pid N` | pass `--pid N` to the plugin (repeatable) |
| `-p DIR` | add a plugin directory (repeatable) |
| `--timeout` | limit each run (default 900 s) |

[Validation](VALIDATION.md) describes what the referee scores on the reference captures.

A small column spec maps plugin rows to the reference file. Built-in specs exist for `linux.dmcrypt`, `linux.wireguard`, `memdiver.ssh`, the gocryptfs sample plugin and `memdiver.page_sharing --patched-code`. For other plugins, pass `--spec FILE` (`.json` / `.toml`):

```json
{"plugin_args": ["--verbose"],
 "claims": [{"name": "dmcrypt_volume_key", "secret_path": "dmcrypt[*].volume_key_hex",
             "match": "hex_equal", "row_key_column": "Key",
             "proven_column": "Status", "proven_values": ["proven"]}]}
```

`match` is `hex_equal`, `contains` or `pid_va`. With `pid_va`, `row_pid_column` / `row_va_column` locate the rows, and `secret_pid` / `secret_va` / `secret_where` read the reference records. `encoding` is `hex`, `base64` or `text`. `proven_values` are fnmatch globs. A `plugin_args` item `@gt:<path>` expands to values from the reference file. TP/FP/FN come from the same scorer that the artifact-model validation uses.

The MCP tool `vol3_referee` and `POST /api/vol3/referee` take plugin **names** and built-in or inline specs only (a plugin file is code vol imports).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `no kernel was identified` on a Linux image | Run [the process-list check](#run-a-plugin-on-a-linux-memory-image). Check that `-s` points to the directory containing `linux/` and that the ISF matches the capture. |
| `linux.pslist` shows 0 rows on a 5-level-paging image | stock Volatility 3 2.27 has no LA57 support. Pass `-p "$P"` so the bundled stacker applies |
| Offsets reported as `guessed` or rows are `unverified` | the kernel has no exact table entry and no trusted in-memory BTF. Supply `--offsets` from the capture’s offset file or `linux.btf_layouts --export` |
| `.msl` fails with `pip install memdiver` | the capture is encrypted or compressed. The slim reader handles plaintext, uncompressed files only |
| An encrypted `.msl` fails to stack with one log line naming the remedy | set `MEMDIVER_MSL_KEY_FILE` (or `MEMDIVER_MSL_KEM_KEY_FILE`, `MEMDIVER_MSL_PASSPHRASE`) |
| `--pid` seems ignored on a synthesized plugin | check the `Scope` column: `physical` means the scan ran over the raw layer |
| Second Volatility run behaves differently | use a fresh `--cache-path` per concurrent run |
