# MemDiver Volatility 3 Plugins: Validation Guide

## Introduction

This guide lists the captures used to test the MemDiver Volatility 3 plugins, the reference data for each check, and the results. Run `make validate` to repeat the checks for the datasets you have.

The plugins label each recovered key with a status. A key is **proven** when an oracle confirms it independently of how the plugin located it: a MAC or AEAD tag over ciphertext still in memory, the key digest of a LUKS header, a decrypted filesystem block, or a derivation of the key (AES round keys, HMAC midstates, an HKDF chain) found elsewhere in the same memory. A key no oracle confirms stays `unverified`; absence of a proof is not evidence against the key. The plugin documentation explains the statuses in [What `Proven` means](README.md#what-proven-means). Proof labels such as `O1+O2:luks-digest` or `oracle:derived-state` are the plugins' own output strings; [Technical details](TECHNICAL_DETAILS.md) defines each one.

The validation then asks a second question: is the proven key the right one? Each result below is compared with one of three kinds of reference:

| Reference | What it is |
|---|---|
| Guest ground truth | Data that does not come from the plugin: the guest's own `dmsetup table --showkeys`, `wg show all dump`, `/proc/keys` and `smaps_rollup`, the hashes of the files it planted, or the keys the planting script wrote into the capture's sidecar before the dump. |
| Build-time keylog | Keys an implementation logged in-process while an in-repo sample was made. The verdict labels and addresses stored next to them in `samples.json` were recorded by MemDiver when the sample was built, so for those fields the check is a regression check, not an independent one. |
| Self-consistency | The plugin's output on one process compared with its output on another (for example the client and the server of one SSH connection), where the capture holds no ground truth for the keys. Where this is the only reference, each proven key is also re-verified with the `cryptography` package alone, and a one-bit-off copy of the key must match nothing. |

The final run of 2026-11-30 executed 52 checks as 387 result rows (one row per check, Volatility tree and capture or case) on Volatility 2.27.0, Volatility 2.28.2 and a bare `vol` without MemDiver, with Docker available and every optional corpus configured: 383 passed, 0 failed, 4 skipped as known limits. Six checks were added after that run, so the suite now has 58 checks: decryption of the recorded SSH and WireGuard traffic of two traffic captures with the exported keys, wireguard-go on a full image, blind discovery with plugin synthesis on five libssh sessions, on five wireguard-go runs per role and on a Windows image alone. The new checks, and the existing wireguard-go and Windows checks on the data prepared for publication, were run individually on 2026-11-30 (109 rows, all passed; see [Results History](#results-history)), not yet in one full run. The plugin write-up is in [vol3plugins/README.md](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/README.md); a walk-through of the in-repo samples with their expected keys is in [samples/README.md](https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md).

---

## Test Captures

The Linux record is published as [10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019). The Windows record identifier below is a placeholder until its DOI is assigned.

The checks run on three groups of data: small samples committed to the repository, data prepared for two Zenodo records (the Linux record [10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019): the six x86_64 reference captures, the traffic captures, the wireguard-go dumps and the SSH slices; the Windows record `<ZENODO_DOI_WINDOWS>`: the redacted Windows 10 ChaCha set), and further corpora that are private.

| Capture | OS / kernel / arch | Workload (planted secrets) | Size | Where to get it | SHA-256 (short) |
|---|---|---|---|---|---|
| In-repo samples | Linux userspace slices (`.msl`) | gocryptfs aes-gcm and xchacha20-poly1305 daemons, a tampered and an encrypted copy, the vault oracle samples, a libssh 0.10.6 client and a wolfSSH 1.4.20 client, two wireguard-go 0.0.20250522 slices (one with a preshared key) and the packet captures of their two runs, the synthesized gocryptfs plugin | about 3.0 MB | [`samples/`](https://github.com/MemorySlice/MemDiver/tree/main/samples) | per file in `samples/SHA256SUMS` |
| v1, 4-level paging | Ubuntu 24.04, kernel 6.8.0-136-generic, x86_64, 4 GiB RAM | LUKS2, LUKS1, VeraCrypt, WireGuard (3 peers, a PSK, a rekey, an in-flight handshake), fscrypt v1 and v2, eCryptfs, gocryptfs, OpenSSH and Dropbear sessions; `gaps` is empty | 4.29 GB LiME (2.6 GiB `.xz`) plus a 64.5 MB ISF | Linux record | `0f965d26` |
| v1, 5-level paging (LA57) | as v1, on a CPU model with five-level paging | the 4-level twin; the sidecar records `cpuinfo_la57` true and mappings above 2^47 | same size (2.5 GiB `.xz`) | Linux record | `a022be5c` |
| v2b, 4-level | as v1 | the v1 set plus three sibling groups (4 forked Dropbear sessions, 4 re-exec OpenSSH connections, 3 independent gocryptfs daemons) with per-process page-frame ground truth; a derived fscrypt v1 descriptor and a `logon fscrypt:<descriptor>` key; LUKS2 opened with `--link-vk-to-keyring`; a libssh 0.10.6 client against a Paramiko peer with its full key derivation recorded; `containers.tar` (178 MB) with the real encrypted images and 28 sample files for the mount proof | same size (2.1 GiB `.xz`, `containers.tar` 153 MiB `.xz`) | Linux record | `74bd0b30` |
| v2c, 5-level (LA57) | as v1 LA57 | the v2b secret set, sibling groups and `containers.tar` on five-level paging, plus four process-lineage edge cases (`lineage_cases[]`: ASLR off and unrelated, ASLR off and forked, reparented and forked, reparented and unrelated; nine processes of one binary whose parent PID and layout point the wrong way) with procfs ground truth for every member pair | same size (2.1 GiB `.xz`) | Linux record | `b5a8020f` |
| v2d, 4-level | as v1 | the v2 kernel and ISF with two code-patch cases and one control (`patched_code[]`: an inline hook written via `mprotect`, a ptrace `int3` breakpoint, an untouched control of the same binary, each with page frame, page-cache frame, original and patched bytes) and two AES-192-XTS dm-crypt volumes (LUKS2, and plain with 4096-byte sectors); no `containers.tar` | same size (2.2 GiB `.xz`) | Linux record | `9dc73102` |
| v2e, 4-level | as v1 | the v2 kernel and ISF with Serpent and Twofish dm-crypt volumes (LUKS2 serpent-xts-plain64 and twofish-xts-plain64 with the kernel keyring, plain serpent-cbc-essiv:sha256) and a VeraCrypt AES-Twofish-Serpent cascade opened by cryptsetup as three stacked dm-crypt devices (one sidecar record per layer with `lower_dm` and `cascade_position`); no `containers.tar` | same size (2.3 GiB `.xz`) | Linux record | `400e8a08` |
| v2f, 4-level, traffic | as v1 | the v2 kernel and ISF with SSH sessions (libssh, Paramiko, OpenSSH, Dropbear) and a kernel WireGuard tunnel, plus the wire captures recorded while the image was taken (`ssh_lo.pcap`: 11 TCP connections; `wg_gtvethA.pcap`: 169 / 7 / 1661 WireGuard messages of types 1 / 2 / 4) | about 2.3 GB `.xz`, 4.4 GB decompressed | Linux record (`MEMDIVER_TRAFFIC_CORPUS`) | |
| v2g, 4-level, traffic | as v1 | the v2 kernel and ISF with two wireguard-go daemons (stock binary, one tunnel with a preshared key, kernel WireGuard module not loaded) and the wire capture of the underlay (`wggo_gtgvA.pcap`, 1661 type-4 messages); ground truth from `wg show` | about 2.6 GB `.xz`, 4.4 GB decompressed | Linux record (`MEMDIVER_TRAFFIC_CORPUS`) | |
| SSH session slices | Linux userspace `.msl` | client slices of Go, libssh, wolfSSH and Paramiko, each with `gt.json` from the implementation's own key hooks; five further libssh 0.10.6 client sessions (aes256-ctr + hmac-sha2-256, against a Paramiko peer) for the N-slice discovery check | 652 MB, one `.tar.xz` per session | Linux record (`MEMDIVER_SSH_CORPUS`) | |
| wireguard-go archive | Linux userspace dumps | 140 dumps: 5 runs (one with a preshared key), 2 roles, 14 lifecycle dumps each, with in-process keylogs. The layout prepared for publication has no keylogs and no pcaps: each run carries a residency report (the first 16 hex digits of each key's SHA-256), and identifying strings in the dumps are overwritten with same-length replacements | 10.6 GB, one `.tar.xz` per run | Linux record (`MEMDIVER_WG_GO_CORPUS`) | |
| gocryptfs corpus | Linux userspace `.msl` | 95 sessions, used for the synthesis sweep (95 of 95 proven) | | external | |
| Acquisition images | 21 Linux images, kernels 3.10 to 6.19, one of them ARM64 | each acquired over a live SSH session; the images' own keys are not recorded | | private, not redistributed (`MEMDIVER_IMAGE_CORPUS`) | |
| Windows 11 minidumps | Windows 11 ARM64, OpenSSH for Windows `ssh.exe`, segment heap | 6 full-memory minidumps: three `chacha20-poly1305@openssh.com` and three `aes256-ctr` + `hmac-sha2-256` sessions | | private, not redistributed (`MEMDIVER_WINDOWS_CORPUS`) | |
| Windows 10 minidumps and image, ChaCha | Windows 10 x64 22H2, `ssh.exe`, NT heap with an active LFH | 4 minidumps (`chacha20-poly1305@openssh.com`) and the raw full-memory image that holds the same four processes, with its Windows ISF | 35.4 GB raw image, 4 minidumps of 27.6 MB | Windows record, redacted (`MEMDIVER_WINDOWS_CORPUS`, `MEMDIVER_WINDOWS_IMAGE`) | |
| Windows 10 minidumps and image, AES | Windows 10 x64 22H2, `ssh.exe` | 4 minidumps (`aes256-ctr` + `hmac-sha2-256`, both directions) and a second raw image (155 processes) taken while those four processes were live, with its Windows ISF | | private, not redistributed (`MEMDIVER_WINDOWS_CORPUS`, `MEMDIVER_WINDOWS_IMAGE_AES`) | |

The short hashes are the first eight hex digits of the SHA-256 of each capture's `.lime.xz` in the Linux record; the record's `SHA256SUMS` lists the full hashes of every file. All six reference captures share one ISF (`.isf.json.xz`, SHA-256 `c12e4a4b`). Every in-repo `.msl` carries a SHA-256 integrity chain that a bare `vol` can verify; the ground truth of the samples is in `samples.json`, their hashes in `SHA256SUMS`.

The Linux record ([10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019), 81 files) holds the six reference captures, about 15.0 GB compressed and 26.5 GB decompressed, and the traffic captures v2f and v2g (about 4.9 GB compressed and 8.8 GB decompressed), which only the traffic-decryption checks use. It also holds the wireguard-go runs (five `.tar.xz`, 10.6 GB unpacked) and the SSH sessions (eleven `.tar.xz` with the capture rig, 0.65 GB unpacked), about 0.2 GB compressed together, so the whole record is about 20.1 GB compressed and 46.5 GB laid out. The Windows record (`<ZENODO_DOI_WINDOWS>`) holds the redacted Windows 10 ChaCha set: the raw image and the four minidumps as `.xz`, the symbol file in `symbols.tar` and `REDACTION.md`. The v2b capture includes the earlier v2 cases, so the six captures cover every reference case.

The reference captures were made with the [capture tools](https://github.com/MemorySlice/MemDiver/tree/main/tools/vol3_capture): a QEMU guest, LiME, and `pahole` for layout evidence. In the recorded Apple-silicon TCG runs the four-level capture took 53 minutes and the five-level capture 3 hours 23 minutes.

The acquisition images, the Windows 11 minidumps and the Windows 10 AES set are private. They are described here so that the results can be read, but they are not redistributed, and the checks that use them skip without them. The Windows 10 ChaCha set (the four minidumps and the raw image) is published in the Windows record in redacted form: identifying strings are overwritten, the pages that hold the session keys keep their key bytes, and the Windows 10 ChaCha checks were rerun on the redacted bytes.

---

## Ground Truth

**Reference captures.** Before each dump the planting scripts in the guest wrote the secrets they planted, and the guest's own view of them, into a sidecar beside the image: `secrets.json`, `secrets.tar.gz` (with, for example, `dmsetup_table_showkeys.txt`), the process list at dump time (`ps_at_dump.txt`) and, for v2b and v2c, `containers.tar`. The sidecar holds the outputs of `dmsetup table --showkeys`, `wg show all dump` and `/proc/keys`, the fscrypt, eCryptfs and gocryptfs master keys, the planted files and their hashes (`samples.sha256`), per-process `smaps_rollup` values and page frames of the sibling processes, the lineage cases and the code patches. The ChaCha20 session keys of the OpenSSH and Dropbear sessions are the exception: the sidecar marks them `unavailable-without-instrumentation`, so those keys are checked by self-consistency.

**In-repo samples.** Each sample's keys were logged in-process while the sample was built and stored in `samples/samples.json`, together with key addresses, PIDs and the offset of the flipped byte. The SSH keys come from key-derivation hooks in the sessions, the wireguard-go keys from the program's own keylog.

**External corpora.** The SSH session slices carry `gt.json` from each implementation's key hooks. The wireguard-go archive carries the in-process keylogs written during each run; in the layout prepared for publication, which has no keylogs, each run's residency report (SHA-256 prefixes of the same keys, written from those keylogs) is the reference.

**Traffic captures.** The v2g sidecar holds the guest's `wg show` output for both wireguard-go daemons. The wire captures recorded while the image was taken are a second, outside reference: a key is right if the packets it decrypts carry valid MACs or AEAD tags. No pcap is an input to any plugin verdict.

**Acquisition images and Windows captures.** No keylog was captured, so there is no guest ground truth. Each proven key is re-verified with `cryptography` (or the test's own SHA-256 and FIPS-197 code) on the process's own memory, a one-bit-off copy must match nothing, and the keys are pinned by their SHA-256, never stored as bytes.

**Mount proof.** The answer key is `samples.sha256`, which the guest wrote when it planted the files and which ships inside `containers.tar`. No key from the sidecar is used.

---

## Running the Validation

Install MemDiver with Volatility and the test tools, then run the suite from a clone. The Makefile calls `python`, so activate the virtual environment first (stock Ubuntu has only `python3`). `tests/conftest.py` imports hypothesis, so `pytest` alone is not enough.

```bash
# Install MemDiver, Volatility 3 and the test dependencies
pip install "memdiver[vol,dev]"
# Minimum alternative
pip install "memdiver[vol]" pytest hypothesis
```

### Samples only

```bash
# Run every check; checks without their data skip with a reason
make validate
```

`make validate` runs `python -m pytest -q -p no:cacheprovider -rs tests/test_vol3plugins_corpus_gate.py`. Without any environment variable, the checks on the in-repo samples and the repository run: the `.msl` layer, encryption, tamper and `msl.*` plugin checks, the synthesis check, the import-hygiene check, the libssh and wolfSSH slice checks, and the two wireguard-go slice checks. The synthetic case of the OpenSSH host-key check (three shielded keys built by `cryptography`, then two one-bit flips) also runs. Every check that needs a capture skips cleanly and prints its reason.

At the end of a run the suite prints a table with one row for every result: check, Volatility version, result, seconds and reason, including rows whose setup failed (`ERROR`) and rows that skipped. The check column carries the internal test identifier. The table ends with a count line and, whenever a row did not pass, with `NOT A FULL VALIDATION`. The last lines of the final run:

```text
claim rows: 387; passed 383, skipped 4
NOT A FULL VALIDATION: 4 claim row(s) did not pass (see result and reason; 4 skipped: optional vol tree, corpus or Docker not configured)
...
435 passed, 4 skipped, 14 warnings in 17713.22s (4:55:13)
```

### With the reference captures

```bash
# Fetch the Linux record, verify and lay it out, then run in strict mode
make validate CORPUS_FETCH=1 CORPUS_RECORD=10.5281/zenodo.24723019 CORPUS_DIR=/path/with/70GB/free
# Same, from a local copy of the record
make validate CORPUS_FETCH=1 CORPUS_MIRROR=/local/copy/of/the/record CORPUS_DIR=/path/with/50GB/free
# Run a subset: VALIDATE_ARGS is passed to pytest
make validate CORPUS_FETCH=1 CORPUS_MIRROR=/local/copy/of/the/record VALIDATE_ARGS='-k dmcrypt'
```

[`scripts/fetch_reference_corpus.py`](https://github.com/MemorySlice/MemDiver/blob/main/scripts/fetch_reference_corpus.py) downloads the record and refuses it unless all six reference captures and both traffic captures are complete (including v2b's `containers.tar`), the five wireguard-go runs and the ten SSH sessions are present, and every file matches `SHA256SUMS`; a corrupt download is fetched once more. It then decompresses the `.xz` files, lays the captures out under the names the tests expect, unpacks the run and session tarballs into `wireguard-go-lifecycle/` and `ssh-msl-corpus/`, removes the download folder and prints the `export` lines (`MEMDIVER_SECRETS_CORPUS`, `MEMDIVER_TRAFFIC_CORPUS`, `MEMDIVER_WG_GO_CORPUS`, `MEMDIVER_SSH_CORPUS`), which `make validate` sets for the run.

The Windows record is fetched on its own and is not part of `CORPUS_FETCH=1`:

```bash
# Lay out the Windows record under /path/to/corpus/windows/win10_x64/
python scripts/fetch_reference_corpus.py --windows-record <ZENODO_DOI_WINDOWS> --target /path/to/corpus
# Same, from a local copy
python scripts/fetch_reference_corpus.py --windows-mirror /local/copy/of/the/windows/record --target /path/to/corpus
```

It prints `export MEMDIVER_WINDOWS_CORPUS=<target>/windows` and `export MEMDIVER_WINDOWS_IMAGE=<target>/windows/win10_x64/win10_x64.raw` (the image needs about 36 GB).

`CORPUS_FETCH=1` also turns on strict mode (`MEMDIVER_CORPUS_REQUIRED=1`): a capture file missing from the corpus directory then fails its check instead of skipping, and any failed or errored row fails the run (`STRICT VALIDATION FAILED`, exit 1). A fetched corpus that lacks a capture can therefore never pass as a green run. Rows skipped because an optional input is not configured (the second or bare Volatility tree, the SSH or wireguard-go corpus, Docker for the mount proof, the private Windows corpus and images) stay `skipped` with their reason and keep exit status 0; the table still ends with `NOT A FULL VALIDATION`.

### With every corpus

```bash
export MEMDIVER_SECRETS_CORPUS=/path/to/acquired_secrets     # the x86_64 captures
export MEMDIVER_SSH_CORPUS=/path/to/ssh_corpus               # <session>/gt.json
export MEMDIVER_WG_GO_CORPUS=/path/to/WireGuard/archive      # run_*/<role>/{dumps,keylogs}; keylog-free: residency_*.json
export MEMDIVER_TRAFFIC_CORPUS=/path/to/traffic_captures      # v2f and v2g with their pcaps
export MEMDIVER_VOL3_ALT_VOL_PY=/path/to/volatility3-2.28.2/vol.py   # second tree: every check runs on both
export MEMDIVER_VOL3_BARE_VOL=/path/to/bare-venv/bin/vol     # vol without MemDiver and without a crypto library
make validate
```

| Variable | Purpose |
|---|---|
| `MEMDIVER_VOL3_VOL` (or `MEMDIVER_VOL3_BIN`) | The stock `vol` (an executable or a `vol.py`); default: the `vol` beside the interpreter, else on `PATH` |
| `MEMDIVER_VOL3_ALT_VOL_PY` | A second Volatility 3 tree; every check runs once per tree present |
| `MEMDIVER_VOL3_BARE_VOL` | A `vol` whose Python has neither MemDiver nor a crypto library |
| `MEMDIVER_SECRETS_CORPUS` | Directory with `<stem>.{lime,isf.json,secrets.json,secrets.tar.gz}` of the captures (v2b and v2c also `.ps_at_dump.txt` and `.containers.tar`) |
| `MEMDIVER_CORPUS_REQUIRED` | `1`: a capture file missing from `MEMDIVER_SECRETS_CORPUS` fails its check instead of skipping, and a failed or errored row fails the run; optional-input skips do not (set by `make validate CORPUS_FETCH=1`) |
| `MEMDIVER_SSH_CORPUS`, `MEMDIVER_WG_GO_CORPUS` | The SSH and wireguard-go corpora (Linux record, laid out as `ssh-msl-corpus/` and `wireguard-go-lifecycle/`) |
| `MEMDIVER_TRAFFIC_CORPUS` | Optional: the traffic captures v2f and v2g (`<stem>.{lime,isf.json,secrets.json,traffic.tar}`); the SSH decryption check also needs TShark 4.6 or later (or Docker with the audit image), else it skips |
| `MEMDIVER_IMAGE_CORPUS` | Optional, private: the 21 acquisition images; unset, those rows skip; set but missing an image, it is a corpus gap |
| `MEMDIVER_WINDOWS_CORPUS` | Optional: full-memory minidumps of the OpenSSH for Windows `ssh.exe` client (`win11_arm64/chacha/`, `win11_arm64/aes/`, `win10_x64/`, `win10_x64_aes/`); unset, those rows skip with their reason; set but missing a dump, it is a corpus gap |
| `MEMDIVER_WINDOWS_IMAGE` | Optional, redacted for the Windows record: the Windows 10 x64 raw image that holds the four `win10_x64` processes, with its Windows ISF in `symbols/windows/` beside it |
| `MEMDIVER_WINDOWS_IMAGE_AES` | Optional, private: the second Windows 10 x64 raw image, taken while the four `win10_x64_aes/` processes were live, with its Windows ISF in `symbols/windows/` beside it |
| `MEMDIVER_GOCRYPTFS_CORPUS` | The gocryptfs `.msl` dataset (directory holding `run_0001/`); unit tests only |
| `MEMDIVER_VOL3_ARM64_FORK` | A Volatility 3 tree with an AArch64 layer, for the optional aarch64 capture tests; unit tests only |

Every Volatility run gets a fresh, pre-created `--cache-path`.

```bash
# Create a bare Volatility: no MemDiver, no crypto library
python3 -m venv bare && bare/bin/pip install volatility3
```

When `MEMDIVER_VOL3_VOL` points at the bare environment, the encrypted-slice check fails on purpose, because the encrypted sample needs MemDiver. The layer-parity and tamper checks pass there too, since the samples' SHA-256 chain needs no `blake3`.

### Reproduction in four steps

1. Samples only (minutes, no downloads). Install `memdiver[vol]` and run the commands in [Quick start](README.md#quick-start-on-the-in-repo-samples), or run `make validate` from a clone as above.
2. Bare Volatility. Create a virtual environment with only `volatility3` and run the committed plugin against `samples/gocryptfs_aes.msl`. The key is proven with the pure-Python oracle, scope `msl:65219`, and the oracle logs one warning that it uses pure Python. On the tampered sample only one row is proven.
3. Kernel plugins. Fetch the reference captures and run the suite in one step with `CORPUS_FETCH=1`, as above. Or run one plugin by hand and compare the `Key` column with `dmsetup_table_showkeys.txt` in `secrets.tar.gz`:

   ```bash
   # Place the ISF where Volatility finds it
   mkdir -p symbols/linux && cp ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic.isf.json symbols/linux/
   # Every dm-crypt device, its key and proof
   vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline \
       -f ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic.lime linux.dmcrypt
   ```

4. Mount proof. Needs Docker; see [Mount proof](#mount-proof).

The fetch target needs a directory with about 70 GB free for a download (about 50 GB from a local copy): the Linux record is about 20.1 GB compressed and 46.5 GB laid out, and the download folder is removed after the layout. The Windows record needs about 36 GB more laid out.

---

## Results

Each table lists what was checked, on which data, against which reference, and the rows of the final run of 2026-11-30; checks added after that run give the rows of their individual run. "Both trees" means stock Volatility 2.27.0 and 2.28.2; every check runs once per tree present. A bare `vol` has neither MemDiver nor a crypto library installed.

### Memory Slice container and plugin synthesis

[check: reader parity](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1041) · [check: synthesis and proof](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1142)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| Layer parity: stock `vol` stacks the `.msl` slice, and `regexscan.RegExScan` finds the master key at exactly the addresses where MemDiver's own reader finds it and where `samples.json` says; `msl.info` reports the captured PID, one region and `Integrity valid` | samples | MemDiver's own `.msl` reader; `samples.json` key addresses | 2 of 2 passed, both trees |
| Encrypted `.msl`: with the key file, the encrypted, zstd-compressed copy gives the same plugin rows (offset, key, proof, scope) as the plaintext slice; without the key no row is proven | samples | the plaintext slice's rows | 2 of 2 passed, both trees |
| Tamper evidence: one flipped byte makes `msl.info` report `Integrity BROKEN` and the plugin print that copy `rejected`, while the intact copy stays `oracle:gocryptfs-gcm` | samples | the intact copy; the known flipped byte | 2 of 2 passed, both trees |
| The `msl.*` plugins equal what MemDiver's reader decodes (page-state runs, modules, thread ids, hint count); `msl.verify` says `valid` on intact slices and `tampered` on the tampered one, naming the VAS_MAP block after the modified region. Under a bare `vol` the plugins and `msl.info` (including Integrity) give identical rows, and `msl.verify` gives the same `valid` / `tampered` verdicts: the samples' chain is SHA-256, checked with the standard library alone | samples | MemDiver's own `.msl` reader | 7 of 7 passed, both trees and bare `vol` |
| The `.msl` share-class block (a spec-conformant extension segment) on v2b (OpenSSH 11794 and Dropbear 11642, each with its sibling group) round-trips the in-process classification (`frames.py`) losslessly page for page (class, PFN, smear, possibly-shared), and the private frames read back from the `.msl` equal the view's. The slim reader and stock scanners still read the file (`msl.info` and `msl.verify` valid, `msl.pagemap` gains three share columns, `regexscan` finds `SSH-2.0-`); `msl.verify` integrity holds (segment verified, end-of-capture FileHash ok); one flipped byte in the extension segment is detected (`tampered`, the capture chain still ok, the columns never presented). Under a bare `vol` the slim reader verifies a SHA-256 segment with `hashlib` and skips a BLAKE3 one | capture v2b | `core.image.page_sharing` classification (in-process) | 6 of 6 passed, both trees and bare `vol` |
| Synthesis: a plugin built from the two in-repo slices (aes-gcm and xchacha, one key each) has a `proven` verdict; run under `vol` on each slice it proves exactly that slice's key at exactly its key addresses, scope `msl:<pid>` | samples | build-time keylog (slice keys and addresses in `samples.json`) | 2 of 2 passed, both trees |
| No-MemDiver path: the committed `samples/plugins/memdiver_gocryptfs.py`, under a stock `vol` with neither MemDiver nor a crypto library (pure-Python oracle), proves both slices' keys | samples, bare `vol` | build-time keylog (slice keys and addresses in `samples.json`) | 1 of 1 passed, bare `vol` |
| Import hygiene: no module-level import outside the standard library and `volatility3` in any `vol3plugins/**` file or the sample plugin (AST rule); `vol -p vol3plugins -h` best of three under 1.5 s and lists the MemDiver plugins; importing every plugin the Volatility way leaves no `memdiver` module loaded | repository | the AST import rule; wall-clock time | 2 of 2 passed, both trees |

### dm-crypt, LUKS and VeraCrypt (`linux.dmcrypt`)

[check: volume keys](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1252) · [check: proof status](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1263)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| Every dm-crypt device of the capture (LUKS1, LUKS2, VeraCrypt) is found and its key equals the guest's ground truth byte for byte; `--export dmsetup` is identical to `dmsetup table --showkeys` | capture v1 4-level | guest ground truth (`dmsetup table --showkeys`, sidecar) | 2 of 2 passed, both trees |
| Every key is `proven`: LUKS keys by `O1+O2[+O3]:luks-digest[+evidence]`, VeraCrypt by `O1+O3:<fs\|pagecache-pair>`, never by `O1` alone | capture v1 4-level | guest ground truth (sidecar device types) | 2 of 2 passed, both trees |
| With the built-in offset table hidden (`MEMDIVER_TEST_HIDE_OFFSET_TABLE=1`) the offsets come from the kernel's in-memory BTF, and the `dmsetup` export is still identical | capture v1 4-level | guest ground truth (`dmsetup table --showkeys`) | 2 of 2 passed, both trees |
| `--nosymbols` (no device-mapper walk, the physical layer only): both LUKS keys `proven` by `O1+O2:luks-digest` against the LUKS headers found in memory, VeraCrypt's key found but only `unverified`, no other key proven | capture v1 4-level | guest ground truth (sidecar volume keys and device types) | 2 of 2 passed, both trees |
| AES-192-XTS (48-byte keys): the LUKS2 volume proven by `O1+O2+O3:luks-digest+<evidence>` and the plain volume (4096-byte sectors, `iv_large_sectors`) by `O1+O3`, both KeySize 48 and byte-exact, with every other device of v2d still proven and byte-exact; with `--nosymbols` the LUKS2 AES-192 key is `proven` by `O1+O2:luks-digest` | capture v2d | guest ground truth (sidecar volume keys and device types) | 2 of 2 passed, both trees |
| Serpent, Twofish and a cipher cascade: the LUKS2 serpent-xts and twofish-xts volumes, whose raw keys the kernel keyring wiped and which are rebuilt from the in-memory `serpent_ctx` / `twofish_ctx`, proven by `O1+O2+O3:luks-digest+<evidence>`; the plain serpent-cbc-essiv volume by `O1+O3`; all three layers of the VeraCrypt AES-Twofish-Serpent cascade by `O1+O3:<evidence>:cascade(3)` (the bottom layer's ciphertext, decrypted through every layer, equals the top layer's page cache). Every key is byte-exact and every other device of v2e stays proven. With `--nosymbols` the LUKS2 serpent and twofish keys are `proven` by `O1+O2:luks-digest`, and no proven key differs from a volume key | capture v2e | guest ground truth (sidecar volume keys and per-layer `dmsetup table`) | 2 of 2 passed, both trees |

### Kernel WireGuard (`linux.wireguard`)

[check: traffic packets](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6753)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| Both interfaces' private keys, every peer public key, endpoint, allowed IPs and the PSK equal `wg show all dump`; identities and peers `proven`; no guessed offsets | capture v1 4-level | guest ground truth (`wg show all dump`) | 2 of 2 passed, both trees |
| The in-flight handshake is proven through `O_ck`; the PSK is `PSK:bound-to-proven-peer`; every transport row is either `proven` through packet residue (`O_pkt(` in Verified) or `unverified`, never proven any other way and never `conflict` | capture v1 4-level | guest ground truth (`wg show all dump` handshake times) | 2 of 2 passed, both trees |
| The keylog export follows Wireshark's WireGuard grammar (only the four key types, 44-character base64, a PSK only right after an ephemeral line); static private keys equal the ground truth; the transport JSON (`wireguard.wg-transport.json`) holds a key only where that direction is `proven`, and every key it holds equals the mirror end's opposite-direction key (both tunnel ends are in the image) | capture v1 4-level | guest ground truth (`wg show all dump`); Wireshark's keylog grammar | 2 of 2 passed, both trees |
| Transport keys proven by packet residue (`O_pkt`) on the six public captures: every `current` keypair is `proven` in both directions; the `previous` slot's per-direction statuses equal the measured table below; every proven direction is re-verified by the test itself, without the plugin's code: the evidence's physical address is mapped to a file offset through the `.lime` segment headers, the header (type 4; the receiver index, local for recv and remote for send; the counter) is read back from the raw file, and the Poly1305 tag is recomputed with `cryptography`'s ChaCha20Poly1305; `--no-packet-residue` makes every transport row `unverified` and leaves the identity and handshake rows unchanged; no row is `conflict` | captures v1, v1 LA57, v2b, v2c, v2d, v2e | the capture's own bytes (raw `.lime`) and `cryptography`; the sidecar names the interfaces | 12 of 12 passed, both trees |
| Traffic decryption (optional, `MEMDIVER_TRAFFIC_CORPUS`): `linux.wireguard --export keylog` on the v2f image, whose transport keys are exported for proven directions only, opens 482 of the 1661 type-4 packets of the capture's `wg_gtvethA.pcap`: every packet of each of the 4 receiver indices that has a key, none partially. The packets are decrypted with ChaCha20-Poly1305 from `cryptography` and a standard-library pcap reader, without plugin code. The other receiver indices belong to keypairs no longer in memory | capture v2f and its wire capture | the wire capture (AEAD tag of every packet) | 2 of 2 passed, both trees (individual run of 2026-11-30, 8.2 to 8.6 s) |

The `previous` slot of each capture, as `send / recv` per interface (gtwgA is the initiator, gtwgB its responder). The `current` slot is `proven` in both directions on every capture. Every packet found is a 96-byte ICMP message the receiver decrypted in place (form `plaintext`). Both tunnel ends are in one image, so one packet proves the recv key of one end and the send key of the other. Measured on 2026-11-13 under Volatility 2.27.0 and 2.28.2, identical to an independent `cryptography` census of every needle hit.

| Capture | gtwgA `previous` | gtwgB `previous` |
|---|---|---|
| v1 4-level | unverified / unverified | unverified / unverified |
| v1 LA57 | unverified / unverified | unverified / unverified |
| v2b | proven / unverified | unverified / proven |
| v2c | proven / proven | proven / proven |
| v2d | unverified / unverified | unverified / unverified |
| v2e | proven / proven | proven / proven |

### Kernel keyring, fscrypt and eCryptfs

[check: keyring](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1662) · [check: per-file fscrypt proof](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1794) · [check: eCryptfs](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L1807)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| `linux.keyring` reproduces the guest's `/proc/keys` (type and full description of every key; at most 2 keys garbage-collected before the dump; each extra row of the plugin must be a `_ses`, `_uid.N` or `_uid_ses.N` keyring of a login after the guest's snapshot, and the extra rows are printed) and proves the eCryptfs token (`ecryptfs-sig`) whose payload starts with the ground-truth FEKEK | capture v1 4-level | guest ground truth (`/proc/keys`, sidecar FEKEK) | 2 of 2 passed, both trees |
| The `user cryptsetup:<uuid>-d0` key is `proven` by `[dmcrypt-cross]` and equals the sidecar's volume key and the key `linux.dmcrypt` proves; the `logon fscrypt:<descriptor>` key decodes as `struct fscrypt_key`, equals the v1 master key, and its descriptor is `SHA-512(SHA-512(raw))[:8]` (recomputed with `hashlib`) | capture v2b | guest ground truth (sidecar); `hashlib` | 2 of 2 passed, both trees |
| `linux.fscrypt` v1: the master key equals the ground truth, proven by per-file key re-derivation against every open inode's schedule | capture v1 4-level | guest ground truth (sidecar master key) | 2 of 2 passed, both trees |
| fscrypt v2: the exported HKDF HMAC-SHA512 midstates belong to the PRK of the ground-truth key: HMAC computed from them with the capture rig's own SHA-512 equals the standard library's `hmac` keyed with that PRK, and HKDF-Expand from them gives the sidecar's key identifier. No plugin code takes part in the check | capture v1 4-level | guest ground truth (sidecar master key and identifier); stdlib `hmac` and the rig's own SHA-512 | 2 of 2 passed, both trees |
| The per-file proof is complete: every decrypted inode of both policies matched, and at least the 4 files the guest planted per policy were checked (`m == n >= 4`); policy, device, filesystem type, modes and flags equal the ground truth; offsets from the ISF | capture v1 4-level | guest ground truth (sidecar policies; 4 planted files per policy) | 2 of 2 passed, both trees |
| fscrypt v1 descriptor cross-check: `oracle:descriptor+per-file-schedule`, the descriptor equals `SHA-512(SHA-512(key))[:8]` and the sidecar | capture v2b | guest ground truth (sidecar); `hashlib` | 2 of 2 passed, both trees |
| `linux.ecryptfs`: exactly the 4 files the guest planted get a row (upper and lower path); every FEK is proven by `oracle:ecryptfs-root-iv+tfm-schedule`; mount point, lower directory and token signature equal the ground truth; the token joins a `keyring proven` row | capture v1 4-level | guest ground truth (sidecar; the 4 planted files) | 2 of 2 passed, both trees |
| Tag-3 packets inside the plugin: on both v1 captures one row per planted file, and every FEK row ends `+ecryptfs-tag3`; `--export fekek` equals the ground truth; `--export fek` equals the tag-3 packets recovered by stock `linux.pagecache.InodePages --dump` and decrypted with the ground-truth FEKEK. The eCryptfs lower page 0 is resident only in v1 | captures v1, v1 LA57 | guest ground truth (sidecar FEKEK; the 4 planted files); stock `InodePages --dump`; AES from `cryptography` | 4 of 4 passed, both trees |

### Five-level paging (LA57)

[check: kernel plugin verdict parity](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L2158)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| The 5-level twin really uses 5-level paging: its sidecar records 5 page-table levels and mappings above 2^47, and every `task_struct` address that `vol` reports needs more than 48 bits, which no 4-level layer can translate. With `-p vol3plugins`, `linux.pslist` lists at least 100 processes including the gocryptfs daemon, and `linux.dmcrypt` gives the ground-truth keys, all proven. Every kernel plugin (`linux.dmcrypt`, also with offsets from in-memory BTF; `linux.wireguard` JSON and keylog; `linux.keyring`; `linux.fscrypt`; `linux.ecryptfs`; `linux.btf_layouts`; `memdiver.ssh`; `memdiver.page_sharing`; `memdiver.wireguard_go`) runs with the 4-level checks' arguments, passes its ground-truth checks against the 5-level capture's own sidecar, and gives the same verdicts as on the 4-level capture: statuses, oracle labels, handshake states, key-type counts, sibling shapes and struct layouts, compared without keys, PIDs, addresses or list order. WireGuard packet residue depends on what each capture caught, so its transport rows are compared only where that is capture-independent: every `current` keypair `proven` by `O_pkt(recv+send)` and, per slot, the keypair count and the non-`O_pkt` checks; every transport row on both captures is proven through `O_pkt` or `unverified`, never `conflict`. Stock plugins work too: with `-p vol3plugins`, stock `linux.pagecache.Files` lists all 28 files the guest planted under its sidecar's mount points (LUKS2, LUKS1, VeraCrypt, fscrypt v1 and v2, eCryptfs, gocryptfs), while the same run without the MemDiver plugins exits 0 with 0 rows | captures v1 4-level and v1 LA57 | guest ground truth of each capture's own sidecar; the 4-level capture's verdicts | 24 of 24 passed, both trees |

### SSH session and host keys

[check: TShark MAC verification](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6704) · [check: host keys](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L5343)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| `memdiver.ssh.SSHKeys` on the in-repo libssh and wolfSSH slices gives Tier A `oracle:ssh-kdf-consistency` for all six keys A to F, equal to `samples.json`. On the v1 4-level and v1 LA57 captures (the sidecar's sessions negotiate `chacha20-poly1305@openssh.com`): the OpenSSH client and the post-auth sshd give Tier B rows for c2s and s2c with identical 64-byte keys across the two processes (cipher equal to the sidecar's, the same keys again under `--pid`), and the Dropbear server's Tier C pairs equal its OpenSSH client's keys; the ChaCha rows of those processes are proven memory-only (`oracle:derived-state` or `oracle:packet-residue`), every other row (IVs and the like) is `unverified`. The AES and HMAC-SHA2 keys of the sibling sessions on v2b and v2c are `oracle:derived-state` (see [Technical details](TECHNICAL_DETAILS.md)) and are asserted by the sibling-session check below, the ChaCha keys on v2b and v2c by the memory-only ChaCha check. With `MEMDIVER_SSH_CORPUS`: every Go, libssh and wolfSSH slice gives Tier A with at least two letters and every proven key equal to the ground truth; Paramiko drops its `K` integer at NEWKEYS: the server slice proves A to F from the encoded `K` its exchange-hash input left resident, equal to the ground truth, and the client slice, whose encoded `K` is gone, gives no proven row | samples, captures v1 4-level and v1 LA57, SSH corpus | build-time key hooks (in-repo slices, `gt.json`); self-consistency (capture Tier B/C keys; cipher from the sidecar) | 18 of 18 passed, both trees |
| `memdiver.ssh.SSHKeys --pid` on the v2b full image: the libssh 0.10.6 client gives Tier A for all six keys, byte-equal and equal in length to the sidecar's, with negotiated cipher and MAC names; its Paramiko server peer, run alone, gives no proven row (no `K` left, not even encoded; with its client it is covered by the both-ends check below). `--export wireshark`: one K (equal to the sidecar's K, re-deriving its keys A to F) on two `<cookie> SHARED_SECRET <K>` lines whose 16-byte KEXINIT cookies are read back at their addresses from the process's own `memdiver.extract` slice; no K in any row; the Paramiko server peer gives no line; no pcap is read | capture v2b | guest ground truth (the libssh client's own key hook, recorded in the sidecar) | 4 of 4 passed, both trees |
| ChaCha20-Poly1305 keys from memory alone on the v1 4-level, v1 LA57, v2b and v2c full images. The sidecar holds no ChaCha session key (`unavailable-without-instrumentation`). All 10 ChaCha rows per capture (OpenSSH client `ssh` 4, OpenSSH server `sshd` 4, Dropbear server 2) are `oracle:derived-state` or `oracle:packet-residue`. Corroboration without ground truth: the OpenSSH client's server peer (the post-auth `sshd`) and the Dropbear client's server peer (the Dropbear session process) each hold the same key per direction (c2s = c2s, s2c = s2c), and the four 32-byte halves of the two directions differ; the harness sshd's session has no client in the image and stays unpaired (the same structure on all four captures). Negative control: on each of the 5 processes' own `memdiver.extract` slice the real key proves in-process, and two one-bit flips of it (one in each 32-byte half) prove nothing by either oracle | captures v1 4-level, v1 LA57, v2b, v2c | self-consistency (the same key in client and server); one-bit-flip negative control | 16 of 16 passed, both trees |
| The AES and HMAC-SHA2 keys of the sibling sessions on v2b and v2c (Paramiko clients, aes256-ctr), held by their servers, from `memdiver.ssh`'s default selection (no Paramiko process): exactly 32 Tier B/C rows per capture (8 Dropbear-server AES, 8 Dropbear-server HMAC-SHA2, 8 OpenSSH `sshd` AES, 8 OpenSSH `sshd` HMAC-SHA2), each `oracle:derived-state` (a Dropbear MAC key `oracle:packet-residue`: no HMAC midstate is kept) and equal to the sidecar's `siblings.<group>-<n>.{enc,mac}_{c2s,s2c}` key of its group and direction. Every Dropbear row carries its direction from its own `key_context` half (`ses.keys`; recv = c2s, trans = s2c for the server), and the MAC key is read at the AES schedule + 0x10a0, without the client in the run. IV rows stay `unverified` and are not asserted (Dropbear keeps only the live CTR counter, not the IV) | captures v2b, v2c | guest ground truth (sidecar `keys[]`, `siblings.*`) | 4 of 4 passed, both trees |
| `memdiver.ssh_hostkeys.SSHHostKeys`, OpenSSH (8.1 and later) shielded private keys: exactly 24 proven rows per capture, the 3 host keys (RSA-3072, ECDSA P-256, Ed25519) in each of the 8 key-holding `sshd` processes (2 listeners and 6 `[priv]` monitors; the post-auth session children hold none). Each key is unshielded with its own 16 KiB pre-key and proven by re-derivation: Ed25519 seed to public key, equal to the key the struct's own `ed25519_pk` member points at (`struct-pk`); ECDSA `d * G == Q` with `Q` on the curve; RSA `n == p * q`, `e * d == 1 mod lcm(p-1, q-1)` and `iqmp`. No row is `rejected`, `unverified` or `refused`. Each key type has one fingerprint across the capture, and the Ed25519 one equals the `Server host key` that the capture's OpenSSH client logged (`ssh -v`). `--all` (every process with an address space, at least 50 per capture) proves nothing outside an OpenSSH process and gives the same key rows. The 2.28.2 rows equal the 2.27.0 rows, and a bare `vol` (skipped when unset) gives the same rows. Negative control, on every tree: a synthetic `.msl` with three shielded keys made by `cryptography` (Ed25519, ECDSA P-256, RSA) proves each with its own fingerprint; one bit flipped in a pre-key leaves no key row, and one bit flipped in a blob's private field gives `rejected`, never `proven` | captures v2b, v2c; synthetic `.msl` | guest ground truth (the Ed25519 `Server host key` in the capture's OpenSSH client log); self-consistency (one fingerprint per key type across the 8 holders, both trees and the bare `vol`); the synthetic keys' fingerprints | 8 of 8 passed, both trees and bare `vol` |
| Both ends of every in-image SSH connection: `memdiver.ssh --comm sshd dropbear ssh python3 --pid <libssh client>` (a union) on captures v2b and v2c. For each of the 9 sidecar connections with both ends in the image (the libssh client and its Paramiko server; 8 sibling sessions: Paramiko clients and their Dropbear / OpenSSH `sshd` servers) the client's proven key and MAC rows per direction equal the server's proven or `peer-bound` rows, and every lettered row of either end equals the sidecar's key of that letter at its exact length. The libssh client and all 8 Paramiko clients prove A to F by `oracle:ssh-kdf-consistency` (Paramiko from the encoded `K` its exchange-hash input left after NEWKEYS); v2c's Paramiko server proves A to F itself; v2b's Paramiko server (no `K`, not even encoded) gets C to F as `peer-bound:<pid>` Tier C rows (C/D held as cipher state, E/F bytes present), never Tier A, each naming a process that proves exactly that key in the same run; the 4 Dropbear servers are self-proven (AES-CTR and MAC key per direction from their own `key_context` halves, memory-only) and equal their clients without binding. All 23 in-image SSH ends (those 18, the clients and servers of the main OpenSSH and Dropbear sessions, and the acquisition `sshd`) give proven rows: v2b 9 by the KDF, 13 memory-only, 1 `peer-bound`; v2c 10, 13, 0 | captures v2b, v2c | guest ground truth (sidecar `ssh_tier_a`, `siblings.*` keys); self-consistency (client and server) | 4 of 4 passed, both trees |
| Exported packets: `--dump-packets DIR` / `--dump-pcap FILE` of `memdiver.ssh` (v2b 48, v2c 49 packets, of which 12 per capture are mode A/C packets of the four Dropbear sibling servers, verified by their memory-proven HMAC-SHA256 key) and `linux.wireguard` (v2b 9, v2c 7, each with the send and the recv key label) re-verify from the written files alone: the Poly1305 tag (OpenSSH ChaCha), the WireGuard AEAD tag or the HMAC-SHA256 is recomputed from `<n>.wire.bin` with `cryptography`, using only the keys of the plugin's own `--export` of the same run (never the ground truth). No key bytes (raw, hex, or an 8-byte prefix) appear in any exported file or the pcapng; the pcapng holds one block per packet (WireGuard: the inner IP packet and the wire frame) plus the labelled synthetic SSH banners, and carries the synthetic-framing label. `tshark`, when on `PATH`, only checks that the file opens and counts the same frames (skipped with a reason otherwise); no pcap is an input to any verdict. A second run into the same paths gives `refused` rows and exit 0 (nothing is overwritten) | captures v2b, v2c | the written files themselves (independent tag recomputation); the plugin's own `--export` keys | 8 of 8 passed, both trees |
| SSH session keys on 21 acquisition images (optional, private corpus): every proven row belongs to an `sshd` / `sshd-session` child of `sshd` (the live acquisition session, from `linux.pslist`), and the proven-row count and oracle per image and tree are pinned as measured: 2 rows, one per direction, on 18 images (`oracle:packet-residue` on CentOS 7, Ubuntu 18.04, Alma 8, Debian 10 and Ubuntu 20.04, `oracle:derived-state` on the rest, AES-128-GCM on Tumbleweed); 0 on the two images without a session. Each proven row is then re-verified independently with `cryptography` alone, on its process's `memdiver.extract` slice: a cached ChaCha20 block next to each key half, or a tag-valid ChaCha20-Poly1305 / AES-GCM packet, while a one-bit-off key matches nothing. Two images where the check is vacuous skip as named known limits; they are not passes (see [Known Limits](#known-limits)) | 21 private acquisition images | self-consistency plus the independent re-check; no guest ground truth (the images' own keys are not recorded) | 38 passed, 4 skipped (known limits), both trees |
| Traffic decryption (optional, `MEMDIVER_TRAFFIC_CORPUS`): `memdiver.ssh.SSHKeys --export wireshark` on the v2f image, without `--pid` (every process), writes a key log with which stock TShark 4.6.7 decrypts 9 of the 11 TCP connections of the capture's `ssh_lo.pcap`: 59 frames (64 SSH messages), every MAC `Good`, 0 bad. Without the key log no frame is decrypted. The two OpenSSH and Dropbear sessions that negotiate `chacha20-poly1305` with `sntrup761` stay encrypted, because stock Wireshark takes no key log for that key exchange. TShark runs on the host, else in a Docker image; without either the check skips | capture v2f and its wire capture | the wire capture (Wireshark's MAC check) | 2 of 2 passed, both trees (individual run of 2026-11-30, 145 to 156 s) |

### wireguard-go (`memdiver.wireguard_go`)

[check: image and packets](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6781) · [check: held-out run](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L7159)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| The in-repo slice gives the static key, the peer and the ephemeral proven, and both transport keys `oracle:packet-residue` (`O_pkt`: a data message in the slice whose Poly1305 tag the key reproduces, Detail `O_pkt(recv+send)`), all equal to `samples.json` at their addresses; the transport JSON holds key bytes exactly for the proven directions; `--no-packet-residue` makes both transport rows `unverified` and leaves every other row unchanged. With `MEMDIVER_WG_GO_CORPUS`, on every archive run (`post_active` dump) the static key and the peer are proven and equal the in-process keylog, no row is `rejected`, and the send and receive rows are the keylog's `WG_SEND_KEY_EPOCH0` / `WG_RECV_KEY_EPOCH0`, each `oracle:packet-residue` (none unverified, rejected or conflict). Without keylogs (the layout prepared for publication) the found keys are compared with each run's residency report instead: the first 16 hex digits of each key's SHA-256 equal the report's for the same secret | samples, wireguard-go archive | build-time keylog (in-repo slice, also its build-time verdicts and addresses); in-process keylogs, or the residency reports written from them (archive) | 22 of 22 passed, both trees; individual runs of 2026-11-30 on the archive with keylogs, on the keylog-free layout and on the redacted dumps: 22 of 22 each |
| Preshared key on real data: the PSK slice gives static, peer, ephemeral and `preshared` rows, the last two `oracle:noise-chaining-key`, each equal to `samples.json`; the keylog has `PRESHARED_KEY` right after the ephemeral line | samples | build-time keylog (also its build-time verdicts and addresses) | 2 of 2 passed, both trees |
| wireguard-go on a full image (optional, `MEMDIVER_TRAFFIC_CORPUS`): `memdiver.wireguard_go --export keylog` on the v2g image (two daemons, kernel module not loaded). Per daemon the static key is `oracle:x25519-pubkey` and the peer key `oracle:x25519-dh-consistency`, both equal to the sidecar; the preshared key is `bound:peer-handshake` and equal to the sidecar's; the 4 transport rows (send and receive, current and previous) are `oracle:packet-residue`, 8 in all, and per slot one daemon's send key is the other's receive key. The exported transport keys open 490 of the 1661 type-4 packets of `wggo_gtgvA.pcap`, decrypted as in the kernel WireGuard traffic check. Negative control: `linux.wireguard` gives 0 rows on this image | capture v2g and its wire capture | guest ground truth (`wg show`, sidecar); the wire capture | 2 of 2 passed, both trees (individual run of 2026-11-30, 78.6 to 80.3 s) |
| Blind discovery and synthesis over N dumps (optional, `MEMDIVER_WG_GO_CORPUS`; MemDiver only): per role, the `post_active` dumps of the five archive runs, converted to `.msl`, go to `memdiver vol3 discover` with the WireGuard packet-residue oracle and `--synthesize`, given no key. The verdict is `recovered`, and every member proves exactly its epoch-0 send and receive keys by packet residue. The plugin, learned on four runs, proves the held-out fifth run in the synthesis, and under each tree's `vol` on the held-out `.msl` gives exactly those 2 keys proven (`oracle:packet-residue`). Run on the keylog-free layout, scored against the residency reports | wireguard-go archive (5 runs, both roles) | in-process keylogs through the residency reports (scoring only) | 6 of 6 passed: 2 discovery rows (280 to 286 s), 4 plugin rows (2.5 to 3.0 s), both trees (individual run of 2026-11-30) |

### Process sharing, siblings and extraction

[check: page sharing and sibling recall](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L2804) · [check: extraction parity](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L4272)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| `memdiver.page_sharing.PageSharing` on v2b (4-level) and v2c (5-level; the same 17 sibling members and 38 ground-truth secret pages, other PIDs and keys), each against its own sidecar: `--pid <the 17 sibling members> --group` gives exactly the sidecar's three groups (Dropbear `forked`, gocryptfs `independent`, OpenSSH `mixed`) with the sidecar's build-ids; per member `PrivateDirtyKB` equals the guest's `smaps_rollup` Private_Dirty and `RssKB` equals Rss plus the 4 kB `[vvar]` page; all 38 ground-truth secret pages lie in a private run of `--dump`'s `pagesharing.json`; `--comm dropbear sshd gocryptfs --group` puts every sidecar member in exactly one group, and each sidecar group's members together in a group of the sidecar's shape and build-id, split into family groups (the capture's earlier Dropbear and sshd instances are their own `single` / `forked` groups). Shapes come from kernel evidence of fork lineage (`mm->exe_file`, shared `anon_vma` roots) through the rule set MemDiver's `image.siblings` shares. On both captures MemDiver's in-process walk (`memdiver.core.image.page_sharing`) also puts every ground-truth secret page at the kernel's own PFN with class `private_dirty`, and each member's `Private_Dirty` equals the guest's `smaps_rollup` exactly | captures v2b, v2c | guest ground truth (sidecar `siblings[]`, `smaps_rollup`, page frames) | 8 of 8 passed, both trees |
| `memdiver.page_sharing --comm lineage_idle --pairs`: the nine members of the four lineage cases give exactly the 36 member pairs, each with the sidecar's `expected_relation` (forked = `same_exec`, independent = `different_exec`) and a deciding evidence (`DecidedBy` not `none`) | capture v2c | guest ground truth `lineage_cases[]` | 2 of 2 passed, both trees |
| `memdiver.page_sharing --patched-code` over every process of the image. The capture runs 3 processes of one gcc-built binary (sidecar `patched_code[]`). The hook process (5-byte `jmp rel32` written after `mprotect`) and the int3 process (ptrace `0xCC`) each give exactly one `patched` row, at the sidecar's page VA and file offset, and its `PatchedRanges`, `Bytes` and `Hexdump` equal the sidecar's `differing_offsets` and its original and memory bytes. The untouched control process and every other process give no `patched` row. Captures v2b and v2c, which have no planted patch, give no `patched` row at all. For the 3 processes, `PssKB` is within 8 kB of the guest's `smaps_rollup` Pss and `PrivateDirtyKB` equals Private_Dirty exactly. Pss of shared page-cache pages is 4096 / mapcount, and the mapcounts change between the guest's read and the dump (measured: -6 kB on all 3, while the anonymous part matches exactly) | captures v2d, v2b, v2c | guest ground truth (sidecar `patched_code[]`, `smaps_rollup`) | 8 of 8 passed, both trees |
| The sibling differential ranks the ground-truth keys without using them. MemDiver's `analysis.sibling_diff` with its defaults (module-relative alignment plus pointer propagation for every group shape, private frames) runs over each sidecar group's members (Dropbear and OpenSSH sessions, gocryptfs daemons); for every member, every ground-truth key is overlapped by a ranked candidate, and the best rank per group and key kind is within 1 of the published rank table below (not a universal top 10: v2c gocryptfs ranks 11). Reversing the member order gives identical ranks. The ground truth is read only to score the finished ranking | captures v2b, v2c | guest ground truth (sidecar `siblings[].frames`), for scoring only | 2 of 2 passed, MemDiver only (no `vol`) |
| Learn inside one image, prove on an unseen sibling. `synthesize_vol3_plugin` learns from `.mdview` process views of some siblings and proves the held-out one in the full image with `--pid`, through the real `vol` of each tree. gocryptfs on v2b: 3 rotations, each learned on 2 daemons and proven on the third with `oracle:gocryptfs-gcm` against that daemon's vault, recovered from the image's own page cache; `held_out` true (artefact proof). Dropbear and OpenSSH on v2b: one multi-key plugin per implementation (`keys_kind="ssh"`) learned on 3 sessions proves all 4 labels (`enc_c2s`, `enc_s2c`, `mac_c2s`, `mac_s2c`) of the 4th from memory alone (`derived-state` or `packet-residue`). Cross-image: the v2b-learned gocryptfs plugin proves a v2c daemon's key with that daemon's page-cache vault, and the Dropbear and OpenSSH plugins prove all 4 labels of all 4 v2c sessions from memory alone, each equal to the v2c sidecar key. Every plugin is synthesized once per tree and reused across rows. gocryptfs is also proven from memory alone: the same 3 v2b rotations and the v2b-learned plugin on v2c, learned on keys only (no vault), prove each held-out daemon's key with `oracle:derived-state` chain `hkdf-sha256` (its PRK midstates, content and EME keys and their AES schedules in that process), with no `--oracle-sample` | captures v2b, v2c | guest ground truth (sidecar keys: learning input, held-out row filter, final comparison) | 16 of 16 passed, both trees |
| The Volatility plugin `memdiver.sibling_diff.SiblingDiff` reproduces the differential ranks under stock `vol`, run with `--comm dropbear`, `--comm sshd` and `--comm gocryptfs`: the best rank of a ranked row that overlaps each ground-truth key, taken for the worst member of the group, is within 1 of the rank table (v2b Dropbear 4 / 5, OpenSSH 2 / 6 / 7 / 8, gocryptfs 5; v2c Dropbear 6 / 9, OpenSSH 2 / 3 / 5 / 7). v2c gocryptfs is pinned to 8: `--comm gocryptfs` selects 4 members (the 3 daemons the sidecar records plus a fourth gocryptfs process), and the library gives the same 8 for that selection; the table's 11 uses the 3 recorded daemons. No row is `refused`, and the ranked rows (rank, PID, VA, length) of 2.27.0 equal those of 2.28.2. The ground truth is read only to score the finished rows | captures v2b, v2c | guest ground truth (sidecar `siblings[].frames`), for scoring only | 4 of 4 passed, both trees |
| `memdiver.extract.Extract` writes a per-process `.msl` from a full image under stock `vol`: on v2b, for the OpenSSH post-auth sshd and the Dropbear session (PIDs from the sidecar and the image's own `memdiver.ssh` rows), the row is `written` and `msl.verify` says `valid`. The two trees' slices hold the same memory: a digest over every region (base, size, page-state runs) and every captured run's bytes is equal (the files themselves differ by uuid and timestamps, so no file hash), and every captured run's bytes equal the image's process view at those VAs. `memdiver.ssh` on the slice (no ISF) gives the same set of (key, cipher, tier) as `memdiver.ssh --pid` on the image; direction, role, proof and scope columns are not compared | capture v2b | the image's own process view; `memdiver.ssh --pid` on the image | 4 of 4 passed, both trees |

Sibling differential ranks. Each cell is the best rank of a candidate that overlaps the ground-truth key, taken for the worst member of the group (all members measured the same), with `analysis.sibling_diff` defaults; each rank may move by 1. Measured on 2026-11-13.

| Capture | Dropbear (4 sessions) | OpenSSH (4 sessions) | gocryptfs (3 daemons) |
|---|---|---|---|
| v2b, 4-level | `mac_s2c` 4, `mac_c2s` 5 | `enc_s2c` 2, `enc_c2s` 6, `mac_s2c` 7, `mac_c2s` 8 | master key 5 |
| v2c, 5-level | `mac_c2s` 6, `mac_s2c` 9 | `mac_s2c` 2, `enc_c2s` 3, `mac_c2s` 5, `enc_s2c` 7 | master key 11 |

Dropbear's encryption keys are not ranked because the sidecar records page frames only for its MAC keys. The v2c gocryptfs key is the one key outside the top 10: freed residue slots of the key's span outrank it.

### Protocol-blind scan and blind discovery

[check: session keys](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L5154) · [check: held-out process and second image](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L5738) · [check: held-out slice](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L7047)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| `memdiver.keyscan.KeyScan`, the protocol-blind AES and ChaCha20 sweep (memory-only proof class D, role unknown). The OpenSSH server's post-auth `sshd` session process and the Dropbear server's session process each prove exactly the 4 ChaCha20 key halves that `memdiver.ssh` proves for the same PID in the same run (the sidecar holds no ChaCha session key, so the reference is the memory-only ChaCha proofs above). Each of the 4 OpenSSH sibling `sshd` and 4 Dropbear sibling server processes (their clients are Paramiko) proves exactly its own c2s and its own s2c AES key (natural schedule for OpenSSL, word-swapped for libtomcrypt), and together all 8 of each group's sidecar `siblings.<group>-<n>.enc_{c2s,s2c}` keys. A process without crypto (`agetty`) gives no key row. A random 1 MiB `.msl` gives 0 proven rows, while the same buffer with one planted AES-256 schedule gives exactly that key (so the empty result is not a scan that cannot see). Under a bare `vol` (skipped when unset) the in-repo libssh sample (5 proven, 1 test-vector) and wolfSSH sample (2 proven, word-swapped) prove both AES cipher keys C and D of `samples.json`. Rows never hold key bytes | captures v2b, v2c; in-repo samples | guest ground truth (sidecar `siblings.*`, `samples.json`); `memdiver.ssh`'s ChaCha proofs | 12 of 12 passed, both trees and bare `vol` |
| Blind discovery with `memdiver.discover.Discover`, described in detail below | captures v2b, v2c | guest ground truth (sidecar keys and `.conf` salts, scoring only); an independent AES-256 key expansion over the image's process view | 18 of 18 passed, both trees |
| Blind discovery and synthesis over N slices (optional, `MEMDIVER_SSH_CORPUS`; MemDiver only): `memdiver vol3 discover --residue --synthesize --hold-out` over the five libssh 0.10.6 client sessions, given no key. The verdict is `recovered`, every member proves the ground-truth keys C, D, E and F (other proven keys are not scored), and the synthesis (15 labels, learned on four sessions) proves the held-out fifth. The synthesized plugin under each tree's `vol` on the fifth slice proves C, D, E and F by `derived-state` or `packet-residue` (13 proven rows of 13) | SSH corpus (5 libssh sessions) | `gt.json` (the Paramiko peer's key-derivation hook; scoring only) | 3 of 3 passed: discovery 65.5 s, plugin 7.3 to 7.6 s, both trees (individual run of 2026-11-30) |

Blind discovery. `memdiver.discover.Discover` runs the sibling differential, then a memory-only oracle on each candidate window, then reports proven keys and writes a plugin. There is one run per capture, group and tree, and its only input is the process name (`--comm sshd`; `--comm dropbear --residue`; `--comm gocryptfs`). No ground truth enters the run; the sidecar only scores its rows afterwards (each row carries a `key_id`, a SHA-256 prefix, never key bytes).

| Capture | OpenSSH | Dropbear | gocryptfs master keys |
|---|---|---|---|
| v2b | 16 of 16 | 16 of 16 | 4 of 4 |
| v2c | 16 of 16 | 16 of 16 | 4 of 4 |

The v2c Dropbear result has a history. With the capped residue pass alone (before 2026-11-20) v2c Dropbear was 12 of 16: every session's `mac_s2c` was missing, because Dropbear's MAC keys are proven only by packet residue, which sweeps the top 8 ranked regions, and the differential ranks that key 9th on v2c (deterministic: the same 12 under load and alone). Since 2026-11-20 the residue completion (`engine.candidate_oracle`, on by default) is in place, and 16 of 16 is required. After the top-8 residue pass a session has 2 proven cipher keys and 1 MAC key, so the MAC-length windows past the cap are tried in rank order until the counts balance; the first one, rank 9, is `mac_s2c`, proven by mode C with the `enc_s2c` key's residue (`pr:ssh@r9+0/32`). v2b is unchanged (2 and 2, no completion). Re-measured: 16 rows passed in 45 min (v2c Dropbear 131 s / 136 s against 124 s / 125 s before), 0 false everywhere.

A proven key counts as false unless one of two conditions holds. Either its bytes (as stored, word-swapped, or zero-padded to the row length) are a target key or another named live key of its own member, recomputed from the sidecar (SSH keys A to F; for gocryptfs the HKDF content and EME keys and the PRK of the master key, the all-zero HKDF salt, the scrypt key-encryption key from the sidecar password and the vault's `.conf` salt, and its HKDF children). Or that member's process view holds, at the row's VA, the key followed by its full AES-256 schedule, re-expanded by the test's own FIPS-197 code (OpenSSH: 3 such live AES keys of unknown role per session, label `ks:aes`). Under this rule false proven is 0. The gocryptfs runs also prove the all-zero HKDF salt as an HMAC key (`ds:hmac-sha256`), and these rows count as that one live key. Before 2026-11-30 it was proven at every all-zero window (9,080 rows on v2b, 24,193 on v2c); since the proof rows are de-duplicated it gives 8 rows on v2b and 13 on v2c, and a gocryptfs run gives 28 key rows in all on v2b and 31 on v2c (individual rerun of the 18 discovery rows on 2026-11-30: all passed, 0 false, 55 min). The key and verdict rows of 2.27.0 equal those of 2.28.2.

Synthesis from the blind keys (Dropbear, OpenSSH and gocryptfs, in the stock v2b run with `--synthesize-dir`): the plugin is `written`, learned on 3 sessions, and proves the held-out 4th in the full image (the synthesis's own oracle proof, not scored against the sidecar); the same file under each tree proves all 16 sidecar keys of the 4 v2c sessions from memory alone (`derived-state`, plus `packet-residue` for Dropbear), 0 false. Until 2026-11-20 gocryptfs synthesis was refused: its proven slots need a multi-key plugin, which needed module-rooted pointer paths, and none reaches the Go-heap keys. Since 2026-11-20 (per-label fallbacks, `architect.vol3_recipe_multikey`) a label without a module-rooted path falls back to a value-rooted path (a live heap object type-tagged by a pointer into the binary's read-only data) and then to a labelled anchor. The gocryptfs plugin (learned on 9945/11970/12011, 185,610 bytes) finds the content and EME keys by value-rooted paths and the master key (two copies, labels `key_1` / `key_2`) by one anchor; it proves held-out 12056 in the full image and, under each tree, the master key of all 4 v2c members (4 of 4, `derived-state` only, 0 false). Measured cost of the 18 rows: 54 min 42 s (the stock v2b gocryptfs run with synthesis 573 s against 227 s without it under 2.28.2; the cross-image rows 13 s each).

### gocryptfs (`memdiver.gocryptfs`) and plugin scoring

[check: vault proof](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6553) · [check: plugin scores](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L3940)

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| `memdiver.gocryptfs.GocryptfsKeys` (Go itab locator: `pcHeader` -> `firstmoduledata` -> itabs by type name -> `cipher.AEAD` / `cipher.Block` interface values; no symbols for the Go binary): one run without `--pid` (default comm `gocryptfs`), given the vaults of all four gocryptfs daemons (the ground-truth daemon's cipher directory from `<stem>.containers.tar`; each of the three sibling daemons' from the image's own page cache: a content file, `gocryptfs.conf` and the root `gocryptfs.diriv`). Per daemon exactly its two keys are proven, 8 proven rows per capture: the EME filename key (`aes`, `oracle:gocryptfs-eme-names`) and the content key (AES-256-GCM or XChaCha20-Poly1305 per the sidecar, `oracle:gocryptfs-content`), each by its own daemon's vault, Scope `process:<pid>`, and both byte-equal to the test's own HKDF-SHA256 of that daemon's sidecar master key. No other row is proven, and the proven rows under 2.28.2 equal those under 2.27.0. A unit control checks the test's HKDF against RFC 5869 (A.3) and that a one-bit-off key, a wrong role verdict or an extra proven copy fails the comparison. Subset run of 2026-11-29: 4 rows (2 captures x 2 trees), 4 passed, 0 failed, 685 s; plugin run 74.7 to 75.8 s per row; the vaults are built once per capture with stock `vol` (191 to 193 s) and shared by both trees | captures v2b, v2c (including `containers.tar`) | guest ground truth (sidecar master keys, HKDF-derived by the test); the daemons' own vaults | 4 of 4 passed, both trees |
| The plugin scorer is honest: `linux.dmcrypt` on the v1 4-level capture gives recall 1.0 and 0 false rows against the sidecar's volume keys; the gocryptfs sample plugin on v2b (positive control) gives recall 1.0; a copy with its key offset shifted by 8 bytes gives recall 0.0 with exit `ok` and no exception. Holds on every tree present | captures v1 4-level, v2b | guest ground truth (sidecar) | 3 of 3 passed, 2.27.0 |
| Plugin matrix, public subset (`scripts/vol3_matrix.py`): every MemDiver plugin on the six public captures: every cell is a pass or a named refusal (no traceback, unexplained exit, timeout or silent empty result), and no `proven` row on a capture whose sidecar lacks the plugin's target feature (negative controls). The 21-image corpus stays out of this check; see [COMPATIBILITY](COMPATIBILITY.md) | captures v1, v1 LA57, v2b, v2c, v2d, v2e | sidecar feature lists (negative controls) | 2 of 2 passed, both trees |

### Windows OpenSSH client (optional datasets)

[check: image-only synthesis and held-out verification](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6850) · [check: held-out minidump](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6201) · [check: same plugin on the image](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L6261)

These checks are keyed on `MEMDIVER_WINDOWS_CORPUS` and, for the image rows, `MEMDIVER_WINDOWS_IMAGE` and `MEMDIVER_WINDOWS_IMAGE_AES`. The Windows 10 ChaCha set (`win10_x64/` and its image) was redacted for the Windows record (`<ZENODO_DOI_WINDOWS>`); the Windows 11 dumps and the Windows 10 AES set are private. The rows skip with their reason when the variables are unset; a missing dump is a corpus gap only when a variable is set. Every minidump is converted with `memdiver import` to a `.msl` first, and every key is pinned by its SHA-256, never as bytes.

| What was checked | Data | Checked against | Final run |
|---|---|---|---|
| Windows 11 ARM64, segment heap. `memdiver.ssh` proves exactly the pinned keys of both directions from memory alone (`oracle:packet-residue` for ChaCha20-Poly1305, `oracle:derived-state` for AES and HMAC-SHA2-256). Each proven row is re-verified independently (`cryptography` for ChaCha20 and Poly1305; the test's own SHA-256, checked against `hashlib`, and FIPS-197 key schedule for the resident AES schedules and HMAC midstates), and a one-bit-off key matches nothing, in the re-check and in MemDiver's own oracle. A plugin synthesized from the other two dumps of a cipher set proves the held-out dump's two encryption keys; the plugin held out from a set's first dump proves nothing on a dump of the other set | 6 private Windows 11 ARM64 minidumps | self-consistency plus the independent re-check; no guest ground truth (no keylog was captured) | 24 of 24 passed, both trees |
| Windows 10 x64 22H2, NT heap with an active LFH, `chacha20-poly1305@openssh.com`. On each imported `.msl`, `memdiver.ssh` proves the pinned keys of both directions by `oracle:packet-residue`, with the same re-check and one-bit-off controls as on Windows 11, and a plugin learned on the other three proves the held-out dump's two keys. `memdiver vol3 discover --residue` over the four slices, given no key, proves exactly each member's two pinned keys (8 of 8, by packet residue; MemDiver only, no `vol`). On the full raw image: stock `windows.pslist` lists the four `ssh.exe` PIDs, `memdiver.ssh --pid P` proves each process's two pinned keys (Scope `process:P`), and the plugin learned on the other three minidumps proves the held-out process's two keys with `--pid` on the image. Rerun individually on 2026-11-30 on the redacted copy prepared for publication (`windows.pslist` lists 154 processes): 27 of 27 passed, 475 s | 4 private Windows 10 x64 minidumps; 1 private Windows 10 x64 raw image | self-consistency plus the independent re-check; no guest ground truth (no keylog was captured) | part of 54 of 54 passed, both trees and MemDiver; 27 of 27 on the redacted bytes |
| Windows 10 x64, second capture (added 2026-11-29): four `ssh.exe` minidumps under `win10_x64_aes/` (`aes256-ctr` + `hmac-sha2-256`, both directions) and their own raw image. On each imported `.msl`, `memdiver.ssh` proves the four pinned keys (both encryption and both HMAC keys) by `oracle:derived-state`, with the Windows 11 re-check (resident FIPS-197 AES-256 schedule, HMAC midstates) and one-bit-off controls. A plugin learned on the other three (`value_path` locator; at most 226,219 bytes, under the 262,144-byte cap) proves the held-out dump's two encryption keys; the one held out from the first dump proves nothing (0 of 8 rows) on a ChaCha x64 slice. `memdiver vol3 discover --residue`, given no key, proves exactly 14 keys: all 8 encryption keys plus both HMAC keys of three of the four dumps, none foreign (10 keys in the final run; since the proof rows are de-duplicated, rerun individually on 2026-11-30: 14 keys in 20 rows, 326 s). On the AES image: `windows.pslist` (155 processes) lists the four PIDs, `memdiver.ssh --pid P` proves 4 of 4 per PID, and each held-out plugin proves its process's two encryption keys with `--pid`. Subset run of 2026-11-29: 27 rows, all passed on 2.27.0 and 2.28.2 (with the 27 ChaCha rows: 54 passed, 699 s); per-dump proof 1.7 to 5.9 s, held-out 1.8 to 2.1 s (33 s with the control), discover 104 to 106 s, image rows 10.5 to 11.1 s and 1.0 s per held-out PID | 4 private Windows 10 x64 minidumps; 1 private Windows 10 x64 raw image | self-consistency plus the independent re-check; no guest ground truth (no keylog was captured) | part of 54 of 54 passed, both trees and MemDiver |
| Windows image alone, no minidump (optional, `MEMDIVER_WINDOWS_IMAGE`; MemDiver only): `memdiver vol3 discover --image <raw> --comm ssh.exe --synthesize --hold-out 5996` with the Windows ISF, given no key. The verdict is `recovered`, and each of the four `ssh.exe` processes proves exactly its two pinned ChaCha keys by packet residue (8 keys). The synthesis, learned on the other three processes, proves both keys of the held-out process | 1 private Windows 10 x64 raw image | the pinned keys of the minidump checks (self-consistency; no keylog exists) | 1 of 1 passed, 128.4 s (individual run of 2026-11-30) |

(mount-proof-c-mount1)=
### Mount proof

[check: containers and files](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py#L2733)

<a id="mount-proof-c-mount1"></a>

A proven key is confirmed by an oracle; opening the real encrypted data with it is the stronger check. [`tools/vol3_capture/mount_proof.sh`](https://github.com/MemorySlice/MemDiver/blob/main/tools/vol3_capture/mount_proof.sh) runs the plugins on the v2b image and, in Docker, opens the capture's real encrypted containers with only the keys the plugins exported. The script compares the extracted files with `samples.sha256`, which the guest wrote when it created the files. The checksum list is included in `containers.tar`. Each planted file's SHA-256 must equal `samples.sha256`, and no loop device may be left behind.

```bash
# Run the plugins on v2b and open the real containers in Docker (about 200 MB of scratch)
tools/vol3_capture/mount_proof.sh \
  --stem "$MEMDIVER_SECRETS_CORPUS/ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic" \
  --work /path/to/scratch/mount_proof
```

Result on capture v2b, on stock Volatility 2.27.0 (about 2 min 40 s including the plugin runs) and on 2.28.2 (2 min 23 s): 12 methods across 7 targets, 28 of 28 planted files hash-match on both; the `--export dmsetup` and `--export cryptsetup` files of the two versions are byte-identical. The validation suite asserts exactly these 12 rows, each 4 of 4, once per Volatility tree (final run: 2 of 2 passed, both trees).

| Target | Method | Files matched |
|---|---|---|
| LUKS1 (XFS) | kernel `dmsetup` line from `--export dmsetup`; generated `cryptsetup` script from `--export cryptsetup` | 4/4 each |
| LUKS2 (ext4) | kernel `dmsetup` line (master key loaded under the keyring name); generated `cryptsetup` script; unprivileged userspace dm-crypt (`debugfs rdump`) | 4/4 each |
| VeraCrypt (vfat) | kernel `dmsetup` line; generated script (a `dmsetup` replay); unprivileged userspace dm-crypt (`mcopy`) | 4/4 each |
| fscrypt v1 | kernel `FS_IOC_ADD_ENCRYPTION_KEY` with the recovered master key | 4/4 |
| fscrypt v2 | userspace: per-file keys HKDF-expanded from the recovered midstates (the kernel cannot take midstates, and wipes the v2 master key) | 4/4 |
| eCryptfs | userspace: per-file FEKs from `--export fek` (the LinuxKit kernel in Docker has no eCryptfs) | 4/4 |
| gocryptfs | `gocryptfs -ro -masterkey`, key from the synthesized `samples/plugins/memdiver_gocryptfs.py --pid 9908` | 4/4 |

Notes:

- The kernel half runs in a privileged container. It needs a working `docker info`; otherwise the check skips.
- The LUKS2 `dmsetup` line names its key by keyring reference, so a replay must first load the recovered master key under that name. The VeraCrypt replay needs `DM_DISABLE_UDEV=1` in containers.
- The userspace paths use AES from the `cryptography` package and an independent SHA-512, so they do not depend on the plugins' code.
- Run on Volatility 2.27.0 and 2.28.2, on the 4-level v2b capture only. `shellcheck` was not available for the shell scripts.
- The mount proof found no dm-crypt plugin bug. It found a leaked loop device in its own first version, which was fixed.

---

## Results History

| Date | Scope | Result rows | Passed | Failed | Skipped | Checks | Tests | Wall time |
|---|---|---|---|---|---|---|---|---|
| 2026-11-30 (after the final run) | individual runs of the six new checks: SSH and kernel WireGuard traffic decryption on v2f and wireguard-go on v2g; Windows image alone; libssh N-slice discovery; wireguard-go N-dump discovery, both roles | 16 | 16 | 0 | 0 | 6 | | 478 s, 129 s, 81 s, 579 s |
| 2026-11-30 (after the final run) | individual reruns on the data prepared for publication: wireguard-go archive with keylogs, keylog-free and redacted (22 rows each); Windows 10 ChaCha rows on the redacted bytes (27) | 93 | 93 | 0 | 0 | | | 69 s, 62 s, 62 s, 475 s |
| 2026-11-30 (after the final run) | individual rerun after the proof-row de-duplication: blind discovery on v2b and v2c (18) and the two Windows 10 discovery rows (2) | 20 | 20 | 0 | 0 | | | 55 min |
| 2026-11-30 (final, code freeze) | strict mode on 2.27.0, 2.28.2 and bare `vol`, Docker available, acquisition-image corpus, Windows corpus and both Windows images set | 387 | 383 | 0 | 4 (the known-limit images, on both trees) | 52 | 435 | 4 h 55 min |
| 2026-11-29 | subset: Windows 10 AES capture with the ChaCha rows | 54 | 54 | 0 | 0 | | | 699 s |
| 2026-11-29 | subset: `memdiver.gocryptfs` on v2b and v2c | 4 | 4 | 0 | 0 | | | 685 s |
| 2026-11-16 | strict mode on 2.27.0, 2.28.2 and bare `vol`, Docker available, acquisition-image corpus set | 261 | 257 | 0 | 4 (the known-limit images, on both trees) | 45 | 289 | 3 h 36 min |
| 2026-11-15 | strict mode | 219 | 219 | 0 | 0 | 44 | 250 | 2 h 48 min |
| 2026-11-14 | full strict mode on 2.27.0, 2.28.2 and bare `vol`, Docker available | 179 | 179 | 0 | 0 | 39 | 205 | 1 h 55 min (the machine was also running a VM capture) |
| 2026-11-13 | | 124 | | | | | | 30 min 47 s |

In the final run the Windows checks gave 24 rows (Windows 11) and 54 rows (Windows 10), and `memdiver.gocryptfs` 4 rows, all passed. Fresh-install runs on Docker `ubuntu:24.04` and on macOS are recorded in [COMPATIBILITY](COMPATIBILITY.md).

Measured timings quoted in this documentation:

| Figure | Value | Source |
|---|---|---|
| `vol -p vol3plugins -h` | 0.40 to 0.42 s, median 0.41 s (best of three 0.54 s earlier, before the `msl` plugins) | import-hygiene check and log |
| `linux.dmcrypt` on the 4-level capture, stock 2.27 | about 25 s warm | log |
| `linux.wireguard` on the 4-level capture, stock 2.27 | 6.8 to 7.3 s warm | log |
| Stock 2.28.2 cold run | about 74 s (ISF schema validation); 90.7 s for `linux.dmcrypt` on the first cold run | log |
| gocryptfs full-image proof | 74 s cold, 7 s warm | log |
| `memdiver.ssh_hostkeys` on captures v2b and v2c, stock 2.27 | about 11 to 13 s per run on a warm symbol cache (the first run on an image builds the cache: about 80 to 120 s); about 2.3 s on an extracted sshd `.msl` slice (3 proven rows) | log |

---

## Known Limits

The final run skipped 4 rows, all in the optional check on the 21 acquisition images, each on both Volatility trees. They are named in the output and are not passes:

| Image | Reason |
|---|---|
| Ubuntu 22.04, kernel 5.15.0-131, ARM64 | Stock Volatility 3 has no AArch64 layer: no x86 task list, so no session process to prove |
| Arch Linux, kernel 6.19.10 | `vol` lists 0 tasks for this kernel: no process to select, so the check is vacuous |

Other limits visible in the results:

- WireGuard transport keys are proven only when a data message sealed with them is still in memory; the `previous` slot stays `unverified` on v1 4-level, v1 LA57 and v2d. The kernel PSK is `PSK:bound-to-proven-peer`, not oracle-proven.
- `linux.dmcrypt --nosymbols` leaves VeraCrypt's key `unverified`.
- SSH IV rows stay `unverified` and are not asserted. A Paramiko process whose `K` is gone (the v2b server, the corpus client slice) proves nothing on its own.
- The sibling differential is not a universal top 10: the v2c gocryptfs key ranks 11, and Dropbear's encryption keys are not ranked because the sidecar records page frames only for its MAC keys.
- On the Windows 10 AES capture, blind discovery proves 6 of the 8 HMAC keys (2 of 8 before the proof rows were de-duplicated); the fourth dump's two HMAC keys are not recovered.
- Traffic decryption: stock Wireshark decrypts 9 of the 11 SSH connections of v2f; the two `chacha20-poly1305` + `sntrup761` sessions stay encrypted because Wireshark takes no key log for that key exchange. Kernel WireGuard opens 482 of 1661 and wireguard-go 490 of 1661 transport packets: only keypairs still in memory can be exported.
- The six checks added after the final run of 2026-11-30 were run individually, not yet in one full run.
- Pss is compared within 8 kB, because page-cache mapcounts change between the guest's read and the dump.
- The keyring comparison tolerates at most 2 keys garbage-collected before the dump.
- The mount proof runs on the 4-level v2b capture only and needs Docker.
- The acquisition images, Windows 11 dumps and Windows 10 AES set are private. The Windows checks skip when their data is unavailable. These captures have no guest-recorded reference keys.

---

## Appendix: How the Checks Map to the Test Suite

Each row of the result tables corresponds to one named test, or one parametrized group of tests, in [`tests/test_vol3plugins_corpus_gate.py`](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py). The module docstring gives the authoritative wording of every check, and the identifiers in the run's result table point to those tests, so a maintainer can trace any result in this guide to the code that asserts it.
