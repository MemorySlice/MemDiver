# Validation Guide

## Introduction

Every claim in this documentation is checked by an automated gate. A *claim* has an ID, runs a real plugin under a real `vol`, and compares the output with a reference. The column *Checked against* in [the claims table](#the-claims) names that reference, in three kinds:

- **guest ground truth**: data that does **not** come from the plugin: the guest's own `dmsetup table --showkeys`, `wg show all dump`, `/proc/keys`, `smaps_rollup`, the hashes of the files it planted, or the keys the planting script wrote into the capture sidecar before the dump;
- **build-time keylog**: keys an implementation logged in-process while an in-repo sample was made. The verdict labels and addresses stored next to them in `samples.json` were recorded by MemDiver when the sample was built, so for those fields the claim is a regression check, not an independent one;
- **self-consistency**: the plugin's output on one process compared with its output on another, where the capture holds no ground truth for the keys.

`make validate` runs the gate and prints a claim table with one row for **every** claim test (claim, Volatility version, result, seconds, reason), including tests whose setup failed (`ERROR`) or that skipped (with the reason). The table ends with `NOT A FULL VALIDATION` whenever a row did not pass.

## Data

| Data | Size | Where | What it holds |
|---|---|---|---|
| In-repo samples | 2.4 MB | [`samples/`](https://github.com/MemorySlice/MemDiver/tree/main/samples) | gocryptfs aes and xchacha `.msl` slices, a tampered and an encrypted copy, vault oracle samples, libssh and wolfSSH slices, two wireguard-go slices (one with a preshared key), the synthesized plugin; every `.msl` with a SHA-256 integrity chain (verifiable by a bare `vol`); ground truth in `samples.json`, hashes in `SHA256SUMS` |
| Reference capture, x86_64 4-level paging | 4.29 GB LiME plus 64.5 MB ISF | external | Ubuntu 24.04, kernel 6.8.0-136-generic, 4 GiB RAM, ground-truth sidecar `secrets.json` and `secrets.tar.gz`. Planted: LUKS2, LUKS1, VeraCrypt, WireGuard (3 peers, PSK, a rekey, an in-flight handshake), fscrypt v1 and v2, eCryptfs, gocryptfs, OpenSSH and Dropbear sessions; `gaps` is empty |
| Reference capture v2b, 4-level | same size | external | as above, plus three sibling groups (4 forked dropbear sessions, 4 re-exec OpenSSH connections, 3 independent gocryptfs daemons) with per-process page-frame ground truth, plus a derived fscrypt v1 descriptor and a `logon fscrypt:<descriptor>` key, LUKS2 opened with `--link-vk-to-keyring`, a libssh 0.10.6 client against a Paramiko peer (Tier A ground truth), and `containers.tar` (178 MB) with the real encrypted images and 28 sample files for the mount proof |
| Reference capture, 5-level (LA57) | same size | external | the 4-level twin on a CPU model with five-level paging; sidecar records `cpuinfo_la57` true and mappings above 2^47 |
| Reference capture v2c, 5-level (LA57) | same size | external | v2b's secret set, sibling groups and `containers.tar` on five-level paging, plus four process-lineage edge cases (`lineage_cases[]`: L1 ASLR-off unrelated, L2 ASLR-off forked, L3 reparented forked, L4 reparented unrelated; nine processes of one binary whose parent PID and layout point the wrong way) with procfs ground truth for every member pair |
| Reference capture v2d, 4-level | same size | external | the v2 kernel and ISF with two code-patch ground-truth cases and one control (`patched_code[]`: an inline hook written via `mprotect`, a ptrace `int3` breakpoint, an untouched control of the same binary, each with page frame, page-cache frame, original and patched bytes) and two AES-192-XTS dm-crypt volumes (LUKS2 and plain with 4096-byte sectors); no `containers.tar` |
| Reference capture v2e, 4-level | same size | external | the v2 kernel and ISF with Serpent and Twofish dm-crypt volumes (LUKS2 serpent-xts-plain64 and twofish-xts-plain64 with the kernel keyring, plain serpent-cbc-essiv:sha256) and a VeraCrypt AES-Twofish-Serpent cascade opened by cryptsetup as three stacked dm-crypt devices (one sidecar record per layer with `lower_dm` and `cascade_position`); no `containers.tar` |
| SSH capture sessions | | external (`MEMDIVER_SSH_CORPUS`) | `.msl` client slices of Go, libssh, wolfSSH and Paramiko with `gt.json` from the implementations' own hooks |
| wireguard-go archive | 112 dumps | external (`MEMDIVER_WG_GO_CORPUS`) | 4 runs, 2 roles, 14 lifecycle dumps each, with in-process keylogs |
| gocryptfs corpus | 95 sessions | external | used for the synthesis sweep (95 of 95 proven) |

The reference captures were made with the capture rig in [`tools/vol3_capture/`](https://github.com/MemorySlice/MemDiver/tree/main/tools/vol3_capture) (a QEMU guest, a planting script, LiME, `pahole` for layouts). Under TCG emulation on an Apple-silicon host the 4-level capture took 53 minutes and the 5-level one 3 hours 23 minutes. Zenodo record for the five published x86_64 images (v1 4-level, v1 LA57, v2b, a superset of v2, v2c, v2b's content on LA57 plus the lineage cases, and v2d, the code-patch ground truth plus the AES-192-XTS volumes; v2 itself is not published): TODO (maintainer fills in the DOI after upload).

## Running the gate

```bash
make validate
```

This is `python -m pytest -q -p no:cacheprovider -rs tests/test_vol3plugins_corpus_gate.py`.

### Without any corpus

The claims that use only `samples/` and the repository run with no environment variable: `C-MSL1` to `C-MSL4`, `C-SYN1`, `C-IMP1`, `C-SSH1` (in-repo slices) and `C-WGGO1` and `C-WGGO2` (in-repo slices). Every capture-backed claim skips cleanly, with the reason printed in its claim-table row. Nothing fails for want of a corpus, unless `MEMDIVER_CORPUS_REQUIRED=1` is set: then a missing capture file fails its claim, and any FAILED or ERROR claim row fails the run (`STRICT VALIDATION FAILED`, exit 1). `make validate CORPUS_FETCH=1` sets it, so a fetched corpus that lacks a capture can never pass as a green run. Rows skipped because an optional input is not configured (the alt or bare vol tree, the SSH or wireguard-go corpus, Docker for `C-MOUNT1`) stay `skipped` with their reason and keep the exit status 0; the table still ends with `NOT A FULL VALIDATION`. `C-SYN2` needs a bare Volatility (below).

### With the corpora

```bash
export MEMDIVER_SECRETS_CORPUS=/path/to/acquired_secrets     # the x86_64 captures
export MEMDIVER_SSH_CORPUS=/path/to/ssh_corpus               # <session>/gt.json
export MEMDIVER_WG_GO_CORPUS=/path/to/WireGuard/archive      # run_*/<role>/{dumps,keylogs}
export MEMDIVER_VOL3_ALT_VOL_PY=/path/to/volatility3-2.28.2/vol.py   # second tree: every claim runs on both
export MEMDIVER_VOL3_BARE_VOL=/path/to/bare-venv/bin/vol     # vol without MemDiver and without crypto: C-SYN2, C-MSL4 bare part
make validate
```

| Variable | Purpose |
|---|---|
| `MEMDIVER_VOL3_VOL` (or `MEMDIVER_VOL3_BIN`) | the stock `vol` (an executable or a `vol.py`); default: the `vol` beside the interpreter, else on `PATH` |
| `MEMDIVER_VOL3_ALT_VOL_PY` | a second Volatility 3 tree; every claim runs once per tree present |
| `MEMDIVER_VOL3_BARE_VOL` | a `vol` whose Python has neither MemDiver nor a crypto library |
| `MEMDIVER_SECRETS_CORPUS` | directory with `<stem>.{lime,isf.json,secrets.json,secrets.tar.gz}` of the captures (v2b and v2c also `.ps_at_dump.txt` and `.containers.tar`) |
| `MEMDIVER_CORPUS_REQUIRED` | `1`: a capture file missing from `MEMDIVER_SECRETS_CORPUS` fails its claim instead of skipping, and a FAILED or ERROR claim row fails the run; optional-input skips do not (set by `make validate CORPUS_FETCH=1`) |
| `MEMDIVER_SSH_CORPUS`, `MEMDIVER_WG_GO_CORPUS` | the SSH and wireguard-go corpora |
| `MEMDIVER_GOCRYPTFS_CORPUS` | the gocryptfs `.msl` dataset (directory holding `run_0001/`); unit tests only |
| `MEMDIVER_VOL3_ARM64_FORK` | a Volatility 3 tree with an AArch64 layer, for the optional aarch64 capture tests; unit tests only |

Every Volatility run gets a fresh, pre-created `--cache-path`. A bare Volatility is created with `python3 -m venv bare && bare/bin/pip install volatility3`. When `MEMDIVER_VOL3_VOL` points at the bare environment, `C-MSL2` fails on purpose, because the encrypted sample needs MemDiver; `C-MSL1` and `C-MSL3` pass there too, since the samples' SHA-256 chain needs no `blake3`.

The claim table at the end of a run looks like:

```text
claim                        vol              result    seconds  reason
C-DM1                        2.27.0           passed        ...
C-DM1                        2.28.2           passed        ...
C-LA57/dmcrypt               2.27.0           passed        ...
...
claim rows: 179; passed 179
```

A claim with several cases shows the case after a slash: the plugin for `C-LA57`, the capture (`4level`, `la57`, `v2b`, ...) for `C-EC2`, `C-SSH1` and `C-WG4`, the implementation or corpus run for the slice claims.

## The claims

| ID | What passing proves | Data | Checked against |
|---|---|---|---|
| `C-MSL1` | Layer parity: stock `vol` stacks the `.msl` slice, and `regexscan.RegExScan` finds the master key at exactly the addresses where MemDiver's own reader finds it and where `samples.json` says; `msl.info` reports the captured PID, one region and `Integrity valid` | samples | MemDiver's own `.msl` reader; `samples.json` key addresses |
| `C-MSL2` | Encrypted `.msl`: with the key file, the encrypted, zstd-compressed copy gives the same plugin rows (offset, key, proof, scope) as the plaintext slice; without the key no row is proven | samples | the plaintext slice's rows |
| `C-MSL3` | Tamper evidence: one flipped byte makes `msl.info` report `Integrity BROKEN` and the plugin print that copy `rejected`, while the intact copy stays `oracle:gocryptfs-gcm` | samples | the intact copy; the known flipped byte |
| `C-MSL4` | The `msl.*` plugins equal what MemDiver's reader decodes (page-state runs, modules, thread ids, hint count); `msl.verify` says `valid` on intact slices and `tampered` on the tampered one, naming the VAS_MAP block after the modified region. Under a bare `vol` the plugins and `msl.info` (incl. Integrity) give identical rows, and `msl.verify` gives the same `valid` / `tampered` verdicts: the samples' chain is SHA-256, checked stdlib-only | samples | MemDiver's own `.msl` reader |
| `C-SYN1` | Synthesis: a plugin built from the two in-repo slices (aes-gcm and xchacha, one key each) has a `proven` verdict; run under `vol` on each slice it proves exactly that slice's key at exactly its key addresses, scope `msl:<pid>` | samples | build-time keylog (slice keys and addresses in `samples.json`) |
| `C-SYN2` | No-MemDiver path: the committed `samples/plugins/memdiver_gocryptfs.py`, under a stock `vol` with neither MemDiver nor a crypto library (pure-Python oracle), proves both slices' keys | samples, bare vol | build-time keylog (slice keys and addresses in `samples.json`) |
| `C-IMP1` | Import hygiene: no module-level import outside the standard library and `volatility3` in any `vol3plugins/**` file or the sample plugin (AST rule); `vol -p vol3plugins -h` best of three under 1.5 s and lists our plugins; importing every plugin the Volatility way leaves no `memdiver` module loaded | repository | the AST import rule; wall-clock time |
| `C-DM1` | `linux.dmcrypt`: every dm-crypt device of the capture (LUKS1, LUKS2, VeraCrypt) is found and its key equals the guest's ground truth byte for byte; `--export dmsetup` is identical to `dmsetup table --showkeys` | capture | guest ground truth (`dmsetup table --showkeys`, sidecar) |
| `C-DM2` | every key is `proven`: LUKS keys by `O1+O2[+O3]:luks-digest[+evidence]`, VeraCrypt by `O1+O3:<fs\|pagecache-pair>`, never by `O1` alone | capture | guest ground truth (sidecar device types) |
| `C-DM3` | with the built-in offset table hidden (`MEMDIVER_TEST_HIDE_OFFSET_TABLE=1`) the offsets come from the kernel's in-memory BTF and the dmsetup export is still identical | capture | guest ground truth (`dmsetup table --showkeys`) |
| `C-DM4` | `linux.dmcrypt --nosymbols` (no device-mapper walk, the physical layer only): both LUKS keys `proven` by `O1+O2:luks-digest` against the LUKS headers found in memory, VeraCrypt's key found but only `unverified`, no other key proven | capture | guest ground truth (sidecar volume keys and device types) |
| `C-DM5` | AES-192-XTS (48-byte keys) on capture v2d: `linux.dmcrypt` proves the LUKS2 volume by `O1+O2+O3:luks-digest+<evidence>` and the plain volume (4096-byte sectors, `iv_large_sectors`) by `O1+O3`, both KeySize 48 and byte-exact, with every other device of v2d still proven and byte-exact; with `--nosymbols` the LUKS2 AES-192 key is `proven` by `O1+O2:luks-digest` | capture | guest ground truth (sidecar volume keys and device types) |
| `C-DM6` | Serpent, Twofish and a cipher cascade on capture v2e: `linux.dmcrypt` proves the LUKS2 serpent-xts and twofish-xts volumes, whose raw keys the kernel keyring wiped and which are rebuilt from the in-memory `serpent_ctx` / `twofish_ctx`, by `O1+O2+O3:luks-digest+<evidence>`; the plain serpent-cbc-essiv volume by `O1+O3`; and all three layers of the VeraCrypt AES-Twofish-Serpent cascade by `O1+O3:<evidence>:cascade(3)` (the bottom layer's ciphertext, decrypted through every layer, equals the top layer's page cache). Every key is byte-exact and every other device of v2e stays proven. With `--nosymbols` the LUKS2 serpent and twofish keys are `proven` by `O1+O2:luks-digest`, and no proven key differs from a volume key | capture | guest ground truth (sidecar volume keys and per-layer `dmsetup table`) |
| `C-WG1` | `linux.wireguard`: both interfaces' private keys, every peer public key, endpoint, allowed IPs and the PSK equal `wg show all dump`; identities and peers `proven`; no guessed offsets | capture | guest ground truth (`wg show all dump`) |
| `C-WG2` | the in-flight handshake is proven through `O_ck`; the PSK is `PSK:bound-to-proven-peer`; every transport row is either `proven` through packet residue (`O_pkt(` in Verified, see `C-WG4`) or `unverified`, never proven any other way and never `conflict` (`test_C_WG2_wireguard_handshake_state`) | capture | guest ground truth (`wg show all dump` handshake times) |
| `C-WG3` | the keylog export follows Wireshark's WireGuard grammar (only the four key types, 44-character base64, a PSK only right after an ephemeral line); static private keys equal the ground truth; the transport JSON (`wireguard.wg-transport.json`) holds a key only where that direction is `proven`, and every key it holds equals the mirror end's opposite-direction key (both tunnel ends are in the image; `test_C_WG3_wireguard_keylog_export`) | capture | guest ground truth (`wg show all dump`); Wireshark's keylog grammar |
| `C-WG4` | kernel WireGuard transport keys proven by packet residue (`O_pkt`) on the six public captures (v1 4-level, v1 LA57, v2b, v2c, v2d, v2e) under each vol tree (`test_C_WG4_transport_keys_proven_by_packet_residue`): every `current` keypair is `proven` in both directions; the `previous` slot's per-direction statuses equal the measured table below; every proven direction is re-verified by the test itself, without the plugin's code: the evidence's physical address is mapped to a file offset through the `.lime` segment headers, the header (type 4, the receiver index: local index for recv, remote index for send; the counter) is read back from the raw file and the Poly1305 tag is recomputed with `cryptography`'s ChaCha20Poly1305; `--no-packet-residue` makes every transport row `unverified` and leaves the identity and handshake rows unchanged; no row is `conflict` | captures v1, v1 LA57, v2b, v2c, v2d, v2e | the capture's own bytes (raw `.lime`) and `cryptography`; the sidecar names the interfaces |
| `C-KR1` | `linux.keyring` reproduces the guest's `/proc/keys` (type and full description of every key; at most 2 keys garbage-collected before the dump; each extra row of the plugin must be a `_ses`, `_uid.N` or `_uid_ses.N` keyring of a login after the guest's snapshot, and the extra rows are printed) and proves the eCryptfs token (`ecryptfs-sig`) whose payload starts with the ground-truth FEKEK | capture | guest ground truth (`/proc/keys`, sidecar FEKEK) |
| `C-KR2` | on capture v2b the `user cryptsetup:<uuid>-d0` key is `proven` by `[dmcrypt-cross]` and equals the sidecar's volume key and the key `linux.dmcrypt` proves; the `logon fscrypt:<descriptor>` key decodes as `struct fscrypt_key`, equals the v1 master key, and its descriptor is `SHA-512(SHA-512(raw))[:8]` (recomputed with `hashlib`) | capture v2b | guest ground truth (sidecar); `hashlib` |
| `C-FS1` | `linux.fscrypt` v1: master key equals the ground truth, proven by per-file key re-derivation against every open inode's schedule | capture | guest ground truth (sidecar master key) |
| `C-FS2` | v2: the exported HKDF HMAC-SHA512 midstates belong to the PRK of the ground-truth key: HMAC computed from them with the capture rig's own SHA-512 equals the standard library's `hmac` keyed with that PRK, and HKDF-Expand from them gives the sidecar's key identifier. No plugin code takes part in the check | capture | guest ground truth (sidecar master key and identifier); stdlib `hmac` and the capture rig's own SHA-512 |
| `C-FS3` | the per-file proof is complete: every decrypted inode of both policies matched, and at least the 4 files the guest planted per policy were checked (`m == n >= 4`); policy, device, filesystem type, modes and flags equal the ground truth; offsets from the ISF | capture | guest ground truth (sidecar policies; 4 planted files per policy) |
| `C-FS4` | v1 descriptor cross-check on capture v2b: `oracle:descriptor+per-file-schedule`, descriptor equals `SHA-512(SHA-512(key))[:8]` and the sidecar | capture v2b | guest ground truth (sidecar); `hashlib` |
| `C-EC1` | `linux.ecryptfs`: exactly the 4 files the guest planted get a row (upper and lower path); every FEK is proven by `oracle:ecryptfs-root-iv+tfm-schedule`; mount point, lower directory and token signature equal the ground truth; the token joins a `keyring proven` row | capture | guest ground truth (sidecar; the 4 planted files) |
| `C-EC2` | tag-3 inside the plugin: on both x86 captures, one row per planted file, and every FEK row ends `+ecryptfs-tag3`; `--export fekek` equals the ground truth; `--export fek` equals the tag-3 packets recovered by stock `linux.pagecache.InodePages --dump` and decrypted with the ground-truth FEKEK | capture | guest ground truth (sidecar FEKEK; the 4 planted files); stock `InodePages --dump`; AES from `cryptography` |
| `C-LA57` | the 5-level twin really uses 5-level paging: its sidecar records 5 page-table levels and mappings above 2^47, and every `task_struct` address that `vol` reports needs more than 48 bits, which no 4-level layer can translate. With `-p vol3plugins`, `linux.pslist` lists at least 100 processes including the gocryptfs daemon, and `linux.dmcrypt` gives the ground-truth keys, all proven. Every kernel plugin (`linux.dmcrypt`, also with offsets from in-memory BTF; `linux.wireguard` JSON and keylog; `linux.keyring`; `linux.fscrypt`; `linux.ecryptfs`; `linux.btf_layouts`; `memdiver.ssh`; `memdiver.page_sharing`; `memdiver.wireguard_go`) runs with the 4-level claims' arguments. Each one passes their ground-truth checks against the 5-level capture's own sidecar and gives the same verdicts as on the 4-level capture: statuses, oracle labels, handshake states, key-type counts, sibling shapes and struct layouts, compared without keys, PIDs, addresses or list order. WireGuard packet residue depends on what each capture caught, so its transport rows are compared only where that is capture-independent: every `current` keypair `proven` by `O_pkt(recv+send)` and, per slot, the keypair count and the non-`O_pkt` checks; every transport row on both captures is proven through `O_pkt` or `unverified`, never `conflict`. Stock plugins work too (`C-LA57/pagecache`): with `-p vol3plugins`, stock `linux.pagecache.Files` lists all 28 files the guest planted under its sidecar's mount points (LUKS2, LUKS1, VeraCrypt, fscrypt v1 and v2, eCryptfs, gocryptfs), while the same run without our plugins exits 0 with 0 rows | capture (4-level and 5-level) | guest ground truth of each capture's own sidecar; the 4-level capture's verdicts |
| `C-SSH1` | `memdiver.ssh.SSHKeys`: in-repo libssh and wolfSSH slices give Tier A `oracle:ssh-kdf-consistency` for all six keys A to F, equal to `samples.json`. Both x86 captures: OpenSSH client and post-auth sshd give Tier B rows with identical keys across the two processes, all `unverified`; Dropbear's Tier C pairs equal its OpenSSH client's keys. With `MEMDIVER_SSH_CORPUS`: every Go, libssh and wolfSSH slice gives Tier A with at least two letters and every proven key equal to the ground truth; Paramiko gives no proven row | samples, capture, SSH corpus | build-time key hooks (in-repo slices, `gt.json`); self-consistency (capture Tier B/C keys; cipher from the sidecar) |
| `C-SSH2` | `memdiver.ssh.SSHKeys --pid` on the x86 v2b full image: the libssh 0.10.6 client gives Tier A for all six keys, byte-equal and equal in length to the sidecar's, with negotiated cipher and MAC names; its Paramiko peer gives no proven row | capture v2b | guest ground truth (sidecar `ssh_tier_a`, from the libssh client's own key hook) |
| `C-WGGO1` | `memdiver.wireguard_go.WireGuardGo`: in-repo slice gives static key, peer, ephemeral proven and both transport keys `oracle:packet-residue` (O_pkt: a data message in the slice whose Poly1305 tag the key reproduces, Detail `O_pkt(recv+send)`), all equal to `samples.json` at their VAs; the transport JSON holds key bytes exactly for the proven directions; `--no-packet-residue` makes both transport rows `unverified` and leaves every other row unchanged; with `MEMDIVER_WG_GO_CORPUS`, on every archive run (`post_active` dump) the static key and the peer are proven and equal the in-process keylog, no row is `rejected`, and the send/receive rows are the keylog's `WG_SEND_KEY_EPOCH0`/`WG_RECV_KEY_EPOCH0`, each `oracle:packet-residue` (none unverified, rejected or conflict) | samples, wireguard-go archive | build-time keylog (in-repo slice, also its build-time verdicts and addresses); in-process keylogs (archive) |
| `C-WGGO2` | preshared key on real data: the PSK slice gives static, peer, ephemeral and `preshared` rows, the last two `oracle:noise-chaining-key`, each equal to `samples.json`; the keylog has `PRESHARED_KEY` right after the ephemeral line | samples | build-time keylog (also its build-time verdicts and addresses) |
| `C-SIB1` | `memdiver.page_sharing.PageSharing` on captures v2b (4-level paging) and v2c (LA57, 5-level paging; the same 17 sibling members and 38 ground-truth secret pages, other pids and keys), each against its own sidecar: `--pid <the 17 sibling members> --group` gives exactly the sidecar's three groups (dropbear `forked`, gocryptfs `independent`, OpenSSH `mixed`) with the sidecar's build-ids; per member `PrivateDirtyKB` equals the guest's `smaps_rollup` Private_Dirty and `RssKB` equals Rss plus the 4 kB `[vvar]` page; all 38 ground-truth secret pages lie in a private run of `--dump`'s `pagesharing.json`; `--comm dropbear sshd gocryptfs --group` puts every sidecar member in exactly one group, and each sidecar group's members together in a group of the sidecar's shape and build-id, split into family groups (the capture's earlier dropbear and sshd instances are their own `single`/`forked` groups); shapes come from kernel evidence of fork lineage (`mm->exe_file`, shared `anon_vma` roots) through the rule set MemDiver's `image.siblings` shares; on both captures MemDiver's in-process walk (`memdiver.core.image.page_sharing`) also puts every ground-truth secret page at the kernel's own PFN with class `private_dirty`, and each member's `Private_Dirty` equals the guest's `smaps_rollup` exactly | captures v2b, v2c | guest ground truth (sidecar `siblings[]`, `smaps_rollup`, page frames) |
| `C-SIB2` | `memdiver.page_sharing --comm lineage_idle --pairs` on capture v2c (5-level paging): the nine members of the four lineage cases give exactly the 36 member pairs, each with the sidecar's `expected_relation` (forked = `same_exec`, independent = `different_exec`) and a deciding evidence (`DecidedBy` not `none`), on every Volatility tree present | capture v2c | guest ground truth `lineage_cases[]` |
| `C-PATCH1` | `memdiver.page_sharing --patched-code` on capture v2d, over every process of the image. The capture runs 3 processes of one gcc-built binary (sidecar `patched_code[]`). The hook process (5-byte `jmp rel32` written after `mprotect`) and the int3 process (ptrace `0xCC`) each give exactly one `patched` row, at the sidecar's page VA and file offset, and its `PatchedRanges`, `Bytes` and `Hexdump` equal the sidecar's `differing_offsets` and its original and memory bytes. The untouched control process and every other process give no `patched` row. Captures v2b and v2c, which have no planted patch, give no `patched` row at all. For the 3 processes, `PssKB` is within 8 kB of the guest's `smaps_rollup` Pss and `PrivateDirtyKB` equals Private_Dirty exactly. Pss of shared page-cache pages is 4096 / mapcount, and the mapcounts change between the guest's read and the dump (measured: -6 kB on all 3, while the anonymous part matches exactly). Checked on every Volatility tree present | captures v2d, v2b, v2c | guest ground truth (sidecar `patched_code[]`, `smaps_rollup`) |
| `C-MOUNT1` | the mount proof below: exactly the 12 (target, method) rows, each matching all 4 planted files, on every Volatility tree present | capture v2b and Docker | guest ground truth (`samples.sha256` of the planted files) |
| `C-SIB3` | The differential ranks the ground-truth keys without using them. MemDiver's `analysis.sibling_diff` with its defaults (module-relative alignment plus pointer propagation for every group shape, private frames) runs over each sidecar group's members (dropbear and OpenSSH sessions, gocryptfs daemons) on captures v2b and v2c; for every member, every ground-truth key is overlapped by a ranked candidate, and the best rank per group and key kind is within 1 of the published rank table below (not a universal top 10: v2c gocryptfs ranks 11). Reversing the member order gives identical ranks. The ground truth is read only to score the finished ranking. MemDiver-side, no `vol` (vol column `memdiver`) | captures v2b, v2c | guest ground truth (sidecar `siblings[].frames`), for scoring only |
| `C-SIB4` | Learn inside one image, prove on an unseen sibling. `synthesize_vol3_plugin` learns from `.mdview` process views of some siblings and proves the held-out one in the full image with `--pid`, through the real `vol` of each tree (stock and 2.28.2). gocryptfs on v2b: 3 rotations, each learned on 2 daemons and proven on the third with `oracle:gocryptfs-gcm` against that daemon's vault, recovered from the image's own page cache; `held_out` true (artefact proof). dropbear and OpenSSH on v2b: one multi-key plugin per implementation (`keys_kind="ssh"`) learned on 3 sessions proves all 4 labels (`enc_c2s`, `enc_s2c`, `mac_c2s`, `mac_s2c`) of the 4th from memory alone (`derived-state` or `packet-residue`). Cross-image: the v2b-learned gocryptfs plugin proves a v2c daemon's key with that daemon's page-cache vault, and the dropbear and OpenSSH plugins prove all 4 labels of all 4 v2c sessions from memory alone, each equal to the v2c sidecar key. Every plugin is synthesized once per tree and reused across rows | captures v2b, v2c | guest ground truth (sidecar keys: learning input, held-out row filter, final comparison) |
| `C-MSL5` | The `.msl` share-class block (a spec-conformant extension segment) on v2b (OpenSSH 11794 and dropbear 11642, each with its sibling group): the block round-trips the in-process classification (`frames.py`) losslessly page for page (class, PFN, smear, possibly-shared) and the private frames read back from the `.msl` equal the view's. The slim reader and stock scanners still read the file (`msl.info` and `msl.verify` valid, `msl.pagemap` gains three share columns, `regexscan` finds `SSH-2.0-`); `msl.verify` integrity holds (segment verified, EoC FileHash ok); one flipped byte in the extension segment is detected (`tampered`, the capture chain still ok, the columns never presented). Under a bare vol (optional) the slim reader verifies a SHA-256 segment with hashlib and skips a BLAKE3 one | capture v2b | `core.image.page_sharing` classification (in-process) |
| `C-REF1` | The referee scores plugins honestly: `linux.dmcrypt` on the 4level capture gives recall 1.0 and 0 false rows against the sidecar's volume keys; the gocryptfs sample plugin on v2b (positive control) gives recall 1.0; a copy with its key offset shifted by 8 bytes gives recall 0.0 with exit `ok` and no exception. Holds on every vol tree present | captures 4level, v2b | guest ground truth (sidecar) |
| `C-ROB1` | Robustness matrix, public subset (`scripts/vol3_matrix.py`): every MemDiver plugin on the six public captures (v1 4-level, v1 LA57, v2b, v2c, v2d, v2e) under each vol tree: every cell is a pass or a named refusal (no traceback, unexplained exit, timeout or silent empty result), and no `proven` row on a capture whose sidecar lacks the plugin's target feature (negative controls). The roughly 20-image corpus stays out of the gate; see [COMPATIBILITY](COMPATIBILITY.md) | captures v1, v1 LA57, v2b, v2c, v2d, v2e | sidecar feature lists (negative controls) |

The authoritative wording of each claim is the docstring of [`tests/test_vol3plugins_corpus_gate.py`](https://github.com/MemorySlice/MemDiver/blob/main/tests/test_vol3plugins_corpus_gate.py).

## Sibling differential ranks (C-SIB3)

`C-SIB3` publishes the ranks themselves. Each cell is the best rank of a candidate that overlaps the ground-truth key, taken for the worst member of the group (all members measured the same) with `analysis.sibling_diff` defaults; the gate allows each rank to move by 1. Measured on 2026-11-13.

| Capture | dropbear (4 sessions) | OpenSSH (4 sessions) | gocryptfs (3 daemons) |
|---|---|---|---|
| v2b, 4-level | `mac_s2c` 4, `mac_c2s` 5 | `enc_s2c` 2, `enc_c2s` 6, `mac_s2c` 7, `mac_c2s` 8 | master key 5 |
| v2c, 5-level | `mac_c2s` 6, `mac_s2c` 9 | `mac_s2c` 2, `enc_c2s` 3, `mac_c2s` 5, `enc_s2c` 7 | master key 11 |

dropbear's encryption keys are not ranked because the sidecar records page frames only for its MAC keys. The v2c gocryptfs key is the one key outside the top 10: freed residue slots of the key's span outrank it.

## WireGuard transport keys by packet residue (C-WG4)

`C-WG4` pins the `previous` slot of each capture, as `send / recv` per interface (gtwgA is the initiator, gtwgB its responder). The `current` slot is `proven` in both directions on every capture. Every packet found is a 96-byte ICMP message the receiver decrypted in place (form `plaintext`). Both tunnel ends are in one image, so one packet proves the recv key of one end and the send key of the other. Measured on 2026-11-13 under vol 2.27.0 and 2.28.2, identical to an independent `cryptography` census of every needle hit.

| Capture | gtwgA `previous` | gtwgB `previous` |
|---|---|---|
| v1 4-level | unverified / unverified | unverified / unverified |
| v1 LA57 | unverified / unverified | unverified / unverified |
| v2b | proven / unverified | unverified / proven |
| v2c | proven / proven | proven / proven |
| v2d | unverified / unverified | unverified / unverified |
| v2e | proven / proven | proven / proven |

## Mount proof (C-MOUNT1)

Proving a key by an oracle is one thing; using it is the strongest check. [`tools/vol3_capture/mount_proof.sh`](https://github.com/MemorySlice/MemDiver/blob/main/tools/vol3_capture/mount_proof.sh) runs the plugins on the capture v2b image and, in Docker, opens the capture's **real** encrypted containers with only the keys the plugins exported. The answer key is `samples.sha256`, which the guest wrote when it planted the files and which ships inside `containers.tar`; no key from the sidecar is used. Each planted file's SHA-256 must equal `samples.sha256`, and no loop device may be left behind.

```bash
tools/vol3_capture/mount_proof.sh \
  --stem "$MEMDIVER_SECRETS_CORPUS/ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic" \
  --work /path/to/scratch/mount_proof        # about 200 MB of scratch
```

Result on capture v2b, on stock Volatility 2.27.0 (about 2 min 40 s including the plugin runs) and on 2.28.2 (2 min 23 s): **12 methods across 7 targets, 28 of 28 planted files hash-match** on both; the `--export dmsetup` and `--export cryptsetup` files of the two versions are byte-identical. The gate (`C-MOUNT1`) asserts exactly these 12 rows, each 4/4, once per Volatility tree.

| Target | Method | Files matched |
|---|---|---|
| LUKS1 (XFS) | kernel `dmsetup` line from `--export dmsetup`; generated `cryptsetup` script from `--export cryptsetup` | 4/4 each |
| LUKS2 (ext4) | kernel `dmsetup` line (master key loaded under the keyring name); generated `cryptsetup` script; unprivileged userspace dm-crypt (`debugfs rdump`) | 4/4 each |
| VeraCrypt (vfat) | kernel `dmsetup` line; generated script (a `dmsetup` replay); unprivileged userspace dm-crypt (`mcopy`) | 4/4 each |
| fscrypt v1 | kernel `FS_IOC_ADD_ENCRYPTION_KEY` with the recovered master key | 4/4 |
| fscrypt v2 | userspace: per-file keys HKDF-expanded from the recovered midstates (the kernel cannot take midstates, and wipes the v2 master key) | 4/4 |
| eCryptfs | userspace: per-file FEKs from `--export fek` (the LinuxKit kernel in Docker has no eCryptfs) | 4/4 |
| gocryptfs | `gocryptfs -ro -masterkey`, key from the synthesized `samples/plugins/memdiver_gocryptfs.py --pid 9908` | 4/4 |

Notes and limits:

- The kernel half runs in a privileged container. It needs a working `docker info`; otherwise the claim skips.
- The LUKS2 `dmsetup` line names its key by keyring reference, so a replay must first load the recovered master key under that name. The VeraCrypt replay needs `DM_DISABLE_UDEV=1` in containers.
- The userspace paths use AES from the `cryptography` package and an independent SHA-512, so they do not depend on the plugins' code.
- Run on Volatility 2.27.0 and 2.28.2, on the 4-level v2b capture only. `shellcheck` was not available for the shell scripts.
- No dm-crypt plugin bug was found by the mount proof; it found a leaked loop device in its own first version, which was fixed.

## How a judge reproduces

1. **Samples only (minutes, no downloads).** `pip install "memdiver[vol]"`, then the commands in [Quick start](README.md#quick-start-on-the-in-repo-samples). To run `make validate` from a clone, install `pip install "memdiver[vol,dev]"` (dev brings pytest, hypothesis, ...; at minimum `pip install "memdiver[vol]" pytest hypothesis`, because `tests/conftest.py` imports hypothesis) and activate the venv first, since the Makefile calls `python` (stock Ubuntu has only `python3`).
2. **Bare Volatility.** Create a venv with only `volatility3`, run the committed plugin against `samples/gocryptfs_aes.msl`: the key is proven with the pure-Python oracle, scope `msl:65219`, and the oracle logs one warning that it uses pure Python. Run the same plugin on the tampered sample: only one proven row.
3. **Kernel plugins.** Fetch the reference captures and run the gate in one step: `make validate CORPUS_FETCH=1 CORPUS_RECORD=<Zenodo record id, URL or DOI> CORPUS_DIR=/path/with/20GB/free` (or `CORPUS_MIRROR=/local/copy/of/the/record` instead of `CORPUS_RECORD`). [`scripts/fetch_contest_corpus.py`](https://github.com/MemorySlice/MemDiver/blob/main/scripts/fetch_contest_corpus.py) downloads the record, refuses it unless all four published captures are complete (including v2b's `containers.tar`) and every file matches `SHA256SUMS` (a corrupt download is fetched once more), decompresses the `.xz` files, lays the captures out under the names the gate expects and prints the `export MEMDIVER_SECRETS_CORPUS=...` line; the gate then runs with `MEMDIVER_CORPUS_REQUIRED=1`, so a missing capture file fails instead of skipping; `VALIDATE_ARGS='-k C_DM1'` runs a subset. Or run one plugin by hand, for example:

```bash
mkdir -p symbols/linux && cp ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic.isf.json symbols/linux/
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline \
    -f ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic.lime linux.dmcrypt
```

   Then compare the `Key` column with `dmsetup_table_showkeys.txt` in `secrets.tar.gz`.
4. **Mount proof.** Needs Docker; see above.

## Measured figures quoted in this documentation

| Figure | Value | Source |
|---|---|---|
| `vol -p vol3plugins -h` | 0.39 to 0.43 s (best of three 0.54 s earlier, before the msl plugins) | gate claim `C-IMP1` and log |
| dmcrypt on the 4-level capture, stock 2.27 | about 25 s warm | log |
| wireguard on the 4-level capture, stock 2.27 | 6.8 to 7.3 s warm | log |
| stock 2.28.2 cold run | about 74 s (ISF schema validation); 90.7 s for `linux.dmcrypt` on the first cold run | log |
| gocryptfs full-image proof | 74 s cold, 7 s warm | log |
| whole gate with every corpus variable set | full strict run of 2026-11-14 on 2.27.0, 2.28.2 and bare vol, Docker available: 179 claim rows (39 claim IDs), 179 passed, 0 failed, 0 skipped, 205 tests, wall time 1 h 55 min (the machine was also running a VM capture; the 124-row run of 2026-11-13 took 30 min 47 s) | log |
