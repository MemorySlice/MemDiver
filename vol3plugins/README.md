# MemDiver Volatility 3 Plugins

Cryptographic key recovery, verification, and plugin synthesis for Linux and Windows memory images and Memory Slices (`.msl`).


## Overview

The plugins recover cryptographic keys from kernel and process memory. Supported targets include encrypted volumes and filesystems, SSH, and WireGuard. For each candidate, the output reports the verification status and explains which check passed or failed, or why verification was not possible. 
Verification checks, called *oracles*, use evidence such as stored key digests, authentication tags, decrypted filesystem structures, or cryptographic relationships within the capture. 
The [output format](#output-format) explains when candidates are marked proven, unverified, or rejected.

MemDiver can also discover keys without knowing their values in advance. It uses differential memory analysis to identify candidates across process dumps of the same program or multiple instances within one memory image. An oracle checks these candidates. 
MemDiver then uses the verified key locations to learn stable byte patterns or pointer paths and generate a reusable Volatility 3 plugin. The generated plugin uses these patterns or paths to locate candidates in subsequent captures and an oracle to verify them. It can be tested on a separate process or capture that was not used to learn those patterns or paths. [Pointer paths](../docs/vol3/POINTER_PATHS.md#why-pointer-paths) explains the method.

The [bundled samples](../samples/README.md) provide runnable examples with reference keys. The [validation guide](VALIDATION.md) documents key verification, decryption examples, and tests of generated plugins on held-out inputs.


The [Memory Slice paper](https://doi.org/10.1145/3848418) describes the format and the original synthesis method which has since then evolved.


## Forensic Applications

| Extracted data | Plugin | Forensic application |
|---|---|---|
| dm-crypt volume keys (LUKS1, LUKS2, plain, VeraCrypt) | `linux.dmcrypt` | Opening encrypted block devices without the passphrase, plus `dmsetup` lines and `cryptsetup` open scripts |
| fscrypt master keys (v1) and HKDF state (v2) | `linux.fscrypt` | Decrypting directory-level encrypted files |
| eCryptfs per-file keys (FEK) and FEKEKs | `linux.ecryptfs` | Decrypting eCryptfs-protected home directories |
| Kernel keyring payloads | `linux.keyring` | Inventory of stored keys, including keyrings `/proc/keys` hides from root |
| Kernel WireGuard static, preshared, ephemeral and transport keys | `linux.wireguard` | Wireshark decryption of captured tunnel traffic and `wg showconf` reconstruction |
| wireguard-go keys (also tailscaled, wireguard-android/apple) | `memdiver.wireguard_go` | The same for userspace WireGuard: identities, peers, PSK and memory-proven transport keys, plus key log export |
| SSH session keys (client and server) | `memdiver.ssh` | Decryption of SSH traffic, plus OpenSSH keylog and Wireshark key log export |
| OpenSSH shielded host and agent keys | `memdiver.ssh_hostkeys` | Recovery of private keys as OpenSSH key files, with `SHA256:` fingerprints |
| gocryptfs master, content and filename keys | `memdiver.gocryptfs` | Mounting a gocryptfs vault read-only with `-masterkey` |
| AES and ChaCha20 keys with resident state | `memdiver.keyscan` | Protocol-blind sweep for live keys of unknown role |
| Keys of an application without a dedicated plugin | `memdiver.discover` | Blind key discovery over several processes or captures of one program, proven by memory-only oracles. `--synthesize-dir` writes a plugin for that program, checked on a held-out process |
| Per-process `.msl` slices | `memdiver.extract` | Preserving the memory of selected processes from a full image as separate evidence files, each with its SHA-256 |
| Ranked candidate regions across sibling processes | `memdiver.sibling_diff` | Narrowing down where per-session secrets live, by comparing processes of one program in one image |
| Per-process page share classes | `memdiver.page_sharing` | Identifying which pages can hold a per-session secret |
| Private copies of code pages | `memdiver.page_sharing --patched-code` | Detecting code modified in place in a running process (hooks, injected patches) |
| `.msl` integrity chain | `msl.verify` | Detection of altered capture bytes (tamper evidence) |

The `memdiver.*` process plugins `ssh`, `ssh_hostkeys`, `wireguard_go`, `gocryptfs`, `keyscan`, `extract` and `discover` also run on Windows x64 full images (select the process with `--pid` or `--comm`, e.g. `--comm ssh.exe`) and on `.msl` slices. See the **Input** column of the [Plugin Overview](#plugin-overview).

## Plugin Overview

Volatility lists 22 plugin classes and the suite includes two stackers. In the tables, **msl** means a `.msl` process slice, **Linux** means a Linux image with matching symbols (ISF), and **Win** means a Windows x64 full image. Use `--pid` or `--comm` to select a process from an image.

### msl: the Memory Slice container

| Plugin | Input | What it recovers or does | Needs MemDiver? |
|---|---|---|---|
| `msl.info.Info` | msl | Format version, OS/arch, PID, capture time, page-state counts, encryption, integrity result | Only for encrypted or compressed `.msl` |
| `msl.vasmap.VasMap` | msl | One row per region: VA range, protection, type, page-state counts, module path | Same |
| `msl.pagemap.PageMap` | msl | Runs of Captured / Failed / Unmapped / NotResident pages, observed or inferred | Same |
| `msl.modules.Modules` | msl | Recorded modules by load address | Same |
| `msl.threads.Threads` | msl | Threads with state, flags and pc/sp/fp | Same |
| `msl.keyhints.KeyHints` | msl | KEY_HINT blocks as VAs. `--dump` writes the hinted bytes | Same |
| `msl.verify.Verify` | msl | Per-block hash-chain check and a final verdict: valid, tampered, invalid structure, incomplete, not verified | Same. A BLAKE3 chain also needs `blake3` |

### linux: kernel plugins

| Plugin | Input | What it recovers or does | Needs MemDiver? |
|---|---|---|---|
| `linux.dmcrypt.DmCrypt` | Linux | dm-crypt volume keys with proof. `--nosymbols` scans physical memory and proves LUKS keys against resident headers | No |
| `linux.wireguard.WireGuard` | Linux | Interfaces, peers, PSKs, in-flight ephemerals, transport keys | No |
| `linux.keyring.Keyring` | Linux | Every key in `key_serial_tree`, decoded payloads, cross-check with `linux.dmcrypt` | No |
| `linux.fscrypt.Fscrypt` | Linux | fscrypt v1 raw keys and v2 HKDF state, checked against inodes | No |
| `linux.ecryptfs.Ecryptfs` | Linux | Per-file FEKs and FEKEKs | No |
| `linux.btf_layouts.BtfLayouts` | Linux | Module struct offsets from the kernel's in-memory BTF. `--export` writes an `--offsets` file | No |

### memdiver: process plugins

| Plugin | Input | What it recovers or does | Needs MemDiver? |
|---|---|---|---|
| `memdiver.ssh.SSHKeys` | msl, Linux, Win | SSH session keys of OpenSSH, Dropbear, libssh, wolfSSH, Paramiko and Go | No |
| `memdiver.ssh_hostkeys.SSHHostKeys` | msl, Linux, Win | OpenSSH (8.1 or later) shielded private keys, unshielded with the in-process pre-key | No |
| `memdiver.wireguard_go.WireGuardGo` | msl, Linux, Win | wireguard-go keys (also tailscaled and wireguard-android/apple) | No |
| `memdiver.gocryptfs.GocryptfsKeys` | msl, Linux, Win | gocryptfs content and EME filename keys via Go itabs, proven against a vault | No |
| `memdiver.keyscan.KeyScan` | msl, Linux, Win | AES-128/192/256 and ChaCha20 keys with adjacent cryptographic state and an unknown protocol role | No |
| `memdiver.page_sharing.PageSharing` | Linux | Pages per process labelled private or shared by physical frame, sibling groups and patched code pages | No |
| `memdiver.sibling_diff.SiblingDiff` | Linux | Candidate regions ranked by a differential over sibling processes of one image | Yes |
| `memdiver.extract.Extract` | Linux, Win | One `.msl` per selected process | Yes |
| `memdiver.discover.Discover` | msl, Linux, Win | Blind run: candidates from differential and key scan, checked by memory-only oracles | Yes |

### Stackers

A stacker is a Volatility 3 automagic that recognises an input file when `vol` opens it and builds the translation layers on top of it, so every plugin reads the file as ordinary memory without extra options. The [MSL layer guide](../docs/vol3/MSL_LAYER.md) describes the `.msl` stacker and the [upstream notes](../docs/vol3/UPSTREAM.md) the LA57 stacker. The [Volatility 3 basics](https://volatility3.readthedocs.io/en/latest/basics.html) explain layers and automagic in general.

| Stacker | Purpose |
|---|---|
| `MslStacker` | Stacks a `.msl` file as the primary layer, so any plugin reads it like memory |
| `LinuxLA57IntelStacker` | 5-level paging (LA57) for x86_64 Linux images, used when Volatility lacks an LA57 layer |


## Requirements

- Volatility 3 2.27 or 2.28 (2.27.0 and 2.28.2 are the tested releases, other 2.x versions are untested).
- MemDiver itself requires Python 3.11 or later.
- The plugin directory imports only the Python standard library and `volatility3` at module level. A bare `vol` (a virtual environment with only `volatility3`) runs every plugin except `memdiver.discover`, `memdiver.extract` and `memdiver.sibling_diff`, which report the missing dependency as a named refusal row.
- Kernel plugins: a Linux memory image and an ISF symbol file for its kernel.
- Optional speed-ups: `cryptography` or `pycryptodome`. Without them, pure-Python primitives give the same results more slowly.

## Installation

Install MemDiver with the image extra for full-memory workflows and point `vol -p` at the installed plugin directory. The extra includes Volatility 3 and pakunoda for reconstructing Linux ISFs.

```bash
pip install "memdiver[image]"

# List the MemDiver plugins
vol -p "$(memdiver vol3 plugin-dir)" -h
```

Plain `pip install memdiver` does not install Volatility 3. Use it when `vol` is already present in the same environment. Without MemDiver, run the plugins from a clone:

```bash
# Use the plugin directory of a clone
git clone https://github.com/MemorySlice/MemDiver
vol -p MemDiver/vol3plugins -f memory.lime linux.dmcrypt
```

The bundled samples (`samples/`) are part of the repository only, not of the wheel. `-p` joins several directories with `;` on every operating system.


## Usage Examples

Kernel commands below use placeholder paths. Process-plugin commands use the bundled samples so that the output blocks are reproducible. Unpack them first with `gunzip -k samples/*.msl.gz`. Long rows are trimmed with `...`, and the public sample keys are shortened.

### Kernel images

```bash
# Every dm-crypt device, its key and proof
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime linux.dmcrypt

# No usable symbols: AES schedules from physical memory, LUKS keys proven by header digest
vol -p "$(memdiver vol3 plugin-dir)" -f memory.lime linux.dmcrypt --nosymbols --verbose

# Lines compatible with `dmsetup table --showkeys`
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime -o out linux.dmcrypt --export dmsetup

# WireGuard interfaces with a Wireshark key log
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime -o out linux.wireguard --export keylog

# Kernel keyring in /proc/keys format
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime -o out linux.keyring --export keyctl

# SSH keys of one process in a full image
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime memdiver.ssh.SSHKeys --pid 1234

# One .msl slice per selected process (needs MemDiver)
vol -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime memdiver.extract --comm sshd --out-dir slices
```

### SSH session keys

```bash
# Session keys of a libssh client slice
vol -p "$(memdiver vol3 plugin-dir)" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
```

```
Volatility 3 Framework 2.27.0
PID	Process	Implementation	Tier	Direction	Kind	Cipher	KeyHex	Length	Address	Copies	Proven	Scope	Detail
15	-	libssh	A	c2s	iv/A	aes256-ctr	ed3d7bca...	16	0xaaaae3dbf8f0	3	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, ...
15	-	libssh	A	s2c	iv/B	aes256-ctr	6ede34f9...	16	0xaaaae3dbf920	3	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, ...
15	-	libssh	A	c2s	key/C	aes256-ctr	58e02233...	32	0xaaaae3dbf950	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, ...
15	-	libssh	A	s2c	key/D	aes256-ctr	7a2e7c9f...	32	0xaaaae3dbf980	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, ...
15	-	libssh	A	c2s	mac/E	hmac-sha2-256	1b50e0a2...	32	0xaaaae3dbf9b0	1	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, ...
15	-	libssh	A	s2c	mac/F	hmac-sha2-256	dae13607...	32	0xaaaae3dbf9e0	1	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, ...
```

Tier A means all six RFC 4253 keys were re-derived from the shared secret `K`, the exchange hash `H` and the session ID found in the same memory.

```bash
# Write an OpenSSH NEWKEYS keylog into the -o directory
vol -p "$(memdiver vol3 plugin-dir)" -o out -f samples/ssh_wolfssh_client.msl memdiver.ssh.SSHKeys --export keylog
```

```
# memdiver.ssh NEWKEYS keylog (OpenSSH keylog-patch format)
# pid 15 : 2 line(s)
1796050327 NEWKEYS MODE OUT CIPHER aes256-ctr|cbc KEY 45326aac... IV 83ab92f6...
1796050327 NEWKEYS MODE IN CIPHER aes256-ctr|cbc KEY f0756849... IV 858a21be...
```

### wireguard-go keys

```bash
# Keys of a wireguard-go initiator
vol -p "$(memdiver vol3 plugin-dir)" -f samples/wireguard_go_initiator.msl memdiver.wireguard_go.WireGuardGo
```

```
Volatility 3 Framework 2.27.0
PID	Process	Kind	Key	Peer	Slot	LocalIndex	RemoteIndex	Address	Copies	Proven	Locator	Scope	Detail
42	-	static-private	UEDNdSwM...	-	-	0x0	0x0	0x400044a090	1	oracle:x25519-pubkey	pubkey_adjacency	msl:42	X25519(private)*G == the public key stored right after it; ...
42	-	peer-public	UJl98VTB...	UJl98VTB...	-	0x22c38ab7	0x36aa5c6f	0x400017e0e8	1	oracle:x25519-dh-consistency	device_backpointer	msl:42	X25519(static_private, remoteStatic) == precomputedStaticStatic; ...
42	-	ephemeral-private	AIyUEerC...	UJl98VTB...	-	0x22c38ab7	0x36aa5c6f	0x400017e0c0	1	oracle:noise-chaining-key	device_backpointer	msl:42	Noise chaining key recomputed from it (initiationCreated)
42	-	send	KWgXWXm5...	UJl98VTB...	current	0x3d116496	0x36aa5c6f	0x400050c280	1	oracle:packet-residue	device_backpointer	msl:42	O_pkt(recv+send); send: ciphertext counter=104 ...
42	-	receive	XUTHYYJt...	UJl98VTB...	current	0x3d116496	0x36aa5c6f	0x400050c2a0	1	oracle:packet-residue	device_backpointer	msl:42	O_pkt(recv+send); recv: ciphertext counter=3 ...
```

The transport keys are proven by data messages still in the process's memory whose Poly1305 tags they reproduce.

### Protocol-blind key scan

```bash
# AES and ChaCha20 keys whose expanded state sits beside them
vol -p "$(memdiver vol3 plugin-dir)" -f samples/ssh_libssh_client.msl memdiver.keyscan.KeyScan
```

```
Volatility 3 Framework 2.27.0
PID	Process	VA	Algorithm	Bits	Encoding	Fingerprint	Status	Proof	Copies	Scope	Detail
15	-	0xaaaae3daf590	aes	256	natural	bf5bba23/32	proven	live key, role unknown	3	msl:15	proof class D: live key, role unknown (aes-schedule natural); ...
15	-	0xaaaae3daf9f0	aes	256	natural	00010203/32	test-vector	test-vector key, not a live key	3	msl:15	test-vector key, not a live key: a published self-test key ...
...
15	-	0x0	-	0	-	-	summary	-	0	msl:15	0.6 MiB read in 7 run(s), 0.0 s; proven 5, unverified 0, test-vector 1
```

### Capture integrity

```bash
# Hash chain of a slice with one flipped byte
vol -p "$(memdiver vol3 plugin-dir)" -f samples/gocryptfs_aes_tampered.msl msl.verify
```

```
Volatility 3 Framework 2.27.0
Scope	Index	Offset	Type	Length	Result	Detail
block	0	0x40	PROCESS_IDENTITY	112	ok	
...
block	13	0xc50	MEMORY_REGION	71307632	ok	
block	14	0x4401dc0	VAS_MAP	5360	link broken	PrevHash does not match block 13 (MEMORY_REGION at 0xC50): that block's bytes, or this PrevHash, were altered
...
summary	N/A	N/A	hash chain	N/A	tampered	first broken link at block offset 0x4401DC0
summary	N/A	N/A	EoC FileHash	N/A	tampered	covers every byte before the End-of-Capture block
summary	N/A	N/A	block count	N/A	ok	header 17, EoC 17, parsed 17 (0 = not recorded)
summary	N/A	N/A	extension segments	N/A	0/0 verified	0 trailing byte(s)
summary	N/A	N/A	verdict	N/A	tampered	Hash mismatch at block 0x4401DC0: expected 08d09336a8aad04d..., got 400a8b2c77d85e78...; ...
```

On the intact slice the same command ends in `verdict ... valid`, under MemDiver-enabled and bare `vol` alike.

### Synthesized gocryptfs plugin

```bash
# Run the committed synthesized plugin with the vault's oracle sample
vol -p "$(memdiver vol3 plugin-dir);samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

```
Volatility 3 Framework 2.27.0
KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope
0xc0000bc220	ee2813d6...	4.9375	32	0xc0000bc1e0	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc4a0	ee2813d6...	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
```

On the tampered slice with `--show-unverified`, the flipped copy is rejected and the intact copy stays proven:

```
0xc0000bc4a0	ee2813d6...	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc220	ef2813d6...	4.9375	32	0xc0000bc1e0	0.8	rejected	via anchor; aes-gcm tag mismatch on block 0	msl:65219
```

## Command-Line Options

Every plugin accepts its name with or without the class suffix (`linux.dmcrypt` equals `linux.dmcrypt.DmCrypt`). Files written by `--export` go to Volatility's `-o` directory. The full per-plugin reference is in [docs/vol3/USAGE.md](../docs/vol3/USAGE.md).

### linux.dmcrypt

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with `crypt_config` (and optional dm core) member offsets |
| `--export {masterkey,dmsetup,json,cryptsetup}` | Raw key files, `dmsetup` lines, JSON report, or `cryptsetup` open scripts (proven keys only) |
| `--export-unverified` | With `masterkey` or `dmsetup`, also write unproven keys |
| `--verbose` | Add status, driver and proof-detail columns |
| `--btf-method {auto,symbols,both,off}` | Source of module struct offsets from the in-memory BTF |
| `--nosymbols` | Scan physical memory for key schedules instead of walking device-mapper |
| `--nosymbols-max-bytes N` | With `--nosymbols`, scan at most `N` bytes (0 = all) |

### linux.wireguard

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with WireGuard module struct offsets |
| `--export {keylog,showconf,json}` | Wireshark key log plus transport JSON, `wg showconf` files, or JSON report |
| `--export-unverified` | Also export material that is not proven |
| `--no-packet-residue` | Skip the scan for data messages that prove transport keys |
| `--verbose` | Add a `Detail` column |
| `--btf-method {auto,symbols,both,off}` | As for `linux.dmcrypt` |
| `--dump-packets DIR`, `--dump-pcap FILE` | Write packets whose tag verified under a proven key (synthetic framing) |

### memdiver.ssh.SSHKeys

| Option | Description |
|---|---|
| `--pid PID ...`, `--comm NAME ...` | Process selection on an image (default: `sshd`, `ssh`, `dropbear`, `dbclient`). Paramiko and libssh programs need one of them. The exception: `--export keylog` or `wireshark` without either scans every process |
| `--implementation {auto,openssh,dropbear,libssh,wolfssh,paramiko,go}` | Run the locators of one implementation only |
| `--all-regions` | Also read non-writable mappings |
| `--max-mb N` | Read at most `N` MiB per process |
| `--show-unbound` | Also list AES schedules no SSH structure binds |
| `--export {json,keylog,wireshark}` | `ssh_keys.json`, OpenSSH NEWKEYS keylog, or Wireshark SSH key log |
| `--export-unverified` | Also export unproven keys |
| `--dump-packets DIR`, `--dump-pcap FILE` | Write packets whose tag verified under a proven key |

### memdiver.wireguard_go.WireGuardGo

| Option | Description |
|---|---|
| `--pid PID ...` | Process IDs (default on an image: `wireguard-go`, `tailscaled`, `com.wireguard*`) |
| `--all-regions`, `--max-mb N` | As for `memdiver.ssh` |
| `--no-fallback` | Skip the layout-free adjacency search |
| `--export {json,showconf,keylog}` | JSON, `wg showconf` files, or Wireshark key log |
| `--export-unverified` | Also export unproven material |
| `--no-packet-residue` | Skip the transport-key proof by leftover data messages |
| `--dump-packets DIR`, `--dump-pcap FILE` | As for `memdiver.ssh` |

### memdiver.keyscan.KeyScan

| Option | Description |
|---|---|
| `--pid PID ...`, `--comm NAME ...` | Processes to scan. A full image needs one of them |
| `--all-regions`, `--max-mb N` | As for `memdiver.ssh` |
| `--max-seconds N` | Stop scanning a process after `N` seconds (default 120, 0 = no limit) |
| `--export {json}`, `--export-file PATH` | Write proven keys with key hex (default `keyscan.json`) |
| `--export-unverified` | Also export unverified keys |

### Synthesized plugins

| Option | Description |
|---|---|
| `--pid PID ...` | Scan these processes of a kernel image |
| `--oracle-sample PATH` | Oracle evidence: packed sample, raw artefact file, or artefact directory |
| `--oracle-param KEY=VALUE` | Oracle parameter override (repeatable) |
| `--oracle-budget SECONDS` | Oracle time per scan target (default 120, 0 = unlimited) |
| `--exhaustive` | Run every locator even after a proof |
| `--show-unverified` | Print unproven candidates too |
| `--export`, `--export-path PATH` | Write a JSON report |

### msl plugins

| Option | Plugin | Description |
|---|---|---|
| `--region INDEX\|UUID` | `msl.pagemap` | Only this region |
| `--verbose` | `msl.threads` | Every register as `name=value` |
| `--dump` | `msl.keyhints` | Write each readable hinted key to `keyhint_<n>.bin` |

## Output Format

Each key-recovering plugin prints a proof column (`Proven`, `Oracle`, `Status` or `Verified`, depending on the plugin) next to every key:

| Value | Meaning |
|---|---|
| `oracle:<kind>`, `proven`, or a plugin label such as `O1+O2+O3:luks-digest+xfs` | An independent check passed: a MAC or AEAD tag, a stored digest, a filesystem structure, or a derivation that holds inside the same memory |
| `unverified` | No oracle applies, the evidence is not resident, a budget ran out, or an offset was guessed. The value is shown but not claimed |
| `rejected` | The oracle contradicts the candidate |
| `conflict:pagecache` | dm-crypt: two independent checks disagree |
| `unverified:partial-key` | dm-crypt: the kernel holds only part of the volume key |
| `peer-bound:<pid>` | SSH: a key bound to the Tier A proof of the other end in the same run, not a KDF proof |
| `test-vector` | keyscan: a published self-test key, not a live key |

Rules that hold for every plugin:

- A guessed or user-supplied structure offset on the key path never yields `proven`.
- A time budget never yields `rejected`, only `unverified`.
- No proof reads a packet capture. Packets left in memory can prove a key, but `--dump-pcap` only writes them out with synthetic framing and timestamps.
- The `Scope` column says what was scanned: `msl:<pid>` (a slice), `process:<pid>` (a process of an image) or `physical` (the raw layer).

Exports use the formats of the tools that consume them: `dmsetup table --showkeys` lines, `cryptsetup` scripts, `/proc/keys` (`keyctl`), `wg showconf`, the Wireshark WireGuard key log, the OpenSSH NEWKEYS keylog, and JSON. WireGuard key logs are paired with a transport JSON that records per-direction proof and evidence. Key bytes for transport keys are written only for proven directions unless `--export-unverified` is given:

```json
{
 "note": "transport keys are proven only by a data message still in memory whose Poly1305 tag they reproduce (O_pkt); none found means unverified, never wrong; key fields are written for proven directions only (all of them with --export-unverified)",
 "keypairs": [
  {
   "pid": 42,
   "slot": "current",
   "send_status": "proven",
   "send_evidence": {"form": "ciphertext", "encrypted_length": 96, "counter": 104, "copies": 5, "search": "receiver-index"},
   "recv_status": "proven",
   "verified": "O_pkt(recv+send)"
   ...
  }
 ]
}
```

Exported files that contain keys are secrets. Treat the `-o` directory accordingly.

## Supported Targets

### Platforms

| Target | Status |
|---|---|
| Linux x86_64, 4-level paging | Tested on real captures (Ubuntu 24.04, kernel 6.8.0-136), plus negative-control runs on 21 further images, kernels 3.10 to 6.19 |
| Linux x86_64, 5-level paging (LA57) | Tested through the bundled `LinuxLA57IntelStacker`. Without it, stock 2.27.0 and 2.28.2 print empty tables with exit 0 |
| Linux AArch64 images | Not supported: stock Volatility 3 has no AArch64 Linux layer |
| `.msl` process slices | Any architecture. The samples include arm64 captures |
| Windows full-memory minidumps | Imported with `memdiver import` to `.msl`, then read by the process plugins (Windows 11 ARM64 and Windows 10 x64 tested) |
| Windows x64 full images | `memdiver.ssh`, `memdiver.keyscan`, `memdiver.extract`, `memdiver.discover`, `memdiver.ssh_hostkeys`, `memdiver.wireguard_go` and synthesized pointer-path plugins, with `--pid` / `--comm`. `page_sharing` and `sibling_diff` refuse by name |
| Windows ARM64 full images, macOS kernel images | Not supported |

Kernel module layouts: `linux.wireguard` has exact built-in layouts for 60 x86_64 distribution kernels, and `linux.dmcrypt` has an exact entry for 6.8.0-136. Other kernels use the kernel's in-memory BTF or an `--offsets` file (for example from `linux.btf_layouts --export`).

### Key material

| Target | Plugin | Algorithms | Proof |
|---|---|---|---|
| dm-crypt: LUKS1, LUKS2, plain, VeraCrypt (incl. cascades) | `linux.dmcrypt` | AES (incl. AES-192-XTS), Serpent, Twofish. XTS and CBC. IV modes `plain64`, `plain`, `plain64be`, `essiv` | Key schedule in the transform (O1), LUKS header digest (O2), page-cache decryption (O3) |
| fscrypt v1 and v2 | `linux.fscrypt` | v1 raw keys, v2 HKDF state (kernel 6.1 or later) | Descriptor or identifier re-derivation. Per-file key equals the inode's schedule |
| eCryptfs | `linux.ecryptfs` | Per-file FEK, FEKEK | `MD5(FEK) == root_iv`, transform schedule, keyring |
| Kernel keyring | `linux.keyring` | Decoded payloads | Cross-proofs with eCryptfs, dm-crypt and fscrypt |
| Kernel WireGuard | `linux.wireguard` | X25519, ChaCha20-Poly1305 transport keys | X25519 self-consistency, Noise chaining key, leftover data-message tag |
| wireguard-go | `memdiver.wireguard_go` | Static, peer, ephemeral, PSK, send/receive | Same oracles in process memory |
| SSH | `memdiver.ssh` | `aes*-ctr`, `chacha20-poly1305@openssh.com`, HMAC-SHA2 | RFC 4253 re-derivation (Tier A), AES schedule or HMAC midstates, leftover packet tags |
| OpenSSH host and agent keys | `memdiver.ssh_hostkeys` | Ed25519, ECDSA, RSA | The private part re-derives the public key |
| gocryptfs | `memdiver.gocryptfs`, synthesized plugin | AES-GCM, XChaCha20-Poly1305 | AEAD tag of the vault's first content block, EME filename decryption |
| Any AES or ChaCha20 key | `memdiver.keyscan` | AES-128/192/256, ChaCha20 | The stored schedule or state recomputes from the key |

## Plugin Synthesis

A synthesized plugin is produced from a key that is known or proven in N captures. The steps:

1. Locate every occurrence of the key in each capture.
2. Measure which neighbouring bytes stay identical across captures with different keys. The key bytes are wildcarded and the static run becomes an anchor pattern. A high-entropy static run next to the key is refused unless the captures prove it is a program constant, and any bytes derived from the key (AES schedules, ESSIV salt) are always wildcarded.
3. Write a recipe (`memdiver-vol3-recipe/2`): locators, decoder, oracle specification and provenance. The recipe stores a domain-separated key fingerprint, never the key.
4. Render one `.py` file. The oracle's source is copied in between marker lines with its SHA-256. At load time the plugin re-hashes each block and runs it only on a match.
5. Self-test the plugin on the source captures and report `proven` only when the plugin's own `Proven` column says so on every verify target.

Design rule: the anchor only proposes candidates, and the oracle alone decides `Proven`. Locator kinds are `anchor_regex`, an `entropy` fallback, and `pointer_path` (chains from a module global, a static-data value or a thread stack frame to the key, see [Pointer paths](../docs/vol3/POINTER_PATHS.md#the-oracle-inside-every-synthesized-plugin)). Generated plugins stay under a 262,144-byte source cap. Each plugin carries only the crypto primitives its oracles use.

Oracle kinds available to synthesis:

| Kind | Proves |
|---|---|
| `gocryptfs-gcm` | gocryptfs master or content key by opening block 0 of a content file |
| `luks` | LUKS volume key by the header's PBKDF2 digest |
| `xts-fsmagic` | dm-crypt or VeraCrypt key by a decrypted filesystem header |
| `aead-generic` | AES-GCM, ChaCha20-Poly1305 or XChaCha20-Poly1305 key by one sealed message |
| `x25519-pubkey`, `x25519-dh-consistency` | X25519 private keys against a public key or shared secret |
| `derived-state` | AES, HMAC, HKDF or ChaCha20 key by its derived state elsewhere in the same memory |
| `packet-residue` | SSH or WireGuard keys by a leftover packet's MAC or AEAD tag |
| `ssh-kdf-consistency` | SSH shared secret by re-derived RFC 4253 keys |

Build the proven plugin from captures and their known keys with `memdiver vol3 synthesize`. This is how `samples/plugins/memdiver_gocryptfs.py` was made:

```bash
# Synthesize a self-proving gocryptfs plugin from two sessions (keys on stdin)
python -c "import json; m = json.load(open('samples/samples.json'))['slices']; \
print(m['aes']['master_key_hex']); print(m['xchacha']['master_key_hex'])" |
memdiver vol3 synthesize --name memdiver_gocryptfs --oracle-kind gocryptfs-gcm --key-hex-file - \
    --oracle-sample samples/gocryptfs_aes.oracle --oracle-sample samples/gocryptfs_xchacha.oracle \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl
```

```
memdiver: proven=True proven_hits=4 targets=['msl:proven', 'msl:proven']
memdiver: 1 high-entropy static run(s) in the anchor are identical across 2 captures with different keys, so they are program constants, not session secrets
```

A single capture is refused for this target by design: from one capture a constant and a secret cannot be told apart. `--full-image IMAGE --pid PID` additionally runs the new plugin under `vol` on a full kernel image.

`memdiver pipeline run DUMP DUMP ... --output-dir DIR --oracle-kind KIND --oracle-sample FILE` finds the key without being given it (consensus, search reduction, oracle brute force). On the two gocryptfs samples it reports `Recovered` with 2 verified hits in 9.4 s and, under the default `--template auto`, emits a plugin that proves its own rows (`template=proven`, 4 proven hits over the two sessions). The second session's key is found at the reference key's anchor and proven from that session's memory, or by the format oracle when a second `--oracle-sample` is given. Without a first-party format oracle, or with fewer than two dumps that hold a key, `auto` emits the oracle-less anchor plugin and records the cause (`pipeline.emit.anchor_fallback`).

The same result in the web UI: a key hunt over the two gocryptfs samples with the built-in `gocryptfs-gcm` format oracle emits the plugin, proves it on both dumps and runs it under `vol` from the Plugin tab. No key is typed in, and every row is proven by the vault oracle. [Reproduce with the web UI](VALIDATION.md#9-reproduce-with-the-web-ui) lists the steps, the figures and the keys compared with `samples/samples.json`.

The blind route over slices needs no key and no oracle sample. With defaults on the two gocryptfs samples, `memdiver vol3 discover` skips pointer propagation (native `.msl`, warning `discover.propagation_skipped`), uses its 120 s budget per member and proves the master key of both sessions by `hkdf-sha256` (`verdict=recovered proven_rows=13 slots=9`, 245 s). The key scan alone is faster:

```bash
# Prove live keys from memory alone over two SSH slices
memdiver vol3 discover samples/ssh_libssh_client.msl samples/ssh_wolfssh_client.msl \
    --source keyscan --no-propagate -o discovered.json
```

```
memdiver: verdict=recovered proven_rows=7 slots=0 (a key was proven by an oracle from memory alone)
```

Inside Volatility the same key scan is `memdiver.keyscan.KeyScan`, run once per slice and without MemDiver installed (`vol -p vol3plugins -f ssh_libssh_client.msl memdiver.keyscan.KeyScan` proves 5 keys, the wolfSSH slice 2). `memdiver.discover.Discover` (`-f a.msl --peer b.msl ...`, needs MemDiver) always runs both sources, the differential and the key scan, and names the proving source per row.

Recipe format, locators, the anchor guards and the inlined-oracle contract are described in [docs/vol3/SYNTHESIS.md](../docs/vol3/SYNTHESIS.md).

## Validation

The validation uses guest logs, encrypted artifacts, and captures reserved for testing.

- **Reference captures.** Six x86_64 Ubuntu 24.04 images (kernel 6.8.0-136, 4-level and 5-level paging) were captured from a QEMU guest with LiME. Before each dump the guest recorded its own view of the planted secrets: `dmsetup table --showkeys`, `wg show all dump`, `/proc/keys`, and the keys written by the planting scripts. Every kernel plugin is compared with that record. The Linux data record prepared for Zenodo is about 20 GB, including the wireguard-go and SSH datasets. See the [validation walkthrough](VALIDATION.md#sample-artifacts) for the artifact list. [check: volume keys](../tests/test_vol3plugins_corpus_gate.py#L1252) · [check: WireGuard identities and peers](../tests/test_vol3plugins_corpus_gate.py#L1368)
- **Mount proof.** The real encrypted containers of one capture (LUKS1, LUKS2, VeraCrypt, fscrypt v1 and v2, eCryptfs, gocryptfs) are opened in Docker with only the keys the plugins exported. 28 of 28 planted files match the hashes the guest wrote, on Volatility 2.27.0 and 2.28.2. [check: mount and files](../tests/test_vol3plugins_corpus_gate.py#L2733)
- **Negative controls.** Every plugin ran on the six captures and on 21 further acquisition images (kernels 3.10 to 6.19). No `proven` row appeared on an image that lacks the target. On those 21 images, every proven SSH row belonged to the SSH session the image was acquired over and was re-verified independently with `cryptography`. [check: negative controls](../tests/test_vol3plugins_corpus_gate.py#L4000) · [check: SSH key recheck](../tests/test_vol3plugins_corpus_gate.py#L5029)
- **Synthesis.** Over 95 gocryptfs sessions, the synthesized plugin proved 95 of 95 keys, rejected 95 of 95 after a one-bit flip, and rejected 94 of 94 neighbour keys. [Backend coverage for the synthesis sweep](../docs/vol3/SYNTHESIS.md#crypto-backend-chain)
- **Samples.** The in-repo samples carry ground-truth keys logged in-process while each sample was built (`samples/samples.json`). The sample commands were re-run under a bare Volatility 2.27.0 and under 2.28.2. Every row compared was identical to the stock 2.27.0 run. [check: bare Volatility parity](../tests/test_vol3plugins_corpus_gate.py#L1089)
- **Version and environment.** The full validation suite ran on Volatility 2.27.0, 2.28.2 and a bare `vol`, and from fresh installs on Docker `ubuntu:24.04` and on macOS.

The Linux reference captures and datasets are published as the Zenodo record [10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019). The redacted Windows 10 ChaCha image and minidumps are published as the separate Zenodo record [10.5281/zenodo.24726133](https://doi.org/10.5281/zenodo.24726133). The Windows 11 dumps and Windows 10 AES set are private. The automated checks skip when their datasets are unavailable.

Three documents cover validation, at different scales:

| Document | Data | Time | What it shows |
|---|---|---|---|
| [Quick validation](../samples/README.md) | Slices committed in `samples/` (~3 MB) | Minutes, no download | Every plugin family on small process slices, compared with keys logged at capture time |
| [Full validation](VALIDATION.md) | Reference images and dumps on Zenodo | Hours, ~29 GB download | Traffic decryption in Wireshark, opening a VeraCrypt container, plugins synthesized and tested on held-out processes |
| [Automated validation](../docs/vol3/VALIDATION.md) | Same Zenodo data, plus private sets where noted | ~8 h | Every dataset, check and result of the strict test suite, with reproduction steps |


## Limitations

- Stock Volatility 3 has no AArch64 Linux layer, so AArch64 kernel images are not supported. The page-cache proof (O3) for dm-crypt does not apply there either.
- `memdiver.gocryptfs.GocryptfsKeys` returns 0 rows on the bundled gocryptfs slices. They hold only the Go heap, and the plugin needs the binary's pclntab in captured memory (warning: `no Go pcHeader`). On the samples, only the synthesized plugin demonstrates gocryptfs.
- gocryptfs AES-SIV vaults are not supported by `memdiver.gocryptfs.GocryptfsKeys`. Their keys stay `unverified`.
- `memdiver pipeline run` emits a self-proving plugin only with a first-party format oracle (`--oracle-kind`) and at least two dumps that hold a key (see [How many dumps you need](../docs/vol3/POINTER_PATHS.md#how-many-dumps-you-need)). Otherwise it emits the oracle-less anchor plugin, whose rows are `unverified`.
- `memdiver vol3 discover --source keyscan` proves live AES key schedules of unknown role. On the gocryptfs samples these are not the vault master key.
- WireGuard transport keys are proven only when a data message sealed with them is still in memory. Without such residue they stay `unverified`. Absence is not evidence against the key. The kernel preshared key is reported as `PSK:bound-to-proven-peer`, not oracle-proven.
- `linux.wireguard` has no no-symbols mode. `linux.dmcrypt --nosymbols` proves only LUKS keys whose header is resident. VeraCrypt and plain dm-crypt keys stay `unverified:nosymbols`.
- dm-crypt: Camellia, Kuznyechik and the IV modes `benbi`, `null`, `lmk`, `tcw`, `eboiv` are not supported. Serpent and Twofish run in pure Python only.
- SSH: OpenSSH and Dropbear wipe `K`, so their keys are proven from derived state or packet residue, not by Tier A. IVs stay `unverified`. Paramiko keys rely on the encoded `K` left resident. libssh2 is tested with synthetic data only.
- fscrypt 6.16+ and hardware-wrapped key paths, and several eCryptfs paths, are tested with synthetic structures only.
- A scan of a `.msl` misses a needle that starts in captured bytes and ends in NotResident pages.
- An encrypted `.msl` needs MemDiver. A bare `vol` cannot open it, even with the key.
- Path arguments such as `--offsets` and `--oracle-sample` are read as given. Volatility does not sandbox them.


## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `sqlite3.OperationalError: unable to open database file` | The `--cache-path` directory does not exist. Create it first |
| Results differ between concurrent `vol` runs | Shared cache race. Give each run its own `--cache-path` |
| `linux.pslist` and every plugin print empty tables on a 5-level-paging image | Stock Volatility lacks LA57. Pass `-p "$(memdiver vol3 plugin-dir)"` so the bundled stacker applies |
| Rows `unverified` with offsets reported as `guessed` | No exact layout and no trusted in-memory BTF. Supply `--offsets` from `linux.btf_layouts --export` |
| An encrypted `.msl` logs `dump is encrypted; no valid decryption key was supplied` and a synthesized plugin prints `rejected` rows with Scope `physical` | Volatility fell back to the raw file. Set `MEMDIVER_MSL_KEY_FILE`, `MEMDIVER_MSL_PASSPHRASE` or `MEMDIVER_MSL_KEM_KEY_FILE` |
| `.msl` fails with `pip install memdiver (MemDiver's reader opens it)` | Encrypted or compressed capture under a bare `vol`. Install MemDiver in vol's environment |
| `--pid` seems ignored by a synthesized plugin | Check the `Scope` column: `physical` means the raw layer was scanned |
| Warning: `proves keys with pure-Python crypto (correct but slower)` | No crypto library in vol's environment. Install `cryptography` or `pycryptodome` for speed |
| `refused memdiver_not_installed` row | `memdiver.discover`, `memdiver.extract` and `memdiver.sibling_diff` need MemDiver |
| `msl.verify` verdict `not verified` | BLAKE3 hash chain without the `blake3` package. Install MemDiver |


## References

1. D. Baier, M. Lambertz. "Memory Slice: A Process-Centric Dump Format for Differential Memory Analysis and Volatility 3 Plugin Synthesis." Digital Threats: Research and Practice, 2026. https://doi.org/10.1145/3848418
2. Volatility 3. https://github.com/volatilityfoundation/volatility3
3. T. Ylonen, C. Lonvick. "The Secure Shell (SSH) Transport Layer Protocol." RFC 4253, 2006. https://www.rfc-editor.org/rfc/rfc4253
4. J. A. Donenfeld. "WireGuard: Next Generation Kernel Network Tunnel." NDSS 2017. https://www.wireguard.com/papers/wireguard.pdf
5. gocryptfs. https://github.com/rfjakob/gocryptfs
6. MemDiver documentation: [USAGE](../docs/vol3/USAGE.md), [TECHNICAL_DETAILS](../docs/vol3/TECHNICAL_DETAILS.md), [SYNTHESIS](../docs/vol3/SYNTHESIS.md), [SIBLINGS](../docs/vol3/SIBLINGS.md), [MSL_LAYER](../docs/vol3/MSL_LAYER.md), [COMPATIBILITY](../docs/vol3/COMPATIBILITY.md), [VALIDATION](../docs/vol3/VALIDATION.md), [Volatility 3 inside MemDiver](../docs/user_guide/vol3.md), [Web UI tour](../docs/user_guide/web_ui_tour.md).
