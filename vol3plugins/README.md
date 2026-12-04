# MemDiver Volatility 3 Plugins

Cryptographic key recovery, verification, and plugin synthesis for Linux and Windows memory images and Memory Slices (.msl).

## Overview

The plugins recover cryptographic keys from kernel and process memory. Supported targets include encrypted volumes and filesystems, SSH, and WireGuard. For each candidate, the output reports the verification status and explains which check passed or failed, or why verification was not possible. 
Verification checks, called *oracles*, use evidence such as stored key digests, authentication tags, decrypted filesystem structures, or cryptographic relationships within the capture. 


MemDiver can also discover keys without knowing their values in advance. It uses differential memory analysis to identify candidates across process dumps of the same program or multiple instances within one memory image. An oracle checks these candidates. 
MemDiver then uses the verified key locations to learn stable byte patterns or pointer paths and generate a reusable Volatility 3 plugin. The generated plugin uses these [patterns](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html) or [paths](https://memoryslice.github.io/MemDiver/vol3/POINTER_PATHS.html#why-pointer-paths) to locate candidates in subsequent captures and an oracle to verify them. It can be tested on a separate process or capture that was not used to learn those patterns or paths.

The [bundled samples](../samples/README.md) provide runnable examples with reference keys. The [validation guide](VALIDATION.md) documents key verification, decryption examples, and tests of generated plugins on held-out inputs.


The [Memory Slice paper](https://doi.org/10.1145/3848418) describes the format and the original synthesis method which has since then evolved.


## Forensic Applications

Use this guide to select a plugin and interpret its findings. The [validation guide](VALIDATION.md#choose-an-example) gives the dataset, command, observed result, independent check, and limits for each worked example.

| Investigation question | Evidence needed | Plugin or tool | Worked example |
|---|---|---|---|
| Can I read the files in this encrypted volume? | A Linux memory image from when the volume was open, its kernel symbols, and the encrypted container. | `linux.dmcrypt` | [Open VeraCrypt read-only and check four file hashes](VALIDATION.md#example-3) |
| Does this gocryptfs process hold the keys for file contents and filenames in my vault? | A Linux image or process slice that includes the Go runtime metadata, and the encrypted vault directory. | `memdiver.gocryptfs` | [Check both derived keys on Linux v2b](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_gocryptfs.html#examples) |
| Can I recover the master key for a gocryptfs vault? | Memory from the gocryptfs process and an encrypted file block from the same vault. | Bundled synthesized plugin `memdiver_gocryptfs` | [Verify the master key against a file block](VALIDATION.md#example-9) |
| Which SSH connections can I decrypt? | Process memory from an SSH endpoint and the recorded traffic. Stock Wireshark also needs the shared secret for the connection. | `memdiver.ssh.SSHKeys` | [Check the AES and ChaCha connections](VALIDATION.md#example-1) |
| Which WireGuard packets can I read? | Memory from a tunnel endpoint and the recorded traffic. Identity keys can decrypt parts of a handshake. Transport keys can authenticate and decrypt data packets from a matching key generation. | `memdiver.wireguard_go`, `linux.wireguard` | [Userspace tunnel](VALIDATION.md#example-2) and [kernel tunnel](VALIDATION.md#example-4) |
| Can I find a key when I do not know its value? | Comparable captures or instances of the same program, plus evidence that can verify a candidate. The bundled sample uses an encrypted file block. | MemDiver key hunt or `memdiver.discover` | [Discover and verify a gocryptfs key](../samples/README.md#blind-key-recovery) |
| Can a plugin find the same kind of key in another process? | Verified locations from learner processes and a separate process or capture for testing. | MemDiver synthesis and the generated plugin | [Windows image](VALIDATION.md#example-5), [Windows minidumps](VALIDATION.md#example-6), [second Linux image](VALIDATION.md#example-7), [Linux process captures](VALIDATION.md#example-8), and [Linux workbench walkthrough](VALIDATION.md#example-10) |

## Overview

Each recovery plugin reports the check that supports a finding. For example, an authentication tag links a candidate key to specific encrypted data. A matching AES key schedule supports the key value. The connection and the role of that key require other evidence. See [How to read the results](VALIDATION.md#how-to-read-the-results).

For an application without a dedicated plugin, MemDiver can compare process memory and test the candidates. A generated plugin uses a byte pattern or a pointer path to locate candidates and repeats the verification check. See the [key hunt pipeline](https://memoryslice.github.io/MemDiver/user_guide/keyfinders.html#key-hunt-pipeline) and [locator selection](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html#choose-a-locator).

| Extracted data | Plugin | Forensic application |
|---|---|---|
| dm-crypt volume keys (LUKS1, LUKS2, plain, VeraCrypt) | `linux.dmcrypt` | Opening encrypted block devices without the passphrase, plus `dmsetup` lines and `cryptsetup` open scripts |
| fscrypt master keys (v1) and HKDF state (v2) | `linux.fscrypt` | Decrypting directory-level encrypted files |
| eCryptfs per-file keys (FEK) and FEKEKs | `linux.ecryptfs` | Decrypting eCryptfs-protected home directories |
| Kernel keyring payloads | `linux.keyring` | Inventory of stored keys, including keyrings `/proc/keys` hides from root |
| Kernel WireGuard static, preshared, ephemeral and transport keys | `linux.wireguard` | Check captured handshakes in Wireshark, decrypt data packets with retained transport keys, and reconstruct `wg showconf` |
| wireguard-go keys (also tailscaled, wireguard-android/apple) | `memdiver.wireguard_go` | Identify userspace WireGuard peers, check retained transport keys, and export a key log |
| SSH session keys (client and server) | `memdiver.ssh.SSHKeys` | Decryption of SSH traffic, plus OpenSSH keylog and Wireshark key log export |
| OpenSSH shielded host and agent keys | `memdiver.ssh_hostkeys` | Recovery of private keys as OpenSSH key files, with `SHA256:` fingerprints |
| gocryptfs content key and EME filename key | `memdiver.gocryptfs` | Check the content key against an encrypted file block. Check the filename key against encrypted names in the vault. See the [plugin reference](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_gocryptfs.html#proof). |
| gocryptfs master key | Bundled synthesized plugin `memdiver_gocryptfs` | Authenticate a file block using the content key derived from the master key. Use the recovered master key with the [gocryptfs `-masterkey` option](https://github.com/rfjakob/gocryptfs/blob/master/Documentation/MANPAGE.md#-masterkey-string) to mount the vault. |
| AES and ChaCha20 keys with resident state | `memdiver.keyscan` | Protocol-blind sweep for live keys of unknown role |
| Keys of an application without a dedicated plugin | `memdiver.discover` | Blind key discovery over several processes or captures of one program, proven by memory-only oracles. `--synthesize-dir` writes a plugin for that program, checked on a held-out process |
| Per-process `.msl` slices | `memdiver.extract` | Preserving the memory of selected processes from a full image as separate evidence files, each with its SHA-256 |
| Ranked candidate regions across sibling processes | `memdiver.sibling_diff` | Narrowing down where per-session secrets live, by comparing processes of one program in one image |
| Per-process page share classes | `memdiver.page_sharing` | Identifying which pages can hold a per-session secret |
| Private copies of code pages | `memdiver.page_sharing --patched-code` | Detecting code modified in place in a running process (hooks, injected patches) |
| `.msl` integrity chain | `msl.verify` | Detection of altered capture bytes (tamper evidence) |

`memdiver.extract` reads a Linux or Windows x64 full memory image. It writes one `.msl` slice per selected process. To see which plugins can analyze that slice or read the image directly, see the **Input** column in the [plugin overview](#plugin-overview).

## Plugin Overview

The suite includes 22 plugins and two stackers. The tables give selectors you can use with `vol`. The help screen shows the module and class name for each plugin. In the tables, **msl** means a `.msl` process slice, **Linux** means a Linux image with matching symbols (ISF), and **Win** means a Windows x64 full image. Use `--pid` to select a process from an image. Some plugins also accept a process name with `--comm`.

### msl: the Memory Slice container

| Plugin | Input | What it recovers or does | Needs MemDiver? |
|---|---|---|---|
| `msl.info` | msl | Format version, OS/arch, PID, capture time, page-state counts, encryption, integrity result | Only for encrypted or compressed `.msl` |
| `msl.vasmap` | msl | One row per region: VA range, protection, type, page-state counts, module path | Same |
| `msl.pagemap` | msl | Runs of Captured / Failed / Unmapped / NotResident pages, observed or inferred | Same |
| `msl.modules` | msl | Recorded modules by load address | Same |
| `msl.threads` | msl | Threads with state, flags and pc/sp/fp | Same |
| `msl.keyhints` | msl | KEY_HINT blocks as VAs. `--dump` writes the hinted bytes | Same |
| `msl.verify` | msl | Per-block hash-chain check and a final verdict: valid, tampered, invalid structure, incomplete, not verified | Same. A BLAKE3 chain also needs `blake3` |

### linux: kernel plugins

| Plugin | Input | What it recovers or does | Needs MemDiver? |
|---|---|---|---|
| `linux.dmcrypt` | Linux | dm-crypt volume keys with proof. `--nosymbols` scans physical memory and proves LUKS keys against resident headers | No |
| `linux.wireguard` | Linux | Interfaces, peers, PSKs, in-flight ephemerals, transport keys | No |
| `linux.keyring` | Linux | Every key in `key_serial_tree`, decoded payloads, cross-check with `linux.dmcrypt` | No |
| `linux.fscrypt` | Linux | fscrypt v1 raw keys and v2 HKDF state, checked against inodes | No |
| `linux.ecryptfs` | Linux | Per-file FEKs and FEKEKs | No |
| `linux.btf_layouts` | Linux | Struct offsets of one kernel module (default `wireguard`) from the kernel's in-memory BTF. `--export` writes an `--offsets` file | No |

### memdiver: process plugins

| Plugin | Input | What it recovers or does | Needs MemDiver? |
|---|---|---|---|
| `memdiver.ssh.SSHKeys` | msl, Linux, Win | SSH session keys of OpenSSH, Dropbear, libssh, wolfSSH, Paramiko and Go | No |
| `memdiver.ssh_hostkeys` | msl, Linux, Win | OpenSSH (8.1 or later) shielded private keys, unshielded with the in-process pre-key | No |
| `memdiver.wireguard_go` | msl, Linux, Win | wireguard-go keys (also tailscaled and wireguard-android/apple) | No |
| `memdiver.gocryptfs` | Linux image or Linux gocryptfs process slice with Go runtime metadata | Content and EME filename keys of the Go implementation, checked against the vault | No |
| `memdiver.keyscan` | msl, Linux, Win | AES-128/192/256 and ChaCha20 keys with adjacent cryptographic state and an unknown protocol role | No |
| `memdiver.page_sharing` | Linux | Pages per process labelled private or shared by physical frame, sibling groups and patched code pages | No |
| `memdiver.sibling_diff` | Linux | Candidate regions ranked by a differential over sibling processes of one image | Yes |
| `memdiver.extract` | Linux, Win | One `.msl` per selected process | Yes |
| `memdiver.discover` | msl, Linux, Win | Blind run: candidates from differential and key scan, checked by memory-only oracles | Yes |

### Stackers

A stacker is a Volatility 3 automagic that recognises an input file when `vol` opens it and builds the translation layers on top of it, so every plugin reads the file as ordinary memory without extra options. The [MSL layer guide](https://memoryslice.github.io/MemDiver/vol3/MSL_LAYER.html) describes the `.msl` stacker and the [upstream notes](https://memoryslice.github.io/MemDiver/vol3/UPSTREAM.html) the LA57 stacker. The [Volatility 3 basics](https://volatility3.readthedocs.io/en/latest/basics.html) explain layers and automagic in general.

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

The repository contains the bundled samples in `samples/`. To pass several plugin directories to `-p`, use a semicolon between the paths and quote the list.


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

On the Linux v2b image, the dm-crypt report identifies the check for each mapping. The VeraCrypt key reproduces a plaintext page in memory. The two LUKS keys also match a header digest. The [VeraCrypt example](VALIDATION.md#example-3) uses the exported key to open the container and checks all four files.

```text
DM    Name          Cipher                Key(B)  Sector(B)  Verification
dm-1  gt_luks1      aes-cbc-essiv:sha256  32      512        LUKS digest + XFS
dm-0  gt_luks2      aes-xts-plain64       64      4096       LUKS digest + page match
dm-2  gt_veracrypt  aes-xts-plain64       64      512        page match
```

### SSH session keys

```bash
# Session keys of a libssh client slice
vol -p "$(memdiver vol3 plugin-dir)" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
```

The default output shows a summary. Use `--details` to see the key records for each session. Use `-r json` to export the results.

```text
Volatility 3 Framework 2.28.2

memdiver.ssh.SSHKeys

Processes: 1 read, 1 analysed, 1 with recovered material
Sessions:  1

ID  Processes  Cipher      Best check  Unverified  Key log
1   libssh:15  aes256-ctr  KDF         0           -

Material records: 6
  Cipher keys:     2
  MAC keys:        2
  IVs:             2
...
```

The KDF check derives the session keys from the shared secret `K`, the exchange hash `H`, and the session ID in memory. Use `--details` to see which check each record passed.

```bash
# Write an OpenSSH NEWKEYS keylog into the -o directory
vol -p "$(memdiver vol3 plugin-dir)" -o out -f samples/ssh_wolfssh_client.msl memdiver.ssh.SSHKeys --export keylog
```

```
# memdiver.ssh NEWKEYS keylog (OpenSSH keylog-patch format)
# pid 15 : 2 line(s)
1796390698 NEWKEYS MODE OUT CIPHER aes256-ctr|cbc KEY 45326aac... IV 83ab92f6...
1796390698 NEWKEYS MODE IN CIPHER aes256-ctr|cbc KEY f0756849... IV 858a21be...
```

### wireguard-go keys

```bash
# Keys of a wireguard-go initiator
vol -p "$(memdiver vol3 plugin-dir)" -f samples/wireguard_go_initiator.msl memdiver.wireguard_go
```

```text
Volatility 3 Framework 2.28.2

memdiver.wireguard_go

Processes:        1 process analyzed
Peer pairs:       0
Key generations:  current

Peer  Processes  Generation  Transport records  Verification
1     42         current     2                  Packet oracle

Identities:
  PID 42: static private key verified against the stored public key

Peer association:
  0 reciprocal pairs with X25519 DH consistency

Transport keys:       2 verified records, 2 distinct values (2 records)

Preshared keys:       0 peer-bound records, 0 distinct values (0 records)

Material records: 5
  Static private keys: 1
  Peer public keys:    1
  Preshared keys:      0
  Transport keys:      2
  Ephemeral private keys: 1
...
```

The two transport keys authenticate data messages in process memory. To check what the keys decrypt in a separate packet capture, follow the [wireguard-go example](VALIDATION.md#example-2).

### Protocol-blind key scan

```bash
# AES and ChaCha20 keys whose expanded state sits beside them
vol -p "$(memdiver vol3 plugin-dir)" -f samples/ssh_libssh_client.msl memdiver.keyscan
```

```text
Volatility 3 Framework 2.28.2

memdiver.keyscan

Scope msl:15   PID 15   Status proven
Algorithm aes   Bits 256   Encoding natural   VA 0xaaaae3daf590
Fingerprint bf5bba23/32   Copies 3
Proof live key, role unknown
...
Scope msl:15   PID 15   Status summary
Detail 0.6 MiB read in 7 run(s), 0.0 s; proven 5, unverified 0, test-vector 1
```

### Capture integrity

```bash
# Hash chain of a slice with one flipped byte
vol -p "$(memdiver vol3 plugin-dir)" -f samples/gocryptfs_aes_tampered.msl msl.verify
```

```
Volatility 3 Framework 2.28.2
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

Run these commands from the repository root. First unpack the intact and tampered slices as shown in [Usage examples](#usage-examples).

```bash
# Run the committed synthesized plugin with the vault's oracle sample
vol -p "$(memdiver vol3 plugin-dir);samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

```
Volatility 3 Framework 2.28.2
KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope
0xc0000bc220	ee2813d6...	4.9375	32	0xc0000bc1e0	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc4a0	ee2813d6...	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
```

Run the same check on the tampered slice. Use `--show-unverified` to include rejected candidates.

```bash
vol -p "$(memdiver vol3 plugin-dir);samples/plugins" -f samples/gocryptfs_aes_tampered.msl \
    memdiver_gocryptfs --oracle-sample samples/gocryptfs_aes.oracle --show-unverified
```

In the output below, the intact copy authenticates block 0. The copy with the changed byte fails the tag check.

```
0xc0000bc4a0	ee2813d6...	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc220	ef2813d6...	4.9375	32	0xc0000bc1e0	0.8	rejected	via anchor; aes-gcm tag mismatch on block 0	msl:65219
```

## Command-Line Options

Volatility accepts a short plugin name when it has one match. For example, `linux.dmcrypt` selects `linux.dmcrypt.DmCrypt`. Use `memdiver.ssh.SSHKeys` for SSH session keys because `memdiver.ssh` also matches the host key plugin.

Use Volatility's `-o` option before the plugin name to set the directory for exports such as a dm-crypt table or an SSH key log. KeyScan writes its JSON file to `--export-file`. A relative KeyScan path starts in the current working directory. See the [plugin reference](https://memoryslice.github.io/MemDiver/vol3/USAGE.html).

### linux.dmcrypt

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with `crypt_config` (and optional dm core) member offsets |
| `--export {masterkey,dmsetup,json,cryptsetup}` | Raw key files, `dmsetup` lines, JSON report, or `cryptsetup` open scripts (proven keys only) |
| `--export-unverified` | With `masterkey` or `dmsetup`, also write unproven keys |
| `--verbose` | Include the driver and verification details for each mapping |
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
| `--details` | Include key values and verification evidence in the text report |
| `--verbose` | Show the table with a `Detail` column |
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
| `--details` | After the overview, print one block per session (key records, fingerprints, addresses, verification, provenance, export status) |
| `--full-keys` | Print the full key hex in the details |
| `--no-report` | Do not write `ssh_keys.report.txt` |
| `--summary {auto,always,never}` | The overview on stderr when a machine renderer (`-r json`, `-r csv`, `-r pretty`) is used. Default `auto`: only from `vol` with stderr on a terminal |

<a id="memdiverwireguard_gowireguardgo"></a>

### memdiver.wireguard_go

| Option | Description |
|---|---|
| `--pid PID ...` | Process IDs (default on an image: `wireguard-go`, `tailscaled`, `com.wireguard*`) |
| `--all-regions`, `--max-mb N` | As for `memdiver.ssh` |
| `--details` | Include key values and verification evidence in the text report |
| `--no-fallback` | Skip the layout-free adjacency search |
| `--export {json,showconf,keylog}` | JSON, `wg showconf` files, or Wireshark key log |
| `--export-unverified` | Also export unproven material |
| `--no-packet-residue` | Skip the transport-key proof by leftover data messages |
| `--dump-packets DIR`, `--dump-pcap FILE` | As for `memdiver.ssh` |

<a id="memdiverkeyscankeyscan"></a>

### memdiver.keyscan

| Option | Description |
|---|---|
| `--pid PID ...`, `--comm NAME ...` | Processes to scan. A full image needs one of them |
| `--all-regions`, `--max-mb N` | As for `memdiver.ssh` |
| `--max-seconds N` | Stop scanning a process after `N` seconds (default 120, 0 = no limit) |
| `--export json`, `--export-file PATH` | Write verified keys to a new file. Known test keys have the status `test-vector`. The default is `keyscan.json` in the current working directory. |
| `--export-unverified` | Also export unverified keys |

### Synthesized plugins

| Option | Description |
|---|---|
| `--pid PID ...` | Scan these processes of a kernel image |
| `--oracle-sample PATH` | Oracle evidence: packed sample, raw artefact file, or artefact directory |
| `--oracle-param KEY=VALUE [KEY=VALUE ...]` | Put all overrides after one `--oracle-param`. See the [synthesized plugin options](https://memoryslice.github.io/MemDiver/vol3/plugins/synthesized.html#options-of-a-synthesized-plugin). |
| `--oracle-budget SECONDS` | Oracle time per scan target (default 120, 0 = unlimited) |
| `--exhaustive` | Run every locator even after a proof |
| `--show-unverified` | Print unproven candidates too |
| `--view {keys,locations,raw}` | Select grouped keys, location records, or the legacy columns in newly generated plugins |
| `--details` | Include the key bytes, locations, and verification evidence in the grouped terminal report |
| `--export`, `--export-path PATH` | Write a JSON report |

### msl plugins

| Option | Plugin | Description |
|---|---|---|
| `--region INDEX\|UUID` | `msl.pagemap` | Only this region |
| `--verbose` | `msl.threads` | Every register as `name=value` |
| `--dump` | `msl.keyhints` | Write each readable hinted key to `keyhint_<n>.bin` |

## Output Format

The default text reports show the recovery results. For automation, select a machine renderer such as `-r json` before the plugin name. The structured rows use fields such as `Proven`, `Oracle`, `Status`, or `Verified` to identify the check or its result.

| Value | Meaning |
|---|---|
| `oracle:<kind>`, `proven`, or a plugin label such as `O1+O2+O3:luks-digest+xfs` | An independent check passed: a MAC or AEAD tag, a stored digest, a filesystem structure, or a derivation that holds inside the same memory |
| `unverified` | No oracle applies, the evidence is not resident, a budget ran out, or an offset was guessed. The value is shown but not claimed |
| `rejected` | The oracle contradicts the candidate |
| `conflict:pagecache` | dm-crypt: two independent checks disagree |
| `unverified:partial-key` | dm-crypt: the kernel holds only part of the volume key |
| `peer-bound:<pid>` | SSH: a key bound to the Tier A proof of the other end in the same run, not a KDF proof |
| `test-vector` | keyscan: a published self-test key, not a live key |

Read the verification fields as follows.

- A guessed or user-supplied structure offset on the key path never yields `proven`.
- A time budget never yields `rejected`, only `unverified`.
- No proof reads a packet capture. Packets left in memory can prove a key, but `--dump-pcap` only writes them out with synthetic framing and timestamps.
- The `Scope` column says what was scanned: `msl:<pid>` (a slice), `process:<pid>` (a process of an image) or `physical` (the raw layer).

Exports use the formats of the tools that consume them: `dmsetup table --showkeys` lines, `cryptsetup` scripts, `/proc/keys` (`keyctl`), `wg showconf`, the Wireshark WireGuard key log, the OpenSSH NEWKEYS keylog, and JSON. WireGuard key logs are paired with a transport JSON that records per-direction proof and evidence. Key bytes for transport keys are written only for proven directions unless you use `--export-unverified`.

The following fields come from the current key pair in the bundled initiator sample.

```json
{
  "pid": 42,
  "slot": "current",
  "send_status": "proven",
  "send_evidence": {
    "form": "ciphertext",
    "encrypted_length": 96,
    "ip_version": 4,
    "ip_length": 84,
    "ip_protocol": 1,
    "receiver_index": 917134447,
    "counter": 104,
    "va": 274878717952,
    "copies": 5,
    "search": "receiver-index"
  },
  "recv_status": "proven",
  "verified": "O_pkt(recv+send)"
}
```

Restrict access to the output directory when the exported files contain keys.

## Supported Targets

### Platforms

| Target | Status |
|---|---|
| Linux x86_64, 4-level paging | Tested on real captures (Ubuntu 24.04, kernel 6.8.0-136), plus negative-control runs on 21 further images, kernels 3.10 to 6.19 |
| Linux x86_64, 5-level paging (LA57) | Tested through the bundled `LinuxLA57IntelStacker`. Without it, stock 2.27.0 and 2.28.2 print empty tables with exit 0 |
| Linux AArch64 images | Not supported: stock Volatility 3 has no AArch64 Linux layer |
| `.msl` process slices | Any architecture. The samples include arm64 captures |
| Windows full-memory minidumps | Imported with `memdiver import` to `.msl`, then read by the process plugins (Windows 11 ARM64 and Windows 10 x64 tested) |
| Windows x64 full images | `memdiver.ssh.SSHKeys`, `memdiver.keyscan`, `memdiver.extract`, `memdiver.discover`, `memdiver.ssh_hostkeys`, `memdiver.wireguard_go` and synthesized pointer-path plugins. Select the process by PID. The `page_sharing` and `sibling_diff` plugins require a Linux image. |
| Windows ARM64 full images, macOS kernel images | Not supported |

The gocryptfs recovery tests use the Linux Go program. The plugin needs Go runtime metadata from that program. The Windows implementation, cppcryptfs, uses C++. Its process is outside the scope of this locator. See the [upstream platform list](https://nuetzlich.net/gocryptfs/) and the [plugin limits](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_gocryptfs.html#limits).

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
| SSH | `memdiver.ssh.SSHKeys` | `aes*-ctr`, `chacha20-poly1305@openssh.com`, HMAC-SHA2 | RFC 4253 re-derivation (Tier A), AES schedule or HMAC midstates, leftover packet tags |
| OpenSSH host and agent keys | `memdiver.ssh_hostkeys` | Ed25519, ECDSA, RSA | The private part re-derives the public key |
| gocryptfs content and filename keys | `memdiver.gocryptfs` | AES-GCM or XChaCha20-Poly1305 for content, AES-EME for filenames | Authentication tag of an encrypted file block, or valid decrypted filenames |
| gocryptfs master key | Bundled synthesized plugin `memdiver_gocryptfs` | AES-GCM or XChaCha20-Poly1305 for content | Authentication tag of an encrypted file block, checked with the derived content key |
| Any AES or ChaCha20 key | `memdiver.keyscan` | AES-128/192/256, ChaCha20 | The stored schedule or state recomputes from the key |

## Plugin Synthesis

A synthesized plugin is produced from a key that is known or proven in N captures. The steps:

1. Locate every occurrence of the key in each capture.
2. Measure which neighbouring bytes stay identical across captures with different keys. The locator ignores the key bytes and searches for the bytes that stay the same. A high-entropy static run next to the key is refused unless the captures prove it is a program constant, and any bytes derived from the key (AES schedules, ESSIV salt) are always wildcarded.
3. Write a recipe (`memdiver-vol3-recipe/2`): locators, decoder, oracle specification and provenance. The recipe stores a domain-separated key fingerprint, never the key.
4. Render one `.py` file. The oracle's source is copied in between marker lines with its SHA-256. At load time the plugin re-hashes each block and runs it only on a match.
5. Self-test the plugin on the source captures and report `proven` only when the plugin's own `Proven` column says so on every verify target.

Design rule: the anchor only proposes candidates, and the oracle alone decides `Proven`. Locator kinds are `anchor_regex`, an `entropy` fallback, and `pointer_path` (chains from a module global, a static-data value or a thread stack frame to the key, see [Pointer paths](https://memoryslice.github.io/MemDiver/vol3/POINTER_PATHS.html#the-oracle-inside-every-synthesized-plugin)). Generated plugins stay under a 262,144-byte source cap. Each plugin carries only the crypto primitives its oracles use.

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
python - <<'PYTHON' | \
  memdiver vol3 synthesize --name memdiver_gocryptfs --oracle-kind gocryptfs-gcm --key-hex-file - \
    --oracle-sample samples/gocryptfs_aes.oracle --oracle-sample samples/gocryptfs_xchacha.oracle \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl
import json
from pathlib import Path

captures = json.loads(Path("samples/samples.json").read_text())["slices"]
for capture in ("aes", "xchacha"):
    print(captures[capture]["master_key_hex"])
PYTHON
```

```
memdiver: proven=True proven_hits=4 targets=['msl:proven', 'msl:proven']
memdiver: 1 high-entropy static run(s) in the anchor are identical across 2 captures with different keys, so they are program constants, not session secrets
```

Use at least two captures with different keys for this gocryptfs example. A byte sequence that stays the same across those captures can serve as an anchor. To test the generated plugin on a full image, add `--full-image IMAGE --pid PID`.

To start without known keys, follow the [blind recovery example](../samples/README.md#blind-key-recovery). It uses the two gocryptfs captures and their encrypted file blocks. The [web UI example](VALIDATION.md#example-9) shows how to verify the candidate and run the generated plugin on the same samples.

The following command searches two SSH process captures for keys with a matching cryptographic state in memory.

```bash
# Prove live keys from memory alone over two SSH slices
memdiver vol3 discover samples/ssh_libssh_client.msl samples/ssh_wolfssh_client.msl \
    --source keyscan --no-propagate -o discovered.json
```

```
memdiver vol3 discover

Result: RECOVERED
a key was proven by an oracle from memory alone

Discovery
  Input captures:      2
  Proven key records:  7
  Verification:        automatic
...
```

Use `vol -p vol3plugins -f samples/ssh_libssh_client.msl memdiver.keyscan` to scan one slice with stock Volatility. It verifies five keys on the libssh slice and two on the wolfSSH slice. `memdiver.discover` (`-f a.msl --peer b.msl ...`, needs MemDiver) always runs both sources, the differential and the key scan, and names the proving source per row.

Recipe format, locators, the anchor guards and the inlined-oracle contract are described in [docs/vol3/SYNTHESIS.md](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html).

## Validation

Choose the guide that fits your evidence and the result you want to check.

| Guide | Data | What you can check |
|---|---|---|
| [First run](../samples/README.md#blind-key-recovery) | Two process captures and encrypted samples in the repository | Find a gocryptfs key, authenticate a file block, and run a generated plugin. |
| [Worked validation examples](VALIDATION.md#choose-an-example) | Selected reference images, process captures, and encrypted evidence | Reproduce the commands. Compare the output with the guest records, file hashes, or packet authentication results. Test a generated plugin on a separate process or capture. |
| [Recorded validation results](https://memoryslice.github.io/MemDiver/vol3/VALIDATION.html#latest-validation) | Full corpus and documented controls | Check the recorded coverage for Volatility 3 versions 2.27.0 and 2.28.2, including bare Volatility. |

For a worked example, download its required files from the [Linux dataset](https://doi.org/10.5281/zenodo.24723019) or the [Windows dataset](https://doi.org/10.5281/zenodo.24726133). See the [file inventory](VALIDATION.md#sample-artifacts) for names, sizes, and the examples that use each file.

## Limitations

- Stock Volatility 3 has no AArch64 Linux layer, so AArch64 kernel images are not supported. The page-cache proof (O3) for dm-crypt does not apply there either.
- `memdiver.gocryptfs.GocryptfsKeys` returns 0 rows on the bundled gocryptfs slices. They hold only the Go heap, and the plugin needs the binary's pclntab in captured memory (warning: `no Go pcHeader`). On the samples, only the synthesized plugin demonstrates gocryptfs.
- gocryptfs AES-SIV vaults are not supported by `memdiver.gocryptfs.GocryptfsKeys`. Their keys stay `unverified`.
- `memdiver pipeline run` emits a self-proving plugin only with a first-party format oracle (`--oracle-kind`) and at least two dumps that hold a key (see [How many dumps you need](https://memoryslice.github.io/MemDiver/vol3/POINTER_PATHS.html#how-many-dumps-you-need)). Otherwise it emits the oracle-less anchor plugin, whose rows are `unverified`.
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
| An encrypted `.msl` logs `dump is encrypted; no valid decryption key was supplied` and a synthesized plugin stops with `the .msl is encrypted and was not opened with a valid key` | Set `MEMDIVER_MSL_KEY_FILE`, `MEMDIVER_MSL_PASSPHRASE` or `MEMDIVER_MSL_KEM_KEY_FILE`. A plugin synthesized by an older MemDiver prints `rejected` rows with Scope `physical` instead: synthesize it again |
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
6. MemDiver documentation: [USAGE](https://memoryslice.github.io/MemDiver/vol3/USAGE.html), [TECHNICAL_DETAILS](https://memoryslice.github.io/MemDiver/vol3/TECHNICAL_DETAILS.html), [SYNTHESIS](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html), [SIBLINGS](https://memoryslice.github.io/MemDiver/vol3/SIBLINGS.html), [MSL_LAYER](https://memoryslice.github.io/MemDiver/vol3/MSL_LAYER.html), [COMPATIBILITY](https://memoryslice.github.io/MemDiver/vol3/COMPATIBILITY.html), [VALIDATION](https://memoryslice.github.io/MemDiver/vol3/VALIDATION.html), [Volatility 3 inside MemDiver](https://memoryslice.github.io/MemDiver/user_guide/vol3.html), [Web UI tour](https://memoryslice.github.io/MemDiver/user_guide/web_ui_tour.html).
