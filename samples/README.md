# MemDiver Samples: Quick Validation (No Download)

> Quick check on the small slices committed in this folder. It runs in minutes on a fresh checkout. The full check on the reference memory images (Zenodo, [10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019)) is [vol3plugins/VALIDATION.md](../vol3plugins/VALIDATION.md). The plugin reference is [vol3plugins/README.md](../vol3plugins/README.md).

## Introduction

Use these samples to check the Volatility 3 plugins and the MemDiver pipeline. The programs logged their keys when the samples were captured. The tables below compare those keys with the values MemDiver recovers.

The samples are Memory Slice (`.msl`) captures of four programs: two `gocryptfs` sessions, a libssh and a wolfSSH client, and two `wireguard-go` peers, plus the packet captures of the two `wireguard-go` runs the slices come from. The slices are cut down to the memory regions that hold the keys, so the whole directory is 3.0 MB and ships with the repository. The guide shows the expected output of every plugin, a table comparing each extracted key with its ground truth, two ways to put the recovered keys to use, and how MemDiver finds the gocryptfs key without being given it.

All keys in this directory are demo keys and are public on purpose. They appear in full in `samples.json` and in this guide.

Every output block below comes from a real run: Volatility 3 2.27.0 with MemDiver 1.3.0 installed, on macOS arm64, unless stated otherwise. Timings are single warm runs.

---

## Sample Artifacts

| Artifact | File | Size (packed, unpacked) | SHA-256 (short) |
|---|---|---|---|
| gocryptfs session, aes-gcm | `gocryptfs_aes.msl.gz` | 586 KB, 71.3 MB | `f4dee44eb0d4e40a` |
| gocryptfs session, xchacha20-poly1305 | `gocryptfs_xchacha.msl.gz` | 628 KB, 71.3 MB | `a5612d201d375c37` |
| Vault oracle sample, aes session | `gocryptfs_aes.oracle` | 344 B | `d98a8adec194e294` |
| Vault oracle sample, xchacha session | `gocryptfs_xchacha.oracle` | 361 B | `ebe891b43de3a7f0` |
| Tamper demo (one flipped key byte) | `gocryptfs_aes_tampered.msl.gz` | 586 KB, 71.3 MB | `765212cef5df21a4` |
| Encrypted `.msl` demo | `gocryptfs_aes_encrypted.msl` | 518 KB | `1c5cb1cd851aeefd` |
| Key of the encrypted demo | `gocryptfs_aes_encrypted.msl.key` | 32 B | `fbce6dc74cef4b1a` |
| Synthesized gocryptfs plugin | `plugins/memdiver_gocryptfs.py` | 142 KB | `9849dfc7d1df7426` |
| Recipe of that plugin | `plugins/memdiver_gocryptfs.recipe.json` | 2.5 KB | `e1a3e51189875e7a` |
| libssh 0.10.6 client | `ssh_libssh_client.msl.gz` | 67 KB, 655 KB | `b60c9e92e80445a5` |
| wolfSSH 1.4.20 client | `ssh_wolfssh_client.msl.gz` | 11 KB, 482 KB | `791b0f34b70cdd5d` |
| wireguard-go initiator | `wireguard_go_initiator.msl.gz` | 123 KB, 33.6 MB | `e8c04b938d0c0b2f` |
| wireguard-go responder with preshared key | `wireguard_go_psk.msl.gz` | 122 KB, 33.6 MB | `776b1547bd8bb6e1` |
| wireguard-go initiator traffic (same run as the initiator slice) | `wg_initiator_20260808_125548.pcap` | 63 KB | `de874e6fe46c0f80` |
| wireguard-go responder traffic, preshared key (same run as the psk slice) | `wg_responder_20261112_124707.pcap` | 62 KB | `49732b97828a74a6` |
| Provenance and ground truth | `samples.json` | 12 KB | `305194f723ca142c` |

The gocryptfs slices hold one region each: the Go heap arena at `0xc000000000` (68 MiB, 17,408 pages kept byte for byte, mostly zero pages, which is why gzip shrinks them). The SSH slices hold the heap and stack of the client process. The wireguard-go slices hold the Go heap arena at `0x4000000000` (32 MiB). The build scripts and `rechain_msl.py` are described in the [appendix](#appendix-artifact-generation).

`SHA256SUMS` covers every sample file and every build script. Verify the files, then unpack the slices. gzip is only a wrapper for the repository: the unpacked `.msl` is byte-identical to the original (its hash is `msl_sha256` in `samples.json`).

```bash
# Verify every sample file (on Linux: sha256sum -c SHA256SUMS)
cd samples && shasum -a 256 -c SHA256SUMS && cd ..

# Unpack the slices next to the archives
gunzip -k samples/*.msl.gz
```

The `samples/` directory is part of the git repository only. Neither the wheel nor the source distribution contains it.

Every `.msl` here carries a SHA-256 integrity chain (HashAlgo `0x01`, MSL specification Table 12) instead of the specification default BLAKE3. The Python standard library verifies SHA-256, so a bare `pip install volatility3` with no MemDiver can check the chain.

---

## Ground Truth

The expected keys were recorded by a source independent of the memory capture. `samples.json` holds them, together with the PID, the virtual addresses of the key copies and the hash of each original capture.

### gocryptfs

The master key of each session was recorded in the dataset run's metadata (`meta.json`) at capture time. `build_samples.py` copied it into `samples.json` and located its two copies on the Go heap. The session's vault confirms it independently: the key authenticates the first block of an encrypted file of that vault. The `.oracle` file holds the vault's `FeatureFlags` and that one block, and nothing that could be cracked (no `EncryptedKey`, no scrypt parameters).

| Session | Cipher | PID | Master key | Key VAs |
|---|---|---|---|---|
| aes | aes-gcm | 65219 | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` | `0xc0000bc220`, `0xc0000bc4a0` |
| xchacha | xchacha20-poly1305 | 65361 | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` | `0xc00001c2a0`, `0xc00001c520` |

The tamper demo is a copy of the aes slice with the byte at file offset 778208 xor `0x01`. That byte is the first byte of the key copy at `0xc0000bc220`, and the copy at `0xc0000bc4a0` is intact. The encrypted demo is the aes slice rewritten with zstd-compressed regions and AES-256-GCM container encryption under the raw 32-byte key in `gocryptfs_aes_encrypted.msl.key`.

### SSH

Each client connected to a Paramiko server whose `_compute_key` hook logged the six keys RFC 4253 derives for the session (A and B are the initial IVs, C and D the encryption keys, E and F the MAC keys). Both sessions used `curve25519-sha256`, `aes256-ctr` and `hmac-sha2-256`.

| Key | libssh 0.10.6 (PID 15) | wolfSSH 1.4.20 (PID 15) |
|---|---|---|
| A (IV c2s) | `ed3d7bcaa6e9e3cb2c558315beddf4b5` | `83ab92f6f3187314ae4e367ab0db236a` |
| B (IV s2c) | `6ede34f9bb3d315df8473d5eb4cd94cd` | `858a21be622554d0912513982aefde53` |
| C (key c2s) | `58e02233f5c510ff659932c0e01318211e18b3e590b3ea75af49999258e740ad` | `45326aac82f0cc0e4afffab91421bf00f4bd545075c0a1c6320329a0257928f2` |
| D (key s2c) | `7a2e7c9fe4bf17c4fbdffa05fe0b884a330aa17dab82a2a8d97983b8c11a7bde` | `f075684991d7ba8b4ade986b754cc1797ea8e8bd4555a28ff451f62f829c81e2` |
| E (MAC c2s) | `1b50e0a2d1b59a35dce6c6d0356281e9ba3b89d778f814a882699889c6f1d249` | `540eedec65b5d1acf117f847fba06af9ce089b1fc9a5f80213b29143858d1fff` |
| F (MAC s2c) | `dae136078a6fa3d18e09e649f1f282e22787ef46c3b7ef9603bcc11e71d8aea2` | `b8603228c21f3f35508a5c39ab8df16e96dd915f049aaba84391384a14c1d57a` |

### wireguard-go

A test rig ran two `wireguard-go` 0.0.20250522 processes (Go 1.25, linux/arm64) under the Go debugger `dlv` and wrote a keylog from inside the traced process at each breakpoint. The initiator slice was taken right after it sent a rekey initiation. The PSK slice is a responder configured with a `PresharedKey` (32 bytes from `openssl rand`), taken right after it created the handshake response. `samples.json` stores the keys as hex. The plugin prints them in WireGuard's base64, which the table also shows.

| Slice | Key | Hex (samples.json) | Base64 |
|---|---|---|---|
| initiator | static private | `5040cd752c0ca08174bdd2df0e8587cba13bdaf7da73b95bb1b9a14856f2fd6d` | `UEDNdSwMoIF0vdLfDoWHy6E72vfac7lbsbmhSFby/W0=` |
| initiator | peer public | `50997df154c14a8bbe274c99cc8bb28a3f7f1f637b2cdc97756e55700b82304f` | `UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=` |
| initiator | ephemeral private | `008c9411eac299aaf3218e49467ddd9d546d000c0f8a7b1aec1087b17f15a67e` | `AIyUEerCmarzIY5JRn3dnVRtAAwPinsa7BCHsX8Vpn4=` |
| initiator | send | `2968175979b9528b62bc93d4a21ffc2e87d352e7141e512d6fdef0da8dec1519` | `KWgXWXm5UotivJPUoh/8LofTUucUHlEtb97w2o3sFRk=` |
| initiator | receive | `5d44c761826db29232e18ce2ec19a4d2a9b2670930865e19f153ed5c18bdde86` | `XUTHYYJtspIy4Yzi7Bmk0qmyZwkwhl4Z8VPtXBi93oY=` |
| psk | static private | `88b06609e13d1218175ad5103437d4498ed01b735ced53de329d9f8413c04d61` | `iLBmCeE9EhgXWtUQNDfUSY7QG3Nc7VPeMp2fhBPATWE=` |
| psk | peer public | `bb732717b389f7bb296ee53925cd69cb9976265178ff1a264944ffdef9e7a277` | `u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=` |
| psk | ephemeral private | `18a1178a976ec5064f64a30f47681dab7b88a5dc59c3c0705e44e07cfd5e2957` | `GKEXipduxQZPZKMPR2gdq3uIpdxZw8BwXkTgfP1eKVc=` |
| psk | preshared | `337e59e693ef3ce5ab09ce8b4ee149d9d4c619108b30558d80bf9f3dc1514946` | `M35Z5pPvPOWrCc6LTuFJ2dTGGRCLMFWNgL+fPcFRSUY=` |

`samples.json` also records, per WireGuard key, the proof the plugin is expected to report (the `expected` entries).

---

## Running the Plugins

### Preparation

For full-memory images or Linux ISF reconstruction, run `pip install "memdiver[image]"`. For the process-slice examples below, `pip install "memdiver[vol]"` installs MemDiver and Volatility 3 (2.27 or later, below 3). `memdiver vol3 plugin-dir` prints the installed plugin directory. `-p` takes several directories separated by `;` on every OS. The synthesized gocryptfs plugin lives in `samples/plugins`. Run every command from the repository root after the `gunzip` step above.

```bash
# Plugin directories: MemDiver's plugins plus the synthesized gocryptfs plugin
P="$(memdiver vol3 plugin-dir);samples/plugins"
```

A directory passed to vol's `--cache-path` must exist beforehand. The first run with a new plugin directory prints `Updating caches for 111 files...` and takes about half a second longer.

### The .msl container: msl.info and msl.verify

`msl.info` summarises the capture: process identity, page states, encryption and the integrity result.

```bash
# Summarise the aes slice
vol -p "$P" -f samples/gocryptfs_aes.msl msl.info
```

```
Volatility 3 Framework 2.27.0

Variable	Value

File	samples/gocryptfs_aes.msl
Format version	1.1
OS	LINUX
Architecture	X86_64
PID	65219
PPID	0
Process exe path	not recorded
Capture time	2026-04-14 13:57:01 UTC
Page size	4096
Regions	1
Pages Captured	17408
Pages NotResident	0
Pages Failed	0
Pages Unmapped	0
Captured bytes	71303168
VAS size	71303168
Encrypted	no
Compression	NONE
Module count	11
Key hint count	0
Imported from	OTHER via memdiver at 2026-11-08 10:35:30 UTC
End of capture	present, ended 2026-04-14 13:57:05 UTC
Integrity	valid
```

On the tamper demo every row is the same except the last one:

```bash
# Summarise the tamper demo
vol -p "$P" -f samples/gocryptfs_aes_tampered.msl msl.info
```

```
...
Integrity	BROKEN: Hash mismatch at block 0x4401DC0: expected 08d09336a8aad04d..., got 400a8b2c77d85e78...; EoC FileHash mismatch: stored 67a4685d689eb835... does not cover the bytes before the EoC block
```

`msl.verify` checks the hash chain block by block and ends with a `verdict` row. On the intact slice every block is `ok` and the verdict is `valid`:

```bash
# Verify the integrity chain of the aes slice
vol -p "$P" -f samples/gocryptfs_aes.msl msl.verify
```

```
Volatility 3 Framework 2.27.0

Scope	Index	Offset	Type	Length	Result	Detail

block	0	0x40	PROCESS_IDENTITY	112	ok	
block	1	0xb0	MODULE_LIST_INDEX	960	ok	
block	2	0x470	MODULE_ENTRY	168	ok	
...
block	12	0xb90	MODULE_ENTRY	192	ok	
block	13	0xc50	MEMORY_REGION	71307632	ok	
block	14	0x4401dc0	VAS_MAP	5360	ok	
block	15	0x44032b0	IMPORT_PROVENANCE	392	ok	
block	16	0x4403438	END_OF_CAPTURE	128	ok	
summary	N/A	N/A	hash chain	N/A	ok	17 capture-segment blocks
summary	N/A	N/A	EoC FileHash	N/A	ok	covers every byte before the End-of-Capture block
summary	N/A	N/A	block count	N/A	ok	header 17, EoC 17, parsed 17 (0 = not recorded)
summary	N/A	N/A	extension segments	N/A	0/0 verified	0 trailing byte(s)
summary	N/A	N/A	verdict	N/A	valid	
```

On the tamper demo the verdict is `tampered`. A PrevHash chain breaks at the block after the modified one, so the single `link broken` row is the VAS_MAP, and its Detail names the MEMORY_REGION before it, which holds the flipped key byte:

```bash
# Verify the integrity chain of the tamper demo
vol -p "$P" -f samples/gocryptfs_aes_tampered.msl msl.verify
```

```
Volatility 3 Framework 2.27.0

Scope	Index	Offset	Type	Length	Result	Detail

...
block	13	0xc50	MEMORY_REGION	71307632	ok	
block	14	0x4401dc0	VAS_MAP	5360	link broken	PrevHash does not match block 13 (MEMORY_REGION at 0xC50): that block's bytes, or this PrevHash, were altered
block	15	0x44032b0	IMPORT_PROVENANCE	392	ok	
block	16	0x4403438	END_OF_CAPTURE	128	ok	
summary	N/A	N/A	hash chain	N/A	tampered	first broken link at block offset 0x4401DC0
summary	N/A	N/A	EoC FileHash	N/A	tampered	covers every byte before the End-of-Capture block
summary	N/A	N/A	block count	N/A	ok	header 17, EoC 17, parsed 17 (0 = not recorded)
summary	N/A	N/A	extension segments	N/A	0/0 verified	0 trailing byte(s)
summary	N/A	N/A	verdict	N/A	tampered	Hash mismatch at block 0x4401DC0: expected 08d09336a8aad04d..., got 400a8b2c77d85e78...; EoC FileHash mismatch: stored 67a4685d689eb835... does not cover the bytes before the EoC block
```

### The other msl plugins

`msl.vasmap`, `msl.pagemap`, `msl.modules`, `msl.threads` and `msl.keyhints` describe the rest of the container. They need no MemDiver for a plaintext, uncompressed `.msl`.

```bash
# Regions with page-state counts: the VAS map keeps all 110 original regions, only the heap arena is captured
vol -p "$P" -f samples/gocryptfs_aes.msl msl.vasmap
```

```
Volatility 3 Framework 2.27.0

Start(V)	End(V)	Size	Protection	Type	PageState	Captured	Module/Path

0x400000	0x402000	0x2000	r--	MAPPED_FILE	C:0 NR:0 F:0 U:0	0	/usr/bin/gocryptfs
0x402000	0x606000	0x204000	r-x	MAPPED_FILE	C:0 NR:0 F:0 U:0	0	/usr/bin/gocryptfs
...
0x1a2ee000	0x1a30f000	0x21000	rw-	ANONYMOUS	C:0 NR:0 F:0 U:0	0	
0xc000000000	0xc004400000	0x4400000	rw-	ANONYMOUS	C:17408 NR:0 F:0 U:0	71303168	
0x792ef0000000	0x792ef0021000	0x21000	rw-	ANONYMOUS	C:0 NR:0 F:0 U:0	0	
...
```

```bash
# Page-state runs of the libssh slice (--region <index|uuid> selects one region)
vol -p "$P" -f samples/ssh_libssh_client.msl msl.pagemap
```

```
Volatility 3 Framework 2.27.0

Region	UUID	Start(V)	End(V)	State	Pages	Bytes	Content	Basis

0	9988f617-c37e-4fc1-b018-8cf880fef55e	0xaaaae3d6c000	0xaaaae3dce000	Captured	98	401408	stored	observed
1	9034802f-cd26-4efd-8b27-a38da06f0567	0xffffa9161000	0xffffa9163000	Captured	2	8192	stored	observed
...
6	1a46da81-b822-4423-a222-4b1cc4119e3b	0xffffebb2c000	0xffffebb4d000	Captured	33	135168	stored	observed
```

```bash
# Threads of the libssh slice (--verbose prints every register)
vol -p "$P" -f samples/ssh_libssh_client.msl msl.threads
```

```
Volatility 3 Framework 2.27.0

TID	Name	State	Arch	Flags	PC	SP	FP	Regs	Started

15	libssh_client	STOPPED	ARM64	current,suspended	0xffffa99036b0	0xffffebb4c170	0xffffebb4c170	40	not recorded
```

`msl.modules` lists the 11 modules of the gocryptfs process (`/usr/bin/gocryptfs`, libc, libcrypto and others). `msl.keyhints` prints only its header on these samples, which carry no KEY_HINT blocks.

### gocryptfs: the synthesized plugin

`memdiver_gocryptfs.MemDiverSynthGocryptfs` is the plugin MemDiver synthesized from the two gocryptfs slices (see [Reproducing with MemDiver](#reproducing-with-memdiver)). It locates the key by the bytes around it and proves each candidate with the gocryptfs oracle inlined in the plugin, which needs the session's `.oracle` sample. The plugin holds no key.

```bash
# Extract and prove the master key of the aes session
vol -p "$P" -f samples/gocryptfs_aes.msl memdiver_gocryptfs.MemDiverSynthGocryptfs \
    --oracle-sample samples/gocryptfs_aes.oracle
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc0000bc220	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc1e0	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc4a0	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
```

The same plugin on the second session, with another key and another cipher (2.3 s each):

```bash
# Extract and prove the master key of the xchacha session
vol -p "$P" -f samples/gocryptfs_xchacha.msl memdiver_gocryptfs.MemDiverSynthGocryptfs \
    --oracle-sample samples/gocryptfs_xchacha.oracle
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc00001c2a0	b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62	4.875	32	0xc00001c260	0.8	oracle:gocryptfs-gcm	via anchor; xchacha block 0 authenticated	msl:65361
0xc00001c520	b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62	4.875	32	0xc00001c4e0	0.8	oracle:gocryptfs-gcm	via anchor; xchacha block 0 authenticated	msl:65361
```

On the tamper demo the flipped copy fails the oracle. By default the plugin prints proven rows only. `--show-unverified` adds the rejected candidate:

```bash
# Run the plugin on the tamper demo and show the rejected candidate
vol -p "$P" -f samples/gocryptfs_aes_tampered.msl memdiver_gocryptfs.MemDiverSynthGocryptfs \
    --oracle-sample samples/gocryptfs_aes.oracle --show-unverified
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc0000bc4a0	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc220	ef2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc1e0	0.8	rejected	via anchor; aes-gcm tag mismatch on block 0	msl:65219
```

The built-in `memdiver.gocryptfs.GocryptfsKeys` plugin returns no rows on these slices: it locates the key through the Go binary's pclntab, which a heap-only slice does not contain (it logs `no Go pcHeader (Go 1.18+ pclntab magic) in the searched memory`).

### Encrypted .msl

The encrypted demo opens only with its key. MemDiver's reader takes the key file from `MEMDIVER_MSL_KEY_FILE`. The rows equal those of the plaintext slice:

```bash
# Run the plugin on the encrypted demo with its key file
MEMDIVER_MSL_KEY_FILE=samples/gocryptfs_aes_encrypted.msl.key \
    vol -p "$P" -f samples/gocryptfs_aes_encrypted.msl memdiver_gocryptfs.MemDiverSynthGocryptfs \
    --oracle-sample samples/gocryptfs_aes.oracle
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc0000bc220	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc1e0	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc4a0	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
```

Without the key, the MSL layer refuses the file with one ERROR line and vol falls back to reading the raw file. The plugin then scans ciphertext: it prints 8 `rejected` rows with Scope `physical` and exits 0.

```
ERROR    volatility3.plugins.msl_layer: gocryptfs_aes_encrypted.msl: dump is encrypted; no valid decryption key was supplied; set MEMDIVER_MSL_KEY_FILE (raw key file), MEMDIVER_MSL_PASSPHRASE or MEMDIVER_MSL_KEM_KEY_FILE, or the MslVasLayer key_file / kem_key_file option
```

### SSH session keys

`memdiver.ssh.SSHKeys` finds K, H and the session id in the process and re-derives the six RFC 4253 keys from them. A row is Tier A, `oracle:ssh-kdf-consistency`, when the re-derived key is the one stored in the same memory.

```bash
# Extract and prove the session keys of the libssh client
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
```

```
Volatility 3 Framework 2.27.0

PID	Process	Implementation	Tier	Direction	Kind	Cipher	KeyHex	Length	Address	Copies	Proven	Scope	Detail

15	-	libssh	A	c2s	iv/A	aes256-ctr	ed3d7bcaa6e9e3cb2c558315beddf4b5	16	0xaaaae3dbf8f0	3	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, encoded K 36 bytes) from K/H/session_id at H 0xaaaae3db7a00, ...
15	-	libssh	A	s2c	iv/B	aes256-ctr	6ede34f9bb3d315df8473d5eb4cd94cd	16	0xaaaae3dbf920	3	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	libssh	A	c2s	key/C	aes256-ctr	58e02233f5c510ff659932c0e01318211e18b3e590b3ea75af49999258e740ad	32	0xaaaae3dbf950	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	libssh	A	s2c	key/D	aes256-ctr	7a2e7c9fe4bf17c4fbdffa05fe0b884a330aa17dab82a2a8d97983b8c11a7bde	32	0xaaaae3dbf980	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	libssh	A	c2s	mac/E	hmac-sha2-256	1b50e0a2d1b59a35dce6c6d0356281e9ba3b89d778f814a882699889c6f1d249	32	0xaaaae3dbf9b0	1	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	libssh	A	s2c	mac/F	hmac-sha2-256	dae136078a6fa3d18e09e649f1f282e22787ef46c3b7ef9603bcc11e71d8aea2	32	0xaaaae3dbf9e0	1	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
```

The wolfSSH client gives the same six Tier A rows. `--export keylog` also writes `ssh_keys.newkeys.log` (OpenSSH keylog-patch `NEWKEYS` format) to the directory given with vol's `-o`:

```bash
# Extract the wolfSSH session keys and write a NEWKEYS keylog to out/
mkdir -p out
vol -p "$P" -o out -f samples/ssh_wolfssh_client.msl memdiver.ssh.SSHKeys --export keylog
```

```
Volatility 3 Framework 2.27.0

PID	Process	Implementation	Tier	Direction	Kind	Cipher	KeyHex	Length	Address	Copies	Proven	Scope	Detail

15	-	wolfssh	A	c2s	iv/A	aes256-ctr|cbc	83ab92f6f3187314ae4e367ab0db236a	16	0xaaaae9bcb610	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived (RFC 4253, sha256, encoded K 37 bytes) from K/H/session_id at h 0xaaaae9bcccd8, ...
15	-	wolfssh	A	s2c	iv/B	aes256-ctr|cbc	858a21be622554d0912513982aefde53	16	0xaaaae9bcb960	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	wolfssh	A	c2s	key/C	aes256-ctr|cbc	45326aac82f0cc0e4afffab91421bf00f4bd545075c0a1c6320329a0257928f2	32	0xaaaae9bcb510	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	wolfssh	A	s2c	key/D	aes256-ctr|cbc	f075684991d7ba8b4ade986b754cc1797ea8e8bd4555a28ff451f62f829c81e2	32	0xaaaae9bcb860	2	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	wolfssh	A	c2s	mac/E	hmac-sha2-256	540eedec65b5d1acf117f847fba06af9ce089b1fc9a5f80213b29143858d1fff	32	0xaaaae9bcd19a	1	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
15	-	wolfssh	A	s2c	mac/F	hmac-sha2-256	b8603228c21f3f35508a5c39ab8df16e96dd915f049aaba84391384a14c1d57a	32	0xaaaae9bcd20d	1	oracle:ssh-kdf-consistency	msl:15	tier A: keys ABCDEF re-derived ...
```

```
# memdiver.ssh NEWKEYS keylog (OpenSSH keylog-patch format)
# pid 15 : 2 line(s)
1796050327 NEWKEYS MODE OUT CIPHER aes256-ctr|cbc KEY 45326aac82f0cc0e4afffab91421bf00f4bd545075c0a1c6320329a0257928f2 IV 83ab92f6f3187314ae4e367ab0db236a
1796050327 NEWKEYS MODE IN CIPHER aes256-ctr|cbc KEY f075684991d7ba8b4ade986b754cc1797ea8e8bd4555a28ff451f62f829c81e2 IV 858a21be622554d0912513982aefde53
```

wolfSSH stores no negotiated key lengths where the plugin reads them, so the cipher column shows `aes256-ctr|cbc` (lengths inferred). libssh reports `negotiated(libssh)` lengths and the exact cipher.

### WireGuard keys of wireguard-go

`memdiver.wireguard_go.WireGuardGo` reports five keys on the initiator, each with its own proof: the static private key reproduces the public key stored after it, the peer public key reproduces the precomputed static-static secret, the ephemeral reproduces the Noise chaining key in memory, and the two transport keys reproduce the Poly1305 tag of a data message still in memory (`oracle:packet-residue`).

```bash
# Extract and prove the keys of the wireguard-go initiator
vol -p "$P" -f samples/wireguard_go_initiator.msl memdiver.wireguard_go.WireGuardGo
```

```
Volatility 3 Framework 2.27.0

PID	Process	Kind	Key	Peer	Slot	LocalIndex	RemoteIndex	Address	Copies	Proven	Locator	Scope	Detail

42	-	static-private	UEDNdSwMoIF0vdLfDoWHy6E72vfac7lbsbmhSFby/W0=	-	-	0x0	0x0	0x400044a090	1	oracle:x25519-pubkey	pubkey_adjacency	msl:42	X25519(private)*G == the public key stored right after it; public 4V2h4Sllf2TWFE2eFfEf09Pu/JLihID+qT/TImjvTRE=; Device.staticIdentity at 0x400044a090
42	-	peer-public	UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=	UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=	-	0x22c38ab7	0x36aa5c6f	0x400017e0e8	1	oracle:x25519-dh-consistency	device_backpointer	msl:42	X25519(static_private, remoteStatic) == precomputedStaticStatic; handshake initiationCreated; trusted structure (Peer.device -> proven identity, O_mac1)
42	-	ephemeral-private	AIyUEerCmarzIY5JRn3dnVRtAAwPinsa7BCHsX8Vpn4=	UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=	-	0x22c38ab7	0x36aa5c6f	0x400017e0c0	1	oracle:noise-chaining-key	device_backpointer	msl:42	Noise chaining key recomputed from it (initiationCreated)
42	-	send	KWgXWXm5UotivJPUoh/8LofTUucUHlEtb97w2o3sFRk=	UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=	current	0x3d116496	0x36aa5c6f	0x400050c280	1	oracle:packet-residue	device_backpointer	msl:42	O_pkt(recv+send); send: ciphertext counter=104 va=0x40000c6000 copies=5 receiver_index 0x36aa5c6f (receiver-index); Keypair 0x4000182488 slot current, initiator True
42	-	receive	XUTHYYJtspIy4Yzi7Bmk0qmyZwkwhl4Z8VPtXBi93oY=	UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=	current	0x3d116496	0x36aa5c6f	0x400050c2a0	1	oracle:packet-residue	device_backpointer	msl:42	O_pkt(recv+send); recv: ciphertext counter=3 va=0x4000438000 copies=2 receiver_index 0x3d116496 (receiver-index); Keypair 0x4000182488 slot current, initiator True
```

On the PSK responder the plugin reports four keys. The preshared key is an input of the responder's chaining key: recomputing that chaining key from the ephemeral and the PSK gives the value in memory, so both carry `oracle:noise-chaining-key`. `--export keylog` writes `wireguard_go.keylog` in Wireshark's WireGuard key log format, plus `wireguard_go.wg-transport.json`. `--export showconf` writes a `wg showconf` file instead.

```bash
# Extract the PSK responder's keys and write a Wireshark keylog to out/
vol -p "$P" -o out -f samples/wireguard_go_psk.msl memdiver.wireguard_go.WireGuardGo --export keylog
```

```
Volatility 3 Framework 2.27.0

PID	Process	Kind	Key	Peer	Slot	LocalIndex	RemoteIndex	Address	Copies	Proven	Locator	Scope	Detail

42	-	static-private	iLBmCeE9EhgXWtUQNDfUSY7QG3Nc7VPeMp2fhBPATWE=	-	-	0x0	0x0	0x40003c4090	1	oracle:x25519-pubkey	pubkey_adjacency	msl:42	X25519(private)*G == the public key stored right after it; public Qv374O9JQHKLa93qcd2i08xoCTRrom+RfhJeBYfzX28=; Device.staticIdentity at 0x40003c4090
42	-	peer-public	u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=	u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=	-	0x157a4ff5	0x6f805cde	0x40004880e8	1	oracle:x25519-dh-consistency	device_backpointer	msl:42	X25519(static_private, remoteStatic) == precomputedStaticStatic; handshake responseCreated; ...
42	-	preshared	M35Z5pPvPOWrCc6LTuFJ2dTGGRCLMFWNgL+fPcFRSUY=	u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=	-	0x157a4ff5	0x6f805cde	0x40004880a0	1	oracle:noise-chaining-key	device_backpointer	msl:42	an input of the recomputed Noise chaining key (responseCreated)
42	-	ephemeral-private	GKEXipduxQZPZKMPR2gdq3uIpdxZw8BwXkTgfP1eKVc=	u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=	-	0x157a4ff5	0x6f805cde	0x40004880c0	1	oracle:noise-chaining-key	device_backpointer	msl:42	Noise chaining key recomputed from it (responseCreated)
```

```
# memdiver.wireguard_go keylog (Wireshark WireGuard key log format)
# wireguard-go-0 netns 42 peer u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc= handshake created_response
LOCAL_STATIC_PRIVATE_KEY = iLBmCeE9EhgXWtUQNDfUSY7QG3Nc7VPeMp2fhBPATWE=
REMOTE_STATIC_PUBLIC_KEY = u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=
LOCAL_EPHEMERAL_PRIVATE_KEY = GKEXipduxQZPZKMPR2gdq3uIpdxZw8BwXkTgfP1eKVc=
PRESHARED_KEY = M35Z5pPvPOWrCc6LTuFJ2dTGGRCLMFWNgL+fPcFRSUY=
```

### Bare stock Volatility 3 (no MemDiver, no crypto library)

The plugins in `vol3plugins/` also run on a plain `pip install volatility3`. A slim pure-Python reader stacks the `.msl`, so Scope is still `msl:<pid>`, and the oracles fall back to pure-Python crypto. A git clone provides `vol3plugins/` without installing MemDiver.

```bash
# A virtual environment with nothing but Volatility 3 (2.27.0 and 2.28.2 tested)
python3 -m venv /tmp/vol-bare && /tmp/vol-bare/bin/pip install volatility3

# The synthesized plugin, unchanged rows
/tmp/vol-bare/bin/vol -p "vol3plugins;samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc0000bc220	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc1e0	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
0xc0000bc4a0	ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2	4.9375	32	0xc0000bc460	0.8	oracle:gocryptfs-gcm	via anchor; aes-gcm block 0 authenticated	msl:65219
WARNING  volatility3.plugins.memdiver_gocryptfs: oracle gocryptfs-gcm proves keys with pure-Python crypto (correct but slower); pip install cryptography or pycryptodome to speed it up
```

The WARNING goes to stderr, but the result is the same. `volatility3[full]` brings `pycryptodome`, which the oracle uses when present. On the bare install `msl.verify` gives `valid` on every intact slice and `tampered` on the tamper demo, `memdiver.ssh.SSHKeys` and `memdiver.wireguard_go.WireGuardGo` print the same rows as above, and each run takes 0.4 to 1.2 s.

```bash
# Tamper evidence without MemDiver
/tmp/vol-bare/bin/vol -p vol3plugins -f samples/gocryptfs_aes_tampered.msl msl.verify
```

```
...
summary	N/A	N/A	hash chain	N/A	tampered	first broken link at block offset 0x4401DC0
summary	N/A	N/A	EoC FileHash	N/A	tampered	covers every byte before the End-of-Capture block
summary	N/A	N/A	block count	N/A	ok	header 17, EoC 17, parsed 17 (0 = not recorded)
summary	N/A	N/A	extension segments	N/A	0/0 verified	0 trailing byte(s)
summary	N/A	N/A	verdict	N/A	tampered	Hash mismatch at block 0x4401DC0: expected 08d09336a8aad04d..., got 400a8b2c77d85e78...; EoC FileHash mismatch: stored 67a4685d689eb835... does not cover the bytes before the EoC block
```

Some inputs and plugins need MemDiver. The slim reader refuses the encrypted demo even with `MEMDIVER_MSL_KEY_FILE` set (`the standard library cannot decrypt it; pip install memdiver`). A BLAKE3 chain, the specification default for new captures, gives `not verified` in `msl.verify`. `memdiver.discover`, `memdiver.extract` and `memdiver.sibling_diff` import MemDiver. On a bare install `memdiver.discover` prints one `refused memdiver_not_installed` row.

Volatility 3 2.28.2 gives the same rows as 2.27.0 for the synthesized plugin, `msl.verify` and `memdiver.ssh.SSHKeys`.

---

## Validation of Extracted Keys

The tables compare the ground truth from `samples.json` with the plugin output above. Every key of every sample matches, and every key carries a proof from memory.

### gocryptfs

| Field | Expected | Extracted | Match |
|---|---|---|---|
| aes master key, copy 1 | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` at `0xc0000bc220` | same, at `0xc0000bc220`, `oracle:gocryptfs-gcm` | Yes |
| aes master key, copy 2 | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` at `0xc0000bc4a0` | same, at `0xc0000bc4a0`, `oracle:gocryptfs-gcm` | Yes |
| xchacha master key, copy 1 | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` at `0xc00001c2a0` | same, at `0xc00001c2a0`, `oracle:gocryptfs-gcm` | Yes |
| xchacha master key, copy 2 | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` at `0xc00001c520` | same, at `0xc00001c520`, `oracle:gocryptfs-gcm` | Yes |
| Tamper demo, flipped copy | `ef2813d6...` at `0xc0000bc220` must fail | `rejected`, `aes-gcm tag mismatch on block 0` | Yes |
| Tamper demo, intact copy | `ee2813d6...` at `0xc0000bc4a0` | proven, `oracle:gocryptfs-gcm` | Yes |
| Tamper demo, container | integrity broken | `msl.info` `BROKEN`, `msl.verify` `tampered` | Yes |
| Encrypted demo, with key | same rows as the aes slice | same 2 proven rows | Yes |

### SSH

| Field | libssh expected | libssh extracted | wolfSSH expected | wolfSSH extracted | Match |
|---|---|---|---|---|---|
| A (IV c2s) | `ed3d7bcaa6e9e3cb2c558315beddf4b5` | `ed3d7bcaa6e9e3cb2c558315beddf4b5` | `83ab92f6f3187314ae4e367ab0db236a` | `83ab92f6f3187314ae4e367ab0db236a` | Yes |
| B (IV s2c) | `6ede34f9bb3d315df8473d5eb4cd94cd` | `6ede34f9bb3d315df8473d5eb4cd94cd` | `858a21be622554d0912513982aefde53` | `858a21be622554d0912513982aefde53` | Yes |
| C (key c2s) | `58e02233f5c510ff659932c0e01318211e18b3e590b3ea75af49999258e740ad` | `58e02233f5c510ff659932c0e01318211e18b3e590b3ea75af49999258e740ad` | `45326aac82f0cc0e4afffab91421bf00f4bd545075c0a1c6320329a0257928f2` | `45326aac82f0cc0e4afffab91421bf00f4bd545075c0a1c6320329a0257928f2` | Yes |
| D (key s2c) | `7a2e7c9fe4bf17c4fbdffa05fe0b884a330aa17dab82a2a8d97983b8c11a7bde` | `7a2e7c9fe4bf17c4fbdffa05fe0b884a330aa17dab82a2a8d97983b8c11a7bde` | `f075684991d7ba8b4ade986b754cc1797ea8e8bd4555a28ff451f62f829c81e2` | `f075684991d7ba8b4ade986b754cc1797ea8e8bd4555a28ff451f62f829c81e2` | Yes |
| E (MAC c2s) | `1b50e0a2d1b59a35dce6c6d0356281e9ba3b89d778f814a882699889c6f1d249` | `1b50e0a2d1b59a35dce6c6d0356281e9ba3b89d778f814a882699889c6f1d249` | `540eedec65b5d1acf117f847fba06af9ce089b1fc9a5f80213b29143858d1fff` | `540eedec65b5d1acf117f847fba06af9ce089b1fc9a5f80213b29143858d1fff` | Yes |
| F (MAC s2c) | `dae136078a6fa3d18e09e649f1f282e22787ef46c3b7ef9603bcc11e71d8aea2` | `dae136078a6fa3d18e09e649f1f282e22787ef46c3b7ef9603bcc11e71d8aea2` | `b8603228c21f3f35508a5c39ab8df16e96dd915f049aaba84391384a14c1d57a` | `b8603228c21f3f35508a5c39ab8df16e96dd915f049aaba84391384a14c1d57a` | Yes |
| Encryption | `aes256-ctr` | `aes256-ctr` | `aes256-ctr` | `aes256-ctr\|cbc` | Yes (wolfSSH: lengths inferred) |
| MAC | `hmac-sha2-256` | `hmac-sha2-256` | `hmac-sha2-256` | `hmac-sha2-256` | Yes |
| Proof | Tier A | Tier A, all six keys | Tier A | Tier A, all six keys | Yes |

### wireguard-go

The extracted keys are base64. The expected values are the hex keys of `samples.json` in the same encoding (see [Ground Truth](#wireguard-go)).

| Slice | Key | Expected | Extracted | Proof (expected = reported) | Match |
|---|---|---|---|---|---|
| initiator | static private | `UEDNdSwMoIF0vdLfDoWHy6E72vfac7lbsbmhSFby/W0=` | `UEDNdSwMoIF0vdLfDoWHy6E72vfac7lbsbmhSFby/W0=` | `oracle:x25519-pubkey` | Yes |
| initiator | static public | `4V2h4Sllf2TWFE2eFfEf09Pu/JLihID+qT/TImjvTRE=` | `4V2h4Sllf2TWFE2eFfEf09Pu/JLihID+qT/TImjvTRE=` (Detail) | from the static private key | Yes |
| initiator | peer public | `UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=` | `UJl98VTBSou+J0yZzIuyij9/H2N7LNyXdW5VcAuCME8=` | `oracle:x25519-dh-consistency` | Yes |
| initiator | ephemeral private | `AIyUEerCmarzIY5JRn3dnVRtAAwPinsa7BCHsX8Vpn4=` | `AIyUEerCmarzIY5JRn3dnVRtAAwPinsa7BCHsX8Vpn4=` | `oracle:noise-chaining-key` | Yes |
| initiator | send | `KWgXWXm5UotivJPUoh/8LofTUucUHlEtb97w2o3sFRk=` | `KWgXWXm5UotivJPUoh/8LofTUucUHlEtb97w2o3sFRk=` | `oracle:packet-residue` | Yes |
| initiator | receive | `XUTHYYJtspIy4Yzi7Bmk0qmyZwkwhl4Z8VPtXBi93oY=` | `XUTHYYJtspIy4Yzi7Bmk0qmyZwkwhl4Z8VPtXBi93oY=` | `oracle:packet-residue` | Yes |
| psk | static private | `iLBmCeE9EhgXWtUQNDfUSY7QG3Nc7VPeMp2fhBPATWE=` | `iLBmCeE9EhgXWtUQNDfUSY7QG3Nc7VPeMp2fhBPATWE=` | `oracle:x25519-pubkey` | Yes |
| psk | static public | `Qv374O9JQHKLa93qcd2i08xoCTRrom+RfhJeBYfzX28=` | `Qv374O9JQHKLa93qcd2i08xoCTRrom+RfhJeBYfzX28=` (Detail) | from the static private key | Yes |
| psk | peer public | `u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=` | `u3MnF7OJ97spbuU5Jc1py5l2JlF4/xomSUT/3vnnonc=` | `oracle:x25519-dh-consistency` | Yes |
| psk | ephemeral private | `GKEXipduxQZPZKMPR2gdq3uIpdxZw8BwXkTgfP1eKVc=` | `GKEXipduxQZPZKMPR2gdq3uIpdxZw8BwXkTgfP1eKVc=` | `oracle:noise-chaining-key` | Yes |
| psk | preshared | `M35Z5pPvPOWrCc6LTuFJ2dTGGRCLMFWNgL+fPcFRSUY=` | `M35Z5pPvPOWrCc6LTuFJ2dTGGRCLMFWNgL+fPcFRSUY=` | `oracle:noise-chaining-key` | Yes |

The key addresses also match the `expected` entries of `samples.json` (for example `0x400050c280` and `0x400050c2a0` for the two transport keys).

---

## Using the Recovered Keys

A matching table shows that the plugin found the recorded key. Putting the key to use shows that it is the key the program encrypts with.

### Decrypting a gocryptfs Vault Block

The `.oracle` file of the aes session carries the header and first block of one file from the session's vault. gocryptfs derives the content key from the master key with HKDF-SHA256 and encrypts each 4 KiB block with AES-256-GCM. The block number and the file ID are the associated data. The following script decrypts that block with a master key given on the command line. It needs the `cryptography` package, which MemDiver installs.

```python
# decrypt_block.py: decrypt block 0 of the file in a MemDiver gocryptfs oracle sample (aes-gcm vaults)
import struct, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

master_key = bytes.fromhex(sys.argv[2])
sample = open(sys.argv[1], "rb").read()
data = sample[sample.index(b"}") + 1:]           # skip the MDGOCFS1 header and its JSON
file_id, nonce, ct, tag = data[2:18], data[18:34], data[34:-16], data[-16:]
content_key = HKDF(hashes.SHA256(), 32, None, b"AES-GCM file content encryption").derive(master_key)
dec = Cipher(algorithms.AES(content_key), modes.GCM(nonce, tag)).decryptor()
dec.authenticate_additional_data(struct.pack(">Q", 0) + file_id)   # block number 0 + file ID
print((dec.update(ct) + dec.finalize()).decode())
```

```bash
# Decrypt with the key the plugin extracted from memory
python3 decrypt_block.py samples/gocryptfs_aes.oracle \
    ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2
```

```
7h3 M3m0ry 5l1c3 F0rm47 (MSL) 1z 4dv4nc1ng m3m0ry f0r3ns1c r3s34rch.
gocryptfs dataset run — master key is the flat 32-byte value.
```

With the flipped key from the tamper demo (`ef2813d6...`), the same script stops with `cryptography.exceptions.InvalidTag`. Figure 1 shows both runs.

![Figure 1: Decrypting a vault block with the recovered key](figures/01_vault_block_decrypted.png)

*Figure 1: The master key extracted from memory decrypts and authenticates the first block of a file from the session's vault. The key copy with one flipped bit fails the GCM tag check.*

The samples contain one block of the vault, not the vault itself. With the complete cipher directory, gocryptfs mounts a vault from the master key alone (`gocryptfs -masterkey=<hex> CIPHERDIR MOUNTPOINT`), without the password.

### WireGuard Traffic Decryption in Wireshark

Each wireguard-go slice comes with the wire capture of the same run, taken by tcpdump on the tunnel's underlay. This section decrypts the PSK responder's capture with the keys the plugin exports (see [WireGuard keys of wireguard-go](#wireguard-keys-of-wireguard-go) for the key rows). Wireshark 4.6.10 and TShark 4.6.10 produced the figures and listings. The complete sequence:

```bash
# 1. Export the PSK responder's keys as a Wireshark key log to out/psk
mkdir -p out/psk
vol -p "$P" -o out/psk -f samples/wireguard_go_psk.msl memdiver.wireguard_go.WireGuardGo --export keylog

# 2. Open the paired wire capture in Wireshark with that key log
wireshark -r samples/wg_responder_20261112_124707.pcap -o wg.keylog_file:out/psk/wireguard_go.keylog
```

Expected result: 273 of the 318 transport messages decrypt and show ICMP and UDP inside. The steps below show the same in the Wireshark dialogs.

#### Initial State: Encrypted Traffic

Opening `samples/wg_responder_20261112_124707.pcap` without keys shows two handshakes and 318 transport messages. Figure 2 shows one of them: the receiver index and the counter are in clear, the rest is an encrypted payload.

![Figure 2: WireGuard capture before key import](figures/02_wireguard_encrypted.png)

*Figure 2: The wire capture of the PSK responder run, frame 3 expanded. Without the decryption keys, the encapsulated payload remains inaccessible.*

```bash
# Protocol column of the transport messages, without keys
tshark -r samples/wg_responder_20261112_124707.pcap -Y 'wg.type==4' -T fields -e _ws.col.Protocol | sort | uniq -c
```

```
    318 WireGuard
```

#### Importing the Keys into Wireshark

Wireshark takes WireGuard keys in two places, both under Edit, then Preferences, then Protocols, then WireGuard:

- "WireGuard static keys", Edit: a table with one row per static key. Add the `LOCAL_STATIC_PRIVATE_KEY` of the key log as type `Private` and the `REMOTE_STATIC_PUBLIC_KEY` as type `Public`.
- "Key log filename": the key log written by the plugin, `out/psk/wireguard_go.keylog`. The ephemeral private key and the preshared key are accepted only here, and Wireshark needs both to derive the transport keys of this handshake.

![Figure 3: WireGuard key configuration in Wireshark](figures/03_wireguard_prefs_keys.png)

*Figure 3: The WireGuard preferences with the static keys table open (framed) and the key log file set. Each entry is one key extracted by `memdiver.wireguard_go`: the static private key and the peer's public key in the table, and the ephemeral private key and the preshared key in the key log.*

On the command line the same settings are `-o 'uat:wg_keys:"Private","iLBmCeE9EhgXWtUQNDfUSY7QG3Nc7VPeMp2fhBPATWE="'` and `-o wg.keylog_file:out/psk/wireguard_go.keylog`. The key log alone is enough, since it also carries both static keys.

#### Decrypted Traffic

With the keys loaded, Wireshark decrypts the transport messages of the handshake the slice was taken in. The protocol column now shows the encapsulated protocol: ICMP echo requests and replies between the tunnel addresses 10.9.0.1 and 10.9.0.2, and UDP datagrams to port 9001 that the peer answers with ICMP port unreachable (Figure 4).

```bash
# Protocol column of the transport messages, per receiver index, with the plugin's key log
tshark -r samples/wg_responder_20261112_124707.pcap -o wg.keylog_file:out/psk/wireguard_go.keylog \
       -Y 'wg.type==4' -T fields -e wg.receiver -e _ws.col.Protocol | sort | uniq -c
```

```
    129 0x157a4ff5	ICMP
      8 0x157a4ff5	UDP
    136 0x6f805cde	ICMP
     22 0xd4363773	WireGuard
     23 0xda9c25a2	WireGuard
```

273 of 318 transport messages decrypt: every message of the session whose handshake the plugin reports (LocalIndex `0x157a4ff5`, RemoteIndex `0x6f805cde`). The 45 messages of the next session stay encrypted, because that session's ephemeral key was created after the capture of the slice.

![Figure 4: Decrypted WireGuard traffic](figures/04_wireguard_decrypted_overview.png)

*Figure 4: After key import, Wireshark decrypts the WireGuard transport messages and displays the encapsulated ICMP and UDP packets.*

Expanding a packet shows the inner IP header and ICMP message below the WireGuard header. The "Decrypted Packet" byte tab holds the 84-byte inner packet (Figure 5).

![Figure 5: Detailed view of a decrypted WireGuard packet](figures/05_wireguard_decrypted_detail.png)

*Figure 5: Frame 3, the first echo request of the session (id 0x0001, seq 1), with the decrypted inner packet. The decryption confirms that the keys extracted by `memdiver.wireguard_go` are the keys of the session.*

#### The Initiator Capture: Transport Keys outside Wireshark

The initiator slice holds the ephemeral key of a rekey initiation and the transport keys of the session before it. Wireshark derives transport keys only from a handshake, so with the key log it opens the 48 messages after the rekey and none of the 279 before it:

```bash
# Write the initiator's key log and transport keys to their own directory
mkdir -p out/initiator
vol -p "$P" -o out/initiator -f samples/wireguard_go_initiator.msl memdiver.wireguard_go.WireGuardGo --export keylog

# What Wireshark decrypts with the key log, per receiver index
tshark -r samples/wg_initiator_20260808_125548.pcap -o wg.keylog_file:out/initiator/wireguard_go.keylog \
       -Y 'wg.type==4' -T fields -e wg.receiver -e _ws.col.Protocol | sort | uniq -c
```

```
     23 0x22c38ab7	ICMP
    140 0x36aa5c6f	WireGuard
    139 0x3d116496	WireGuard
     23 0xc96ab469	ICMP
      2 0xc96ab469	WireGuard
```

The two `WireGuard` lines of `0xc96ab469` are keepalives (no inner packet). The send and receive keys of the earlier session are in `out/initiator/wireguard_go.wg-transport.json`. [`tools/wireguard/decrypt_pcap.py`](../tools/wireguard/decrypt_pcap.py) ([usage](../tools/wireguard/README.md)) is a decryption step outside Wireshark: it opens each transport message with those keys (ChaCha20-Poly1305, the counter as nonce) and writes the inner IP packets with their original timestamps to a new pcap. It needs only the `cryptography` package, which MemDiver installs, and prints counts, never keys.

```bash
# Decrypt the transport messages with the transport keys from memory
python tools/wireguard/decrypt_pcap.py samples/wg_initiator_20260808_125548.pcap \
    out/initiator/wireguard_go.wg-transport.json -o out/initiator/wg_initiator_decrypted.pcap
```

```
WireGuard messages: initiation 2, response 2, transport 327
transport packets decrypted: 279 of 327 (0 keepalive(s))
inner packets: ICMP 271, UDP 8
  receiver 0x36aa5c6f: 140 of 140
  receiver 0x3d116496: 139 of 139
  receiver 0x22c38ab7: 0 of 23
  receiver 0xc96ab469: 0 of 25
wrote 279 decrypted packet(s) to out/initiator/wg_initiator_decrypted.pcap
```

The two routes together open all 327 transport messages of the capture. Wireshark opens the output file like any capture:

```bash
# Open the decrypted inner packets in Wireshark
wireshark -r out/initiator/wg_initiator_decrypted.pcap

# Or list them
tshark -r out/initiator/wg_initiator_decrypted.pcap
```

```
    1   0.000000     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x04a9, seq=1/256, ttl=64
    2   0.000054     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x04aa, seq=1/256, ttl=64
    3   0.000065     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x04ab, seq=1/256, ttl=64
    4   0.000076     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x04ac, seq=1/256, ttl=64
...
```

### Packets Recovered from Process Memory (No Wire Capture Needed)

The wireguard-go and SSH plugins prove transport keys with data messages that are still in the process memory. `--dump-pcap` writes every such packet whose authentication tag verified under a proven key to a pcapng file. No wire capture is read: the packets are plaintext copies found in memory, and their framing and timestamps are synthetic. Every packet carries a comment saying which bytes came from memory.

```bash
# Prove the wireguard-go keys and write the tag-verified packets as pcapng
vol -p "$P" -o out -f samples/wireguard_go_initiator.msl memdiver.wireguard_go.WireGuardGo \
    --export keylog --dump-pcap out/wireguard_go_residue.pcapng
```

The five key rows are the same as above, followed by one export row (13.8 s on a cold cache):

```
...
-1	-	pcap-export	-	-	-	0x0	0x0	0x0	7	written	--dump-pcap	out/wireguard_go_residue.pcapng	--dump-pcap written: 7 tag-verified packet(s) -> out/wireguard_go_residue.pcapng; 14 pcapng block(s) incl. 0 synthetic SSH banner(s), 0 skipped; synthetic framing and timestamps; no pcap is ever read; an export is never a verification input
```

Each of the seven packets appears twice: as the decrypted inner IP packet (bytes from memory) and as the WireGuard transport message it came from. The inner packets are ICMP echo requests and replies on the tunnel addresses 10.9.0.1 and 10.9.0.2.

```bash
# List the recovered packets
tshark -r out/wireguard_go_residue.pcapng
```

```
    1   0.000000     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x04ac, seq=1/256, ttl=64
    2   0.000000   192.0.2.11 → 192.0.2.12   WireGuard 156 Transport Data, receiver=0x36AA5C6F, counter=3, datalen=96
    3   0.000001     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x0500, seq=1/256, ttl=64
    4   0.000001   192.0.2.11 → 192.0.2.12   WireGuard 156 Transport Data, receiver=0x36AA5C6F, counter=104, datalen=96
    5   0.000002     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x0513, seq=1/256, ttl=64
    6   0.000002   192.0.2.11 → 192.0.2.12   WireGuard 156 Transport Data, receiver=0x36AA5C6F, counter=123, datalen=96
    7   0.000003     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x0515, seq=1/256, ttl=64
    8   0.000003   192.0.2.11 → 192.0.2.12   WireGuard 156 Transport Data, receiver=0x36AA5C6F, counter=125, datalen=96
    9   0.000004     10.9.0.1 → 10.9.0.2     ICMP 84 Echo (ping) request  id=0x0520, seq=1/256, ttl=64
   10   0.000004   192.0.2.11 → 192.0.2.12   WireGuard 156 Transport Data, receiver=0x36AA5C6F, counter=136, datalen=96
   11   0.000005     10.9.0.2 → 10.9.0.1     ICMP 84 Echo (ping) reply    id=0x04ac, seq=1/256, ttl=64 (request in 1)
   12   0.000005   192.0.2.12 → 192.0.2.11   WireGuard 156 Transport Data, receiver=0x3D116496, counter=3, datalen=96
   13   0.000006     10.9.0.2 → 10.9.0.1     ICMP 84 Echo (ping) reply    id=0x0520, seq=1/256, ttl=64 (request in 9)
   14   0.000006   192.0.2.12 → 192.0.2.11   WireGuard 156 Transport Data, receiver=0x3D116496, counter=135, datalen=96
```

The receiver index of the send direction (`0x36AA5C6F`) and of the receive direction (`0x3D116496`) are the RemoteIndex and LocalIndex of the transport-key rows. Figure 6 shows the file in Wireshark.

![Figure 6: Packets recovered from wireguard-go memory](figures/06_wireguard_residue.png)

*Figure 6: The pcapng written by `--dump-pcap`. These packets were not captured on a network: they are plaintext copies found in the process memory, each followed by the WireGuard message it came from, with synthetic addresses (192.0.2.11, 192.0.2.12) and timestamps.*

The SSH plugin does the same for SSH binary packets. The libssh sample has no wire capture, so the packets recovered from memory are the only traffic shown here. [Entry 1 of the full validation guide](../vol3plugins/VALIDATION.md#1-ssh-session-keys-memdiverssh) decrypts a wire capture with the Wireshark SSH key log that `--export wireshark` writes (`<KEXINIT cookie> SHARED_SECRET <K>`).

```bash
# Prove the libssh keys, write a Wireshark SSH key log and the tag-verified packets
vol -p "$P" -o out -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys \
    --export wireshark --dump-pcap out/ssh_residue.pcapng
```

```
...
15	-	libssh	A	-	wireshark-secret	-	-	32	0xaaaae3d6d3c0	2	exported	msl:15	libssh K sha256:b5e9a6a0dbb6d124 (32 bytes) proven; cookie(s) located: server af76ff18f76788cf730da7b19e70fcd8 at 0xaaaae3d6d3c0, ...
-1	-	-	-	-	wireshark-export	-	-	2	0x0	0	written	ssh_keys.wireshark.log	2 SHARED_SECRET line(s) for 1 proven K with a located cookie; ...
-1	-	-	-	-	pcap-export	-	-	4	0x0	0	written	out/ssh_residue.pcapng	--dump-pcap written: 4 tag-verified packet(s) -> out/ssh_residue.pcapng; 6 pcapng block(s) incl. 2 synthetic SSH banner(s), 0 skipped; ...
```

```
# memdiver.ssh Wireshark SSH key log (tshark -o ssh.keylog_file:<this file>)
# <KEXINIT cookie> SHARED_SECRET <K>: K proven by oracle:ssh-kdf-consistency; the cookie is located in the same process, a lookup key only
# pid 15 : libssh K sha256:b5e9a6a0dbb6d124 (32 bytes) proven; cookie(s) located: server af76ff18f76788cf730da7b19e70fcd8 at 0xaaaae3d6d3c0, client 51d82796c4f3ba2e677cf98a48618002 at 0xaaaae3d6d420 (libssh:ssh_kex_struct); 2 line(s)
af76ff18f76788cf730da7b19e70fcd8 SHARED_SECRET 3603ec54ff27c9368da3768589a0ca5ae8b6a724e7ed215560644b56bb75b70c
51d82796c4f3ba2e677cf98a48618002 SHARED_SECRET 3603ec54ff27c9368da3768589a0ca5ae8b6a724e7ed215560644b56bb75b70c
...
```

The four recovered packets are the end of the session: the server's `exit-status` channel request, then channel EOF and close in both directions. Two synthetic identification strings, marked as not from memory, let Wireshark's SSH dissector parse them.

```bash
# List the recovered SSH packets
tshark -r out/ssh_residue.pcapng
```

```
    1   0.000000    192.0.2.1 → 192.0.2.2    SSH 68 Client: Protocol (SSH-2.0-MemDiver_synthetic)
    2   0.000000    192.0.2.2 → 192.0.2.1    SSHv2 68 Server: Protocol (SSH-2.0-MemDiver_synthetic)
    3   0.000000    192.0.2.1 → 192.0.2.2    SSHv2 56 Client: Channel Close
    4   0.000001    192.0.2.2 → 192.0.2.1    SSHv2 88 Server: Channel Request
    5   0.000002    192.0.2.2 → 192.0.2.1    SSHv2 56 Server: Channel EOF
    6   0.000003    192.0.2.2 → 192.0.2.1    SSHv2 56 Server: Channel Close
```

![Figure 7: SSH packets recovered from libssh memory](figures/07_ssh_residue_exit_status.png)

*Figure 7: The SSH pcapng written by `--dump-pcap`, packet 4 expanded. The packets are plaintext copies found in the libssh process memory, not a network capture. Addresses, timestamps and the two identification strings are synthetic. The Channel Request carries `exit-status`, the remote command's exit code.*

---

## Reproducing with MemDiver

The synthesized gocryptfs plugin did not come from a known key. MemDiver finds the key by comparing captures of different sessions and testing the candidates against the vault oracle. It then turns the proven key into the plugin. This section repeats both steps on the two gocryptfs slices.

### Blind Key Recovery

`memdiver pipeline run` takes two or more captures and one oracle, and runs consensus, search reduction, brute force and plugin emission in one call. No key is given.

```bash
# Recover the aes session's key from the two slices and its vault oracle sample
memdiver pipeline run samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl \
    --output-dir out/pipeline --oracle-kind gocryptfs-gcm \
    --oracle-sample samples/gocryptfs_aes.oracle -o out/pipeline.json
```

```
15:53:21 memdiver.engine.candidate_pipeline WARNING N=2 < 3; variance is unreliable, falling back to entropy-only
15:53:23 memdiver.engine.oracle WARNING memdiver: loaded oracle <repo>/engine/resources/builtin_oracle.py sha256=72ba350c186553d46c25229d198405b1c000496d447385904806c3dee622de91
...
memdiver pipeline run: Recovered (brute force verified 2 hit(s) at the run's floor); hits=2 plugin=out/pipeline/emit_plugin/memdiver_plugin.py template=proven method=positional (auto)
```

The run took 9.4 s, plugin emission included, and exits 0 for Recovered (2 for Absent, 3 for Inconclusive). The working files in `--output-dir` take about 0.9 GB. The verified hits are in the JSON summary:

```bash
# Print the verdict and the verified hits
python3 -c "import json; r = json.load(open('out/pipeline.json')); print(r['verdict_label'], r['verified_count']); [print(h['offset'], h['key_hex'], h['confirmed_by']) for h in r['hits']]"
```

```
Recovered 2
770592 ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2 oracle
771232 ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2 oracle
```

The offsets are positions in the 68 MiB heap arena: 770592 is `0xc0000bc220` and 771232 is `0xc0000bc4a0`, the two key copies of the ground truth. The search narrows down as follows:

| Stage | Result |
|---|---|
| Bytes compared across the two captures | 71,303,168 (71.3 MB) |
| High-entropy bytes kept (93 ranked regions) | 470,325 |
| Candidate 32-byte windows tested against the oracle | 467,442 (stride 1, exhaustive) |
| Verified hits | 2, both the aes master key |

![Figure 8: Blind recovery of the gocryptfs key](figures/08_pipeline_recovered.png)

*Figure 8: The pipeline run on the two gocryptfs slices: verdict Recovered, two hits verified by the vault oracle, both the aes master key.*

The emitted plugin `out/pipeline/emit_plugin/memdiver_plugin.py` proves its own rows (`template=proven`, 4 proven hits: two key copies in each capture). The aes key is the brute-force hit. The xchacha key is found at the same anchor and proven from that session's memory by `hkdf-sha256` derived state. Repeating `--oracle-sample` with `samples/gocryptfs_xchacha.oracle` proves the xchacha key with the vault oracle instead. `summary.emit.keys` in the JSON names the proof of each capture's key.

### From the Proven Key to a Self-Proving Plugin

`memdiver vol3 synthesize` takes the captures, one key per capture and one oracle sample per capture, and renders a Volatility 3 plugin that locates the key by the bytes around it and proves it with the inlined oracle. It runs the new plugin on the training captures and prints the result (`proven=True`, 4 proven hits: two key copies in each capture). The keys are read from stdin. Here they are the keys from `samples.json`, which the blind run above recovers for the aes session.

```bash
# Create the case that receives the plugin
memdiver case init out/case

# Synthesize the gocryptfs plugin from both sessions
python3 -c "import json; m = json.load(open('samples/samples.json'))['slices']; \
print(m['aes']['master_key_hex']); print(m['xchacha']['master_key_hex'])" |
memdiver vol3 synthesize --name memdiver_gocryptfs --oracle-kind gocryptfs-gcm --key-hex-file - \
    --oracle-sample samples/gocryptfs_aes.oracle --oracle-sample samples/gocryptfs_xchacha.oracle \
    --case out/case -o out/synth.json \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl
```

```
memdiver: proven=True proven_hits=4 targets=['msl:proven', 'msl:proven']
memdiver: 1 high-entropy static run(s) in the anchor are identical across 2 captures with different keys, so they are program constants, not session secrets
```

The run takes 2.4 s and writes `memdiver_gocryptfs.py`, its recipe and a YARA rule to `out/case/vol3/plugins/`. The new plugin gives the same rows as the committed one:

```bash
# Run the freshly synthesized plugin on the xchacha session
vol -p "$(memdiver vol3 plugin-dir);out/case/vol3/plugins" -f samples/gocryptfs_xchacha.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_xchacha.oracle
```

```
Volatility 3 Framework 2.27.0

KeyOffset	KeyHex	KeyEntropy	KeyLength	PatternOffset	StaticRatio	Proven	Detail	Scope

0xc00001c2a0	b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62	4.875	32	0xc00001c260	0.8	oracle:gocryptfs-gcm	via anchor; xchacha block 0 authenticated	msl:65361
0xc00001c520	b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62	4.875	32	0xc00001c4e0	0.8	oracle:gocryptfs-gcm	via anchor; xchacha block 0 authenticated	msl:65361
```

The whole chain (blind recovery with plugin emission, synthesis, a vol run) takes about 15 s on these samples.

### In the Web UI

The web UI runs the same chain with clicks only: a key hunt over the two gocryptfs slices, the built-in `gocryptfs-gcm` format oracle, the emitted plugin and a `vol` run from the Plugin tab. Both master keys match `samples.json`. The steps and figures are in [Reproduce with the web UI](../vol3plugins/VALIDATION.md#9-reproduce-with-the-web-ui).

### Limitations

- `pipeline run` emits a self-proving plugin only with a first-party format oracle (`--oracle-kind`) and at least two captures that hold a key. Otherwise the default `--template auto` emits the oracle-less anchor plugin, whose rows are `unverified`, and records the cause under `pipeline.emit.anchor_fallback`.
- With N=2 the pipeline falls back from variance to entropy alone, as the WARNING says. Three or more captures make the variance step usable.
- Only the reference capture's key is recovered by brute force: the first capture is the reference, and only its oracle sample is given. The other capture's key is located at the reference key's anchor when the plugin is emitted.
- `memdiver vol3 discover` with defaults runs on native `.msl` captures without pointer propagation (warning `discover.propagation_skipped`, since propagation needs a VMA listing). On the gocryptfs pair it uses its 120 s budget per member (245 s) and proves the master key of both sessions by `hkdf-sha256`. With `--source keyscan --no-propagate` it proves AES key schedules in memory (8.3 s on the gocryptfs pair, 0.9 s on the SSH pair), which are live keys but not the gocryptfs master key.

---

## Appendix: Artifact Generation

### gocryptfs slices

`memslicer`, MemDiver's companion live-process acquisition tool, attached to a running `gocryptfs` 2.4.0 daemon (`/usr/bin/gocryptfs`, Go) on Linux x86_64 and wrote one `.msl` per session, about 110 regions and 210 MB each. The two sessions are `run_0001` (aes-gcm) and `run_0002` (xchacha20-poly1305) of a 95-session gocryptfs dataset. The capture does not record the kernel version, and a process slice holds only the process's own address space.

`build_samples.py` cut each capture down with `memdiver.msl.importer.import_msl_passthrough(..., materialize=True)` and a region selection that keeps exactly the regions containing the key, the Go heap arena. Nothing inside a region changes. The process identity, module list and End-of-Capture blocks are copied, a VAS map of all original regions is added, and an import provenance block records the selection. The same script wrote the oracle samples (`FeatureFlags` of `gocryptfs.conf` plus the first block of one content file), the tamper demo, the encrypted demo, the synthesized plugin and `samples.json`, and rewrites `SHA256SUMS` last.

```bash
# Rebuild everything from the original captures (needs MemDiver and the private dataset)
MEMDIVER_GOCRYPTFS_CORPUS=/abs/dataset_gocryptfs python samples/build_samples.py

# Rebuild only the files derived from the committed slices: tamper demo, encrypted demo, plugin
python samples/build_samples.py --derived
```

### SSH slices

A throwaway Docker rig (linux/arm64) ran each client against a Paramiko server whose `_compute_key` hook logged the six keys of the session. The client ran one command and stayed idle. Then `memslicer acquire <pid> -b gdb --scope heap,stack` (memslicer 0.5.2) captured it. The rig's login is a demo `testuser`/`password` pair that exists nowhere else. The SSH slices have no build script. They are memslicer captures.

### wireguard-go slices

A Docker rig (linux/arm64) ran two `wireguard-go` processes under the Go debugger `dlv`. At each lifecycle breakpoint it wrote a flat process dump with a maps sidecar and the keylog from inside the process. The build scripts convert one dump with `msl.importer.import_regioned_raw` and keep, with a region selection, the Go heap arena at `0x4000000000` that holds every key, byte for byte.

| Slice | Source run | Dump | Handshake state |
|---|---|---|---|
| initiator | `run_20260808_125548`, no PSK | `post_rekey_start` | `initiationCreated` |
| psk | `run_20261112_124707_psk`, `WG_PRESHARED_KEY` on both peers | `pre_keys_installed` | `responseCreated` |

```bash
# Rebuild the wireguard-go slices (need MemDiver and the private rig archive)
MEMDIVER_WG_GO_CORPUS=/abs/WireGuard/archive python samples/build_wireguard_go_sample.py
MEMDIVER_WG_GO_CORPUS=/abs/WireGuard/archive python samples/build_wireguard_go_psk_sample.py
```

### Integrity chain

The slices were first written with a BLAKE3 chain. `rechain_msl.py` re-chained them to SHA-256 so that a bare Volatility 3 can verify them. It verifies the input chain first and refuses a broken file, because re-chaining would launder tampering. Only the header's HashAlgo byte, the PrevHash of each block and the End-of-Capture FileHash change. Every captured page stays byte-identical. The output is verified with MemDiver and with the slim reader. The build scripts now write SHA-256 directly.

```bash
# Re-chain a plaintext .msl under SHA-256, in place
python samples/rechain_msl.py --algo sha256 samples/ssh_libssh_client.msl
```

### Automated checks

`make validate` runs the sample checks of this guide as part of the project's test suite. For the samples it needs no environment variable. `MEMDIVER_VOL3_ALT_VOL_PY` points it at a second Volatility 3 tree's `vol.py` to repeat every check on that version, and `MEMDIVER_VOL3_BARE_VOL` at a bare `vol` (as above) for the bare-install checks.
