# Volatility 3 Plugin Usage Guide

## Quick Start

### Installation

```bash
pip install "memdiver[vol]"                  # MemDiver + volatility3 2.27+ (<3); an existing vol also works
P="$(memdiver vol3 plugin-dir)"              # the vol3plugins directory

vol -p "$P" -h                               # lists the plugins below
```

From a clone, use `-p MemDiver/vol3plugins` instead. Several directories are joined with `;` (`-p "$P;/my/plugins"`) on every OS.

### Common shape of a command

```bash
# A Linux kernel image: needs an ISF for the kernel
vol -p "$P" -s /path/to/symbols --offline -f ubuntu.lime linux.dmcrypt

# A process capture (.msl): no symbols needed
vol -p "$P" -f capture.msl memdiver.ssh.SSHKeys
```

Always pass a fresh `--cache-path` when several Volatility processes run at once; the shared cache can race under concurrency. Every plugin accepts the plugin names with or without the class suffix (`linux.dmcrypt` and `linux.dmcrypt.DmCrypt` are the same).

### The proof column

All plugins that recover keys print a proof status next to every key: `proven` or an `oracle:<kind>` label, `unverified`, or `rejected`. The meaning is in the [overview](README.md#what-proven-means) and the oracle details are in [Technical details](TECHNICAL_DETAILS.md). Files written by `--export` go to the directory given by Volatility's `-o` option.

---

## Plugin: linux.dmcrypt

### Description

Lists active dm-crypt devices and recovers each volume key from memory. It walks the device-mapper structures, finds the `crypt_config` of every `crypt` target (a kernel-module type with no ISF entry), and reads the raw key out of the key material in the crypto transform: the expanded AES key schedule, or the Serpent or Twofish context. AES, Serpent and Twofish are supported in XTS and CBC mode, with the IV modes `plain64`, `plain`, `plain64be` and `essiv:<hash>`. With the LUKS2 keyring path the kernel wipes `crypt_config.key` after setup, which is why the transform is the source of truth.

Handles LUKS1, LUKS2 and VeraCrypt volumes opened through dm-crypt. Cipher strings in the kernel-API form `capi:<chain>(<cipher>)-<iv>` are accepted. A VeraCrypt cascade (for example AES-Twofish-Serpent) opens as stacked dm-crypt devices, one per cipher; the plugin links the layers and proves the whole chain at once (see the proof labels below). Rows stay one per device.

### Requirements

- A Linux kernel image and its ISF. x86_64 is the judged architecture (4-level and 5-level paging). AArch64 works only through a third-party Volatility fork.
- Offsets of `crypt_config` and the device-mapper core structures. Sources, in order: the kernel's own in-memory BTF (trusted only when the symbol walk and all cross-checks pass), an exact entry in the built-in table, `--offsets`. A guessed offset on the key path never produces `proven`.
- No crypto library. For the page-cache proof the plugin needs the loop or block device pages to be resident.

### Options

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with `crypt_config` (and optional dm core) member offsets; a capture sidecar works |
| `--export {masterkey,dmsetup,json,cryptsetup}` | write raw key files or `dmsetup` lines (both proven keys only), a JSON report, or open scripts |
| `--export-unverified` | with `--export masterkey` or `dmsetup`, also write keys that are not proven (each `dmsetup` line then follows a `# status: <name> <status> (<oracle>)` comment) |
| `--verbose` | add `Status`, `Driver`, `Detail`, `O2` and `O3` columns |
| `--btf-method {auto,symbols,both,off}` | module struct offsets from in-memory BTF: `auto`/`symbols` = walk only, `both` = walk plus a physical header scan that must agree, `off` = table or `--offsets` only |
| `--nosymbols` | do not walk device-mapper: scan physical memory for AES key schedules and Serpent/Twofish contexts, pair them, and prove them against LUKS headers found in memory (see below). Runs with or without a matching ISF |
| `--nosymbols-max-bytes N` | with `--nosymbols`, scan at most `N` bytes of physical memory (default 0 = all) |

### Without symbols: `--nosymbols`

When the device-mapper structures cannot be walked (no ISF for the kernel, an ISF without the `dm_mod`/`dm_crypt` types, wrong offsets), `--nosymbols` recovers keys from the physical layer alone. The plugin warns with this suggestion whenever the walk is impossible or no symbol table matched.

1. Every 4-byte-aligned AES-128/192/256 encryption schedule in physical memory is found (MemDiver's numpy finder when it is importable, a standard-library prefilter otherwise; both give the same hits). `O1` is checked on each: the whole kernel `crypto_aes_ctx` (`O1:schedule`) or only `key_enc` (`O1:key_enc`). Serpent and Twofish contexts are found by the same pass.
2. Schedules are paired: XTS halves by the fixed distance inside the driver context (x86 AES-NI: tweak at 0, data at 496; arm64 CE: data at 0, tweak at 488; two packed contexts 484 bytes apart with the half order unknown), ESSIV as a data key plus a schedule whose key is the SHA-256 of it. Serpent and Twofish XTS halves live in two separate transforms, so same-cipher pairs are tried against a resident LUKS header's digest instead (at most 64 PBKDF2 runs per header).
3. LUKS1/LUKS2 headers in physical memory (page-cached by `cryptsetup open`) are parsed, and the candidates that fit each header's cipher and key size are tested against its digest (`O2`, at most 64 PBKDF2 runs per UUID). A match is `proven` and the row carries the header UUID.

Output has the same columns. The first row is `mode: nosymbols` with the scan summary in `Source`; then one row per resident LUKS header (named `luks<N>-<uuid prefix>`: `proven`, or `none` with the reason), then every XTS/ESSIV pair no header accepted (`nosym-xts-<n>`, `nosym-essiv-<n>`) as `unverified:nosymbols`. VeraCrypt and plain dm-crypt have no header digest, and the page-cache proof (`O3`) needs the kernel structures, so their keys are never `proven` in this mode; they appear among the unverified rows next to other XTS users (fscrypt per-file keys, for example). `Offset(V)` is the physical address of the first schedule (or of the header). Only `--export masterkey` (proven keys; `--export-unverified` adds the rest) and `--export json` work: `dmsetup`/`cryptsetup` need the dm table.

### Examples

```bash
# Every device, its key and proof
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.dmcrypt

# No usable symbols: keys from the physical layer, LUKS keys proven by their header digest
vol -p "$P" -f ubuntu.lime linux.dmcrypt --nosymbols --verbose

# Lines byte-compatible with `dmsetup table --showkeys`
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.dmcrypt --export dmsetup

# Per device: a raw key file and a cryptsetup open script
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.dmcrypt --export cryptsetup
```

### Output Columns (Table Format)

| Column | Description |
|---|---|
| `Name`, `UUID`, `DM` | dm device name, dm UUID, `major:minor` |
| `Target` | target type (`crypt`) |
| `Cipher`, `IV`, `SectorSize` | cipher string, IV mode, sector size |
| `Device` | underlying device |
| `KeySize`, `Key` | key length in bytes and the key in hex |
| `Source` | where the key came from (for example `tfm-schedule`) |
| `Oracle` | the proof label, for example `O1+O2+O3:luks-digest+xfs` |
| `Offset(V)` | virtual address of the `crypt_config` |

The proof labels combine up to three oracles. `O1`: the key equals round key 0 of the AES schedule inside the transform, or rebuilds the Serpent or Twofish context found there. `O2`: PBKDF2 of the key equals the digest in the LUKS header found in memory. `O3`: ciphertext pages of the backing device decrypt to the resident plaintext page, or to a recognised filesystem head. VeraCrypt has no header digest that memory can check, so it is proven by `O1+O3`. A cascade is proven as a chain: the bottom layer's ciphertext, decrypted bottom to top with each layer's key, must equal the top layer's page cache. A pass proves every layer, with the label `O1+O3:<evidence>:cascade(<n>)` (for example `O1+O3:pagecache-pair:cascade(3)`); a mismatch gives `conflict:pagecache` on all layers; a layer without a key leaves the others `unverified:partial-key`. The `Status` column (verbose) is one of `proven`, `unverified` (optionally `:xts-order`, `:defaulted-offsets` or `:partial-key`), `conflict` (optionally `:pagecache`), `rejected:luks-digest`, `rejected:pagecache` or `none`. `unverified:partial-key` means the AES schedules hold only part of the volume key (tcw, lmk, elephant and `authenc` keep IV-seed, whitening, Elephant or MAC bytes outside every cipher transform); the verbose `Detail` column names what is missing, and only an `O2` or `O3` pass on a full-length key can prove it. `conflict:pagecache` means `O1` passed but the page-cache pair decrypted to noise, which a dirty plaintext page over a stale backing page can cause; such a key is neither proven nor rejected.

### Exports

| Mode | File | Content |
|---|---|---|
| `masterkey` | `dmcrypt.<name>.masterkey` | raw key, proven keys only |
| `dmsetup` | `dmcrypt.dmsetup.txt` | one `dmsetup table --showkeys` line per proven device (`--export-unverified`: every device, unproven ones after a `# status:` comment) |
| `json` | `dmcrypt.json` | full report including the `o3` field |
| `cryptsetup` | `<stem>.volume-key`, `<stem>.open.sh` | LUKS: `cryptsetup open --type luksN --volume-key-file`; plain: `--type plain`; VeraCrypt: a `dmsetup create` replay, because tcrypt needs the header password |

```{note}
A LUKS2 `dmsetup` line refers to its key by keyring name (`:64:logon:cryptsetup:<uuid>-d0`) instead of hex. To replay it, load the recovered master key into the keyring under exactly that name first. The `cryptsetup` export does not have this problem. On containers, VeraCrypt replay also needs `DM_DISABLE_UDEV=1`.
```

---

## Plugin: linux.wireguard

### Description

Lists WireGuard interfaces and peers of the in-kernel implementation and recovers their keys from memory alone. It walks every network namespace for `net_device` objects whose link ops are `wireguard`, derives `wg_device` from the device private area, and locates the static identity with a self-validating test (a 64-byte block where `X25519(block[32:64])·G == block[0:32]`).

Recovered: interface private and public keys, peers, preshared keys, in-flight ephemeral private keys, endpoints, allowed IPs, listen port, handshake state, and transport (send/receive) keys with their provenance and, when a leftover data message proves them, the packet evidence (`O_pkt`).

### Requirements

- A Linux kernel image with an ISF; x86_64 judged.
- WireGuard struct offsets from the in-memory BTF, an exact built-in entry (60 x86_64 kernel entries from distribution module BTF), or `--offsets`.
- No crypto library (the X25519 ladder falls back to pure Python; `cryptography` only speeds it up).

### Options

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with WireGuard module struct offsets (a capture sidecar works) |
| `--export {keylog,showconf,json}` | write a Wireshark key log plus transport JSON, `wg showconf` files, or a JSON report |
| `--export-unverified` | also export material that is not proven (for transport keys: the key bytes of every direction in `wireguard.wg-transport.json`) |
| `--no-packet-residue` | skip `O_pkt`, the physical scan for WireGuard data messages that prove transport keys (saves about 2 s on a 4 GiB image; every transport key is then `unverified`) |
| `--verbose` | add a `Detail` column: offset provenance, counters, origin |
| `--btf-method {auto,symbols,both,off}` | as for `linux.dmcrypt` |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below); default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps); usable with `--dump-packets`; default off |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.wireguard
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.wireguard --export showconf
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.wireguard --export keylog
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.wireguard --dump-packets wg_packets --dump-pcap wg.pcapng
```

### Output Columns (Table Format)

| Column | Description |
|---|---|
| `Interface`, `NetNS` | interface name and network namespace id |
| `ListenPort` | listen port |
| `LocalPrivate`, `LocalPublic` | the interface static key pair |
| `Peer`, `PSK`, `Ephemeral` | peer public key, preshared key, in-flight ephemeral private key |
| `Endpoint`, `AllowedIPs` | peer endpoint and allowed IPs |
| `HandshakeState`, `Slot` | handshake state; which keypair slot a transport key came from |
| `LocalIndex`, `RemoteIndex`, `Initiator` | session indices and role |
| `SendKey`, `RecvKey`, `Birthdate`, `Valid` | transport keys and their provenance |
| `Verified` for a keypair row | `O_pkt(recv+send)` when both directions are proven by packet residue, `O_pkt(recv)` or `O_pkt(send)` for one; `Detail` (with `--verbose`) then gives layout, counter, physical address and copies |
| `Status`, `Verified` | row status and the proof label |
| `Offset(V)` | virtual address of the structure |

### Exports

| Mode | Files |
|---|---|
| `keylog` | `wireguard.keylog` in Wireshark's WireGuard grammar (`LOCAL_STATIC_PRIVATE_KEY`, `REMOTE_STATIC_PUBLIC_KEY`, `LOCAL_EPHEMERAL_PRIVATE_KEY`, `PRESHARED_KEY`; the PSK line follows its ephemeral line, and without a resident ephemeral the PSK appears as a comment) and `wireguard.wg-transport.json` (per keypair `send_status`, `recv_status`, `send_evidence`, `recv_evidence`; key bytes only for directions proven by `O_pkt`, all directions with `--export-unverified`) |
| `showconf` | `wireguard.<netns>.<ifname>.conf` in `wg showconf` format |
| `json` | `wireguard.json` (keypairs carry the same per-direction status and evidence) |

The kernel wipes ephemerals at session start, so an ephemeral key exists only while a handshake is in flight. The preshared key is reported `PSK:bound-to-proven-peer`: it sits in the handshake of a peer whose identity is proven, but no memory-only oracle can judge the PSK itself (transport keys do not prove it: the derivation needs the zeroed ephemerals). Transport keys are proven only when a data message sealed with them is still in memory; otherwise they stay `unverified`. The Wireshark key log has no transport-key type and is unchanged.

### Packet export (`--dump-packets`, `--dump-pcap`)

Exports every WireGuard data message whose Poly1305 tag verified under a transport key the plugin reports as `proven` (`O_pkt`), every verifying copy, not only the lowest one the `Verified` label names. Each packet carries its physical address (`location.phys`, the O_pkt scan's layer), the direction (`send`/`recv`), a key label (interface, netns, `wg_peer` address, slot) and the key's SHA-256 fingerprint. With both tunnel ends in one image a message verifies under the sender's send key and the receiver's receive key: it is one packet with both labels in `keys`. Times: the key's birth is `noise_symmetric_key.birthdate` (CLOCK_BOOTTIME ns) converted to wall time as boottime + `tk_core.timekeeper.offs_real` - `offs_boot`, and `packets.json` lists each peer's `wg_peer.walltime_last_handshake` (CLOCK_REALTIME). The kernel keeps no per-packet time, so each packet timestamp is the key's birth plus its order times 1 µs. One extra row per option follows the table: `Slot` `packet-export` or `pcap-export`, `Status` `written` or `refused`, `Verified` the path, packet count and reason. Framing and timestamps are synthetic; no pcap is ever read; an export is never a verification input. Nothing is ever overwritten (an existing `packets.json` / `<n>.bin` in `DIR` or an existing `FILE` is refused), and no key byte reaches an export file: keys are named by the first 8 hex digits of their SHA-256.

---

## Plugin: linux.keyring

### Description

Walks the kernel key serial tree and decodes every key payload. For each key it reports type, description, owner, permissions, state, and a `Semantics` interpretation: `user`/`logon` payloads, fscrypt v1 master keys (`logon fscrypt:<descriptor>`), cryptsetup volume keys (`user cryptsetup:<uuid>-d0`), and eCryptfs authentication tokens.

Three cross-proofs promote a decoded payload to `proven`: the eCryptfs token signature, the dm-crypt volume key (agreement with `linux.dmcrypt` for the same device), and the fscrypt v1 descriptor (`SHA-512(SHA-512(key))[:8]`).

### Requirements

A Linux kernel image with an ISF. fscrypt v1 and v2 master keys live in the superblock keyring, not in the key serial tree: use `linux.fscrypt` for them.

### Options

| Option | Description |
|---|---|
| `--export keyctl` | write `keyring.proc_keys.txt` in `/proc/keys` format (every key, not filtered by reader permission as the live file is) |
| `--dump-dir` | write every readable payload and decoded secret to the output directory |
| `--no-dmcrypt-cross` | skip the `linux.dmcrypt` cross-check of cryptsetup volume keys |
| `--verbose` | full payloads plus `Holders` (tasks whose credentials hold the keyring) and `Detail` |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.keyring
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.keyring --export keyctl --dump-dir
```

### Output Columns (Table Format)

`Serial`, `Type`, `Description`, `UID`, `GID`, `Perm`, `State`, `Flags`, `Datalen`, `Expiry`, `LastUsed`, `Semantics`, `Status`, `Payload`, `Offset(V)`; verbose adds `Holders` and `Detail`.

---

## Plugin: linux.fscrypt

### Description

Lists fscrypt master keys of every superblock keyring and proves them. It walks `super_blocks`, then `s_master_keys` (the `fscrypt_keyring` hash table), then each `fscrypt_master_key` and its `mk_decrypted_inodes`.

- **v1 policy:** the raw 64-byte master key is in memory. It is proven by re-deriving every open inode's per-file key and comparing it with the AES schedule in the inode's transform (`+per-file-schedule`), and by the descriptor oracle when the descriptor was derived from the key.
- **v2 policy:** the kernel wipes the raw key and keeps only the HKDF state. The plugin recovers the HMAC-SHA512 inner and outer midstates from the hash transform and re-derives the key identifier from them (`oracle:identifier`).

### Requirements

A Linux kernel image with an ISF for kernel 6.1 or later (older kernels get an explicit `error:unsupported-pre-6.1-keyring`). Structure offsets come from the ISF; an announced guess never proves.

### Options

| Option | Description |
|---|---|
| `--export json` | write `fscrypt.json`: v1 raw keys, v2 midstates, per-inode checks |
| `--verbose` | add a `Detail` column and one child row per decrypted inode |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.fscrypt --verbose
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.fscrypt --export json
```

### Output Columns (Table Format)

`Superblock`, `Device`, `FsType`, `Policy` (v1 or v2), `KeyRef` (descriptor or identifier), `Modes`, `KeySize`, `KeyHex` (v1 master key), `Secret`, `Inodes` (matched/total decrypted inodes), `Proven`, `Offsets` (provenance), `Offset(V)`.

---

## Plugin: linux.ecryptfs

### Description

Lists eCryptfs files and recovers each per-file encryption key (FEK). It walks eCryptfs superblocks, their inodes, and `ecryptfs_inode_info.crypt_stat`, and joins every row to `linux.keyring` through the mount's authentication-token signature.

Proofs combine: the root IV rule (`MD5(FEK)[:iv_bytes] == root_iv`, applied only for 16-byte IVs), the AES key schedule in the transform, and the tag-3 packet in the lower file's first page, which unwraps to the FEK under the keyring-proven FEKEK.

### Options

| Option | Description |
|---|---|
| `--export {json,fek,fekek}` | `ecryptfs.json` (one entry per file, keys included), `ecryptfs_fek.csv` (proven FEKs), `ecryptfs_fekek.txt` (keyring-proven FEKEKs) |
| `--no-schedule` | skip the transform key-schedule proof |
| `--btf-method {auto,symbols,both,off}` | as for `linux.dmcrypt` |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.ecryptfs
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.ecryptfs --export fek
```

### Output Columns (Table Format)

`Mount`, `Source`, `Superblock`, `Inode`, `Path`, `Size`, `LowerInode`, `LowerInodeAddr`, `LowerPath`, `Cipher`, `KeySize`, `KeyHex`, `KeySigs`, `MountAuthTok`, `Proven`, `Detail`, `Offsets`, `CryptStat(V)`. A typical proven row ends in `oracle:ecryptfs-root-iv+tfm-schedule+ecryptfs-tag3`. If the tag-3 check fails while the root IV passes, the FEK stays proven but `MountAuthTok` flags that the pairing with the keyring token is not confirmed.

---

## Plugin: linux.btf_layouts

### Description

Reads the kernel's own in-memory BTF and lists the layouts of module structures (default set: WireGuard, `dm_crypt`, `dm_mod`). `linux.wireguard`, `linux.dmcrypt` and `linux.ecryptfs` use the same code when they need offsets. The result is **trusted only when it comes from the `btf_modules` symbol walk with all cross-checks passing**. A result found only by scanning for BTF headers is shown for information and never trusted.

### Options

| Option | Description |
|---|---|
| `--module NAME` | module whose BTF to read (`vmlinux` for the base BTF) |
| `--struct NAME [NAME ...]` | struct names (default: the plugin set) |
| `--method {auto,symbols,scan,both}` | `symbols` = walk, `scan` = BTF header scan, `auto` = walk else scan, `both` = both must agree |
| `--export` | write `btf_offsets.<module>.json`, accepted by `--offsets` of the other plugins |

### Example

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.btf_layouts --module wireguard --export
```

---

## Plugin: memdiver.ssh

### Description

Recovers SSH session keys from processes and proves them from memory. It reads the writable mappings of the selected processes, locates implementation-specific structures, and reports encryption keys, IVs and MAC keys per direction. Keys are graded in tiers:

| Tier | Meaning | `Proven` |
|---|---|---|
| A | The exchange secret `K`, hash `H` and `session_id` are in memory, and at least two RFC 4253 keys derived from them are found in the same memory (Paramiko drops its `K` int at NEWKEYS; the encoded `K` its exchange-hash input left resident is tried first) | `oracle:ssh-kdf-consistency` |
| B | OpenSSH `newkeys`/`sshenc` structure is valid and client and sshd agree per direction, but `K` is wiped | AES keys and HMAC-SHA2 keys `oracle:derived-state` (schedule or midstates resident in the process); ChaCha keys `oracle:derived-state` (cached key-stream block of both halves) or `oracle:packet-residue` (a leftover packet); IVs `unverified` |
| C | An AES schedule or a ChaCha20 state pair is resident (Dropbear, libssh2) | AES keys `oracle:derived-state`; ChaCha keys `oracle:derived-state` or `oracle:packet-residue`, as for B; a Dropbear server's AES-CTR key in its `key_context` (`ses.keys`) gets its direction and a MAC-key row (proven memory-only, e.g. `oracle:packet-residue`) |
| C, bound | A process with no `K` of its own (a Paramiko server after NEWKEYS, a Dropbear session) holds a key that another process **of the same run** proves by Tier A: C/D as cipher state (AES schedule, ChaCha20 blocks, or an unbound tier C row), E/F as bytes present, only for a session whose C or D is bound | `peer-bound:<pid>` (the proving process); the row takes that key's letter and direction; never a KDF proof in this process |

Implementations, clients and servers: OpenSSH (`ssh` client, `sshd` server), Dropbear (`dropbear` server, `dbclient`), libssh, wolfSSH, Paramiko and Go `x/crypto/ssh`.

### Requirements

A `.msl` process capture, or a Linux image (with ISF) plus `--pid` and/or `--comm`. Without either on an image, every task named like an OpenSSH, Dropbear or wolfSSH server (`sshd`, `sshd-session`, `sshd-auth`, `dropbear`, `wolfsshd`) or an OpenSSH/Dropbear client (`ssh`, `dbclient`, `scp`, `sftp`) is scanned. A program built on an SSH library runs under its own name and is selected only by `--pid` or `--comm`: Paramiko clients and servers run as `python3`, a libssh program under its program name. No MemDiver and no crypto library: `hashlib` does the key derivation.

### Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs |
| `--comm NAME [NAME ...]` | process names (task `comm`, exact match), instead of the default set; with `--pid` a union. Default off (the default selection is unchanged) |
| `--implementation {auto,openssh,dropbear,libssh,wolfssh,paramiko,go}` | only run the locators of one implementation |
| `--all-regions` | also read non-writable mappings |
| `--max-mb N` | read at most N MiB per process |
| `--show-unbound` | also list AES schedules that no SSH structure binds (tier C) |
| `--export {json,keylog,wireshark}` | `ssh_keys.json`, `ssh_keys.newkeys.log` in the OpenSSH keylog-patch `NEWKEYS` format, or `ssh_keys.wireshark.log` for Wireshark's SSH dissector (see Wireshark export below) |
| `--export-unverified` | also export keys that are not proven |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below); default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps); usable with `--dump-packets`; default off |

### Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
vol -p "$P" -f samples/ssh_wolfssh_client.msl -o out memdiver.ssh.SSHKeys --export keylog
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --pid 11559
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --comm sshd dropbear ssh python3 --pid 11587
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --dump-packets ssh_packets --dump-pcap ssh.pcapng
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --pid 11587 --export wireshark
tshark -r capture.pcap -o ssh.keylog_file:out/ssh_keys.wireshark.log -d tcp.port==2200,ssh -Y ssh
```

### Both ends of a connection (`peer-bound`)

Run both processes of a connection in one run (`--comm` / `--pid`). A process that proves its own keys (Tier A) is left as it is. A process without a `K` of its own (a Paramiko server after NEWKEYS whose encoded `K` is gone, a Dropbear session) is read once more, and every key C-F that another process of the run proves by Tier A is looked for: C/D must be an unbound tier C row of that key or the key as cipher state (its AES schedule or ChaCha20 cached blocks, derived state); E/F (the MAC keys) only when their bytes are present and the same session's C or D was bound. A bound row takes the proven key's letter, direction and algorithm, stays tier C and says `peer-bound:<pid>`; its `Detail` names the proving process and what is resident here (the derived-state evidence, or the copies of the MAC key, e.g. `1 CPython bytes object (free)` for a freed pymalloc block). It is never a KDF proof in this process. Keys a structure already binds (OpenSSH tier B, Dropbear ChaCha and AES-CTR `key_context` halves) are not touched, and the default selection (no Paramiko or libssh process) binds nothing, so its output is unchanged.

### Output Columns (Table Format)

`PID`, `Process`, `Implementation`, `Tier`, `Direction`, `Kind` (key, IV or MAC with a letter A-F where applicable), `Cipher`, `KeyHex`, `Length`, `Address`, `Copies`, `Proven`, `Scope` (`process:<pid>`, `msl:<pid>` or `physical`), `Detail`. The `Detail` column says whether lengths and algorithm names were negotiated (read from memory) or inferred.

### Packet export (`--dump-packets`, `--dump-pcap`)

Exports every SSH binary packet whose tag verified under a key row that is proven (any `Proven` value but `unverified`/`rejected`): `chacha20-poly1305@openssh.com` keys by their Poly1305 tag (as on the wire, or Dropbear's in-place decrypted form), `hmac-sha2-256` MAC keys by a plaintext packet with its tag or a ciphertext decrypted with one of the process's AES keys. Each packet carries its virtual address and layer, the PID and process, the row's direction (`c2s`/`s2c`) and a session named by the fingerprints of the process's proven c2s/s2c keys, so the client and the server of one connection are one session. Times are read only where the structure is anchored: OpenSSH 9.6's `session_state.rekey_time` (`monotime()` seconds = CLOCK_BOOTTIME, set at the key exchange), Dropbear 2022.83's three equal monotonic-second fields beside `ses.keys` (session start / last key exchange). On a Linux image they get a wall time through `tk_core.timekeeper.offs_real`; a `.msl` slice has no kernel, so they stay boot-relative and the export says so. In the pcapng each session is one synthetic TCP stream carrying the decrypted binary packets after one synthetic identification string per direction (not from memory, labelled), so Wireshark shows the message codes; ciphertext and tag stay in `<n>.wire.bin`. One extra row per option follows the table: `Kind` `packet-export` or `pcap-export`, `Length` the packet count, `Proven` `written` or `refused`, `Scope` the path, `Detail` the reason. Framing and timestamps are synthetic; no pcap is ever read; an export is never a verification input. Nothing is ever overwritten (an existing `packets.json` / `<n>.bin` in `DIR` or an existing `FILE` is refused), and no key byte reaches an export file: keys are named by the first 8 hex digits of their SHA-256.

### Wireshark export (`--export wireshark`)

Writes `ssh_keys.wireshark.log` (mode 0600) in the format of Wireshark's `ssh.keylog_file` preference: one `<KEXINIT cookie> SHARED_SECRET <K>` line per cookie, for every shared secret `K` that a Tier A proof stands on (`oracle:ssh-kdf-consistency`: keys re-derived from `K`, `H` and `session_id` are in the same memory) and whose session's 16-byte `SSH_MSG_KEXINIT` cookie is **located** in the same process from the implementation's own layout:

| Implementation | Cookie source |
|---|---|
| libssh | `ssh_crypto_struct.server_kex` / `client_kex` (`struct ssh_kex_struct`), the two structs right before the elected `kex_methods[]`; each side only when its offered name lists contain the elected kex, host-key and cipher names |
| Paramiko | `Transport.local_kex_init` / `remote_kex_init`: live bytes objects holding one whole KEXINIT payload, referenced from the same attribute storage as the proven `K` int or, after NEWKEYS (the proof from the encoded `K`), as the proven `H` bytes object; a KEXINIT that Paramiko already freed is referenced by nothing and gives no cookie (on v2b, each Paramiko client still holds its own, client-side one) |

`K` is proven; the cookie is only Wireshark's lookup key (it looks the server's cookie up first, then the client's): a wrong cookie matches no session in the capture, so it can make Wireshark decrypt nothing, never decrypt wrongly. `K` is written as Wireshark parses it (packet-ssh.c `ssh_keylog_hash_write_secret`): the encoding that entered `H` without its 4-byte length, i.e. the mpint body (with its 0x00 sign byte) for DH/ECDH/curve25519 and the raw string for the sntrup761/mlkem768 hybrids, so Wireshark hashes exactly the proven `K`. Wireshark re-derives the session keys from `K` and the key exchange in the capture; it takes no session keys.

No line is written for a proven `K` whose cookie is not located (Go `x/crypto/ssh`, wolfSSH and a resident OpenSSH `K` keep no cookie after the key exchange), for a `K` longer than Wireshark's 512 bytes, or for a session whose process holds no `K` at all (OpenSSH and Dropbear free or zero it after the key exchange, and a Paramiko server whose encoded `K` is gone; their Tier B/C or `peer-bound` session keys are in the other exports). The client of such a session usually has the line: Wireshark decrypts the connection from either end's `K`. The table gets one `wireshark-secret` row per proven `K` (`Length` the K bytes, `Address` the first cookie, `Copies` the cookie count, `Proven` `exported` / `not-exported`, `Detail` the K fingerprint `sha256:<16 hex>` and the cookies with their addresses) and one `wireshark-export` summary row (`Length` the line count, `Scope` the file) that counts the processes holding session keys without a resident `K`. Rows carry the fingerprint, never `K`; comment lines start with `# `, which Wireshark skips. The plugin reads no pcap: `K` and the cookie come from memory, and the capture is only what Wireshark decrypts afterwards. `--export` takes one format per run.

---

## Plugin: memdiver.wireguard_go

### Description

Recovers keys of userspace WireGuard: the `wireguard-go` daemon and programs built on its `device` package (Tailscale, wireguard-android, wireguard-apple). Rows:

| Kind | Proof |
|---|---|
| `static-private` | `oracle:x25519-pubkey`: `X25519(private)·G` equals the public key stored right after it |
| `peer-public` | `oracle:x25519-dh-consistency`: `X25519(static_private, remoteStatic) == precomputedStaticStatic` |
| `ephemeral-private` | `oracle:noise-chaining-key` when the handshake is in `initiationCreated` (chaining key recomputed), else `unverified` |
| `preshared` | `oracle:noise-chaining-key` in a `responseCreated` handshake; `bound:peer-handshake` when bound to a proven peer of a trusted handshake; else `unverified` |
| `send`, `receive` | `oracle:packet-residue` (`O_pkt`, as for `linux.wireguard`) when a WireGuard data message in the same process's memory reproduces the key's ChaCha20-Poly1305 tag; else `unverified`. `Detail` starts with a stable label (`O_pkt(recv+send)`, `O_pkt(send); recv:unverified (no packet residue found)`), then form, counter, address and copies. Absence of residue is never evidence against a key |

A peer counts as trusted only with the device back-pointer and the mac1-key adjacency. `rejected` appears only for a trusted structure that contradicts its own proof.

### Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs (default on an image: `wireguard-go`, `tailscaled`, `com.wireguard*`) |
| `--all-regions`, `--max-mb N` | as for `memdiver.ssh` |
| `--no-fallback` | skip the layout-free adjacency search for handshakes that no `Peer.device` back-pointer reaches |
| `--export {json,showconf,keylog}` | `wireguard_go.json`, `wireguard_go.<pid>.<n>.conf`, or `wireguard_go.keylog` plus `wireguard_go.wg-transport.json` (per keypair `send_status`, `recv_status`, `send_evidence`, `recv_evidence`, `status`, `verified`; key bytes only for proven directions, all of them with `--export-unverified`) |
| `--no-packet-residue` | skip `O_pkt`, the search for data messages that prove transport keys (every transport key is then `unverified`) |
| `--export-unverified` | also export material that is not proven |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below); default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps); usable with `--dump-packets`; default off |

### Examples

```bash
vol -p "$P" -f samples/wireguard_go_initiator.msl memdiver.wireguard_go.WireGuardGo
vol -p "$P" -f samples/wireguard_go_psk.msl -o out memdiver.wireguard_go.WireGuardGo --export keylog
vol -p "$P" -f wg.msl memdiver.wireguard_go.WireGuardGo --dump-packets wg_packets --dump-pcap wg.pcapng
```

### Output Columns (Table Format)

`PID`, `Process`, `Kind`, `Key`, `Peer`, `Slot`, `LocalIndex`, `RemoteIndex`, `Address`, `Copies`, `Proven`, `Locator`, `Scope`, `Detail`.

### Packet export (`--dump-packets`, `--dump-pcap`)

Exports every WireGuard data message in the process whose tag verified under a transport key proven by `O_pkt`, every verifying copy, with its virtual address and layer, the PID and process, the direction (`send`/`recv`) and a key label (`Peer` address, slot). Times: the key's birth is `Keypair.created` (a Go `time.Time`: wall clock plus the monotonic reading since process start), and `packets.json` lists each peer's `lastHandshakeNano` (Unix ns). Each packet timestamp is the key's birth plus its order times 1 µs. One extra row per option follows the table: `Kind` `packet-export` or `pcap-export`, `Copies` the packet count, `Proven` `written` or `refused`, `Locator` the option, `Scope` the path, `Detail` the reason. Framing and timestamps are synthetic; no pcap is ever read; an export is never a verification input. Nothing is ever overwritten (an existing `packets.json` / `<n>.bin` in `DIR` or an existing `FILE` is refused), and no key byte reaches an export file: keys are named by the first 8 hex digits of their SHA-256.

---

## Plugin: memdiver.page_sharing

### Description

Labels every resident page of the selected processes by physical frame: `private_dirty`, `private_clean`, `private_file_cow` (no other compared process maps the frame: where a per-instance secret can live), `shared_lineage` (fork copy-on-write or KSM), `shared_file`, `shmem`, `zero`, `swapped`, `not_resident`. Shared frames are labelled, never dropped: they can hold a group secret loaded before `fork()`.

With `--group` the selection is split into sibling groups, so several instances of one program inside ONE image can stand in for the N captures of the differential:

- **Identity:** the ELF build-id (read through the process layer, or from the executable's page cache for a forked child that never touched its ELF header), else the executable path, else `comm`. A member without a readable build-id borrows the one its executable path proved.
- **Pair relation** from kernel evidence of fork lineage: `mm->exe_file` (fork copies the pointer, every `execve()` opens the file anew) and shared `vma->anon_vma->root` decide; the 16 `AT_RANDOM` bytes confirm (all zero, as the Go runtime leaves them, is no evidence); anonymous frames both map at the same VA (`PageAnon`, not KSM, not the zero page) are consulted only when nothing else is readable. `same_exec`, `different_exec`, or `conflict` when the evidence disagrees. ppid never decides (a reparented child has ppid 1). A shared `struct file` (inherited even across an exec) only links the family tree.
- **Families:** members linked by ppid, a shared `struct file`, a shared session or a `same_exec` relation form one group; members without any relative are pooled into one group.
- **Shape** over the members except the `listener`: `forked` (every pair `same_exec`), `independent` (none), `mixed` (both, e.g. OpenSSH re-exec'd monitors with forked sessions), `conflict`, or `single` (fewer than two analysed members; kept).
- The layout signature (`start_code`, `start_brk`, `start_stack`, `mmap_base`) is a diagnostic only (`Layout` column): with ASLR off every exec draws the same layout.

The grouping rules are `vol3plugins/memdiver/sibling_shape.py`, the same code MemDiver's `image.siblings` capability runs, so both give identical groups and shapes.

`PssKB` is the proportional set size as the kernel's `smaps_rollup` computes it: every resident page (except the zero page and `VM_PFNMAP` pages such as `[vvar]`) counts 4096 / `page_mapcount()`, which is read from the page's `struct page` (`_mapcount + 1`, plus the folio's `_entire_mapcount + 1` for a compound page; the value `/proc/kpagecount` reports). If the ISF has no `vmemmap_base` or `page._mapcount`, the mapcount is approximated by how many PTEs of the analysed processes map the frame (a warning is logged). That approximation undercounts frames shared with processes outside the selection, so Pss comes out too high.

**Code-patch detector (`--patched-code`).** A file-backed `r-x` mapping normally maps the page-cache page of its file. A process that writes to its own text (an inline hook installed via `mprotect`, a debugger's `int3` via `PTRACE_POKETEXT`, a text poke) gets a private anonymous copy of that page instead. `--patched-code` takes every private copy (class `private_dirty` or `private_file_cow`) inside a file-backed `r-x` VMA, reads the page-cache copy of the same file page (`vm_file->f_mapping`, index `vm_pgoff + (va - vm_start) / 4096`) and diffs the two. The verdict is one of:

- `patched`: the bytes differ;
- `identical-private`: the private copy holds the file's bytes;
- `private-no-reference`: the file page is not resident in the page cache. With nothing to compare against, this is never reported as a patch.

Shared and clean code pages map the page-cache page itself, so they never produce a row.

### Requirements

A Linux image with its ISF. Standard library and Volatility 3 only.

### Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to compare (default: every process with an address space) |
| `--comm NAME [NAME ...]` | process names (exact `comm`); several names follow ONE `--comm`. A repeated `--comm` keeps only its last value (stock argparse) |
| `--group` | split the selection into sibling groups and decide sharing inside each group |
| `--pairs` | one row per member pair: relation and the evidence that decided it (no page walk unless `--dump`) |
| `--per-vma` | one row per VMA instead of one per process |
| `--global` | decide "shared" against every `linux.pslist` process |
| `--dump` | write each member's private pages (`pagesharing.<pid>.private.dmp`) and `pagesharing.json` (page-class runs, `va -> file offset`, role, family and the member's pair verdicts) |
| `--patched-code` | one row per private copy of a file-backed `r-x` page, diffed against the page-cache copy of the same file page (see above) |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.page_sharing --comm dropbear sshd gocryptfs --group
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.page_sharing --comm sshd --group --pairs
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.page_sharing --pid 11642 11653 --group --dump
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.page_sharing --patched-code
```

`--patched-code` over every process of capture v2d (the hook and the int3 process; the untouched control process has no row):

```text
PID    COMM          Path                                            PageVA          FileOffset  Verdict  PatchedRanges                  Bytes  Hexdump
11886  patch_target  /var/lib/memdiver-gt/patched_code/patch_target  0x59b0c0f19000  0x3000      patched  0x59b0c0f19000-0x59b0c0f19005  5      +0x0: f30f1efa55 -> e9fb1f0000
11887  patch_target  /var/lib/memdiver-gt/patched_code/patch_target  0x5e7675feb000  0x4000      patched  0x5e7675feb000-0x5e7675feb001  1      +0x0: f3 -> cc
```

### Output Columns (Table Format)

`Group`, `Shape`, `Layout`, `PID`, `PPID`, `COMM`, `Role`, `BuildId` (16 hex digits), then kB counters `RssKB`, `PrivateDirtyKB`, `PrivateCleanKB`, `SharedLineageKB`, `SharedFileKB`, `ShmemKB`, `ZeroKB`, `SwappedKB`, `PssKB`, `PrivatePct`, and page counts `Smear`, `PossiblyShared`, `PatchedCode`. With `--pairs`: `Group`, `Shape`, `PID`, `PeerPID`, `InShape`, `Relation`, `DecidedBy` (`E5+E2`, `E1`, `E3`, `none`, or the disagreement of a conflict), `E1`, `E2`, `E3`, `E4`, `E5` (`same`/`diff`, a count for E3/E4, `-` = not available or not consulted). With `--patched-code`: `PID`, `COMM`, `Path`, `PageVA`, `FileOffset` (of the page in the file), `Verdict`, `PatchedRanges` (`start-end` virtual addresses, end exclusive), `Bytes` (differing bytes), `Hexdump` (`+page offset: file bytes -> memory bytes`, at most 4 ranges of 16 bytes).

---

## Plugin: memdiver.sibling_diff

### Description

The differential over sibling processes of one image: N processes of one program (sessions of a forking server, independent daemons) are compared as N captures, and regions that differ between them are ranked as secret candidates. The plugin is the Volatility front end of MemDiver's `analysis.sibling_diff`. It picks the sibling group (the same rules as `memdiver.page_sharing --group`), opens one process view per member, aligns them (`module_relative` plus pointer propagation by default), compares the members' private frames and ranks the non-invariant regions. Each region gets a taxonomy label: `session_secret_candidate`, `group_tier` or `unclassified`. A second pass lists invariant high-entropy regions that are private in every member (`per_process_long_term`, rank `L<n>`). Background and measured ranks: [Sibling processes](SIBLINGS.md).

A rank is a candidate, not a proof. To prove a key, synthesize a plugin from the siblings ([Command: memdiver vol3 synthesize](#command-memdiver-vol3-synthesize)).

### Requirements

A Linux image with its ISF, and MemDiver installed (`pip install "memdiver[vol]"`). MemDiver is imported only when the plugin runs, so `vol -h` stays fast. Without MemDiver, or when MemDiver refuses the selection, the plugin prints one `refused` row (`Status`, `Code`, `Detail`) and does not fail.

### Options

| Option | Description |
|---|---|
| `--comm NAME [NAME ...]` | the sibling group by process name; several names follow ONE `--comm` (one differential per name). A repeated `--comm` keeps only its last value |
| `--pid PID [PID ...]` | the members as given; they must be one group |
| `--group N` | the N-th group of the selection, when a name has several |
| `--include-parent` | also compare the listener and intermediate processes (default: sessions only) |
| `--frames private\|all` | compare only frames private to one member (default) or every frame |
| `--align-by auto\|virtual_address\|module_relative` | override the alignment (default `auto`: `module_relative` with pointer propagation) |
| `--top N` | candidates per pass (default 20) |
| `--export-msl DIR` | write one `.msl` per member (`<comm>.<pid>.msl`, never overwriting) |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --comm dropbear
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --comm dropbear sshd
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --pid 11970 12011 12056
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.sibling_diff.SiblingDiff --comm sshd --group 1 \
    --export-msl ./members
```

### Output Columns (Table Format)

One row per (candidate, member): `Rank`, `Group` (`<comm>:<index>`), `Shape`, `PID`, `COMM`, `VA` (the region's address in this member), `Length`, `Classes` (byte-class counts), `Score`, `Regime`, `Path` (the pointer-propagation path, `-` without one), `Taxonomy`.

### The same differential from MemDiver

`memdiver image siblings IMAGE` lists the groups; `memdiver image sibling-diff IMAGE` runs the differential. Both take `--isf FILE` and `--comm NAME`; `sibling-diff` also takes `--pids 11642,11653`, `--group N`, `--include-parent`, `--frames`, `--top` (default 50), `--align-by`, `--no-propagate` and `--case DIR` (where the member `.mdview` files go). The same call is `analysis.sibling_diff` in the library (`memdiver.services.sibling_diff_result`), `POST /api/image/sibling-diff` (a job) and the MCP tool `image_sibling_diff`.

```bash
memdiver image siblings ubuntu.lime --isf kernel.isf.json --comm sshd
memdiver image sibling-diff ubuntu.lime --isf kernel.isf.json --comm dropbear
```

### memdiver vol3 discover

`memdiver vol3 discover` is the blind run: the sibling differential above, then a memory-only oracle over the ranked windows, ending in keys that are PROVEN without any ground truth. Give one sibling group of an image (`--image IMAGE` with `--comm NAME`, `--pids 11642,11653` or `--group N`; also `--isf`, `--include-parent`, `--align-by`, `--no-propagate`, `--top`, `--case DIR`) or N positional `.msl` / `.mdview` dumps. `--source differential|keyscan` (repeatable; default both) chooses the candidate sources. `--oracle-kind`, `--oracle-param KEY=VALUE`, `--oracle-sample PATH`, `--image-sample/--no-image-sample` and `--residue/--no-residue` override the suggested oracle; `--unaligned`, `--length BYTES`, `--budget SECONDS` (per member) and `--max-regions` bound the sweep. `--synthesize NAME` also emits plugin `NAME` from the proven keys of every member except `--hold-out PID`, which proves it (`--synth-case`, `-s DIR`, `--vol-bin`, `--vol-python` go to the synthesis). `--include-keys` adds the key bytes to the rows (default: `key_id` and `fingerprint` only); `--json` prints the payload without the stderr summary.

`--hold-out` takes a member id: the 0-based dump index with N dumps, the PID with `--image`. It also accepts the process PID of a `.msl` / `.mdview` member when exactly one member has it; a value that is both an index and a PID selects the index. The synthesis result carries `synthesis.plugin_path`, and the CLI prints that path on stderr. Without `--synth-case` the plugin is written to a system temp directory: move it out of there when it was derived from private data.

Windows targets: on a minidump-derived `.msl`, pointer paths are searched in a fixed 0x800-byte window. The library function `windows_heap_bounded_member(source)` (`engine/pointer_alignment.py`; not on the CLI or API) bounds them by real Windows heap blocks instead, and synthesis tries those bounded stages first. On real Windows OpenSSH dumps the bounded search finds no module-rooted path (the object chain above each key is referenced only from thread stacks; the window paths that prove are adjacency paths that rely on the same allocation order in every session). See [Pointer paths on minidump .msl](../user_guide/heap.md#pointer-paths-on-minidump-msl).

```bash
memdiver vol3 discover --image ubuntu.lime --isf kernel.isf.json --comm dropbear \
    --synthesize memdiver_dropbear -o discovered.json
memdiver vol3 discover a.msl b.msl c.msl --source keyscan --json
```

The exit code is 0 when the group `verdict` is `recovered`, 3 for `none_proven` / `inconclusive`. The same call is `analysis.discover` in the library (`memdiver.services.discover_keys_result`), `POST /api/vol3/discover` (always a job: `vol3_discover` kind, `vol3_discover_result` artifact; no `include_keys`, and `synth_options` limited to `case_dir`, `symbol_dirs`, `verify_on`, `context`) and the MCP tool `vol3_discover` (same `synth_options` limit).

### memdiver pipeline run

`memdiver pipeline run DUMP DUMP ... --output-dir DIR` runs the whole pipeline in one call (consensus, search-reduce, brute force, floor-free escalation, plugin emit) over at least two dumps and returns its verdict: Recovered, Floor too high, Absent or Inconclusive. Give exactly one oracle: `--oracle SCRIPT` (with `--oracle-config`), `--oracle-kind KIND` (a first-party format oracle; `--oracle-sample`, `--oracle-param KEY=VALUE`) or `--pcap`. The payload is JSON (stdout, or `-o FILE`) and a verdict line goes to stderr.

The exit code is 0 for Recovered and Floor too high, 2 for Absent, 3 for Inconclusive or no verdict.

`--template anchor|proven` chooses the emitted plugin. `anchor` (the default) is the variance-anchor plugin, unchanged. `proven` produces a self-proving plugin and needs a first-party format oracle (`--oracle-kind`); with any other oracle the emit stage records the named refusal `pipeline.emit.proven_needs_format_oracle`. This refusal is recorded in `summary["emit"]` when the run starts, so it also appears when brute force finds no hit; the run itself is not failed, and its brute-force and escalation results stay usable. `--no-emit` skips the plugin. The same call is the MCP tool `pipeline_run` (WRITE).

---

## Plugin: memdiver.extract

### Description

Writes a per-process `.msl` slice from a full Linux memory image, so one process can be handed to `memdiver.ssh`, `memdiver.wireguard_go`, `msl.verify` or MemDiver itself without the multi-gigabyte image and without an ISF. It is the Volatility front end of MemDiver's image-to-`.msl` extractor, the call `memdiver.sibling_diff --export-msl` also makes. The slice records the image sha256 and the pid in its provenance note, so the capture identity is the same as for other extracted slices. No share-class block is written (share classes need the sibling group: use `memdiver.sibling_diff --export-msl` for that).

### Requirements

A Linux image with symbols and MemDiver (`pip install memdiver`), imported only when the plugin runs. A `.msl` input is refused (it is already a slice).

### Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to extract |
| `--comm NAME [NAME ...]` | process names (task comm, exact match); a union with `--pid` |
| `--out FILE` | output file; exactly one process must be selected |
| `--out-dir DIR` | output directory for several processes: `<comm>.<pid>.msl` |
| `--group` | classify the share-class block against all selected processes (at least 2, else refusal `group_needs_two`), so the written `.msl` set supports `frames=private` without the image |
| `--threads` | also write one MSL Thread Context block per thread (main thread first): the user registers the kernel saved at the top of each thread's kernel stack (`pt_regs`, x86_64), plus `fs_base` / `gs_base` from `task->thread`. Off by default (the slice is then written exactly as before); needed to learn thread-rooted pointer paths from extracted slices |

Nothing selected is refused; the plugin never extracts every process. An existing file is never overwritten.

`frames=private` now works on image-extracted `.msl` files alone: when every input carries a share-class block, the blocks classify the frames and no image is reopened. Raw or mixed inputs still refuse with `frames_unavailable`; a set of self-only blocks (each naming only its own process) refuses with a hint to re-extract the members together. `memdiver image extract --share-pids PIDS` is the same classification from the MemDiver CLI. Measured 2026-11-20, capture v2b, Dropbear group of 4 sessions extracted with `--group`: private frames keep 475,136 of 9,846,784 bytes (4.83 %), and all 8 ground-truth key pages fall inside the private set.

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.extract --pid 10138 --out sshd.10138.msl
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.extract --comm dropbear --out-dir ./slices
vol -p "$P" -f sshd.10138.msl memdiver.ssh
```

### Output Columns (Table Format)

One row per file: `Status` (`written` or `refused`), `Code` (the refusal name, `-` when written), `PID`, `COMM`, `Path`, `Regions`, `Bytes` (file size), `SHA256` (of the file), `Detail`. Refusal codes: `memdiver_not_installed`, `no_selection`, `pid_not_found`, `no_kernel`, `out_needs_one_process`, `no_output`, `output_exists`, `input_is_msl`, `image_not_a_file`, `group_needs_two`. Refusals are rows, not tracebacks.

---

## Plugin: memdiver.keyscan

### Description

A protocol-blind sweep for symmetric keys. It finds every AES-128/192/256 key whose whole encryption key schedule is stored beside it (in natural byte order or as 32-bit-swapped words) and every ChaCha20 context whose cached key-stream block re-computes from the stored key: OpenSSL 3 provider contexts and libtomcrypt states are proven that way. OpenSSH `chacha_ctx` pairs keep no cached block, so they are reported `unverified`. HMAC midstates are not scanned, because they are not self-checking. It works without MemDiver (standard library and Volatility 3 only), on a `.msl` slice (no ISF) and on selected processes of a full Linux image.

### Proof wording

A proven row is memory-only proof class D: the key's own stored state re-computes from it. It says `live key, role unknown`: a live key of that algorithm is in that process, but which session, peer or direction it serves is not known. Keys that library self-tests use (`00 01 02 ...`, the SP 800-38A AES keys) are shown as `test-vector`, never as live. A ChaCha20 state whose structure is right but whose block is gone is `unverified` (`candidate key, role unknown`). Gate claim `C-SCAN1` checks it on captures v2b and v2c under both trees: the server session processes prove the same ChaCha20 key halves that `memdiver.ssh` proves for them (see [VALIDATION.md](VALIDATION.md)).

### Requirements

A `.msl` process slice, or a Linux image plus `--pid` and/or `--comm` and `-s <ISF dir>` like the other `memdiver.*` process plugins (without symbols the plugin refuses with `no_kernel`; the plugin never sweeps every process). On a `.msl` slice `--pid` and `--comm` are ignored.

### Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan (image only) |
| `--comm NAME [NAME ...]` | process names (task comm, exact match); a union with `--pid` |
| `--all-regions` | also read non-writable mappings (default: writable only) |
| `--max-mb N` | read at most N MiB per process |
| `--max-seconds N` | stop scanning a process after N seconds (default 120; `0` = no limit); an `incomplete` row says how far it got |
| `--export json` | write the proven keys, with the key in hex, to `--export-file` |
| `--export-file FILE` | export path (default `keyscan.json`); never overwritten: an existing file gives a refused row `output_exists` |
| `--export-unverified` | also export unverified keys |

### Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.keyscan
vol -p "$P" -f samples/ssh_wolfssh_client.msl memdiver.keyscan --export json
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.keyscan --pid 10138
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.keyscan --comm sshd dropbear
```

Measured 2026-11-16 (staging runs, Volatility 2.27.0 and 2.28.2 gave identical results): `samples/ssh_libssh_client.msl` gives 5 proven keys and 1 test vector, `samples/ssh_wolfssh_client.msl` gives 2 proven keys (word-swapped), each in about 0.55 s. On capture v2b, sshd (pid 10138) gives 7 proven keys (4 ChaCha20 halves from the OpenSSL provider, 3 AES), Dropbear (pid 10052) gives 4 (libtomcrypt) and agetty gives none. The scan costs about 0.4 s per 10 MiB.

### Output Columns (Table Format)

`PID`, `Process`, `VA`, `Algorithm`, `Bits`, `Encoding`, `Fingerprint` (first 4 bytes in hex and the length; no row shows key bytes), `Status` (`proven`, `unverified`, `test-vector`, plus `summary`, `incomplete`, `written` and `refused`), `Proof`, `Copies` (raw copies of the key as stored, anywhere in the memory read), `Scope` (`process:<pid>`, `msl:<pid>`), `Detail`. Each process ends with a `summary` row. Refusal codes: `no_kernel`, `no_selection`, `pid_not_found`, `comm_not_found`, `output_exists`, `export_failed`. Refusals are rows, not tracebacks.

### Export

`--export json` writes one document with, per process, the scan stats and the keys with `key_hex` (like `ssh_keys.json` of `memdiver.ssh`); test-vector keys are exported flagged as such.

### Limits

From one slice a key can be found and proven, but an anchor plugin cannot be learned from one slice: synthesis needs at least 2 dumps (see [Synthesis](SYNTHESIS.md)).

---

## Plugin: memdiver.discover

### Description

The blind run: keys PROVEN from memory alone, with no ground truth as input. It takes one sibling group of a full image (`--comm`, `--pid` or `--group`, as in `memdiver.sibling_diff`; `--include-parent` adds the listener) or a `.msl` slice plus its peers, builds differential candidates and keyscan candidates, and checks each candidate window with a memory-only oracle against the memory of the member it came from. The default oracles are the derived-state chains `aes`, `hmac-sha256` and `hkdf-sha256`; `--residue` adds the SSH packet-residue oracle. The result is the proven keys with a role label (chain plus slot), a rank and a source, and one verdict per group. It is the Volatility front end of the CLI `memdiver vol3 discover` (see [memdiver vol3 discover](#memdiver-vol3-discover)), the REST job `POST /api/vol3/discover` and the MCP tool `vol3_discover`.

### Requirements

MemDiver installed (`pip install memdiver`; it is imported only inside `run()`, otherwise the plugin refuses with `memdiver_not_installed`). A full image needs `-s <ISF dir>` (without it: a `no_kernel` row). A `.msl` slice needs at least one peer.

### Options

| Option | Description |
|---|---|
| `--comm NAME [NAME ...]` | process names (exact match); one discovery per name; several names follow ONE `--comm` |
| `--pid PID [PID ...]` | the members as given |
| `--group N` | index of the sibling group when the selection has several |
| `--include-parent` | also compare the listener / intermediate processes |
| `--peer PATH [PATH ...]` | peer `.msl` slices of the `-f` slice; space-separated after ONE `--peer`, because Volatility keeps only the last of a repeated list option |
| `--residue` | also use the packet-residue oracle |
| `--top N` | ranked regions swept (default 1000) |
| `--budget SECONDS` | per member (default 120; `<= 0` unlimited) |
| `--synthesize-dir DIR` | write the plugin synthesized from the blind keys of N-1 members into DIR |
| `--synth-name NAME` | name of the synthesized plugin (default `memdiver_discovered`) |
| `--hold-out PID` | the member that proves the plugin without teaching it (default: the last); a process PID with an image, the 0-based dump index or the dump's PID with `.msl` peers |

### Examples

```bash
vol -p "$P" -f ubuntu.lime -s symbols memdiver.discover --comm dropbear --residue
vol -p "$P" -f ubuntu.lime -s symbols memdiver.discover --pid 11642 11653 11664
vol -p "$P" -f a.msl memdiver.discover --peer b.msl c.msl
vol -p "$P" -f ubuntu.lime -s symbols memdiver.discover --comm dropbear --residue --synthesize-dir ./plugins
```

Measured 2026-11-20 on capture v2b, the Dropbear group (4 forked sessions), `--comm dropbear --residue`: verdict `recovered`, 16 key rows across the 4 members (encryption keys by derived-state `aes` on the word-swapped schedule, MAC keys by packet residue), identical under Volatility 2.27.0 and 2.28.2, 107 s each. With `--synthesize-dir` a plugin (247 KB) was written and proven on the held-out session (418 s).

### Output Columns (Table Format)

`Row` (`key`, `verdict`, `plugin` or `refused`), `Status`, `Group`, `PID`, `COMM`, `VA`, `Length`, `Label`, `Proven`, `Oracle`, `Rank`, `Source`, `Detail`. A `key` row is one proven key of a member (`Source` is `differential` or `keyscan`; `Detail` has the key kind and a `key_id`); no key bytes are printed. A `verdict` row is one per group: `Status` `recovered`, `none_proven` or `inconclusive`. A `plugin` row reports the synthesized file and whether it proved.

### Refusal codes

`refused` rows carry a named reason, never a traceback: `memdiver_not_installed`, `no_selection`, `no_kernel`, `image_not_a_file`, `too_few_dumps`, `peer_not_found`, `peer_needs_msl`, `output_exists`, `synthesize_needs_one_group`, or a MemDiver code (`discover.*`, `sibling_diff.*`).

### Synthesis

`--synthesize-dir DIR` learns a plugin from the blind keys of every member except the held-out one and proves it on the held-out member (see [Synthesis](SYNTHESIS.md)). It never overwrites: an existing target gives a refused row `output_exists`, checked before discovery starts.

Keys of different members normally pair by their slot in the differential (rank and offset). Minidump slices (Windows) have no heap MemDiver parses, so the same key lands in a different region in each process; when no slot is proven in every learner (or the plugin builder refuses the rank slot's keys), the keys pair by shared pointer path instead: two keys are one label when the same module-rooted path (module, root offset, hops, final offset) reaches both (an AES key and its word-swapped form count as one key). A member with two keys that no common path tells apart is refused with `discover.ambiguous_pointer_path`. The `plugin` row's `Detail` ends with `pairing rank` or `pairing pointer_path`. When every learner is a Windows minidump `.msl` whose segment / NT heap parses, the pointer pairing first uses the heap's real blocks: heap-bounded module-rooted paths, then heap-bounded value-rooted paths (static-data anchors such as OpenSSH's `sshenc.cipher` pointer into ssh.exe's cipher table, `[ssh.exe+X]@T+0x18 -> key+0x0`), and only then the 0x800-window module paths. A static anchor that reaches several keys of every learner alike (both directions of one cipher) makes ONE label (the summary's slot names `keys_per_learner` and `peer_key_ids`; the plugin finds and proves all of them); learners holding different numbers of such keys are refused with `discover.ambiguous_static_anchor` and fall back to the window. The summary's `pointer_path.root_kind` is `module`, `value` or `module_window` (the bounded stages' reason under `heap_bounded`); on every other input the pairing and its summary are unchanged. keyscan's unverified OpenSSH `chacha_ctx` halves (OpenSSH's own ChaCha20, no cached key-stream block) are joined into the 64-byte `chacha20-poly1305@openssh.com` key and proven by packet residue (CLI: not with `--no-residue`).

### Limits

"Proven" means a live key proven by the named chain, not necessarily the key you were looking for: the label is a role label, not ground truth, and says which chain proved it. Ground truth is never an input. A group with no proven key is `none_proven`, and a run that could not decide is `inconclusive`; neither is a claim of absence.

---

## Plugin: memdiver.ssh_hostkeys

### Description

Recovers the long-lived private keys of OpenSSH processes (sshd host keys, `ssh-agent` identities) and proves each one from the image alone. OpenSSH 8.1 and later keeps such keys *shielded*: the SHA-512 of a 16 KiB random pre-key gives an AES-256-CTR key (bytes 0-31) and IV (bytes 32-47), and the private serialisation, padded `01 02 03 ...`, is encrypted with them. `struct sshkey` ends with the members `shielded_private`, `shielded_len`, `shield_prekey` and `shield_prekey_len` (always 16384). The pre-key and the blob live in the same process, so a memory image holds everything needed to unshield the key. The plugin finds each `struct sshkey` by those four trailing members, reads the pre-key and the blob, and decrypts the blob. It needs neither MemDiver nor a crypto library (standard library and Volatility 3 only; checked under a bare vol, claim C-SSH6).

### Proof

A key is `proven` only when both hold:

- the plaintext parses as exactly one OpenSSH private serialisation followed by its `01 02 03 ...` padding, and
- the private part re-derives the public key: Ed25519 the public key from the 32-byte seed (the stored 64-byte secret must end with it, and the struct's own `ed25519_pk` member must point at the same key when the member is found: check `struct-pk`); ECDSA (P-256, P-384, P-521) `d * G == Q` with `Q` on the curve; RSA `n == p * q`, `e * d == 1 mod lcm(p-1, q-1)` and `iqmp * q == 1 mod p`.

A decrypted key whose check fails is `rejected`. DSA, XMSS, certificate (`-cert-v01`) and FIDO `sk-` keys (only a key handle is in memory; the private key stays in the authenticator) are named `unverified` rows, never proven.

### Requirements

A `.msl` process slice (one process, no ISF), or a Linux image with `-s <ISF dir>` (without symbols: a `refused` row `no_kernel`). On an image the default scope is every process named `sshd`, `sshd-session`, `sshd-auth`, `ssh-agent` or `ssh`; when there is none, one `none` row (`no_openssh_process`) says so, which is not an error.

### Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan instead of the OpenSSH ones (image only) |
| `--comm NAME [NAME ...]` | process names (task comm, exact match) instead of the OpenSSH ones; a union with `--pid` |
| `--all` | scan every process with an address space |
| `--all-regions` | also read non-writable mappings (default: writable only) |
| `--max-mb N` | read at most N MiB per process |
| `--export-dir DIR` | write every distinct proven key as an OpenSSH private key file, plus `fingerprints.json` (see Export below); never overwrites |

On a `.msl` slice `--pid`, `--comm` and `--all` are ignored.

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys --pid 10005
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys --all
vol -p "$P" -f sshd.msl memdiver.ssh_hostkeys
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys --export-dir ./hostkeys
ssh-keygen -y -f ./hostkeys/ssh-ed25519-<16 hex>.key      # prints the public key of an exported key
```

Measured on the public captures v2b and v2c (Volatility 2.27.0, warm symbol cache): 24 proven rows on each, the 3 host keys (RSA-3072, ECDSA P-256, Ed25519) in each of the 8 key-holding `sshd` processes (2 listeners and 6 `[priv]` monitors; the post-auth session children hold none), one fingerprint per key type per capture. The Ed25519 fingerprint equals the `Server host key` that the capture's OpenSSH client logged. A run takes about 11 to 13 s on a warm symbol cache; the first run on an image builds the cache and takes about 80 to 120 s. `--all` scanned 67 (v2b) and 78 (v2c) processes and proved nothing outside `sshd`. On an extracted sshd `.msl` slice: about 2.3 s, 3 proven rows.

### Output Columns (Table Format)

`PID`, `Process`, `ShieldVA` (the address of the struct's `shielded_private` member), `KeyType` (for example `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`), `Size` (bits, or the curve name), `Verdict` (`proven`, `rejected`, `unverified`, plus `summary`, `none`, `written` and `refused`), `Checks` (the checks run, a failed one marked `!`, for example `!struct-pk`), `Fingerprint` (the public key's `SHA256:` fingerprint as `ssh-keygen -l` prints it), `Detail`. One row per key; each process ends with a `summary` row (bytes read, shield candidates, keys, seconds). Rows never hold private key bytes. Refusal codes (`Verdict` `refused`, `Detail` `<code>: ...`): `no_kernel`, `pid_not_found`, `comm_not_found`, `output_exists`, `export_failed`. Refusals are rows, not tracebacks.

### Export (`--export-dir`)

`--export-dir DIR` (created with mode 0700 when missing) writes, for every distinct proven key (one set of files per public key, however many processes hold it), an unencrypted OpenSSH private key file `<type>-<first 16 hex digits of the SHA-256 of the public key blob>.key` (mode 0600; `ssh-keygen -y -f` loads it), its `.pub` line, and one `fingerprints.json` (per key: type, size, fingerprint, public key line, checks, file name, and the holders with pid, process and `shield_va`; no private bytes). Only proven keys are exported. Existing files are never overwritten: if any target name exists, nothing is written and the run ends in a `refused` row `output_exists`. A successful export adds one `written` row with the directory and the key count. The `.key` files hold the private keys unencrypted.

### Validation

Claim C-SSH6 (see [Validation](VALIDATION.md)). In the robustness matrix `scripts/vol3_matrix.py` the plugin is an opt-in `--extra` column with target feature `ssh`; the C-ROB1 default columns are unchanged. The same engine is the MemDiver key finder `openssh_shielded_key` (`memdiver keys scan <dump> --finder openssh_shielded_key`).

### Limits

- Only shielded keys are found: a `struct sshkey` with its four shield members, as OpenSSH 8.1 and later keeps long-lived keys. Session keys are `memdiver.ssh`'s job.
- 64-bit little-endian processes only (the four members are read as 8-byte little-endian values).
- DSA, XMSS, certificate and FIDO `sk-` keys are `unverified`, never proven.

---

## The msl plugins

### Description

Describe the Memory Slice (`.msl`) container itself, so a capture can be inspected without leaving Volatility. They run under a bare Volatility 3 on plaintext, uncompressed captures. See [The .msl layer](MSL_LAYER.md).

| Plugin | Output |
|---|---|
| `msl.info` | process identity, OS and architecture, region and page-state totals, integrity (`Variable`, `Value`) |
| `msl.vasmap` | one row per region: `Start(V)`, `End(V)`, `Size`, `Protection`, `Type`, `PageState`, `Captured`, `Module/Path` |
| `msl.pagemap` | page-state runs: `Region`, `UUID`, `Start(V)`, `End(V)`, `State`, `Pages`, `Bytes`, `Content`, `Basis`. Option `--region INDEX_OR_UUID` |
| `msl.modules` | `Base`, `Size`, `Name`, `Path`, `Version`, `DiskHash`, `Source` |
| `msl.keyhints` | `Hint`, `Region`, `Offset`, `VA`, `Length`, `KeyType`, `Protocol`, `Confidence`, `State`, `Note`, `Readable`. Option `--dump` writes `keyhint_<n>.bin` |
| `msl.threads` | `TID`, `Name`, `State`, `Arch`, `Flags`, `PC`, `SP`, `FP`, `Regs`, `Started`. Option `--verbose` adds every register |
| `msl.verify` | per-block rows (`Scope`, `Index`, `Offset`, `Type`, `Length`, `Result`, `Detail`) and a final `verdict` row |

### Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl msl.pagemap
vol -p "$P" -f samples/gocryptfs_aes.msl msl.modules
vol -p "$P" -f samples/ssh_libssh_client.msl msl.threads --verbose
vol -p "$P" -f samples/gocryptfs_aes_tampered.msl msl.verify
```

`msl.verify` prints `ok` or `link broken` per block and a verdict (`valid`, `tampered`, or `not verified`). The hash chain breaks at the block after the modified one: on the tampered sample the single `link broken` row is the VAS_MAP, and its `Detail` names the MEMORY_REGION before it. A BLAKE3 chain (the default) needs the `blake3` package; on a bare Volatility the verdict is `not verified` with a note, while SHA-256 and SHA-512/256 chains verify with the standard library.

---

## Synthesized plugins

### Description

A synthesized plugin is a single `.py` file named after `--name`, with a class `MemDiverSynth<Name>`. It finds a key with an anchor pattern (and an entropy fallback), then lets an inlined oracle decide `Proven`. Details are in [Plugin synthesis](SYNTHESIS.md). The repository ships one, `samples/plugins/memdiver_gocryptfs.py`, which proves gocryptfs master keys.

### Options of a synthesized plugin

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan (on a kernel image) |
| `--oracle-sample PATH` | oracle evidence: a packed sample or a raw artefact (for gocryptfs, one encrypted file with its `gocryptfs.conf`); required when the recipe has no inline sample |
| `--oracle-param KEY=VALUE` | oracle parameter override (repeatable) |
| `--exhaustive` | run every locator even after a proof |
| `--show-unverified` | also print unproven candidates |
| `--oracle-budget SECONDS` | cap on time spent in the oracle (default 120; 0 = unlimited). Candidates left over are `unverified` with a `budget:` detail, never `rejected` |
| `--export`, `--export-path` | write a JSON report |

### Output Columns

`KeyOffset`, `KeyHex`, `KeyEntropy`, `KeyLength`, `PatternOffset`, `StaticRatio`, `Proven`, `Scope` (`msl:<pid>`, `process:<pid>` or `physical`), `Detail`.

A recipe with a thread-rooted pointer path (`root: "thread"`, see [Plugin synthesis](SYNTHESIS.md)) finds its threads in the `.msl` slice's Thread Context blocks or, with `--pid` on a Linux x86_64 image, in each thread's saved `pt_regs` (the task and `task.get_threads()`). Any other target skips those paths (`thread.no_thread_context` in the `--export` stats of the `pointer_path` locator, `thread_skipped`); a frame anchor missing from every thread counts as `anchor_not_on_stack`. Rows found that way say `via pointer_path; path <label>` like any other pointer path.

### Example

```bash
vol -p "$P;samples/plugins" -f samples/gocryptfs_aes.msl \
    memdiver_gocryptfs.MemDiverSynthGocryptfs --oracle-sample samples/gocryptfs_aes.oracle
```

---

## Command: memdiver vol3 synthesize

Builds a plugin from a key located in one or more captures and verifies it. Keys are secrets: prefer `--key-hex-file FILE` (or `-` for stdin) over `--key-hex`, which is visible in the process list. No key is echoed, and the key is never written into the plugin or recipe, only its SHA-256.

```bash
python -c "import json; m = json.load(open('samples/samples.json'))['slices']; \
print(m['aes']['master_key_hex']); print(m['xchacha']['master_key_hex'])" |
memdiver vol3 synthesize --name memdiver_gocryptfs --oracle-kind gocryptfs-gcm --key-hex-file - \
    --oracle-sample samples/gocryptfs_aes.oracle --oracle-sample samples/gocryptfs_xchacha.oracle \
    samples/gocryptfs_aes.msl samples/gocryptfs_xchacha.msl
```

| Option | Description |
|---|---|
| `--name NAME` | plugin name (a Python identifier) |
| `--oracle-kind KIND` | the format oracle: one of the [nine kinds](SYNTHESIS.md#the-nine-format-kinds) |
| `--key-hex HEX`, `--key-hex-file FILE`, `--hit HIT` | the key, one per dump or one for all |
| `--oracle-sample PATH`, `--oracle-param KEY=VALUE` | oracle evidence and parameters |
| `--context N` | bytes either side of the key that the anchor is measured over |
| `--verify-on TARGET`, `--no-verify` | verify targets (default `msl`) or skip verification |
| `--allow-high-entropy-context` | accept an anchor that may embed another secret |
| `--full-image IMAGE`, `--pid PID`, `--full-image-sample PATH`, `--full-image-key-hex-file FILE`, `-s DIR` | also run the new plugin under `vol` on a full image |
| `--case CASE_DIR` | store the plugin in a case |
| `--key-file`, `--passphrase`, `--kem-key-file` | key material for encrypted `.msl` input |

The exit code is 0 when every verify target proved the key (or none ran) and 3 otherwise.

`memdiver vol3 exec --image IMAGE [-p DIR] [-s DIR] PLUGIN [ARGS...]` runs a plugin by name under the stock launcher. Options go before the plugin name; Volatility global options after it are refused.

---

## Output Files

All `--export` files are written by Volatility's own file mechanism into the `-o` directory. Files that contain key material are the point of the export; treat them as secrets.

## Scoring a plugin against ground truth (`vol3 referee`)

```bash
memdiver vol3 referee --plugin linux.dmcrypt --corpus "$MEMDIVER_SECRETS_CORPUS" [--alt-vol PATH] [--capture STEM] [--spec FILE] [--timeout SECONDS]
```

Runs the plugin (a vol plugin name, or a plugin `.py` file) over every capture of the corpus that has a `<stem>.secrets.json` sidecar, under the stock `vol` and the optional alternative tree, and prints per capture x tree the **recall** (proven rows found / expected), the **false rows** (proven rows no ground truth explains), the runtime and the exit status. A plugin that crashes, times out or finds nothing is a row with recall 0, never an error. Exit 0 when every run exited ok. `--capture TEXT` keeps only captures whose stem contains TEXT, `--pid N` passes `--pid N` to the plugin, `-p DIR` adds a plugin directory (each repeatable), and `--timeout` limits each run (default 900 s). What the referee scores on the reference captures is claim `C-REF1` in [Validation](VALIDATION.md).

The mapping from plugin rows to the sidecar is a small column spec: a built-in for `linux.dmcrypt`, `linux.wireguard`, `memdiver.ssh`, the gocryptfs sample plugin and `memdiver.page_sharing --patched-code`, or `--spec FILE` (`.json` / `.toml`):

```json
{"plugin_args": ["--verbose"],
 "claims": [{"name": "dmcrypt_volume_key", "secret_path": "dmcrypt[*].volume_key_hex",
             "match": "hex_equal", "row_key_column": "Key",
             "proven_column": "Status", "proven_values": ["proven"]}]}
```

`match` is `hex_equal`, `contains` or `pid_va` (rows located by `row_pid_column` / `row_va_column`; `secret_pid` / `secret_va` / `secret_where` read the sidecar records). `encoding` is `hex`, `base64` or `text`; `proven_values` are fnmatch globs; a `plugin_args` item `@gt:<path>` expands to sidecar values. TP/FP/FN come from the same scorer the artifact-model validation uses. The MCP tool `vol3_referee` and `POST /api/vol3/referee` take plugin **names** and built-in or inline specs only (a plugin file is code vol imports).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `linux.pslist` shows 0 rows on a 5-level-paging image | stock Volatility 3 2.27 has no LA57 support; pass `-p "$P"` so the bundled stacker applies |
| Offsets reported as `guessed` or rows are `unverified` | the kernel has no exact table entry and no trusted in-memory BTF; supply `--offsets` from a capture sidecar or `linux.btf_layouts --export` |
| `.msl` fails with `pip install memdiver` | the capture is encrypted or compressed; the slim reader handles plaintext, uncompressed files only |
| An encrypted `.msl` fails to stack with one log line naming the remedy | set `MEMDIVER_MSL_KEY_FILE` (or `MEMDIVER_MSL_KEM_KEY_FILE`, `MEMDIVER_MSL_PASSPHRASE`) |
| `--pid` seems ignored on a synthesized plugin | check the `Scope` column: `physical` means the scan ran over the raw layer |
| Second Volatility run behaves differently | use a fresh `--cache-path` per concurrent run |
