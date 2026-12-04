# MemDiver Volatility 3 Plugins

These plugins inspect Linux memory images, Windows x64 process memory, and Memory Slices (`.msl`). A key row identifies the check used to verify the candidate, such as a stored digest, an authentication tag, or cryptographic state in memory.

## What you can do

MemDiver can [generate a Volatility 3 plugin](SYNTHESIS.md) from captures of the same program. The generated plugin uses the surrounding bytes to locate candidates in compatible captures and an oracle to check each candidate. The examples cover encrypted volumes and filesystems, WireGuard peers, and SSH clients and servers. To learn a layout around a verified value, export it as a plugin, and test it on held-out captures, see the [Object model guide](../user_guide/object_model.md).

This suite builds on our paper, which introduced the `.msl` format, the N-capture differential and the first synthesized Volatility 3 plugin (gocryptfs): D. Baier, M. Lambertz, "Memory Slice: A Process-Centric Dump Format for Differential Memory Analysis and Volatility 3 Plugin Synthesis," Digital Threats: Research and Practice, 2026. https://doi.org/10.1145/3848418

The suite supports three workflows.

- **Kernel and process plugins**, written by hand: `linux.dmcrypt`, `linux.wireguard`, `linux.keyring`, `linux.fscrypt`, `linux.ecryptfs`, `memdiver.ssh`, `memdiver.wireguard_go`, `memdiver.page_sharing`, `memdiver.sibling_diff`, `memdiver.extract`, `memdiver.keyscan`, `memdiver.discover`, `memdiver.ssh_hostkeys`, and the layer and inspection plugins for the Memory Slice format (`msl.*`).
- **Synthesize a plugin from known keys.** [`memdiver vol3 synthesize`](SYNTHESIS.md) learns a locator from captures with known keys and writes a single-file plugin with an embedded oracle. The generated plugin runs under stock Volatility 3 with the Python standard library.
- **Discover keys from memory.** Run `memdiver vol3 discover` or its Volatility 3 counterpart, [`memdiver.discover`](plugins/memdiver_discover.md), on two or more comparable captures of the same program, including captures taken at different times, or on [sibling processes in one full memory image](SIBLINGS.md). Differential analysis and key scanning propose candidates, and memory-only oracles check them without requiring known key values. A proof can establish that a key is live while its role in the program remains unknown.

Discovery can also [generate a plugin](SYNTHESIS.md) from the keys it proves. Use `--synthesize NAME` with `memdiver vol3 discover` or `--synthesize-dir DIR` with the Volatility plugin. This route needs [at least three members with a corresponding proven key](POINTER_PATHS.md#how-many-dumps-you-need). Two members teach the locator and a held-out member tests the plugin.

The [key hunt pipeline](../user_guide/keyfinders.md#key-hunt-pipeline) below shares that progression. It compares captures to find candidate regions, checks candidates with an oracle, and can emit a plugin from a verified hit.

:::{figure} ../_static/figures/architecture/pipeline_funnel.svg
:alt: Captures of the same program go through positional comparison or heap-block matching. Both paths produce candidate regions for oracle verification. The positional path can also broaden the search, run a sweep, or emit a plugin.
:width: 100%

The multi-capture key hunt, from candidate regions to oracle-checked hits and optional plugin emission.
:::

Everything described here is checked by `make validate`. Each check compares plugin output with ground truth that does not come from the plugin and prints its result (see [Validation](VALIDATION.md)).

## What is different

1. **Volatility 3 support for several secret stores.** To the best of our knowledge, we found no prior Volatility 3 implementations for recovering key material from WireGuard, dm-crypt/LUKS, the Linux kernel keyring, fscrypt, eCryptfs, or FUSE vaults such as gocryptfs in our literature and repository survey of 2026-11-06.
2. **Every row carries a proof status.** The `Proven` / `Oracle` / `Verified` column says `oracle:<kind>` (proven), `rejected` (the oracle contradicts the candidate) or `unverified` (no oracle applies). A key bound to another process's proof says so: `peer-bound:<pid>` in `memdiver.ssh`, `PSK:bound-to-proven-peer` in `linux.wireguard`. The oracle is memory-only or disk-only. No proof reads a packet capture. Packets left in memory can prove a key. `--dump-pcap` only writes them out (synthetic framing).
3. **Module structures without module symbols.** `crypt_config` (dm-crypt) and `wg_device` (WireGuard) live in kernel modules, so no kernel ISF contains them. The plugins find them with self-validating locators and read struct layouts from the kernel's own in-memory BTF. The locators check that AES round key 0 equals the raw key, that `X25519(private)·G` equals the stored public key, and that the HKDF identifier re-derives.
4. **Synthesis with an embedded oracle.** A recipe locates the key, an oracle inlined into the plugin source and hash-checked on load decides `Proven`, and the plugin is self-tested at emit time.
5. **Reproducible validation.** Six x86_64 reference captures (4- and 5-level paging) with recorded reference values, small in-repo `.msl` samples with a `SHA256SUMS` file, and one command (`make validate`) that runs every check.

## Choose a plugin

Start with the question you need to answer. The input determines which
plugins can examine the evidence.

| Question | Input | First plugin | Result |
|---|---|---|---|
| Does memory contain key material for a mounted encrypted volume? | A Linux RAM image and its kernel profile | `linux.dmcrypt` | Volume key rows with the checks that support each verdict. |
| Does a process hold AES or ChaCha20 state? | A process `.msl` or a supported full image | `memdiver.keyscan` | Cipher-state matches. The key's role can remain unknown. |
| Can I find live keys for a program without a dedicated plugin? | Peer `.msl` slices or sibling processes in a supported full image | [`memdiver.discover`](plugins/memdiver_discover.md) | Keys proven by memory-only oracles and a verdict for each group. |
| Which regions differ between instances of the same program? | A supported full image with comparable processes | `memdiver.sibling_diff` | Ranked candidate regions for further checks. |
| Do executable bytes in a process differ from the page-cache copy? | A Linux RAM image and its kernel profile | [`memdiver.page_sharing`](plugins/memdiver_page_sharing.md#investigate-changed-code) with `--patched-code` | Changed address ranges, with the file and process coordinates. |

## Plugin overview

| Plugin | Recovers | Strongest proof (label) |
|---|---|---|
| `linux.dmcrypt` | dm-crypt volume keys: LUKS1, LUKS2, VeraCrypt | key schedule in the tfm context plus LUKS header digest plus page-cache decryption (`O1+O2+O3`) |
| `linux.wireguard` | interface identities, peers, preshared keys, in-flight ephemerals. Transport keys with provenance | `X25519` self-consistency, MAC1 key, recomputed Noise chaining key, leftover data-message tag (`O_pkt`) |
| `linux.keyring` | every key in `key_serial_tree`, decoded payloads | cross-proofs: eCryptfs signature, dm-crypt volume key, fscrypt v1 descriptor |
| `linux.fscrypt` | fscrypt v1 master keys, v2 HKDF state | v1 descriptor, v2 identifier re-derived from HMAC-SHA512 midstates, per-file key equals inode schedule |
| `linux.ecryptfs` | per-file encryption keys (FEK), FEKEK | `MD5(FEK) == root_iv`, tfm schedule, tag-3 packet unwrap |
| `linux.btf_layouts` | layouts of selected kernel-module structs from the kernel's in-memory BTF. One module per run (default `wireguard`). This is not a full BTF dump | symbol walk with all cross-checks |
| `memdiver.ssh` | SSH session keys of clients and servers: OpenSSH (`ssh`, `sshd`), Dropbear (server, `dbclient`), libssh, wolfSSH, Paramiko (also after NEWKEYS), Go. Library programs (Paramiko under `python3`, libssh) are selected with `--comm` / `--pid` | RFC 4253 key derivation checked against the same memory (`oracle:ssh-kdf-consistency`). AES schedule or HMAC midstates of a tier B or C key resident in the same process (`oracle:derived-state`). A K-less server's keys bound to the client's Tier A proof in the same run (`peer-bound:<pid>`, never a KDF proof) |
| `memdiver.wireguard_go` | wireguard-go (and Tailscale-style) static keys, peers, PSK, ephemerals. Transport keys with provenance | `x25519-pubkey`, `x25519-dh-consistency`, `noise-chaining-key`, leftover data-message tag (`O_pkt`) |
| `memdiver.page_sharing` | per-process page accounting by share class (with `PssKB`), sibling groups (`--group`), pair evidence (`--pairs`), and code patches (`--patched-code`) | no key proof. Frame classification and sibling pairs are checked against the guest's ground truth on the v2b and v2c captures. `--patched-code` diffs each private copy of a file-backed executable page against its page-cache copy (checked on capture v2d) |
| `memdiver.sibling_diff` | candidate secret regions ranked by the differential over N sibling processes of one image (needs MemDiver) | none: a rank is a candidate (ranks measured against ground truth on the [test captures](VALIDATION.md#test-captures) v2b and v2c). A plugin synthesized from the siblings proves it on a held-out sibling |
| `memdiver.extract` | a per-process `.msl` slice written from a full image (`--pid` / `--comm`, `--out` / `--out-dir`). Needs MemDiver | none: a slice, not a finding. `msl.verify` checks its hash chain |
| `memdiver.keyscan` | AES-128/192/256 key schedules (natural and word-swapped) and ChaCha20 contexts of a `.msl` slice or of selected processes of an image. Protocol-blind | memory-only proof class D: the key's own stored state re-computes (`live key, role unknown`). A published test-vector key is shown as `test-vector`, never as live. Checked on the OpenSSH and Dropbear servers of v2b and v2c ([Validation](VALIDATION.md)) |
| `memdiver.discover` | the blind run: keys PROVEN from memory alone (no ground truth) for one sibling group of an image or for a `.msl` plus peers: differential and keyscan candidates, memory-only oracles, a role label per key, a verdict per group. Optionally a synthesized plugin proven on a held-out member (needs MemDiver) | memory-only oracle chains (derived-state `aes`, `hmac-sha256`, `hkdf-sha256`, and `--residue` adds SSH packet residue): a live key proven by the named chain, not necessarily the key you were looking for. Checked with one blind run per capture on v2b and v2c ([Validation](VALIDATION.md)) |
| `memdiver.ssh_hostkeys` | OpenSSH (>= 8.1) shielded private keys: sshd host keys and `ssh-agent` identities (Ed25519, ECDSA, RSA), unshielded with the 16 KiB pre-key held in the same process. `--export-dir` writes them as OpenSSH private key files | the serialisation parses with its `01 02 03 ...` padding and the private part re-derives the public key (Ed25519 seed, ECDSA `d * G == Q`, RSA `n == p * q`, `e * d`, `iqmp`). DSA, XMSS, certificate and FIDO `sk-` keys stay `unverified`. Rows carry the `SHA256:` fingerprint, never private bytes. Checked on v2b and v2c, 24 proven host-key rows per capture ([Validation](VALIDATION.md)) |
| `memdiver.gocryptfs.GocryptfsKeys` | gocryptfs content key and EME filename key of a mounted vault (`--vault` takes the cipher directory) | the vault's content file opens under the key (`oracle:gocryptfs-content`) or its encrypted names decrypt (`oracle:gocryptfs-eme-names`). Needs the Go binary's metadata (`pcHeader`, itabs) in the capture, so it returns no rows on the heap-only bundled slices |
| `msl.info`, `msl.vasmap`, `msl.pagemap`, `msl.modules`, `msl.keyhints`, `msl.threads`, `msl.verify` | the Memory Slice container itself | hash-chain verification (`msl.verify`) |
| synthesized plugins | any key a recipe can locate and an oracle can judge | nine format oracles, see [Synthesis](SYNTHESIS.md) |

The suite also ships two stackers: one that stacks `.msl` captures as Volatility layers, and one that adds 5-level paging (LA57) support when Volatility itself does not have it yet.

## Installation

### Prerequisites

- Volatility 3, version 2.27 or later. Versions 2.27.0 and 2.28.2 are the ones tested (see [Compatibility](COMPATIBILITY.md)).
- A full Linux memory image requires a matching ISF, including when you run a process plugin such as SSHKeys. For plugins that accept `.msl` slices, the slice supplies the process memory.

### Full-memory image setup

```bash
pip install "memdiver[image]"
vol -p "$(memdiver vol3 plugin-dir)" -h
```

The `image` extra includes Volatility 3 and pakunoda for Linux ISF reconstruction. For a plugin-only install, use `pip install "memdiver[vol]"`. Volatility 3 remains optional in the base MemDiver install. If you already have Volatility 3, install plain `pip install memdiver` next to it and the same commands work. `memdiver vol3 plugin-dir` prints the installed `vol3plugins` directory. The plugin directory imports only the standard library and `volatility3` at module level, so `vol -h` stays fast: about 0.40 to 0.42 s. The median is 0.41 s over 10 runs of `vol -p "$(memdiver vol3 plugin-dir)" -h` with the msl plugins present (measured 2026-11-13 on an Apple M1 Max, CPython 3.11, Volatility 2.27.0). A re-measurement on 2026-11-30 with 1.3.0 gave median 0.39 s, max 0.39 s over 10 warm runs under Volatility 2.27.0, and median 0.39 s, max 0.43 s under 2.28.2. MemDiver is imported lazily and only when an encrypted or compressed `.msl` needs it.

### From a clone, without MemDiver

```bash
git clone https://github.com/MemorySlice/MemDiver
vol -p MemDiver/vol3plugins -s /path/to/symbols --offline -f image.lime linux.dmcrypt
```

See [Linux image setup](USAGE.md#run-a-plugin-on-a-linux-memory-image) for the symbol directory layout.

Most plugins can run with the Python standard library and Volatility 3.
Install MemDiver to use `memdiver.sibling_diff`, `memdiver.extract`, or
`memdiver.discover`. Without MemDiver, those plugins report the missing
dependency in their output. The other plugin requirements are listed in
[Usage](USAGE.md).

The [slim reader](MSL_LAYER.md) opens plaintext, uncompressed `.msl` files.
Use `-p` to add plugin directories. Separate each directory with a
semicolon on all operating systems.

## Quick start on the in-repo samples

`samples/` holds small public demo inputs (3.0 MB in total) with their ground truth in `samples.json` and a checksum list. The full description is in [samples/README.md](https://github.com/MemorySlice/MemDiver/blob/main/samples/README.md).

```bash
gunzip -k samples/*.msl.gz
P="$(memdiver vol3 plugin-dir);samples/plugins"

# The .msl layer: process identity, page states, integrity chain
vol -p "$P" -f samples/gocryptfs_aes.msl msl.info

# A synthesized plugin proves the gocryptfs master key (2 rows, Proven = oracle:gocryptfs-gcm)
vol -p "$P" -f samples/gocryptfs_aes.msl memdiver_gocryptfs.MemDiverSynthGocryptfs \
    --oracle-sample samples/gocryptfs_aes.oracle

# wireguard-go keys, with a Wireshark keylog
vol -p "$(memdiver vol3 plugin-dir)" -f samples/wireguard_go_psk.msl \
    memdiver.wireguard_go --export keylog

# Tamper evidence: one flipped byte
vol -p "$(memdiver vol3 plugin-dir)" -f samples/gocryptfs_aes_tampered.msl msl.verify
```

The tampered sample ends in a `verdict` row `tampered`, and the plugin prints the damaged copy of the key as `rejected` while the intact copy stays proven. The kernel plugins need the 4.3 GB reference captures, which are not in the repository. See [Validation](VALIDATION.md).

For SSH, follow the [worked traffic example](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md#example-1).

Check the samples before using them:

```bash
cd samples && sha256sum -c SHA256SUMS      # macOS: shasum -a 256 -c SHA256SUMS
```

## What `Proven` means

Read the check label before you report a finding. A check can identify a
key in memory while its session or role remains unknown. See
[What the result shows](../user_guide/keyfinders.md#what-the-result-shows)
for examples of what each type of evidence supports.

| Status | Meaning |
|---|---|
| `oracle:<kind>` or a plugin-specific label such as `O1+O2+O3:luks-digest+xfs` | An independent check passed: a MAC, a digest stored in the artefact, a filesystem structure, or a derivation that must hold inside the same memory. |
| `unverified` | No oracle applies, or an offset was guessed. The value is shown but not claimed. A WireGuard transport key is `unverified` unless a leftover data message in memory reproduces its tag (`O_pkt`). |
| `rejected` | The oracle contradicts the candidate. A budget or a guessed offset never produces `rejected`, only `unverified`. |
| `conflict:pagecache` | dm-crypt: the O1 check passed, but the page-cache check decrypted to noise (for example dirty plaintext over a stale backing page). Neither proven nor rejected. |
| `unverified:partial-key` | dm-crypt: the kernel key schedules hold only part of the volume key (tcw, lmk, elephant, authenc and similar). Never exported as proven. |

A guessed or user-supplied structure offset on the key path can never yield `proven`. The page [Technical details](TECHNICAL_DETAILS.md) lists what each oracle can and cannot establish.

## Limits

The detailed list is in [Technical details](TECHNICAL_DETAILS.md#known-limits). The short version:

- Stock Volatility 3 has no AArch64 Linux layer, so the reference captures are x86_64 (4-level and 5-level paging). The AArch64 capture was a development corpus read through a third-party fork.
- Paramiko drops the shared secret `K` (the int) at NEWKEYS. Its keys are still proven (Tier A) from the encoded `K` that its exchange-hash input left resident. This holds in 17 of the 18 Paramiko processes of v2b and v2c: all 16 clients and v2c's server. v2b's server has no `K` left, and its keys are only `peer-bound` to its libssh client's proof when both are in one run. libssh2 and AES-SIV (gocryptfs) are synthetic-only. OpenSSH and Dropbear on the x86 images have `K` wiped. Their AES keys and OpenSSH's HMAC-SHA2 keys are proven from memory alone (`oracle:derived-state`) when the schedule or midstates are resident. IVs stay `unverified`. ChaCha20-Poly1305 keys are proven from memory by a cached key-stream block or a leftover packet (checked on the v1 4-level, v1 LA57, v2b and v2c images). `memdiver.ssh` locates Dropbear MAC keys only when the client of the session is in the same run and proves them (`peer-bound`).
- The fscrypt 6.16+ and hardware-wrapped paths, and eCryptfs tag-1 and AES-128/192, are tested with synthetic data only. The same holds for the WireGuard PSK paths of wireguard-go other than the real `responseCreated` case, which is proven on the in-repo `wireguard_go_psk.msl` sample.
- The kernel WireGuard preshared key is `bound-to-proven-peer`, not oracle-proven. A WireGuard transport key is proven only when a data message sealed with it is still in memory (`O_pkt`, checked on the six public reference captures). With no such residue the key stays `unverified`. Absence of residue is never evidence against a key. Transport keys do not prove the preshared key, and nothing in a settled kernel handshake does (the ephemerals are zeroed). `O_pkt` works on the one AArch64 capture (current keypair proven, with an AArch64-capable vol fork), but it is not part of `make validate` there. A lone host's `send` key needs leftover outgoing ciphertext. On one AArch64 lone-host capture (peer outside the VM), the current `send` key was proven that way. This is a single observation that `make validate` does not check.
- `linux.dmcrypt --nosymbols` scans the physical layer for AES key schedules and Serpent/Twofish contexts. It pairs them (XTS and ESSIV) and binds them to LUKS headers that are resident in memory. VeraCrypt keys and non-LUKS Serpent/Twofish keys stay unverified. It pairs only the layouts it knows (x86 AES-NI 6.8, arm64 CE and packed neighbours): the 6.10+ `aes_xts_key` layout and the generic `xts(ecb(aes))` template are not paired. WireGuard has no no-symbols fallback. Without `--nosymbols`, the plugins use ISF offsets, an exact built-in table or the kernel's own BTF, and say which.
- The oracle step `O3` (page-cache proof for dm-crypt) is not available on AArch64.
- dm-crypt supports AES, Serpent and Twofish (XTS and CBC) and VeraCrypt cascades of them. Serpent and Twofish run in pure Python only. Camellia, Kuznyechik and the IV modes benbi, null, lmk, tcw and eboiv are not supported, and the `xts-fsmagic` oracle does not handle cascades.
- Plugin path arguments (for example `--offsets`, `--oracle-sample`) are read as given. They are not sandboxed by Volatility.

## Related tooling

MemDiver itself is a broader memory-analysis platform with a web UI and AI integration. You do not need any of that to run these plugins.

## Documentation

| Document | Content |
|---|---|
| [USAGE.md](USAGE.md) | per-plugin options, examples, output columns, exports |
| [TECHNICAL_DETAILS.md](TECHNICAL_DETAILS.md) | oracle taxonomy, walks, proof semantics, limits |
| [SYNTHESIS.md](SYNTHESIS.md) | recipe v2, locators, inlined oracles, self-test |
| [MSL_LAYER.md](MSL_LAYER.md) | `.msl` as a Volatility layer, `msl.*` |
| [VALIDATION.md](VALIDATION.md) | Capture inventory, recorded results, and limits |
| [COMPATIBILITY.md](COMPATIBILITY.md) | versions, kernels, platforms |
| [UPSTREAM.md](UPSTREAM.md) | LA57 pull requests |
