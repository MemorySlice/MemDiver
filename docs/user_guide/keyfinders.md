---
myst:
  html_meta:
    "description lang=en": "Find AES, RSA and high-entropy key material in a process capture, restrict it to live heap data and verify it."
---

# Key finders

A key finder reads a capture and reports possible key material. Some finders
also check cryptographic state in memory. Use the result to decide which
bytes need a separate check and which findings you can report.

## What the result shows

The first two examples use the public libssh sample. The third uses the public
wireguard-go sample, and the last uses a test capture with a gap. Each example
shows selected output fields.

| Result | What you can report | What to check next |
|---|---|---|
| `entropy_window` reports `label: high_entropy_window`. | The bytes look random. This is a lead. | Check the memory mapping and the surrounding bytes. |
| `aes_schedule` reports `confidence: 1.0` and `proof_class: D`. | The AES key reproduces the full schedule in memory. Its role is unknown. | Check separate evidence to identify the session, peer, or direction. |
| The wireguard-go plugin reports `Proven: oracle:packet-residue`. | The key authenticates a message that remains in process memory. | Use the message and process context to support any claim about the session. |
| The scan reports `row_count: 0`, `complete: true`, and `gaps_skipped: 1`. | The scan found no match in the bytes it read. One gap remains outside that result. | Check the selected range and `coverage` before you report the result. |

The `coverage` fields show the byte counts for the selected capture range
and for the scan. They also show gaps and short reads. The scan can report
`complete: true` when it finishes and skips a gap. A structure that crosses
a gap cannot match.

Check `truncated` for a scan that stopped at its result limit. Check
`incomplete_reason` when `complete` is false. Use the selected finders and scan
settings to state the scope of an empty result.

The wireguard-go example uses a message from memory. The packet capture
oracle uses an external capture file. See [Oracles](../oracle/index.md)
for that workflow and [What `Proven` means](../vol3/README.md#what-proven-means)
for plugin verdicts.

## The finders

List them, with their parameters, on any surface:

```bash
memdiver keys list
```

| Finder | Detects | Traps |
|---|---|---|
| `aes_schedule` | Expanded AES-128/192/256 round-key schedules, recognised by the schedule's own structure. Confidence is matched derived words over derived words, so a truncated or partly overwritten schedule still scores. [Internals](../algorithms/aes_schedule.md). | See [AES byte order](#aes-byte-order). Without the right orientation or byte order a real key is missed silently. `key_offset` is reported only when the key itself is stored verbatim next to the schedule. |
| `rsa_der` | DER PKCS#1 and PKCS#8 RSA private keys. A hit is accepted only when `n == p*q`. [Internals](../algorithms/rsa_der.md). | Finds serialised keys only. Most TLS servers never hold one in memory. |
| `pem_scan` | PEM private-key blocks, with the RSA or OpenSSH body verified. [Internals](../algorithms/pem_scan.md). | Needs the `BEGIN`/`END` armour to be intact. |
| `rsa_factor` | A prime factor of a known RSA modulus stored as raw big-integer bytes (OpenSSL `BIGNUM` limbs). [Internals](../algorithms/rsa_factor.md). | See [RSA factors](#rsa-factors). It needs a modulus. |
| `entropy_window` | Key-sized windows (16, 24, 32, 48, 64 bytes by default) of near-random bytes. [Internals](../algorithms/entropy_window.md). | The least specific finder. Compressed data, hashes and ciphertext are high entropy too. Treat hits as a shortlist for an oracle, not as keys. |
| `chacha_state` | ChaCha20 keys proven by the cipher state stored beside them: a libtomcrypt `chacha_state` or OpenSSL 3 `PROV_CHACHA20_CTX` whose cached key-stream block re-computes from the key (`proven`), or a constant-led state with that structure but no cached block (`unverified`). [Internals](../algorithms/chacha_state.md). | See [Key proof](#key-proof). 4-byte (sigma) or 8-byte (provider) aligned states only. The finder drops self-test keys (`00 01 02 ...`). |
| `openssh_shielded_key` | OpenSSH (>= 8.1) shielded private keys (sshd host keys, `ssh-agent` identities): a `struct sshkey` found by its four trailing shield members, its blob unshielded with the 16 KiB pre-key held in the same process, and the key proven by re-derivation (`proven`). DSA, XMSS, certificate and FIDO `sk-` keys are `unverified`. A failed check is `rejected`. [Internals](../algorithms/openssh_shielded_key.md). | See [Key proof](#key-proof). The struct, its pre-key and its blob must lie in one page-aligned, VA-contiguous window: a heap split by an uncaptured page is not searched across the gap. 64-bit processes only. |

### AES byte order

OpenSSL stores `AES_KEY` as host-endian 32-bit words. On a little-endian host
every word of the schedule is byte-reversed in memory. `aes_schedule` therefore
tries two byte orders, `natural` and `swapped32`, and two orientations,
`forward` and `inverse`. The `inverse` orientation is the reversed schedule with
InvMixColumns applied to the middle rounds. OpenSSL and AES-NI use it for
decryption. The default
parameters cover all of them. This was checked against real libcrypto
structures for 128, 192 and 256 bits: without `swapped32` all six would be
missed. If you narrow `aes_byte_orders` or `aes_orientations` to speed up a
scan, you give that coverage up.

On a real TLS 1.3 client process (`openssl_run_13_1`, an aarch64 glibc
process), the finder reports nine AES-256 forward/natural schedules. Two of them
are the AES-256-GCM *record keys* that TLS derives from `CLIENT_TRAFFIC_SECRET_0`
and `SERVER_TRAFFIC_SECRET_0`. The scan takes well under a second on the process
capture.

A record key is not a traffic secret, so `brute-force --pcap` cannot confirm an
`aes_schedule` hit. The capture check (`ResourceOracle` in
{gh}`engine/resources/oracle.py`) always derives the record keys itself. Its
candidate must be a 32- or 48-byte TLS 1.3 traffic secret or a 48-byte TLS 1.2
master secret. A full schedule match proves the key by its shape (proof class D,
see [Key proof](#key-proof)). To tie a record key to the traffic, run
`memdiver verify --cipher AES-256-GCM` with one record's ciphertext, nonce, AAD
and tag (see [Verify the hit](#verify-the-hit)). In TLS 1.3 the nonce is a static
IV XOR the record sequence number, and that IV is derived from the same traffic
secret.

How it works: [](../algorithms/aes_schedule.md).

### Key proof

`chacha_state` (and, as additive metadata, `aes_schedule`) put a `proof` block in each
hit's `metadata`. In it, `proof` is `proven` or `unverified`, and `proof_class` is `D` (memory-only:
the key's own stored state re-computes from it). `proof_detail` is `live key, role
unknown` or `candidate key, role unknown`. Which session or peer a key serves is not
known. For `aes_schedule`, `proven` means every derived schedule word matched
(confidence 1.0). `chacha_state` hits carry `key_hex`, `key_offset`, `family`
(`chacha-sigma` / `chacha-openssl-prov`) and `layout`.

`openssh_shielded_key` puts the same `proof` block in each hit (`proven` only for a
`proven` verdict). OpenSSH 8.1 and later encrypts a long-lived private key with
AES-256-CTR under the SHA-512 of a 16 KiB random pre-key that lives in the same process.
The capture therefore holds everything needed to unshield it. A hit is `proven` when two
checks pass. The unshielded plaintext parses as one OpenSSH private serialisation with its
`01 02 03 ...` padding. Its private part re-derives its public key: Ed25519 seed to public key,
ECDSA `d * G == Q` on the curve, RSA `n == p * q`, `e * d == 1 mod lcm(p-1, q-1)` and
`iqmp`. The hits carry `key_type`, `key_size`, `verdict` (`proven`, `unverified` or
`rejected`), `checks`, `fingerprint` (`SHA256:`, as `ssh-keygen -l` prints it),
`public_key` (the `.pub` line), `detail`, and `prekey_offset`, `shielded_offset` and
`shielded_len` in the scanned window's coordinates. They never carry private key bytes.

```bash
memdiver keys scan sshd.msl --finder openssh_shielded_key
```

The struct's members are virtual addresses. The finder therefore works out the window's
base address from the bytes themselves. It needs the struct, its pre-key and its blob in one
page-aligned, VA-contiguous window (every captured `.msl` run, or a raw dump of whole
pages). On the extracted v2b sshd `.msl` slices of the published reference capture it
found the same 3 proven keys as the Volatility 3 plugin `memdiver.ssh_hostkeys`. It found
them in the `va` and `vas` views, each inside ptmalloc user data (`--heap-policy annotate`).
The plugin runs the same engine on a full image or a `.msl` slice and can export the proven
keys as OpenSSH key files. See the [plugin reference](../vol3/USAGE.md).

How it works: [](../algorithms/chacha_state.md) and
[](../algorithms/openssh_shielded_key.md).

### RSA factors

`rsa_factor` finds a prime that divides a public modulus. If you give it no
modulus, it harvests moduli from the same capture: SPKI blobs, certificates,
`RSAPublicKey` structures and `ssh-rsa` blobs. It then slides a window over the
capture looking for a run of bytes that divides one of them. It looks for
little-endian limbs (stride 8 by default) and big-endian bytes (stride 1).

- **Little-endian limbs are the fast, normal case.** OpenSSL stores `BIGNUM`
  limbs little-endian. The big-endian pass at stride 1 is several times slower
  and is mainly for other libraries.
- **No modulus in memory means no result.** If the process holds no public key,
  certificate or `ssh-rsa` blob, the finder has nothing to divide by and reports
  nothing. Supply the modulus yourself with the `rsa_moduli` parameter.
- **Verify the pair.** On a real Cumulus nginx process the finder located both
  2048-bit primes of a 4096-bit key as limbs inside two adjacent heap chunks.
  `p` differs from `q`, both are probable primes, and `p*q` equals the harvested
  modulus. A key rebuilt from them signed and verified. That check is cheap, so
  do it.

How it works: [](../algorithms/rsa_factor.md).

### What the other layers add

- **Heap-role restriction.** With `heap_policy="mask"`, a hit survives only when
  its first and last byte lie inside **one allocator chunk's user data**. This
  removes hits in chunk headers, free-list links and allocator metadata. It
  depends on the allocator parser, so check the result of `heap_detect` first.
- **Oracle verification.** A separate check can associate a candidate with
  evidence such as a verifier stored with encrypted data or an authenticated
  network record. See [Verify the hit](#verify-the-hit).

## Strings, IOCs and YARA

Two other scans work on the same `.msl` and the same hit model. They find
evidence of *where* a key was used, rather than the key itself.

- **Strings table** (`memdiver strings table DUMP`). Extracts ASCII, UTF-8 and
  UTF-16LE strings with their addresses. It files them as the `strings` case
  table with IOC columns: URLs, e-mail addresses, IPv4, Unix and Windows paths,
  executables, archives, PEM markers, base64 and hex runs. The IOC patterns are
  heuristics with known noise. IPv4 matches dotted version numbers and 4-part
  OIDs, and base64 matches long identifiers. A string such as
  `SSLKEYLOGFILE=/output/keylog_raw.txt` in a process environment is a lead, not
  a key.
- **YARA** (`memdiver yara check RULE` and `memdiver yara scan RULE DUMP`).
  Scans the captured bytes of one dump with a rule and returns rows with
  `addr`, `space`, `va`, `coverage` and `truncated`. `yara check` reports the
  line and column of a compile error. libyara reports an identifier error at the
  end of the rule, so MemDiver relocates it to the offending token. Rules can be
  stored in a library or in a case and run by name with `--rule-name`.
  The older `scan-yara` command is a census over N dumps without window or VA
  detail. Use `yara scan` when you need the location of every match.

### Detector fixtures

A finder or a YARA rule can be wrong in two ways: it misses a real key, or it
fires on noise. Detector fixtures test that on known samples before you rely on
the scan.

```bash
memdiver fixtures run --kind keyfinder aes_schedule
memdiver fixtures run --kind yara rule.yar
```

The bundled `aes_schedule` fixtures hold four positives (128-bit forward,
inverse, `swapped32`, 256-bit forward) and three decoys (zeros, `0x09` fill, a
schedule with a corrupted `w[Nk]`). The verdict has three states, and
`indeterminate` proves nothing:

| Exit code | Verdict | Meaning |
|---|---|---|
| `0` | pass | Every positive was found and every decoy stayed silent. |
| `1` | fail | A positive was missed, a decoy fired, a rule did not compile or a finder raised. |
| `2` | indeterminate | There are no fixtures, or the sample was padded or too short to judge. Never read it as a pass. |

In the web UI the same verdict appears as a badge on the Key finders panel and
on the YARA panel.

## Key hunt pipeline

The key hunt pipeline compares several captures of the same program to narrow
the search for an unknown key. If you have one capture, start with
[From a process to a verified key](#from-a-process-to-a-verified-key).

:::{figure} ../_static/figures/architecture/pipeline_funnel.svg
:alt: Several dumps enter a method chooser. The positional path computes consensus and filters regions by variance, heap role, byte class, density, entropy, and length. The heap-block path compares allocator blocks. Both paths write candidate regions and pass them to an oracle for verification. The positional path can continue with escalation, a sweep, and plugin emission.
:width: 100%

The multi-capture pipeline narrows the search to candidate regions and checks the candidate values with an oracle.
:::

In the positional path, consensus measures how much the byte at each offset
varies across captures. The reduction stage uses that variance and the enabled
filters to keep regions worth checking. Heap-block methods compare blocks
across captures and produce regions directly. Both paths write the shortlist
to `search_reduce/candidates.json`.

The verification stage checks key-sized values from those regions against
evidence supplied to the oracle. The hit list contains the values that pass.
Use `candidates_tested`, `candidates_possible`, and `coverage_fraction` to see
how much of the candidate search ran. A positional run with a compatible
oracle can broaden the search when the count falls below the expected number
of keys or the first pass finds none.

The positional path can also run a sweep when requested and emit a
Volatility 3 plugin from a hit. For the stage conditions and files each stage
writes, see the [pipeline architecture](../architecture/engine.md#pipelines).

## From a process to a verified key

The route is the same on every surface: image process, `.msl`, heap, finders,
oracle. Use it when you start from a **full memory image** and you do not yet
have a per-process capture. If you already hold a `.msl`, start at step 3.

```{admonition} Sandbox
:class: note
When `MEMDIVER_ALLOWED_ROOTS` is set, every input path must lie in those roots
and output paths in the MemDiver home. A denial returns `path.outside_sandbox`.
Fix the path rather than retrying.
```

The figure shows the five steps below, from the full image to a verified key.
Step 5 takes one of three routes. The route depends on what the candidate is: a
secret, a record key, or a key that its own memory structure proves.

:::{figure} ../_static/figures/keyfinders/process_to_key.svg
:alt: A flow diagram in two rows and a verification band. Row one runs left to right. A full memory image (LiME, AVML or raw, outside MemDiver) goes to step 1, image open with --view process and --pid PID, which writes a view descriptor file (.mdview). Step 2, image extract, turns the view into a process .msl file that keeps the virtual-address view and the page states. Row two runs right to left. Step 3, heap detect, parses the allocator (a yellow, allocator-specific box) and tells you to check its confidence. Step 4, keys scan with --finder and --heap-policy, writes the hits and candidates.json; every hit is a candidate. Step 5 splits into three routes inside a grey band named "Verify: three routes". Route one: a secret-sized candidate goes to brute-force --pcap with --key-sizes 32 or 48, together with the TLS capture (.pcap) from outside MemDiver. A confirmed 32- or 48-byte secret is written to hits.json with confirmed_by pcap. export-keylog, fed through secrets.json, turns it into an NSS key log (session.keylog) that Wireshark opens. Route two: a record key, for example an aes_schedule hit, goes to memdiver verify together with one record's ciphertext, nonce, AAD and tag from outside MemDiver. It opens that one record. For TLS 1.3 the nonce needs the IV derived from the secret. Route three: a self-proof of proof class D (an aes_schedule full match, chacha_state, openssh_shielded_key) gives a proven shape with an unknown role. A legend explains the shapes: stadium for outside MemDiver, white box for a MemDiver command, yellow for allocator-specific, folded corner for a file on disk, and black numbered badges for the steps on this page.
:width: 100%
:align: center

The route from a full memory image to a verified key, with the three ways to verify a candidate.
:::

1. **Open the process.** Resolve a profile, then open a process view:

   ```bash
   memdiver image open IMAGE --view process --pid PID --case mycase
   ```

   The command prints the view descriptor path (`view_path`). It lands in
   `<case>/views/`.

2. **Extract it to `.msl`.** This takes minutes on a large image:

   ```bash
   memdiver image extract VIEW.mdview --out process.msl
   ```

   The result is a normal capture. It keeps its virtual-address view and every
   page-state fact, so everything below works on it like on any other `.msl`.

3. **Parse the heap.** Start with detection and check the allocator it chose:

   ```bash
   memdiver heap detect process.msl
   ```

   Treat `partial` or `heuristic` allocators (jemalloc, generic) with suspicion.
   The `mask` policy is only as good as this parse. Chunks and the chunk around
   an address come from `memdiver heap chunks` and `memdiver heap at`. See
   [](../heap/index.md).

4. **Run the finders.**

   ```bash
   memdiver keys scan process.msl --finder aes_schedule \
       --heap-policy annotate --case mycase \
       --candidates-out candidates.json
   ```

   `--finder` can be repeated. `--heap-policy` is `off`, `annotate` (the
   default: each hit shows the chunk that holds it) or `mask` (only hits inside
   one chunk's user data). `--view` defaults to `va` for an `.msl`. `--offset`
   and `--length` restrict the scan to a window in those coordinates. With
   `--case`, the hits become the `key_hits` table and `key_hit` annotations.
   `--no-annotate` files the table only. A cut at `--limit` (default 10000)
   sets `truncated`.

   The new `--heap-policy user_data` (CLI, MCP, REST, key finders) uses the heap as a filter:

   - It keeps only bytes inside heap chunk user data.
   - It keeps freed slots and flags them `heap.freed`.
   - Each candidate lists its overlapping chunks in `heap.chunks[]`.
   - `stages.heap_outside_user_data` counts the removed bytes.

   See [heap filtering support](../heap/consensus_integration.md#heap-policy) for supported allocators. An empty heap map cannot supply this filter. Measured 2026-11-20 on the in-repo samples (single dumps, entropy-only): wolfSSH client 3,504 → 1,888 candidate bytes (-46 %), libssh client 9,560 → 9,392. Both runs cover the same known keys as `annotate` does.

5. **Verify** (next section). A key that nothing verified is not a result.

| Step | Web UI | CLI | MCP tool |
|---|---|---|---|
| Open and extract | Image panel | `memdiver image open`, `memdiver image extract` | `image_open_view`, `image_extract_process` |
| Inspect the capture | Hex workspace | `memdiver inspect` | `get_session_info`, `vas_regions`, `get_modules` |
| Heap | Heap tab | `memdiver heap detect/summary/chunks/at` | `heap_detect`, `heap_summary`, `heap_chunks`, `heap_roles` |
| Find | Key finders panel | `memdiver keys list/scan` | `keyfinders_list`, `keyfinders_scan` |
| Verify | Verify button on a hit | `memdiver verify`, `memdiver locate-key`, `memdiver brute-force` | `verify`, `locate_key`, `brute_force` |

In the web UI, the Key finders panel lets you pick finders and a region (the
whole view or the current selection), choose the heap policy, and run. A scan
above 64 MiB of captured bytes runs as a job with progress and Cancel. Each hit
row shows the finder, label, address, length, confidence, the heap role and the
permissions of its mapping. **Copy** copies the key. **Verify** opens the oracle
dialog for that hit. Clicking a row jumps to it in the hex view and highlights
it.

For an agent, the MCP playbook `image_to_process_keys` walks these same steps
with the exact parameters and the traps to check.

## Verify the hit

Check what the finder result already shows. Use an oracle when you need to
associate the candidate with a specific artefact or session.

- **Known ciphertext.** `memdiver verify DUMP --offset OFFSET --length 32
  --ciphertext-hex HEX --cipher NAME` decrypts known ciphertext with the bytes
  at that offset. For AEAD ciphers add `--nonce-hex`, `--aad-hex` and
  `--tag-hex`. `--offset` is read in the byte view you name with `--view`
  (`vas` by default for an `.msl`), so give the offset in the same coordinates
  as the hit.
- **A TLS capture.** For a key that belongs to a TLS session, `inspect-pcap`
  summarises the sessions in the capture, and a recovered key can be proven by
  decrypting the real capture. See [](../oracle/pcap_oracle.md). The candidate
  must be the secret, not the record key: `--key-sizes 32` (or `48` for SHA-384
  suites) for a TLS 1.3 traffic secret, `48` for a TLS 1.2 master secret.

  ```bash
  memdiver inspect-pcap /abs/path/to/traffic.pcap
  memdiver brute-force --candidates candidates.json --dump process.msl \
      --pcap /abs/path/to/traffic.pcap --key-sizes 32 -o hits.json
  memdiver export-keylog --secrets secrets.json -o session.keylog
  ```

  `export-keylog` reads a list of `{secret_type, client_random, secret}`. Build
  it from the confirmed hits in `hits.json` and the `client_random` that
  `inspect-pcap` reports. See [](keylog_export.md).
- **A known key.** If you already hold the key from a key log,
  `memdiver locate-key` finds it across N dumps and tells you which dumps still
  contain it. See [](locate_key.md).
- **A user oracle.** `candidates.json` from `--candidates-out` is the input to
  `memdiver brute-force`, which runs every candidate through your oracle script.

Report the verification result, never the raw hit count alone. A hit inside a
**freed** chunk (`heap_state`) may be a key that was once live. It is not
evidence of a live key.

### How the capture proves a key

The capture check treats every candidate as a secret and derives the record keys
from it. It keeps the candidate only when a real record from the capture
decrypts and its authentication tag is valid.

:::{figure} ../_static/figures/keyfinders/pcap_verification.svg
:alt: A flow diagram of the capture check for one candidate, in two lanes that end in one decision. The TLS 1.3 lane: a candidate window of 32 or 48 bytes from the dump goes into derive_tls13_record_keys, which runs HKDF-Expand-Label with the labels "key" and "iv" for the cipher suite read from the ServerHello. The next step builds the nonce as the IV XOR the sequence number. Because the change from handshake keys to application keys is encrypted, it tries every sequence number from the record's index minus 8 up to the index, a window of up to 9 numbers. Then _check_tls13 opens a real type-23 application-data record from the capture with AEAD decryption, using the 5-byte record header (17 03 03 and the length) as the additional authenticated data. The TLS 1.2 lane: a 48-byte master secret from the dump goes into derive_tls12_keys, which runs the PRF with the label "key expansion" and the seed server_random plus client_random from the ClientHello and ServerHello. This gives the client and server write keys and IVs, and both are tried. _check_tls12 checks a type-23 record after ChangeCipherSpec with the GCM or ChaCha20-Poly1305 tag, or for CBC suites with the padding and the HMAC (_verify_tls12_cbc). Both lanes lead to the decision "tag valid?". Yes means the candidate is kept and verify returns True. No means it is rejected and the check moves to the next sequence number, record or key. A note says that a wrong key passes one 16-byte tag with a probability of about 2^-128, and that sweep_oracle_self_test refuses an oracle that accepts random bytes or gives different answers for the same input before the sweep. A legend explains the vermillion candidate bytes from the dump, the stadium shape for data read from the capture, the white MemDiver steps, green for kept and hatched vermillion for rejected.
:width: 100%
:align: center

How a candidate secret is checked against one record of the captured traffic.
:::

Below is a standalone sketch of the idea, using the `cryptography` package. It
checks one TLS 1.3 record against one candidate traffic secret:

```python
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

# Suite TLS_AES_256_GCM_SHA384, read from the ServerHello in the capture.
HASH, SECRET_LEN, KEY_LEN, IV_LEN = hashes.SHA384(), 48, 32, 12


def hkdf_expand_label(secret, label, length):
    """HKDF-Expand-Label with an empty context (RFC 8446, section 7.1)."""
    full_label = b"tls13 " + label
    info = length.to_bytes(2, "big") + bytes([len(full_label)]) + full_label + b"\x00"
    return HKDFExpand(HASH, length, info).derive(secret)


def confirms(candidate, record, seq):
    """True if `candidate` is the traffic secret that protected `record`."""
    key = hkdf_expand_label(candidate, b"key", KEY_LEN)
    iv = hkdf_expand_label(candidate, b"iv", IV_LEN)
    nonce = bytes(a ^ b for a, b in zip(iv, seq.to_bytes(IV_LEN, "big")))
    header, body = record[:5], record[5:]  # 17 03 03 <len> | ciphertext + tag
    try:
        AESGCM(key).decrypt(nonce, body, header)  # the 16-byte tag decides
        return True
    except InvalidTag:
        return False
```

The brute-force loop slides a secret-sized window over the dump and tries every
sequence number the record can have:

```python
def brute_force(dump, record, wire_index, stride=1):
    """Offsets of every secret-sized window that opens `record`."""
    # The handshake-to-application key change is encrypted, so the true
    # sequence number lies at or up to 8 below the record's position on the wire.
    seqs = range(max(0, wire_index - 8), wire_index + 1)
    for offset in range(0, len(dump) - SECRET_LEN + 1, stride):
        window = dump[offset:offset + SECRET_LEN]
        if any(confirms(window, record, seq) for seq in seqs):
            yield offset
```

Real code: {gh}`core/kdf_tls.py` (`derive_tls13_record_keys`),
{gh}`engine/resources/oracle.py` (`ResourceOracle`),
{gh}`engine/resources/tls_pcap.py` (`TlsPcapResource`),
{gh}`engine/brute_force.py` (`run_brute_force`).

A match does not tell you which session, which direction or which key-log label
the secret has, because the oracle returns only true or false. TLS 1.2, CBC,
WireGuard and the oracle self-test: [](../oracle/how_verification_works.md).

## Join a hit to its chunk and mapping

Every hit has an `addr`, a `space` and a `location`. With the heap policy
`annotate` or `mask`, the `key_hits` table already carries the holding chunk
(`heap_chunk_va`, `heap_chunk_size`, `heap_role`, `heap_state`) and the mapping
(`region_start`, `region_end`, `region_perms`, `region_path`). For anything
beyond that, file the capture's tables in the case and join them with one
read-only query:

```bash
memdiver case export process.msl --case mycase --what msl_regions
memdiver case export process.msl --case mycase --what heap_chunks
memdiver case schema --case mycase
```

`case schema` lists the tables, their real column names and which columns are
addresses. Read it before you write SQL, because the query below is a shape and
not a promise. Join on the hit's `va`, which is a virtual address even when
`addr` is a packed-stream offset:

```bash
memdiver case query --case mycase --sql "
  SELECT k.finder, k.label, k.va, c.addr AS chunk, c.size AS chunk_size,
         c.state, r.addr AS vma, r.size AS vma_size, r.protection
  FROM key_hits k
  LEFT JOIN heap_chunks c ON k.va >= c.addr AND k.va < c.addr + c.size
  LEFT JOIN msl_regions r ON k.va >= r.addr AND k.va < r.addr + r.size"
```

Bind values with `--param`, never by string formatting.

On the real TLS capture above, this join places the client key at a heap
address inside a 976-byte `in_use` chunk (user data), and the server key in
another 976-byte chunk. Both lie in one `rw-` mapping of `[heap]`. The RSA
primes on the Cumulus nginx process sit in 272-byte `in_use` chunks of the
`[heap]` mapping: the 2048-bit limbs plus a header.

To ask "what contains this address?" for any address, use `case context-at`:

```bash
memdiver case context-at --case mycase \
    --location '{"space":"msl_va","value":<ADDRESS>,"capture_id":"<id>"}'
```

It lists the table rows and annotations that contain the address, outermost
first. The MCP tools are `case_query`, `case_schema` and `context_at`. Large
address values are exact integers on every surface.

## What to do with the result

A verified key is the start of the next question, not the end. Search for the
same bytes across the other dumps with [](locate_key.md), or learn the object
that holds it across N dumps and ship a plugin that finds it in one image. See
[](object_model.md).
Or synthesize a Volatility 3 plugin that finds the key by a byte anchor or a
pointer path. See [Plugin synthesis](../vol3/SYNTHESIS.md) and
{ref}`the pointer-path search <fig-pointer-path-search>`.

## Sources and further reading

- NIST defines the AES key expansions that the schedule finder checks.
  [FIPS 197: Advanced Encryption Standard](https://csrc.nist.gov/pubs/fips/197/final)
- IETF RFC 8439 defines the ChaCha20 state layout and constants.
  [ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html)
- IETF RFC 8017 defines the ASN.1 structure of PKCS #1 RSA keys.
  [PKCS #1: RSA Cryptography Specifications Version 2.2](https://www.rfc-editor.org/rfc/rfc8017.html)
- Halderman and colleagues (2008) describe earlier work on finding AES key
  schedules and RSA private keys in memory images.
  [Lest We Remember: Cold Boot Attacks on Encryption Keys](https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman_html/)
- Maartmann-Moe, Thorkildsen and Årnes (2009) search memory for AES, Serpent and
  Twofish key schedules. This is background for the schedule finder.
  [The persistence of memory: Forensic identification and extraction of cryptographic keys](https://doi.org/10.1016/j.diin.2009.06.002)
- Shamir and van Someren (1999) find keys in large data by their entropy, and
  locate RSA private keys algebraically when the public key is known. This is
  background for the entropy and factor finders.
  [Playing 'Hide and Seek' with Stored Keys](https://doi.org/10.1007/3-540-48390-X_9)
- Taubmann and colleagues (2016) extract the TLS master key from virtual-machine
  memory and confirm candidates by decrypting the captured traffic. This is the
  idea behind the capture check.
  [TLSkex: Harnessing virtual machine introspection for decrypting TLS communication](https://doi.org/10.1016/j.diin.2016.01.014)
- Taubmann, Alabduljaleel and Reiser (2018) find a pointer path to the TLS key
  material on a snapshot and then follow it for fast extraction from Android apps.
  [DroidKex: Fast extraction of ephemeral TLS keys from the memory of Android apps](https://doi.org/10.1016/j.diin.2018.04.013)
  MemDiver learns such paths across N dumps, see [Pointer paths](../vol3/POINTER_PATHS.md).
- Baier, Basse, Hilgert and Lambertz (2024) survey how TLS key material is
  identified and extracted from memory, and show the gap for TLS 1.3.
  [TLS key material identification and extraction in memory: Current state and future challenges](https://doi.org/10.1016/j.fsidi.2024.301766)
- Baier and Lambertz (2025) identify the TLS PRF and HKDF functions in the major
  TLS libraries and hook them to extract TLS 1.2 and 1.3 keys from live memory.
  [All your TLS keys are belong to Us: A novel approach to live memory forensic key extraction](https://doi.org/10.1016/j.fsidi.2025.301975)
- IETF RFC 8446 defines the TLS 1.3 key schedule (section 7.1) and the traffic
  key calculation (section 7.3) that the capture check repeats.
  [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- IETF RFC 9850 defines the key-log format that `export-keylog` writes.
  [The SSLKEYLOGFILE Format for TLS](https://www.rfc-editor.org/rfc/rfc9850.html)
