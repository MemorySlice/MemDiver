---
myst:
  html_meta:
    "description lang=en": "Why a brute-force hit that opens a record in a TLS or WireGuard capture is proof of a key, and what that proof does not say."
---

# How a capture proves a key

This page is for readers who want to know why a brute-force hit against a
capture is proof. It explains what the built-in pcap oracle computes for each
candidate, and where the proof stops. For the commands and flags, see
[](pcap_oracle.md). For the place of this check in a key search, see
[](../user_guide/keyfinders.md#verify-the-hit).

## The idea

An authenticated cipher record is a puzzle that only the right key solves.
TLS and WireGuard protect each record with an AEAD cipher or with a MAC. The
record carries a tag that only the correct key can reproduce. MemDiver derives
the record keys from the candidate in the same way as the endpoint did. Then
it opens one real record from the capture. The tag decides.

The figure shows the two TLS paths through the oracle and the shared decision
at the end.

:::{figure} ../_static/figures/keyfinders/pcap_verification.svg
:alt: A flow diagram in two lanes that end in one decision. The top lane, TLS 1.3, starts with a vermillion candidate box of 32 or 48 bytes from the dump. An arrow leads to derive_tls13_record_keys, which runs HKDF-Expand-Label with the labels key and iv; an outside input from the capture gives the cipher suite from the ServerHello. The next box computes the nonce as iv XOR seq, with seq from index minus 8 to index, up to 9 values, because the handshake-to-application key change is encrypted. The last box, _check_tls13, opens a type-23 record from the capture with AEAD, using the AAD 17 03 03 plus the length. The bottom lane, TLS 1.2, starts with a vermillion candidate box for a 48-byte master secret from the dump. derive_tls12_keys runs the PRF with the label key expansion; an outside input gives the randoms and the suite from the ClientHello and ServerHello, and a note says the seed is server_random plus client_random. The next box holds the client and server write keys and IVs, and both are tried. The last box, _check_tls12, checks an AEAD tag, or the CBC padding and HMAC through _verify_tls12_cbc, on a type-23 record after ChangeCipherSpec. Both lanes lead to a diamond, tag valid?. Yes leads to a green box, kept: verify returns True. No leads to a hatched vermillion box, rejected: next seq, record or key. A note says that a wrong key passes one 16-byte tag with a probability of about 2 to the power of minus 128, and that sweep_oracle_self_test refuses an oracle that accepts random bytes or gives different answers for the same input before the sweep. A legend explains candidate bytes from the dump, inputs read from the capture, MemDiver steps, kept and rejected.
:width: 100%
:align: center

The pcap oracle derives record keys from a candidate and keeps it only when a real record from the capture authenticates.
:::

The code blocks on this page are standalone sketches. They use the
`cryptography` package, not the MemDiver API. Each block is short and shows
the same checks in the same order as the real code, which the line under
the block links.

## TLS 1.3

A TLS 1.3 key log holds traffic secrets, for example
`CLIENT_TRAFFIC_SECRET_0`. A traffic secret is one hash long: 32 bytes for a
SHA-256 suite, 48 bytes for a SHA-384 suite. HKDF-Expand-Label turns it into a
record key and a base IV. The nonce of each record is the base IV XOR the
record's sequence number. The 5-byte record header is the AAD. This sketch
fixes the suite to `TLS_AES_256_GCM_SHA384`:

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

Real code: {gh}`core/kdf_tls.py` (`derive_tls13_record_keys`),
{gh}`engine/resources/oracle.py` (`ResourceOracle._check_tls13`) and
{gh}`engine/resources/tls_pcap.py` (`_build_tls13`, `_tls13_seq_window`).
MemDiver supports the three suites `TLS_AES_128_GCM_SHA256`,
`TLS_AES_256_GCM_SHA384` and `TLS_CHACHA20_POLY1305_SHA256`.

The sequence number is not on the wire. Each direction restarts it at 0 when
its keys change, and the change from handshake keys to application keys is
encrypted. MemDiver therefore counts the type-23 records of each direction in
capture order. It tries every sequence number from `index - 8` to `index`, so
one record gives up to nine tests (`_TLS13_SEQ_WINDOW = 8`).

## Searching a dump

The search slides a secret-sized window over the dump and asks the check
above for each window. This sketch uses `SECRET_LEN` and `confirms` from the
TLS 1.3 sketch:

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

Real code: {gh}`engine/brute_force.py` (`run_brute_force`,
`iter_candidate_slices`). The real sweep tests only the regions in
`candidates.json` and every key size that you give. The oracle tests each
window against every record and every sequence number in the capture. The
default stride is 1. A larger stride skips offsets and can miss the key, as
[](pcap_oracle.md#choosing---stride-the-alignment-trap) shows.

## TLS 1.2

TLS 1.2 key logs hold a 48-byte master secret. The PRF expands it with the
label `key expansion` and the seed `server_random + client_random`. The result
is one key block with the client and server write keys and IVs. A record can
come from either side, so MemDiver tries both. For an AES-GCM suite the nonce
is the 4-byte salt from the key block plus the 8-byte explicit nonce from the
record:

```python
import hmac

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def p_sha384(secret, seed, length):
    """TLS 1.2 PRF for a SHA-384 suite (RFC 5246, section 5)."""
    out, a = b"", seed
    while len(out) < length:
        a = hmac.digest(secret, a, "sha384")
        out += hmac.digest(secret, a + seed, "sha384")
    return out[:length]


def confirms_tls12_gcm(master, client_random, server_random, body, seq, header):
    """True if `master` protected `body` (TLS_ECDHE_*_WITH_AES_256_GCM_SHA384)."""
    block = p_sha384(master, b"key expansion" + server_random + client_random, 72)
    keys = ((block[0:32], block[64:68]), (block[32:64], block[68:72]))  # client, server
    explicit, sealed = body[:8], body[8:]
    plain_len = (len(sealed) - 16).to_bytes(2, "big")
    aad = seq.to_bytes(8, "big") + header[:3] + plain_len  # seq | type | version | length
    for write_key, salt in keys:  # the record may come from either side
        try:
            AESGCM(write_key).decrypt(salt + explicit, sealed, aad)
            return True
        except InvalidTag:
            pass
    return False
```

Older suites use CBC with MAC-then-encrypt. There is no AEAD tag. A wrong key
gives random padding bytes, and the HMAC over the content does not match.
This sketch is for `TLS_ECDHE_*_WITH_AES_128_CBC_SHA256`, with the write key
and MAC key already taken from the key block:

```python
import hmac

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


def confirms_tls12_cbc(write_key, mac_key, body, seq, header):
    """MAC-then-encrypt: decrypt, strip the padding, recompute the HMAC."""
    iv, ciphertext = body[:16], body[16:]
    if not ciphertext or len(ciphertext) % 16:
        return False
    decryptor = Cipher(algorithms.AES(write_key), modes.CBC(iv)).decryptor()
    plain = decryptor.update(ciphertext) + decryptor.finalize()
    pad = plain[-1]
    if pad + 1 + 32 > len(plain) or plain[-pad - 1:] != bytes([pad]) * (pad + 1):
        return False  # a wrong key leaves random padding bytes
    content, mac = plain[:-pad - 1 - 32], plain[-pad - 1 - 32:-pad - 1]
    mac_input = seq.to_bytes(8, "big") + header[:3] + len(content).to_bytes(2, "big") + content
    return hmac.compare_digest(mac, hmac.digest(mac_key, mac_input, "sha256"))
```

Real code: {gh}`core/kdf.py` (`TLS12PRF.derive_key_block`),
{gh}`core/kdf_tls.py` (`derive_tls12_keys`) and
{gh}`engine/resources/oracle.py` (`ResourceOracle._check_tls12`,
`ResourceOracle._verify_tls12_cbc`).

Each direction restarts its sequence number at 0 after its ChangeCipherSpec.
The first record after it is the encrypted Finished message, with sequence
number 0. MemDiver counts that record but tests only the application-data
records after it (`_tls12_gated` in {gh}`engine/resources/tls_pcap.py`).
TLS 1.2 needs no sequence window, so each record gives one test.

## WireGuard

A WireGuard transport-data message starts with type 4. Bytes 8 to 15 hold a
64-bit little-endian counter, which is the nonce. The rest is ChaCha20-Poly1305
ciphertext with no AAD. The candidate is the 32-byte transport key itself, so
there is no key derivation:

```python
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


def confirms_wireguard(transport_key, packet):
    """True if `transport_key` sealed this WireGuard transport-data packet."""
    if len(packet) < 32 or packet[:4] != b"\x04\x00\x00\x00":
        return False  # not a transport-data message
    nonce = b"\x00" * 4 + packet[8:16]  # 64-bit little-endian counter
    try:
        ChaCha20Poly1305(transport_key).decrypt(nonce, packet[16:], None)
        return True
    except InvalidTag:
        return False
```

Real code: {gh}`engine/resources/pcap_adapters.py` (`_wireguard`, and
`_verify_native_frames` for the check of one candidate).

## Why a tag is proof, and what it is not

A Poly1305 or GCM tag is 16 bytes. A wrong key passes one tag with a
probability of about 2<sup>-128</sup>. A sweep of a million windows over tens
of records stays far below any chance of a false hit. A CBC record gives a
similar bound through its HMAC.

AES-GCM and ChaCha20-Poly1305 are not key-committing. A record that someone
builds on purpose can open under two keys. The [oracle
taxonomy](../vol3/TECHNICAL_DETAILS.md#oracle-taxonomy) notes this. Records
that real TLS or WireGuard software wrote are not built that way, so for them
the key is unique.

A hit proves less than it can seem to prove. `ResourceOracle.verify` returns
only `True` or `False`. It says that the bytes are a key of this capture. It
does not say which session, which direction or which key-log label the key
belongs to. The oracle tests the records of both directions. In TLS 1.3 a
client or a server traffic secret passes, and so can a handshake traffic
secret. Take the label from the capture context, for example the session that
you pinned with `--tls-client-random`, before you write a key log. See
[](../user_guide/keylog_export.md).

## The self-test before the sweep

Before the sweep starts, MemDiver tests the oracle itself. An oracle that
accepts random bytes would turn every window into a hit. An oracle that gives
different answers for the same input cannot prove anything:

```python
import os


def oracle_is_trustworthy(oracle, key_size=32, trials=8):
    """Refuse an oracle that accepts noise or changes its mind."""
    if any(oracle(os.urandom(key_size)) for _ in range(trials)):
        return False  # accepts random bytes: always-True or far too weak
    probe = os.urandom(key_size)
    return oracle(probe) == oracle(probe)  # must be deterministic
```

Real code: {gh}`engine/auto_floor.py` (`sweep_oracle_self_test`, which calls
`oracle_self_test`). `run_brute_force` runs it at the first key size and
refuses the sweep when it fails. The real probes are not `os.urandom`. They
come from a generator seeded from the dump, so a resumed run repeats them. An
oracle that raises an exception counts as a rejection, as in the sweep.

The test has a limit. It has no known key, so it cannot catch an oracle that
rejects every candidate. A no-hit run is therefore weaker evidence than a hit.
Read the coverage fields that [](pcap_oracle.md) explains before you conclude
that a dump holds no key.

## Sources and further reading

- Benjamin Taubmann, Christoph Frädrich, Dominik Dusold and Hans P. Reiser
  (2016) extract the TLS master key from virtual machine memory and confirm
  candidates by decrypting the captured traffic.
  [TLSkex: Harnessing virtual machine introspection for decrypting TLS communication](https://doi.org/10.1016/j.diin.2016.01.014)
- Benjamin Taubmann, Omar Alabduljaleel and Hans P. Reiser (2018) find a
  pointer path to the TLS key material on a snapshot and follow it for fast
  extraction on Android.
  [DroidKex: Fast extraction of ephemeral TLS keys from the memory of Android apps](https://doi.org/10.1016/j.diin.2018.04.013)
- Stewart Sentanoe and Hans P. Reiser (2022) extract SSH session keys from
  virtual machine memory and use them to decrypt SSH traffic.
  [SSHkex: Leveraging virtual machine introspection for extracting SSH keys and decrypting SSH network traffic](https://doi.org/10.1016/j.fsidi.2022.301337)
- Peter McLaren, Gordon Russell, William J. Buchanan and Zhiyuan Tan (2019)
  decrypt live SSH traffic in virtual environments with keys taken from
  memory.
  [Decrypting live SSH traffic in virtual environments](https://doi.org/10.1016/j.diin.2019.03.010)
- Christofer Fellicious, Stewart Sentanoe and colleagues (2022) use machine
  learning on OpenSSH heap dumps to make the search area for session keys
  smaller.
  [SmartKex: Machine Learning Assisted SSH Keys Extraction From The Heap Dump](https://arxiv.org/abs/2209.05243)
- Daniel Baier, Alexander Basse, Jan-Niclas Hilgert and Martin Lambertz (2024)
  survey how TLS key material is identified and extracted from memory, and
  show a gap for TLS 1.3.
  [TLS key material identification and extraction in memory: Current state and future challenges](https://doi.org/10.1016/j.fsidi.2024.301766)
- Daniel Baier and Martin Lambertz (2025) identify the TLS PRF and HKDF in the
  major TLS libraries and hook them to extract keys from live memory.
  [All your TLS keys are belong to Us: A novel approach to live memory forensic key extraction](https://doi.org/10.1016/j.fsidi.2025.301975)
- The TLS 1.3 specification defines the key schedule (section 7.1), the
  traffic keys (section 7.3) and the record nonce (section 5.3).
  [The Transport Layer Security (TLS) Protocol Version 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- The TLS 1.2 specification defines the PRF (section 5) and the key
  calculation (section 6.3).
  [The Transport Layer Security (TLS) Protocol Version 1.2](https://www.rfc-editor.org/rfc/rfc5246.html)
- RFC 5869 defines HKDF, which HKDF-Expand-Label builds on.
  [HMAC-based Extract-and-Expand Key Derivation Function (HKDF)](https://www.rfc-editor.org/rfc/rfc5869.html)
- RFC 9850 defines the key-log file format and its labels.
  [The SSLKEYLOGFILE Format for TLS](https://www.rfc-editor.org/rfc/rfc9850.html)
