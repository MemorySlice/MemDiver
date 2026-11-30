# PCAP verification oracle

The built-in pcap oracle checks a candidate against captured TLS records. It
derives the record keys and tests whether they authenticate and decrypt the
records. It supports TLS 1.3, TLS 1.2 GCM, and TLS 1.2 CBC over TCP. It also
supports TLS 1.3 inside QUIC (v1 and v2) over UDP, see
[TLS 1.3 over QUIC](#tls-13-over-quic).
MemDiver parses the capture as data and runs the built-in oracle outside the
sandbox used for [user-supplied Python oracles](interface.md).

:::{note}
The pcap oracle's `dpkt` parser ships in the default `pip install memdiver`, so no
extra is needed. (`memdiver[pcap]` still resolves as a no-op alias.)

If `dpkt` is force-uninstalled, the arm/validate step returns an `INVALID_INPUT`
capability error and pcap runs are unavailable.
:::

## The two steps: arm, then run

### 1. Arm — inspect the capture's TLS sessions

Before running, summarize the capture to see which TLS sessions it contains and
their `client_random` values. This is the "arm" step (analogous to arming a BYO
oracle), and it is a single producer exposed on every surface.

```bash
memdiver inspect-pcap /abs/path/to/traffic.pcap
```

```json
{
  "pcap_path": "/abs/path/to/traffic.pcap",
  "session_count": 1,
  "sessions": [
    {
      "client_random": "3923d14c…26bdd823",
      "server_random": "…",
      "version": "13",
      "cipher_suite": 4867,
      "cipher_name": "TLS_CHACHA20_POLY1305_SHA256",
      "client_app_records": 1,
      "server_app_records": 8,
      "has_app_records": true,
      "app_records_seen": 9,
      "records_returned": 9,
      "challenges_available": 37,
      "challenges_returned": 37
    }
  ],
  "skipped_sessions": [
    {
      "reason": "unsupported_cipher_suite",
      "flow": "10.0.0.5:49812 -> 93.184.216.34:443",
      "cipher_suite": 49199
    }
  ],
  "flow_count": 4,
  "caps": { "max_records_per_direction": 16, "max_challenges": null },
  "records_truncated": false,
  "challenges_available": 37,
  "challenges_returned": 37,
  "challenges_truncated": false
}
```

Only sessions with `has_app_records: true` carry application-data the oracle can
decrypt — a handshake-only session cannot confirm a key.

#### Reading the accounting fields

The figure shows where a capture loses coverage on its way to the oracle, and
which report field records each loss.

:::{figure} ../_static/figures/oracle/pcap_oracle_accounting.svg
:alt: A funnel diagram of the pcap oracle's accounting. At the top, the user's capture file (.pcap or .pcapng) feeds flow_count directional TCP flows into a funnel of five gates. Each gate has a hatched side note that says what it drops and where the report records it. Gate one, both hellos found, drops sessions as skipped_sessions entries no_client_hello and no_server_hello. Gate two, cipher suite supported, drops sessions as unsupported_cipher_suite; no_cipher_suite and short_random are defensive guards only. Gate three, session pin, records client_random_mismatch: the session is listed but gets no challenges. Gate four, ChangeCipherSpec, records no_change_cipher_spec for TLS 1.2, per direction: the session is kept but that direction is not covered. Gate five, record cap, drops records past max_records_per_direction (default 16) in one direction, reported as records_truncated. The funnel ends in a green box, covered records, records_returned. That box feeds a step that turns records into challenges, one per sequence number tried: up to 9 per TLS 1.3 record, one per TLS 1.2 record, about 3.9 per TLS 1.3 record on average over the corpus. The challenges form one flat stream of twelve chips from sessions S1, S2 and S3 in parse order, four each, labelled challenges_available = 12. A vermillion cut line after the seventh chip marks max_challenges = 7. The first seven chips are labelled challenges_returned = 7; the five chips after the cut are hatched. S2 keeps 3 of its 4 challenges and S3 reports challenges_returned 0. Only the first seven challenges reach ResourceOracle verify(candidate). A green link leads to a hit with confirmed_by pcap when a kept challenge decrypts; a dashed vermillion link leads to no hit when none decrypts. A legend explains the green kept fill, the vermillion hatch for dropped, uncovered or cut, and the stadium shape for the user's capture outside MemDiver.
:width: 100%
:align: center

What the pcap oracle keeps and drops on the way from a capture to a verdict, and the field that reports each loss.
:::

`session_count` and `sessions` describe what the parser **kept**. The remaining
top-level keys describe what it **dropped**, and they are the reason a
`verified_count: 0` run is interpretable at all:

| Key | Meaning |
|---|---|
| `flow_count` | Directional TCP flows the capture yielded. The denominator for `session_count`: "1 session out of 4 flows" is a very different capture from "1 out of 2". |
| `skipped_sessions` | One entry per session the parser could not use, each with a machine-readable `reason`, the `flow` it was seen on, and reason-specific context. |
| `caps` | The caps actually in force: `max_records_per_direction` (default `16`) **and** `max_challenges` (`null` when uncapped). The key is always present, so "uncapped" cannot be misread as "unreported". |
| `records_truncated` | `true` when *any* session returned fewer records than it saw — whatever the cause. |
| `challenges_available` | Challenges the whole capture would contribute with no challenge cap. Not derivable from the record counts — see *A challenge is not a record*. |
| `challenges_returned` | Challenges that survive `caps.max_challenges`, which is spent across sessions in parse order. |
| `challenges_truncated` | `challenges_returned < challenges_available`: some record got only part of its sequence window, so a no-hit run is a statement about the challenges tried, not about the capture. |

Every kept session additionally carries four accounting numbers:

| Session key | Meaning |
|---|---|
| `app_records_seen` | Application-data records the parser saw across **both** directions. |
| `records_returned` | How many of those the challenge stream actually **covers**. Three things can lower it: `max_records_per_direction` (applied *per direction*), a missing TLS 1.2 ChangeCipherSpec (that direction's data is not decryptable at all), and an exhausted `max_challenges` budget. |
| `challenges_available` | Challenges this session would contribute with no challenge cap. |
| `challenges_returned` | Challenges that survive `max_challenges`. |

In the example above the parser saw 9 records and returned 9, so nothing was
clipped. But they produce **37** challenges, not 9, because this is a TLS 1.3
session (see *A challenge is not a record* below).

:::{note}
MemDiver reports the capture-level `challenges_available` /
`challenges_returned` / `challenges_truncated` *per capture*, not only per
session, because `max_challenges` applies at that level. It truncates the
flat challenge stream **across** sessions, in parse order. Thus a later
session can legitimately report `challenges_returned: 0` while the capture
total is non-zero. `challenges_truncated` is
`challenges_returned < challenges_available`.
:::

:::{important}
`records_truncated` is **not** a statement about `max_records_per_direction`
alone, and `records_returned` is **not** the raw record total. MemDiver counts both
through the same check the challenge emitter walks, so the report cannot
claim coverage the oracle never had. The case that forced this: a TLS 1.2
capture with no ChangeCipherSpec (a truncated capture start, a dropped packet, a
one-sided CCS) carries application data that no negotiated key can decrypt.
The raw totals showed **full** coverage while the oracle verified **zero**
records. The report now shows `records_returned: 0` plus a
`no_change_cipher_spec` entry in `skipped_sessions`. Over the whole corpus
(2,598 captures) the numbers are unchanged, because every capture there carries
a CCS in both directions. So this changed no result, only what a broken capture
would have told you.
:::

`reason` is one of seven closed values. The first five drop a whole session.
The last two do **not**: MemDiver keeps the session and reports it in
`sessions`, and the entry here explains why some or all of its records are
uncoverable. A session can therefore legitimately appear in both lists:

| `reason` | What the parser saw |
|---|---|
| `no_client_hello` | Neither direction of the flow carried a ClientHello. |
| `no_server_hello` | A ClientHello, but no ServerHello on the reverse direction. |
| `no_cipher_suite` | *Defensive guard only — see the note below.* A ServerHello whose selected cipher suite could not be read. |
| `short_random` | *Defensive guard only — see the note below.* A handshake whose `client_random`/`server_random` was not 32 bytes (the entry carries `client_random_len` / `server_random_len`). |
| `unsupported_cipher_suite` | A complete handshake negotiating a suite outside MemDiver's KDF/AEAD table (the entry carries the IANA `cipher_suite` code). This one is also logged at `INFO`. |
| `no_change_cipher_spec` | TLS 1.2 only, reported **per direction**: this direction sent application data but no ChangeCipherSpec, so its records are not decryptable under the negotiated keys. The entry carries `direction` (`"client"` / `"server"`) and that direction's own `app_records_seen`, which is why it can be smaller than the session-level figure. The session is kept. |
| `client_random_mismatch` | The session parsed cleanly but this run is pinned to a different one via `--tls-client-random`, so the challenge stream skips it. The entry carries the skipped session's hex `client_random`, so the report says *which* session was passed over. |

:::{note}
`no_cipher_suite` and `short_random` are **defensive guards, not expected
outcomes**. The bundled `dpkt` cannot produce either: `TLSServerHello.unpack`
falls back to `get_unknown_ciphersuite` rather than leaving the suite unreadable,
and `dpkt` rejects a ServerHello with a short random during unpacking, which
surfaces as `no_server_hello`. Both checks stay in place (and both values stay
in the frontend's closed `PcapSkipReason` union), so a different `dpkt` build
cannot produce an unlabelled row. But do not build a UI or a corpus aggregate
that expects to see them.
:::

:::{warning}
Read `records_truncated` and `skipped_sessions` **before** you trust a
zero-confirmation result. The dangerous case is a *partial* loss. On a
capture holding several sessions, MemDiver can drop the one that carries your
key as `unsupported_cipher_suite` while the others parse fine. The run then
continues against the remaining sessions and reports `verified_count: 0`. This
looks the same as "the key is not in this dump" unless you look at what was
skipped. `records_truncated: true` is the same hazard one level down: the oracle
saw only part of a session's ciphertext. A no-hit run there is a statement
about the records that were read, not about the capture. (A capture
where *every* session was dropped is at least loud about it: the arm step returns
`session_count: 0`, and a `brute-force` run fails outright with "no complete TLS
handshake found" rather than reporting a clean no-hit.)
:::

### 2. Run — confirm a recovered key against the capture

Point `brute-force` at the same capture with `--pcap`. When a candidate decrypts
a captured record, the hit is recorded with `confirmed_by: "pcap"`. A `match`
block names the session that the hit opened. With it, you can pair a hit with
its keylog line and do not have to limit the run to one session:

```json
"match": {
  "protocol": "TLS 1.3",
  "client_random": "3923d14c…26bdd823",
  "challenge": "tls13 TLS_AES_128_GCM_SHA256 client rec#0 seq0"
}
```

`protocol` is `TLS 1.2`, `TLS 1.3`, `DTLS 1.2` or `QUIC v1`/`QUIC v2`.
`challenge` is the record or packet that was opened, including its direction.

```bash
memdiver brute-force \
    --candidates candidates.json \
    --dump reference.msl \
    --pcap /abs/path/to/traffic.pcap \
    --key-sizes 32 \
    -o hits.json
```

`--pcap` is **mutually exclusive** with `--oracle`. A run confirms candidates
either through your script or against a capture, never both.

## Choosing `--key-sizes`

The oracle recovers the **traffic/master secret**, then derives record keys from
it via the RFC KDFs — so the candidate length must match the secret, not the
record key:

| Session | Secret recovered | `--key-sizes` |
|---|---|---|
| TLS 1.3 / QUIC, SHA-256 suite | 32-byte `*_TRAFFIC_SECRET_0` (or handshake secret) | `32` (default) |
| TLS 1.3 / QUIC, `TLS_AES_256_GCM_SHA384` | 48-byte traffic secret | `48` |
| TLS 1.2 | 48-byte master secret | `48` |

A TLS 1.2 run left at the default `32` will never find its 48-byte master secret.

A TLS 1.3 secret is confirmed only at its suite's hash length. The oracle
rejects a 48-byte candidate against a SHA-256 suite even when it decrypts. The
reason is HMAC: it zero-pads short keys, so `secret || 00…00` (16 zero bytes)
derives exactly the keys of the 32-byte secret. BoringSSL keeps 32-byte secrets
in 48-byte arrays, so that padded copy sits in memory. Without this rule, a
`--key-sizes 32,48` sweep would report every secret twice.

## Choosing `--stride` (the alignment trap)

`--stride` is the offset step of the candidate grid, and the grid is **absolute**:
at `--stride N` only offsets that are multiples of N are ever handed to the
oracle. A secret that is not N-aligned is therefore never tested. The run
still ends *successfully* with `verified_count: 0`, which looks exactly like
"the key is not in this dump".

Because a silent false negative is worse than a slow run in a forensic setting,
the default is **`--stride 1` — full coverage**. Every offset inside every
surviving region is tested, so a no-hit means what it says.

Measured on a real corpus dump (25,932 surviving regions, `--key-sizes 32`),
where the true TLS traffic secret sits at offset `585148` (and `585148 % 8 == 4`):

| `--stride` | Candidates tested | Coverage | Secret reachable? |
|---|---|---|---|
| `8` | 110,326 | 15.7 % | **no** — 585148 is not 8-aligned |
| `4` | 194,720 | 27.8 % | yes |
| `1` (default) | 701,084 | 100 % | yes |

The figure shows the same example at byte level. At `--stride 8` the nearest
windows start 4 bytes before and 4 bytes after the key, so none starts on it.

:::{figure} ../_static/figures/oracle/pcap_oracle_stride.svg
:alt: A byte strip of memory from offset 585136 to 585167, divided into 8-byte blocks with boundaries at 585136, 585144, 585152, 585160 and 585168. The key bytes, shaded vermillion, start at offset 585148 and continue to 585179 (32 bytes, --key-sizes 32). A callout reads: key starts at 585148, 585148 % 8 = 4, 585148 % 4 = 0. Below the strip are three rows of tick marks, one per tested window start. The --stride 8 row has ticks only at the block boundaries; dashed vermillion arrows mark the nearest windows at 585144 (4 bytes early) and 585152 (4 bytes late), and a cross marks the untested key start. Its note reads 110,326 candidates, 15.7 % coverage, no window at 585148, key missed. The --stride 4 row has a tick every 4 bytes, and a green arrow marks a window starting exactly at 585148; its note reads 194,720 candidates, 27.8 % coverage, key reachable. The --stride 1 row has a tick at every byte and a green arrow at 585148; its note reads 701,084 candidates, 100 % coverage (default), key reachable. A legend explains key bytes, a tested window start, a window on the key start, and the nearest window with the wrong start.
:width: 100%
:align: center

The stride grid is absolute: at `--stride 8` no candidate window starts at the key's offset 585148.
:::

Note that `--stride` and `--alignment` are **two different grids**, and only one
of them can cost you the key.

`--stride` is the candidate **enumeration** step. At `--stride N` only offsets
that are multiples of N go to the oracle. Thus any stride > 1 can skip the
key entirely and still report a clean no-hit. Hence the full-coverage default
of `1`.

`--alignment` never discards a byte for being unaligned. It is the scan step of
the block-density filter (`engine/candidate_pipeline._aligned_mask`, defaults
`alignment=8` / `density_threshold=0.5`). This filter keeps *whole blocks*
whose candidate density reaches the threshold. That is why the secret at offset
`585148` (with `585148 % 8 == 4`) passes the filter, and only `--stride 8`
above misses it.

So `--alignment` coarsens **where** MemDiver looks. `--stride 1` then tests
**every** offset inside what it found. Leaving `--alignment` at `8` costs no
coverage, but raising `--stride` does.

Raising the stride is an **opt-in speed tradeoff**. `--stride 8` hands roughly
6× fewer candidates to the oracle on that dump, and finishes correspondingly
faster. But it is exactly the setting that misses the key in the table above.
Raise it only when you can afford that risk, and never conclude "no key" from a
run that was not at full coverage.

Coverage is **not** `1 / stride`. Regions are short and the grid snaps up
to the first absolute multiple of the stride inside each region, so MemDiver
counts coverage rather than deriving it. Every run reports the real numbers.
MemDiver writes `candidates_tested`, `candidates_possible`, `stride` and
`coverage_fraction` into `hits.json` and shows them on the web pipeline's
brute-force stage. Read
them even on a *successful* run: one hit out of 15.7 % coverage does not mean
exactly one key is present.

When a run confirms nothing **and** coverage is below 100 %, MemDiver emits a
`brute_force.partial_coverage` warning with the numbers (stderr on the CLI,
`warnings[]` in the producer result). At the default stride
`coverage_fraction` is `1.0`, so on defaults the warning correctly never
fires. It appears only when you deliberately raised the stride. The remedy is
to go back to full coverage:

```bash
memdiver brute-force … --pcap traffic.pcap --key-sizes 32 --stride 1 -o hits.json
```

One deliberate exception: the **Replicate gocryptfs IMF** recipe in the web
UI still pins `stride 8`. The published result used that setting, and the
recipe exists to reproduce it.

## TLS 1.3 over QUIC

Browsers and Cronet-based apps send much of their HTTPS over QUIC (HTTP/3).
QUIC carries a TLS 1.3 handshake. Thus its traffic secrets are the same as in a
TLS session over TCP: `CLIENT_/SERVER_HANDSHAKE_TRAFFIC_SECRET`,
`CLIENT_/SERVER_TRAFFIC_SECRET_0` and `CLIENT_EARLY_TRAFFIC_SECRET`. The pcap
oracle verifies them against the QUIC connections of a capture with the same
`resource_type = "tls-pcap"`. It does this in the same run as the TCP sessions,
and you do not have to turn it on. The arm step lists the QUIC sessions next to
the TCP sessions, with `"transport": "quic"` on each session.

How the oracle reads and verifies a QUIC session:

- **Handshake facts.** Anyone can derive the keys of the QUIC Initial packets
  from the first Destination Connection ID of the client (RFC 9001 §5.2). The
  parser opens these packets and reassembles their CRYPTO frames. This also
  works when a client splits a large ClientHello over several Initial packets
  and sends them out of order. The parser reads the ClientHello random, the
  ServerHello random and the cipher suite. It follows a Retry and a
  HelloRetryRequest.
- **Challenges.** Each Handshake, 0-RTT and 1-RTT packet is one challenge.
  There is no sequence window: the packet type names the key epoch, and the
  packet carries its packet number. For a QUIC session, `--pcap-max-records`
  counts *packets* in each direction.
- **Verification.** For each candidate, the oracle expands the QUIC packet keys
  (`"quic key"`, `"quic iv"` and `"quic hp"`, or `"quicv2 …"` for QUIC v2). It
  removes the header protection with the header-protection key of the
  candidate. The reserved bits must then be zero, and for 1-RTT also the
  key-phase bit. The oracle recovers the packet number from the position of the
  packet in its packet-number space. It accepts the candidate when the AEAD tag
  is valid.

These cases are not covered:

- QUIC versions other than v1 and v2. The oracle reports them as skipped with
  `reason: "unsupported_quic_version"`.
- Connection migration to a new 4-tuple.
- Packets after a key update.

Raw packet keys (a 16- or 32-byte AES key instead of a traffic secret) cannot be
verified against QUIC. To remove the header protection, the oracle needs the
separate `hp` key. Only the secret gives that key.

To verify only TLS over TCP, set `quic = false` in an oracle config:

```toml
resource_type = "tls-pcap"
pcap = "/abs/path/to/traffic.pcap"
quic = false
```

## Restricting to one session

A capture with several TLS sessions tries every session by default. To confirm
against exactly one, pass its `client_random` (from the arm step):

```bash
memdiver brute-force … --pcap traffic.pcap \
    --tls-client-random 3923d14c…26bdd823 --key-sizes 32 -o hits.json
```

## Sizing the oracle's work: `--pcap-max-records` and `--pcap-max-challenges`

Two caps bound how much of a capture the oracle actually verifies against. Both
default to *no truncation of today's behaviour* and both are silent losses of
coverage when you set them, so set them deliberately.

`--pcap-max-records N` caps how many encrypted application-data records **each
direction of each session** contributes. The default is `16` per direction (so
16 client + 16 server). Lower it for speed on a chatty capture, raise it when
the arm step reports `records_truncated: true` and you want the whole session
verified.

`--pcap-max-challenges N` caps the **total** challenges the oracle keeps, and
defaults to uncapped. `N` must be at least `1` on every surface. MemDiver **rejects** `0` and
negative values and does not reinterpret them:

- The shared producer raises an `INVALID_INPUT` capability error (HTTP 400 on
  the web surface).
- `POST /api/pipeline/run` rejects them in request validation before that.
- `build_oracle` raises `ValueError` for a config that reaches the oracle
  loader directly.

A cap below 1 verifies nothing, so it could only turn a real recovered key
into an unexplained "0 confirmed". Also, older versions read a `0` as
*falsy*, i.e. as "uncapped", the exact opposite of the request. When the cap
fires it is logged at `INFO` (`max_challenges=N truncated M challenges to N`).

### A challenge is not a record

The two caps do not convert into each other, and this is the single most
counter-intuitive thing about sizing a pcap run. On a TLS 1.3 session the
handshake→application epoch change is not observable in the capture. Thus
MemDiver knows only that each application-data record's true record-sequence
number is *at or below* its position on the wire. MemDiver therefore probes
each record over a sequence-number window (up to 9 candidates: the record's
own index plus the 8 before it). One record can thus yield up to nine challenges.

Across the full corpus that averages **~3.9 challenges per record** (48,546
challenges for 12,463 records). Size a cap from that ratio, not from the record
count:

- `--pcap-max-challenges 50` buys roughly **13 records** of verification, not 50.
- To verify *n* records of a TLS 1.3 session, budget about `4 × n`
  challenges. Budget up to `9 × n` for a long session, where every record's
  window is full.
- TLS 1.2 is one challenge per record, so there the two caps do line up.

This is why the arm step publishes `challenges_available` alongside
`records_returned`. Run `inspect-pcap` first. Then compare your intended cap
against the capture's real challenge count, rather than guessing from the
record totals. `--pcap-max-records` is the cap that maps directly onto
`records_returned`.

:::{warning}
A challenge cap truncates **across** sessions, not per session.
`TlsPcapResource.challenges()` yields every challenge of the first parsed
session, then the second, and so on. `ResourceOracle` materialises that whole
sequence and keeps only the first `max_challenges` entries. So on a capture
with several sessions, the earliest session in parse order can use all of a
small cap. Later sessions then get **zero** challenges. A key that belongs to
one of those sessions goes unconfirmed even though the capture contains its
records. Combine `--pcap-max-challenges` with
`--tls-client-random` if you want a bounded run that still targets a specific
session.
:::

```bash
memdiver brute-force … --pcap traffic.pcap \
    --tls-client-random 3923d14c…26bdd823 \
    --pcap-max-records 64 --pcap-max-challenges 128 \
    --key-sizes 32 -o hits.json
```

## Web UI

In the pipeline wizard's **oracle stage**, the pcap panel offers a drop-or-browse
uploader above the manual path field:

1. **Upload** a `.pcap`/`.pcapng`. The capture is streamed to the server (512 MiB
   cap) and its path is filled in for you.
2. It is **armed automatically** — the detected TLS sessions appear as a
   selectable list (version, cipher, record counts). Click a session to pin its
   `client_random`, or leave "match any session".
3. Advance the wizard and **run**. Confirmed hits show `confirmed_by = pcap` in
   the results.

Uploaded captures persist under the server's `upload_dir/pcaps/` with an
aggregate quota (default 5 GiB, `MEMDIVER_PCAP_QUOTA_BYTES`). MemDiver
prunes the oldest first when the quota is exceeded. You can also type a
server-side path directly instead of uploading.

`upload_dir` has **no default**. There is deliberately no world-writable
`/tmp` fallback, because `upload_dir` is also the containment root for every
server-side write path. The **first** upload therefore asks you where captures
and dumps should live. MemDiver stores the choice in your user-local
`~/.memdiver/config.json` (never the git-tracked repo `config.json`) and
creates the directory owner-only (`0o700`). You can review or change it later
under **Settings → Storage**. You can also pin it for the whole server with
`MEMDIVER_UPLOAD_DIR` (in the environment or a `.env` file). This variable
always wins and makes the UI control read-only (`POST /api/settings/upload-dir`
answers **409**). MemDiver treats an empty `MEMDIVER_UPLOAD_DIR=""` as unset,
not as the server's working directory. Imported dumps share the same root
(`upload_dir/imports`) under their own quota, `MEMDIVER_DUMP_QUOTA_BYTES`. All
of these variables are listed in [](../user_guide/configuration.md).

An unconfigured server answers `POST /api/pcaps/upload` with **409**
`upload_dir_unconfigured: …`. The UI turns that into the "choose a directory"
prompt and then retries the upload with the same file, so nothing is lost.
If files are still sitting in the old `/tmp/memdiver_uploads`, the prompt offers
a one-time migration.

## All four surfaces

The pcap capability follows the "one producer, four surfaces" rule:

| Surface | Arm (inspect) | Run (confirm) |
|---|---|---|
| **CLI** | `memdiver inspect-pcap <capture>` | `memdiver brute-force --pcap … --tls-client-random … --pcap-max-records … --pcap-max-challenges …` |
| **Web** | `POST /api/pcaps/upload` → `POST /api/pcaps/validate` | `POST /api/pipeline/run` (`pcap_path`, `tls_client_random`, `pcap_max_records`, `pcap_max_challenges`) |
| **MCP** | `inspect_pcap` tool | `brute_force` tool (`pcap_path`, `tls_client_random`, `pcap_max_records`, `pcap_max_challenges`) |
| **Library** | `tools_pipeline.inspect_pcap(pcap_path=…)` | `tools_pipeline.brute_force(pcap_path=…, tls_client_random=…, pcap_max_records=…, pcap_max_challenges=…)` |

Every run-step parameter has the same meaning on all four surfaces. Only the
spelling differs (CLI hyphens, everything else snake_case). Leaving a cap unset
(`None` / omitted / `null`) keeps the defaults: 16 records per direction, no
challenge cap. The web API additionally validates both as `>= 1`.

`n-sweep` and `escalate` remain oracle-only. Pcap confirmation runs through
`brute-force`.

The explicit capture verifier (the oracle panel's "verify one candidate")
checks a single, already-chosen key with a protocol's capture adapter:

| Surface | Inventory | Verify one candidate |
|---|---|---|
| **CLI** | `memdiver inspect-pcap-protocols <capture> [--protocol …]` | `memdiver verify-pcap-candidate <capture> --protocol … --key-type … --key-file <hex file>` (or `--key-stdin`) |
| **Web** | `POST /api/pcaps/inspect-protocols` | `POST /api/pcaps/verify` |
| **MCP** | `inspect_pcap_protocols` tool | `verify_pcap_candidate` tool (`candidate_hex`) |
| **Library** | `tools_pcap_capture.capture_protocols_result(…)` | `tools_pcap_capture.capture_verify_result(…)` |

The CLI never takes the key as an argument (it would land in shell history and
the process list): it reads hex text from a file or stdin. No surface echoes
the key in its result.

## Ground truth

Pass `--persist-ground-truth` (CLI/MCP) to record pcap-confirmed hits in the
project's ground-truth ledger, labelled `confirmed_by="pcap"`, mapping the
recovered key to its byte value. This feeds the survival/labelling analytics.

## Producing a loadable key log

Once a key is confirmed, export it as a Wireshark-loadable NSS key log — see
[](../user_guide/keylog_export.md).

## Verify a candidate against another capture protocol

In the PCAP panel, open **Inspect protocols and verify a candidate**, then
inspect the capture and select the protocol, candidate key type, and stream.
The panel shows protected frame numbers and missing prerequisites. For an
ambiguous capture, select a protocol and enter a Decode As selector such as
`udp.port==4433`, then inspect again. The API exposes the same workflow through
`POST /api/pcaps/inspect-protocols` and `POST /api/pcaps/verify`. Both
accept `pcap_path`, `protocol`, and optional `decode_as`. Verification also
accepts `key_type`, `candidate_hex`, `frames`, and `metadata`.

| Protocol | Candidate and session inputs | Evidence |
| --- | --- | --- |
| DTLS | A DTLS 1.2 `CLIENT_RANDOM` master secret with an AES-GCM or AES-CCM-8 suite verifies natively. Supply the complete hellos and optionally restrict by `metadata.client_random`. DTLS 1.3 traffic secrets use TShark. | Native AEAD tag, or dissector evidence from a protected record. |
| QUIC | QUIC v1 or v2 `CLIENT_TRAFFIC_SECRET_0` or `SERVER_TRAFFIC_SECRET_0`. Supply `metadata.client_random` and a capture containing the ClientHello on the same UDP stream as the protected packets. | A decrypted short-header 1-RTT frame sent in the selected direction. Only short-header datagrams are eligible. |
| SSH | `SHARED_SECRET` or `PRIVATE_KEY`, with the corresponding KEXINIT cookie as `metadata.cookie`. Requires a TShark build exposing `ssh.keylog_file` and a negotiated algorithm for which the dissector reports MAC validity. | Valid protected packet MAC. |
| WireGuard | Raw `transport_key` and selected directional UDP data frames, or a Wireshark key-log type with the corresponding handshake. Put any other necessary key types in `metadata.auxiliary_keys`, with hex-encoded values or lists of hex-encoded values. | A valid transport tag, a successfully decrypted handshake response, or an authenticated keepalive. |
| OpenVPN | Raw `data_key`, selected directional UDP data frames, `metadata.cipher` of `AES-128-GCM` or `AES-256-GCM`, `metadata.framing` of `udp-data-v1` or `udp-data-v2`, and the eight-byte directional `metadata.implicit_iv` in hex. | A valid data-channel tag. |

OpenVPN verification supports the legacy 32-bit packet ID and tag layout.
TCP framing, epoch framing, and non-GCM ciphers are unavailable. For native
WireGuard and OpenVPN scanning, use an existing oracle configuration with
`resource_type` set to `wireguard-pcap` or `openvpn-pcap`, respectively,
and include `pcap`, `frames`, and the required `metadata`. The TLS
`tls-pcap` resource continues to run without TShark.

The verification result is `key_verified`, `decryption_observed`,
`no_match`, or `verification_unavailable`. Evidence includes the adapter,
evidence type, and capture frame where available. TShark checks compare the
candidate run to a baseline with any embedded secrets and auxiliary keys
already present. The response contains no key or plaintext.

Installed `memdiver.oracles` plugins can handle an unknown protocol. Choose
**Custom resource** and enter the registered `resource_type` and selected
frames. The resource factory receives `pcap`, `frames`, and `metadata`.
It can return a resource that yields `DecryptionChallenge` objects, or an
object with a reproducible boolean `verify(candidate)` method. An installed
plugin can also call `register_capture_adapter` with a protocol's dissector,
key-log preference, key formatter, protected-frame filter, and evidence
filter to participate in discovery and TShark verification.

DTLS 1.2 uses native authentication when a supported record is available.
Set `use_tshark: true` on an explicit verification request to select the
TShark check. To scan DTLS 1.2 candidates through the shared oracle pipeline,
set `resource_type = "dtls-pcap"` and provide `pcap` in the oracle config.
TShark is optional for native capture verification.

### Adding a capture protocol: one `CaptureAdapter` entry

Verification, the capture inventory and protocol detection all read the same
`CaptureAdapter` entry in `memdiver.engine.resources.pcap_adapters`. No code
path branches on a protocol name. Besides the dissector, versions,
prerequisites and TShark rules, an adapter carries three optional groups of
hooks, so a new protocol is one `register_capture_adapter(...)` call:

| Field | Hook | Used by the built-in adapters for |
| --- | --- | --- |
| `verify` (`VerifyHooks`) | `sessions` — the whole verification by MemDiver's own session parser | TLS |
| | `before_tshark` — a native check tried first (`None` falls through to TShark) | DTLS 1.2 |
| | `tshark_scope` — a display filter narrowing the protected frames to the candidate's | QUIC (one direction of one connection) |
| | `auxiliary_keys` — key-log lines for `metadata.auxiliary_keys` (without it they are refused) | WireGuard |
| | `companion_keys` — key-log lines TShark needs beside the candidate and never scores | QUIC |
| `inspect` (`InspectHooks`) | `protected` — protected-frame filters beyond the TShark rules' own | TLS, WireGuard, OpenVPN |
| | `missing` — prerequisites no capture carries, reported for every session | OpenVPN |
| | `fallback` — sessions found natively when TShark is unavailable | DTLS |
| `detection` | the one-line report protocol detection prints for a capture carrying the protocol (`{n}` is the count) | every adapter |

Every hook is optional: an adapter without hooks verifies and inventories
through the generic TShark path. Protocol detection takes its per-protocol
report line from `detection` and the suggested resource type
(`<protocol>-pcap`) from the adapter, so neither can drift from the
verification table. Each hook receives a `CaptureRequest` (path,
protocol, key type, candidate, frames, metadata, Decode As selector and
whether TShark was requested) or the adapter itself, and returns a
`CaptureResult`, a filter string or key-log lines.

## Sources and further reading

- The TLS 1.3 specification defines the key schedule and record protection.
  RFC 9846 supersedes the original RFC 8446.
  [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html) · [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)
- NIST defines the authenticated encryption mode used in AES-GCM records.
  [SP 800-38D: Galois/Counter Mode (GCM) and GMAC](https://csrc.nist.gov/pubs/sp/800/38/d/final)
