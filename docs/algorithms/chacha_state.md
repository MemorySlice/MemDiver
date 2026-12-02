# chacha_state

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/chacha_state.py`

Find ChaCha20 keys in one dump by the cipher state stored beside them. A
ChaCha20 context keeps the key, the block counter and the nonce. Many contexts
also keep the last key-stream block they computed. The finder recomputes that
block from the key and compares it with the stored block. It needs no ground
truth, no second dump and no traffic. How to use it:
[Key finders](../user_guide/keyfinders.md).

## Idea

The ChaCha20 block function maps the key, the counter and the nonce to a 64-byte
key-stream block. Only the right key gives the stored block. A match of all
compared bytes is therefore strong evidence that the 32 bytes are the key of
that context. A state without a stored block can only show the right structure,
so the finder marks it `unverified`.

:::{figure} ../_static/figures/keyfinders/chacha_state_layout.svg
:alt: Panel a shows the ChaCha20 input state from RFC 8439 as a strip of 16 numbered 32-bit words. Words 0 to 3 hold the constant expand 32-byte k, shown as expa, nd 3, 2-by and te k. Words 4 to 11 are key coloured and labelled k0 to k7: the key, 8 words or 32 bytes, which becomes key_hex. Words 12 to 15 hold the block counter and the nonce. Panel b shows two layouts in memory, drawn to scale with offsets in bytes. The first row is the family chacha-sigma, where the constant is 4-byte aligned. It has the constant sigma at offset 0, the key at offset 16, counter and nonce at offset 48, a cached key-stream block of 64 bytes at offset 64, and ksleft and ivlen at offset 128, up to offset 144. The second row is the family chacha-openssl-prov, with the key 8-byte aligned. It has the key at offset 0, counter[4] at offset 32, buf, the cached key-stream block of 64 bytes, at offset 48, and partial_len at offset 112. The two keys are drawn one above the other, so both cached blocks start 48 bytes after the key. A note says that the libtomcrypt layout (chacha_state) holds the block of the previous counter value and that its last ksleft bytes are compared, at least 16. The openssl-prov layout (PROV_CHACHA20_CTX) holds the block of the current counter, the previous one or counter 0, and all 64 bytes are compared. Panel c shows the check as a flow. Candidates come from the constant for sigma, from a column prefilter for the provider layout, and then from a key entropy test. chacha20_block recomputes the block from the key, the counter and the nonce. A diamond asks whether the result has the same bytes as the cached block. Yes leads to proven, confidence 1.0. No leads to a second diamond: a sigma state with cipher-state structure. A note explains the structure: a libtomcrypt trailer with rounds 20, ivlen 8 or 12 and ksleft at most 64, or a second sigma state 64 bytes away, the layout openssh-chacha_ctx. A provider context needs the block. Yes leads to unverified, confidence 0.5. No leads to not reported. Both verdicts go to a box that drops test_vector keys and then reports chacha20_state. A dashed red arrow goes to a hatched example key 00 01 02 and so on, labelled self-test key, dropped. A legend explains the colours: key bytes, cached key-stream block as live data, dropped, and finder verdict.
:width: 100%
:align: center

The chacha_state check: find a ChaCha20 state, recompute its cached key-stream block from the key, and grade the key proven or unverified.
:::

The figure shows the ChaCha20 state, the two memory layouts that the finder
reads and the steps that grade a key.

## Pseudo-code

The block below is simplified pseudo-code. The real scan works on large
windows and runs the provider prefilter on strided byte columns.

```python
for at in find_all(data, b"expand 32-byte k"):            # family chacha-sigma
    key = data[at + 16:at + 48]
    if at % 4 or not high_entropy(key):
        continue
    window = data[at:at + 144]                             # constant .. ksleft, ivlen
    hit = libtomcrypt_hit(key, window) or openssl_hit(key, window)
    if hit:
        add("chacha-sigma", at + 16, key, hit.layout, "proven")
    elif layout := cipher_state_layout(data, at):          # libtomcrypt / openssh-chacha_ctx
        add("chacha-sigma", at + 16, key, layout, "unverified")
for at in prov_prefilter(data):                            # family chacha-openssl-prov
    key, buf = data[at:at + 32], data[at + 48:at + 112]
    if high_entropy(key) and high_entropy(buf) and openssl_hit(key, data[at:at + 112]):
        add("chacha-openssl-prov", at, key, "openssl-prov", "proven")
for row in one_row_per_key(found):                         # proven copy first, then lowest offset
    if not is_test_vector(row.key):                        # 00 01 02 ..., SP 800-38A keys
        report("chacha20_state", row, confidence=1.0 if row.proof == "proven" else 0.5)
```

Real code: {gh}`algorithms/keyfinders/chacha_state.py` (`find_chacha_states`).
The scan is `scan` in {gh}`vol3plugins/linux/secrets/keyscan.py`. The block
checks are `libtomcrypt_hit` and `openssl_hit` in
{gh}`vol3plugins/linux/secrets/chacha_state_proof.py`.

## Proof

Each hit carries a `proof` block in its `metadata`. The block comes from
{gh}`algorithms/keyfinders/proof.py` (`proof_metadata`).

| Key | Value |
|---|---|
| `proof` | `proven` when the recomputed block matches the cached block, else `unverified`. |
| `proof_class` | `D`: memory-only evidence. The key's own stored state re-computes from it. |
| `proof_detail` | `live key, role unknown` (proven) or `candidate key, role unknown` (unverified). |

A `proven` hit shows that the key produced the block stored in that context. It
does not show which session, peer or direction the key serves. To bind a key to
traffic, use an oracle. See
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Parameters

The finder has no parameters. `memdiver keys list` shows an empty list for it.

## Output

`Match.label = "chacha20_state"`. `Match.offset` is the start of the state:
the constant for `chacha-sigma`, the key for `chacha-openssl-prov`.
`Match.length` is 144 bytes (`chacha-sigma`) or 112 bytes
(`chacha-openssl-prov`), cut at the end of the input. `Match.confidence` is 1.0
for a `proven` key and 0.5 for an `unverified` key.

| Metadata key | Meaning |
|---|---|
| `key_hex` | The 32-byte key. |
| `key_bits` | 256. |
| `key_offset` | Offset of the key. |
| `family` | `chacha-sigma` or `chacha-openssl-prov`. |
| `layout` | `libtomcrypt` or `openssl-prov` (proven), `libtomcrypt` or `openssh-chacha_ctx` (unverified). |
| `copies` | Number of other places that hold the same key. |
| `proof`, `proof_class`, `proof_detail` | See [Proof](#proof). |

The `AlgorithmResult.metadata` has `states` (the number of hits) and `proven`.

## Traps

- An `unverified` key has the right structure but no cached block to check. See
  [Key proof](../user_guide/keyfinders.md#key-proof).
- Only 4-byte aligned sigma states and 8-byte aligned provider keys are found.
- The finder drops self-test keys (`00 01 02 ...`). A program that really uses
  such a key gives no hit.
- A provider context without a matching block gives no hit at all.

## Sources and further reading

- McLaren, Buchanan, Russell and Tan (2019) show that ChaCha20 key and state
  material can be found in OpenSSH and OpenSSL process memory. One targeted
  extraction is enough to decrypt.
  [Deriving ChaCha20 key streams from targeted memory analysis](https://doi.org/10.1016/j.jisa.2019.102372)
- IETF RFC 8439 defines the ChaCha20 state, its constants and the block
  function that the finder recomputes.
  [ChaCha20 and Poly1305 for IETF Protocols](https://www.rfc-editor.org/rfc/rfc8439.html)
