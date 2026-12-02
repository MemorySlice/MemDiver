# aes_schedule

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/aes_schedule.py`

Find expanded AES-128, AES-192 and AES-256 key schedules in one dump. A
software AES key usually lives in memory as its expanded schedule. Every
schedule word after the key is a fixed function of the words before it. The
finder therefore needs no ground truth, no second dump and no traffic. It
reports the key, the layout it found and the fraction of schedule words that
agree. How to use it: [Key finders](../user_guide/keyfinders.md).

## Idea

The first Nk words of a schedule are the key (Nk = 4, 6 or 8). The finder
recomputes all later words from these Nk words and compares them with the
stored words. Random bytes almost never pass this test, because each derived
word goes through the AES S-box. A full match is strong evidence that the bytes
are a key that was expanded for use.

:::{figure} ../_static/figures/keyfinders/aes_schedule_check.svg
:alt: Panel a shows one candidate offset for AES-128 with Nk equal to 4, in the layout forward and natural. A strip of 13 cells shows the stored words w[0] to w[10], an ellipsis and w[43]. The cells w[0] to w[3] are key coloured. Two curved arrows go from w[0] and w[3] to w[4], with the label w[4] = w[0] XOR SubWord(RotWord(w[3])) XOR Rcon[1]. Under the derived words, a row labelled recomputed vs. stored shows an equals sign in green cells for every word that matches and a not-equal sign in a hatched cell for w[9], which differs. A brace under w[0] to w[3] says key: w[0 to Nk-1] becomes key_hex. A brace under the derived words says that AES-128 has 40 derived words and that 39 match here. A box gives the full FIPS 197 recurrence: w[i] = w[i-Nk] XOR t, where t is SubWord(RotWord(w[i-1])) XOR Rcon[i/Nk] when i mod Nk is 0, SubWord(w[i-1]) when Nk is 8 and i mod 8 is 4, and w[i-1] otherwise. A flow follows, left to right. _candidates checks w[Nk] only, byte 0 at every offset, then bytes 1 to 3. expand_key recomputes the whole schedule from the key words. _score computes confidence as matched over derived words, here 39 over 40 or 0.975. A diamond asks whether the confidence is at least aes_min_confidence, default 0.5. Yes leads to the output aes128_schedule with proof unverified. A note says that proof is proven only when all derived words match, at confidence 1.0. No leads, by a dashed red arrow, to no hit. Panel b shows the four layouts tried at each offset, aes_orientations times aes_byte_orders. For the byte order of each 32-bit word, natural stores b0 b1 b2 b3 and swapped32 stores b3 b2 b1 b0. A note says that swapped32 is OpenSSL's C AES_KEY, which holds host-endian u32 words, on a little-endian host. For the order of the round keys, forward stores RK0, RK1 up to RKNr. Inverse stores RKNr, then InvMixColumns of RKNr-1 down to InvMixColumns of RK1, then RK0. A note says that inverse is the OpenSSL and AES-NI decryption schedule and that the finder applies MixColumns to undo InvMixColumns. A legend explains the colours: candidate key words, derived word matches, derived word differs, and finder output.
:width: 100%
:align: center

The aes_schedule check: recompute every derived schedule word from the first Nk words, count the matches, and try four memory layouts.
:::

The figure shows one AES-128 schedule with one overwritten word, the steps of
the check and the four layouts that the finder tries at each offset.

## Pseudo-code

The block below is simplified pseudo-code. The real code runs the first-word
check vectorised over large slabs of offsets, one byte at a time.

```python
for bits in aes_key_bits:                              # 128, 192, 256 -> Nk = 4, 6, 8
    for layout in product(aes_orientations, aes_byte_orders):
        for offset in range(0, len(data), stride):
            # read forward words: undo swapped32, undo InvMixColumns (inverse)
            words = forward_words(data, offset, layout, nk)   # None past the end
            # prefilter: only the first derived word
            if words[nk] != words[0] ^ sub_word(rot_word(words[nk - 1])) ^ RCON[1]:
                continue
            key = b"".join(words[:nk])
            expected = expand_key(key)                 # FIPS 197 key expansion
            derived = range(nk, len(words))
            matched = sum(words[k] == expected[k] for k in derived)
            confidence = matched / len(derived)
            if confidence >= aes_min_confidence:
                report(f"aes{bits}_schedule", offset, key, confidence,
                       proof="proven" if matched == len(derived) else "unverified")
```

Real code: {gh}`algorithms/keyfinders/aes_schedule.py` (`find_aes_schedules`, `_score`).
The key expansion is in {gh}`algorithms/keyfinders/aes_tables.py` (`expand_key`).

## Proof

Each hit carries a `proof` block in its `metadata`. The block comes from
{gh}`algorithms/keyfinders/proof.py` (`proof_metadata`).

| Key | Value |
|---|---|
| `proof` | `proven` when every derived word matches (confidence 1.0), else `unverified`. |
| `proof_class` | `D`: memory-only evidence. The key's own stored state re-computes from it. |
| `proof_detail` | `live key, role unknown` (proven) or `candidate key, role unknown` (unverified). |

A `proven` hit shows that the bytes are an AES key that a program expanded. It
does not show which session, peer or direction the key serves. It also does not
show that the key is still in use. To bind a key to traffic, use an oracle. See
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Parameters

The finder reads these keys from `context.extra`. `memdiver keys list` shows
them.

| Key | Default | Meaning |
|---|---|---|
| `aes_key_bits` | `[128, 192, 256]` | Key sizes to search. |
| `aes_orientations` | `["forward", "inverse"]` | Round-key order: the encryption schedule, or the reversed decryption schedule with InvMixColumns on the middle rounds. |
| `aes_byte_orders` | `["natural", "swapped32"]` | Byte order of each 32-bit word: as in FIPS 197, or byte-reversed. |
| `stride` | `1` | Step between candidate offsets. Keys can sit at offsets that are not multiples of 4 or 8. |
| `aes_min_confidence` | `0.5` | Lowest fraction of matching derived words that is reported. |

## Output

`Match.label = "aes{N}_schedule"`, where `N` is 128, 192 or 256.
`Match.offset` is the start of the schedule. `Match.length` is the schedule
size (176, 208 or 240 bytes), cut at the end of the input.
`Match.confidence` is matched derived words over derived words.

| Metadata key | Meaning |
|---|---|
| `key_hex` | The key: the first Nk forward words, in FIPS 197 byte order. |
| `key_bits` | 128, 192 or 256. |
| `orientation` | `forward` or `inverse`. |
| `byte_order` | `natural` or `swapped32`. |
| `matched_words`, `derived_words` | The two numbers behind the confidence. |
| `key_distinct_bytes` | Number of distinct byte values in the key. |
| `key_offset` | Offset of the raw key bytes. Present only when the key sits verbatim and contiguous in the layout: `natural` byte order and no InvMixColumns on the key words. |
| `proof`, `proof_class`, `proof_detail` | See [Proof](#proof). |

The `AlgorithmResult.metadata` has `schedules`, the number of hits.

## Traps

- A real key is missed silently when its layout is not searched. Keep both
  orientations and both byte orders. See
  [AES byte order](../user_guide/keyfinders.md#aes-byte-order).
- A truncated or partly overwritten schedule still scores, but below 1.0. Such
  a hit is `unverified`. See [Key proof](../user_guide/keyfinders.md#key-proof).
- A `stride` larger than 1 skips schedules at unaligned offsets.
- Check the finder on known samples before you rely on it. See
  [Detector fixtures](../user_guide/keyfinders.md#detector-fixtures).

## Sources and further reading

- Halderman and colleagues (2008) introduced key-schedule search to memory
  forensics with the tool aeskeyfind. They treat the AES key schedule as an
  error-correcting code.
  [Lest We Remember: Cold Boot Attacks on Encryption Keys](https://www.usenix.org/legacy/event/sec08/tech/full_papers/halderman/halderman_html/)
- Maartmann-Moe, Thorkildsen and Årnes (2009) extend key-schedule search to
  Serpent and Twofish in the tool Interrogate.
  [The persistence of memory: Forensic identification and extraction of cryptographic keys](https://doi.org/10.1016/j.diin.2009.06.002)
- NIST defines the AES key expansion that the finder recomputes.
  [FIPS 197: Advanced Encryption Standard](https://csrc.nist.gov/pubs/fips/197/final)
