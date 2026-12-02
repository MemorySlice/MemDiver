# rsa_der

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/rsa_der.py`

Find RSA private keys that are stored as DER bytes in one dump. The finder reads
PKCS#1 `RSAPrivateKey` and PKCS#8 `PrivateKeyInfo` structures at any offset. It
accepts a structure only when it parses completely and its modulus `n` equals
`p * q`. It needs no ground truth, no second dump and no traffic. How to use it:
[Key finders](../user_guide/keyfinders.md).

## Idea

A DER key describes itself: every field starts with a tag byte and a length. A
PKCS#1 key always starts with a SEQUENCE header and the INTEGER 0 (the version).
The finder searches for that byte prefix, parses the nine INTEGERs that follow
and keeps the key only if the numbers fit together. The prefix accepts both DER
length forms for `n`: the short form `02 <len>` of a modulus up to 1016 bits
(for example `02 41` for a 512-bit key) and the long form `02 81 <len>` or
`02 82 <len> <len>` of a larger one.

:::{figure} ../_static/figures/keyfinders/rsa_der_layout.svg
:alt: Panel a shows a PKCS#1 RSAPrivateKey as a strip of byte cells in two rows. The first row has the SEQUENCE header 30 82 LL LL, the version 02 01 00, then INTEGER n with the tag and length 02 82 LL LL and the value n, INTEGER e with 02 03 and the value 01 00 01, and INTEGER d with 02 82 LL LL and the value d. A brace above the first three fields says that _PKCS1_PREFIX matches this prefix at any offset. The second row has INTEGER p, q, dP, dQ and qInv, each with the tag and length 02 81 LL and an abbreviated value. Tag and length bytes are yellow, the public values n and e are white, and the private values d, p, q, dP, dQ and qInv are vermillion. Panel b shows the PKCS#8 PrivateKeyInfo wrapper: the SEQUENCE header 30 82 LL LL, the version 02 01 00, the AlgorithmIdentifier 30 0d with the rsaEncryption OID 06 09 2a 86 48 86 f7 0d 01 01 01 and NULL 05 00, the OCTET STRING header 04 82 LL LL, and then the RSAPrivateKey of panel a. A brace above says that _PKCS8_PREFIX matches the prefix up to the OCTET STRING header. A label under the inner key says that it ends where the outer SEQUENCE ends. Panel c shows the acceptance as a flow. A prefix hit at an offset goes to a step that parses the DER and needs nine INTEGERs with version 0. A diamond asks whether n equals p times q, with p and q greater than 1. A second diamond asks whether the size of n is between rsa_min_bits and rsa_max_bits. Yes at both diamonds leads to a green hit box labelled rsa_private_key_der, with confidence 1.0 if e times d mod lambda(n) is 1, else 0.9. A parse failure and each no lead along dashed red arrows to a hatched box, no hit. A legend explains the colours, and a note says that LL is a length byte and the lengths are for a 2048-bit key.
:width: 100%
:align: center

The rsa_der layouts and check: find the DER prefix, parse the nine INTEGERs, and keep the key only when n equals p times q.
:::

The figure shows the two DER layouts that the finder reads and the checks that
accept a key.

## Pseudo-code

The block below is simplified pseudo-code. The real scan uses one regular
expression for each layout and a small TLV reader.

```python
offsets = sorted(prefix_hits(_PKCS1_PREFIX, data) | prefix_hits(_PKCS8_PREFIX, data))
covered_until = 0                          # a reported PKCS#8 key hides its inner PKCS#1 key
for offset in offsets:
    if offset < covered_until:
        continue
    ints, fmt = pkcs1_body(data, offset), "pkcs1"    # SEQUENCE of exactly 9 INTEGERs, first is 0
    if ints is None:                       # SEQ{0, SEQ{rsaEncryption, NULL}, OCTET STRING}
        inner = pkcs8_inner(data, offset)
        ints, fmt = (pkcs1_body(data, inner.start) if inner else None), "pkcs8"
    if ints is None:
        continue
    _, n, e, d, p, q, dp, dq, qinv = ints
    if not (p > 1 and q > 1 and n == p * q):
        continue
    if not rsa_min_bits <= n.bit_length() <= rsa_max_bits:
        continue
    checks = {"n_eq_pq": True, "ed_ok": e * d % lcm(p - 1, q - 1) == 1, "crt_ok": crt_ok(...)}
    report("rsa_private_key_der", offset, length, confidence=1.0 if checks["ed_ok"] else 0.9)
    covered_until = offset + length
```

Real code: {gh}`algorithms/keyfinders/rsa_der.py` (`find_rsa_private_der`,
`parse_rsa_private_key`, `key_checks`).

## Proof

A hit shows that the bytes at the offset are a complete DER RSA private key whose
modulus `n` equals `p * q`. The `checks` in the metadata add two more relations:
`e * d mod lcm(p-1, q-1) == 1` (`ed_ok`) and the CRT values `dP`, `dQ` and `qInv`
(`crt_ok`). The finder does not add a `proof` or `proof_class` block.

A hit does not show that a program uses the key, or for which session or peer.
A DER key in memory can be a copy of a key file that was read once. See
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Parameters

Pass the parameters as JSON with `memdiver keys scan --params`.

| Key | Default | Meaning |
|---|---|---|
| `rsa_min_bits` | `512` | Smallest modulus size, in bits. |
| `rsa_max_bits` | `16384` | Largest modulus size, in bits. |

## Output

`Match.label = "rsa_private_key_der"`. `Match.offset` is the start of the outer
SEQUENCE. `Match.length` is the length of the whole DER structure, including the
PKCS#8 wrapper. `Match.data` holds the DER bytes, so it contains the private key.
`Match.confidence` is 1.0 when `ed_ok` is true, else 0.9.

| Metadata key | Meaning |
|---|---|
| `format` | `pkcs1` or `pkcs8`. |
| `e` | The public exponent. |
| `checks` | `n_eq_pq`, `ed_ok` and `crt_ok`, each `true` or `false`. |
| `modulus_bits` | Size of `n` in bits. |
| `n_sha256` | SHA-256 of the minimal big-endian bytes of `n`. `rsa_factor` and `pem_scan` (in `checks`) report the same value. |
| `n_head`, `n_tail` | The first and the last 16 hex digits of `n`. |

The `AlgorithmResult.metadata` has `keys` (the number of hits).

## Traps

- The finder finds serialised keys only. A running OpenSSL keeps its key as
  `BIGNUM` limbs, not as DER. For a live process, try `rsa_factor`. See
  [The finders](../user_guide/keyfinders.md#the-finders) and
  [RSA factors](../user_guide/keyfinders.md#rsa-factors).
- `rsa_min_bits` and `rsa_max_bits` are shared with `rsa_factor`, and both
  finders use the same defaults (512 and 16384 bits). One `--params` value sets
  the modulus range for both finders.
- Treat a hit as a candidate until you verify it. See
  [Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Sources and further reading

- Tobias Klein (2006) finds RSA private keys and certificates in process memory
  by their ASN.1/DER headers.
  [All Your Private Keys are Belong to Us: Extracting RSA Private Keys and Certificates from Process Memory](https://trapkit.de/articles/all-your-private-keys-are-belong-to-us/)
- The Volatility Foundation describes a plugin that finds RSA private keys and
  certificates in memory, based on the work of Klein.
  [MoVP II - 2.1 - RSA Private Keys and Certificates](https://volatilityfoundation.org/movp-ii-2-1-rsa-private-keys-and-certificates/)
- IETF RFC 8017 defines the `RSAPrivateKey` structure and its nine INTEGERs.
  [PKCS #1: RSA Cryptography Specifications Version 2.2](https://www.rfc-editor.org/rfc/rfc8017.html)
- IETF RFC 5958 defines the `PrivateKeyInfo` wrapper (PKCS #8).
  [Asymmetric Key Packages](https://www.rfc-editor.org/rfc/rfc5958.html)
