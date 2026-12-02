# pem_scan

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/pem_scan.py`

Find PEM private-key blocks in one dump. A PEM block is a base64 body between a
`-----BEGIN ... PRIVATE KEY-----` line and the matching `END` line. The finder
decodes the body. For an RSA body it checks that `n` equals `p * q`. For an
OpenSSH body it checks the format marker. It needs no ground truth, no second
dump and no traffic. How to use it: [Key finders](../user_guide/keyfinders.md).

## Idea

The armour lines are plain text with a fixed form, so a regular expression
finds them. Only a complete pair with the same label gives a hit. The body
check then sets the confidence: a body that fails a check is still reported,
with a lower confidence.

:::{figure} ../_static/figures/keyfinders/pem_scan_flow.svg
:alt: A flow from left to right. The first box is an armour pair with the same label, a -----BEGIN label----- line and a -----END label----- line. A note above it says that the label is (WORD )*PRIVATE KEY and that the body can have up to 20000 printable bytes. A dashed red arrow labelled no pair found goes down to a hatched box, no hit. An arrow labelled body goes to the box _decode_body, which drops header lines and decodes strict base64. An arrow labelled DER goes to a diamond, which label. The diamond has three branches. The top branch is RSA PRIVATE KEY or PRIVATE KEY: parse the DER and check n equals p times q. The middle branch is OPENSSH PRIVATE KEY: does the body start with openssh-key-v1 and a zero byte. The bottom branch is any other label, for example EC PRIVATE KEY: no body check. All three branches lead to an output box with a heavy border, hit pem_private_key, with the metadata kind, decoded, encrypted and checks. A dashed red arrow from _decode_body, labelled invalid base64: hit with decoded = false, also goes to the output box. A box below lists the confidence of the hit: 1.0 when the body is verified (RSA n equals p times q, or the OpenSSH magic), 0.9 for any other label or a PRIVATE KEY body that is not RSA, 0.5 when an RSA PRIVATE KEY or OPENSSH PRIVATE KEY body is not verified, and 0.4 when the body is not valid base64. A legend explains the output border, the hatched no-hit box and the dashed failure route.
:width: 100%
:align: center

The pem_scan flow: find the armour pair, decode the base64 body, check the body by its label, and report one hit with a confidence.
:::

The figure shows how one PEM block becomes a hit, and which result gives which
confidence.

## Pseudo-code

The block below is simplified pseudo-code.

```python
for m in _PEM.finditer(data):              # -----BEGIN <label>----- body -----END <label>-----
    label, body = m.group(1), m.group(2)   # label: (WORD )*PRIVATE KEY, body: <= 20000 printable bytes
    lines = [ln.strip() for ln in body.splitlines()]
    der = b64decode(b"".join(ln for ln in lines if ln and b":" not in ln), validate=True)  # None if invalid
    checks = {}
    if der is not None and label in ("RSA PRIVATE KEY", "PRIVATE KEY"):
        key = parse_rsa_private_key(der)   # PKCS#1 or PKCS#8, needs n == p * q
        checks = {"rsa_verified": key is not None, ...}
    elif der is not None and label == "OPENSSH PRIVATE KEY":
        checks = {"openssh_magic": der.startswith(b"openssh-key-v1\x00")}
    if der is None:
        confidence = 0.4
    elif checks.get("rsa_verified") or checks.get("openssh_magic"):
        confidence = 1.0
    else:
        confidence = 0.5 if label in ("RSA PRIVATE KEY", "OPENSSH PRIVATE KEY") else 0.9
    report("pem_private_key", m.start(), m.end() - m.start(), confidence)
```

Real code: {gh}`algorithms/keyfinders/pem_scan.py` (`find_pem_private_keys`,
`_decode_body`, `_body_checks`, `_confidence`). The RSA check is
`parse_rsa_private_key` in {gh}`algorithms/keyfinders/rsa_der.py`.

## Proof

For an RSA body with `rsa_verified` true, the hit shows a complete RSA private
key whose `n` equals `p * q`. The same `checks` as in [rsa_der](rsa_der.md) are
added (`ed_ok`, `crt_ok`). For an OpenSSH body, `openssh_magic` shows only the
format marker. The finder does not parse the OpenSSH key and does not check
whether it is encrypted with a passphrase. Other labels get no body check. The
finder does not add a `proof` or `proof_class` block.

A hit does not show that a program uses the key, or for which session or peer.
A PEM block in memory is often a copy of a key file that was read once. See
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Parameters

The finder has no parameters. `memdiver keys list` shows an empty list for it.

## Output

`Match.label = "pem_private_key"`. `Match.offset` is the first byte of the
`BEGIN` line. `Match.length` runs to the end of the `END` line. `Match.data`
holds the PEM text, so it can contain the private key. `Match.confidence` is
1.0, 0.9, 0.5 or 0.4, as the figure shows.

| Metadata key | Meaning |
|---|---|
| `kind` | The label, for example `RSA PRIVATE KEY` or `ENCRYPTED PRIVATE KEY`. |
| `decoded` | `true` when the body is valid base64. |
| `der_length` | Number of decoded bytes (0 when not decoded). |
| `encrypted` | `true` when the label starts with `ENCRYPTED` or the body contains `ENCRYPTED`. |
| `checks` | RSA labels: `rsa_verified`, and when it is true also `format`, `n_eq_pq`, `ed_ok`, `crt_ok`, `modulus_bits`, `n_sha256`, `n_head`, `n_tail`. `OPENSSH PRIVATE KEY`: `openssh_magic`. Other labels: empty. |

The `AlgorithmResult.metadata` has `blocks` (the number of hits).

## Traps

- The `BEGIN` and `END` lines must both be intact and carry the same label. A
  block that is cut by a page boundary or partly overwritten gives no hit. See
  [The finders](../user_guide/keyfinders.md#the-finders).
- A body longer than 20000 bytes, or with a byte outside printable ASCII, tab,
  CR and LF, gives no hit.
- An old-style encrypted `RSA PRIVATE KEY` (with a `Proc-Type: 4,ENCRYPTED`
  header) decodes, but the body is ciphertext. It gets `encrypted` true and
  confidence 0.5.
- A `PRIVATE KEY` body that is not RSA (for example EC) gets confidence 0.9
  without a check. Verify such a hit. See
  [Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Sources and further reading

- IETF RFC 7468 defines the PEM armour: the `BEGIN` and `END` lines, the labels
  and the base64 body.
  [Textual Encodings of PKIX, PKCS, and CMS Structures](https://www.rfc-editor.org/rfc/rfc7468.html)
- Tobias Klein (2006) finds RSA private keys and certificates in process memory
  by their ASN.1/DER headers. `pem_scan` applies a DER check to the decoded body.
  [All Your Private Keys are Belong to Us: Extracting RSA Private Keys and Certificates from Process Memory](https://trapkit.de/articles/all-your-private-keys-are-belong-to-us/)
