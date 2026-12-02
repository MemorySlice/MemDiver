# rsa_factor

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/rsa_factor.py`

Find a prime factor of a known RSA modulus stored as raw big-integer bytes. A
running OpenSSL keeps `n`, `p`, `q` and the other key values as `BIGNUM` limb
arrays, not as DER. The finder therefore reads windows of the dump as integers
and tests whether they divide a modulus. The moduli come from the same dump or
from you. How to use it: [Key finders](../user_guide/keyfinders.md).

## Idea

The public modulus `N` is often in the same memory: in a public key, a
certificate or an `ssh-rsa` blob. A window `w` with `1 < w < N` and
`N mod w = 0` is a factor of `N`. With one factor `p`, the other factor is
`q = N / p`, and the whole private key follows.

:::{figure} ../_static/figures/keyfinders/rsa_factor_scan.svg
:alt: The figure has two grey bands. Band 1, collect the moduli N, has four source boxes on the left. The first is a stadium-shaped box for user input: rsa_moduli, moduli you give. The other three are marked with a brace as found in the same capture: SPKI or certificate key with source spki, RSAPublicKey (DER) with source rsa_public_key, and ssh-rsa wire blob with source ssh-rsa. All four arrows go to collect_moduli, which keeps odd N in the size range, at most rsa_max_moduli. An arrow goes to a box: moduli N, grouped by window length L equal to bytes(N) divided by 2. An arrow labelled N goes down into band 2. Band 2, slide a window w over the capture (_scan_order), shows two byte strips on the left. The first strip has 8-byte cells and is labelled little-endian 8-byte limbs, stride 8 (rsa_le_stride). Four cells are coloured as the window being tested, and a dashed box one cell to the right marks the next window. The second strip has single-byte cells and is labelled big-endian bytes, stride 1 (rsa_be_stride). Seven cells are coloured as the window, and a dashed box one byte to the right marks the next window. A brace says that the window w is L bytes read as one integer. An arrow labelled w goes to the box _candidate_offsets: w odd, top 8 bytes not 0, no 16 equal bytes, sieve. An arrow goes to a diamond: 1 less than w less than N and N mod w equal to 0. The arrow N from band 1 also enters this diamond. Yes leads to a green box, hit rsa_prime_factor, p equals w and q equals N divided by p. A note under it says that the metadata adds probable_prime, modulus_source and d_offset. Dashed red arrows from the prefilter box and from the no branch of the diamond lead to a hatched box, window dropped. A legend explains user input, window being tested, factor found and window dropped.
:width: 100%
:align: center

The rsa_factor scan: collect the moduli, slide a window over the dump, and report each window that divides a modulus.
:::

The figure shows where the moduli come from and how each window is tested.

## Pseudo-code

The block below is simplified pseudo-code. The real scan works in slabs of
4 MiB and runs the prefilter on whole arrays of offsets with NumPy.

```python
moduli = collect_moduli(data, rsa_moduli)   # rsa_moduli first, then spki, rsa_public_key, ssh-rsa
# keeps odd N with rsa_min_bits <= bits(N) <= rsa_max_bits, at most rsa_max_moduli
groups = group_by(moduli, key=lambda N: byte_length(N) // 2)    # window length L
for order, stride in (("little", rsa_le_stride), ("big", rsa_be_stride)):
    for L, group in groups.items():
        for off in range(0, len(data) - L + 1, stride):
            window = data[off:off + L]
            if not (is_odd(window, order) and top_8_bytes_nonzero(window, order)):
                continue
            if has_run_of_equal_bytes(window, rsa_max_run):         # heuristic, 0 disables
                continue
            if shares_small_prime(window, order, group):             # sieve, exact
                continue
            w = int.from_bytes(window, order)
            for N in group:
                if 1 < w < N and N % w == 0:
                    report("rsa_prime_factor", off, L, p=w, q=N // w, confidence=1.0)
```

Real code: {gh}`algorithms/keyfinders/rsa_factor.py` (`find_rsa_prime_factors`,
`collect_moduli`, `_candidate_offsets`, `_divisors_at`).

## Proof

A hit shows that the window, read as an integer, is a factor of the modulus `N`
with `1 < w < N`. The finder also runs a probable-prime test (Miller-Rabin with
12 fixed bases) and records the result in `probable_prime`. It then derives `d`
from `p`, `q` and `e` and searches the dump for it. A found `d` is reported as
`d_offset`. The finder does not add a `proof` or `proof_class` block.

A hit does not show that a program uses the key, or for which session or peer.
Check the pair before you report it: `p` differs from `q`, both are probable
primes, and `p * q` equals `N`. See
[RSA factors](../user_guide/keyfinders.md#rsa-factors) and
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Parameters

Pass the parameters as JSON with `memdiver keys scan --params`.

| Key | Default | Meaning |
|---|---|---|
| `rsa_moduli` | `[]` | Moduli you give, as integers or hex strings. They come first. |
| `rsa_scan_public_keys` | `true` | Collect moduli from the dump itself. |
| `rsa_byte_orders` | `["little", "big"]` | Byte orders to read windows in. |
| `rsa_le_stride` | `8` | Step between little-endian windows, in bytes. |
| `rsa_be_stride` | `1` | Step between big-endian windows, in bytes. |
| `rsa_min_bits` | `512` | Smallest modulus size, in bits. |
| `rsa_max_bits` | `16384` | Largest modulus size, in bits. OpenSSL's largest RSA modulus. |
| `rsa_max_moduli` | `256` | Largest number of moduli to test. |
| `rsa_moduli_info` | none | Moduli from other captured runs of the same dump. `memdiver keys scan` fills it when the scan has several windows. |
| `rsa_max_run` | `16` | Drop windows with this many equal bytes in a row. `0` turns the check off. |

## Output

`Match.label = "rsa_prime_factor"`. `Match.offset` is the start of the window.
`Match.length` is `L`, half the byte length of `N`. `Match.data` holds the
factor bytes, so it is private key material. `Match.confidence` is always 1.0.
When both primes are in memory, each one gives its own hit.

| Metadata key | Meaning |
|---|---|
| `byte_order` | `little` or `big`. |
| `modulus_source` | `extra` (from `rsa_moduli`), `spki`, `rsa_public_key` or `ssh-rsa`. |
| `modulus_offset` | Offset of the public key that held `N`. `null` for `extra` and for moduli from other runs. |
| `e` | The public exponent, when the source has one. |
| `factor_bits`, `cofactor_bits` | Size of `p` and of `q = N / p`, in bits. |
| `probable_prime` | `true` when `p` passes the probable-prime test. |
| `modulus_bits`, `n_sha256`, `n_head`, `n_tail` | The modulus summary, the same as in [rsa_der](rsa_der.md). |
| `d_offset`, `d_byte_order` | Where `d` is in the dump, only when it is found. |

The `AlgorithmResult.metadata` has `factors` (the number of hits).

## Traps

- No modulus means no hit. If the dump holds no public key, certificate or
  `ssh-rsa` blob, give the modulus with `rsa_moduli`. See
  [RSA factors](../user_guide/keyfinders.md#rsa-factors).
- The little-endian pass at stride 8 is the normal case for OpenSSL. The
  big-endian pass at stride 1 is several times slower. Remove `big` from
  `rsa_byte_orders` if you do not need it.
- A factor at an offset that is not a multiple of `rsa_le_stride` is missed by
  the little-endian pass.
- `rsa_min_bits` and `rsa_max_bits` are shared with `rsa_der`, and both
  finders use the same defaults (512 and 16384 bits). One `--params` value sets
  the modulus range for both finders.

## Sources and further reading

- Adi Shamir and Nicko van Someren (1999) describe an algebraic search that
  finds an RSA private key in a large amount of data when the public key is
  known.
  [Playing 'Hide and Seek' with Stored Keys](https://doi.org/10.1007/3-540-48390-X_9)
- Nadia Heninger and Hovav Shacham (2009) rebuild an RSA private key from a
  part of its bits, with the relations between `p`, `q`, `d`, `dP` and `dQ`. With
  all of `p`, the rebuild is direct: `q = N / p`.
  [Reconstructing RSA Private Keys from Random Key Bits](https://eprint.iacr.org/2008/510)
- IETF RFC 8017 defines the RSA key values and their relations.
  [PKCS #1: RSA Cryptography Specifications Version 2.2](https://www.rfc-editor.org/rfc/rfc8017.html)
