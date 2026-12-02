# openssh_shielded_key

**Mode:** `unknown_key` &nbsp;·&nbsp; **File:** `algorithms/keyfinders/openssh_shielded_key.py`

`openssh_shielded_key` finds the long-lived private keys of OpenSSH 8.1 and
later: sshd host keys and `ssh-agent` identities. OpenSSH keeps these keys
encrypted ("shielded") in memory. The finder locates each shielded key, decrypts
it with the pre-key from the same capture, and proves it by re-deriving the
public key. A hit carries the public key and its fingerprint, never private key
bytes. How to use it: [Key finders](../user_guide/keyfinders.md).

## Idea

OpenSSH encrypts each private key with AES-256-CTR. The key and the IV come from
the SHA-512 of a random 16 KiB pre-key. The pre-key lives in the same process,
so a capture of the process holds everything that is needed to unshield the key.
A correct plaintext is one OpenSSH private serialisation whose private part
re-derives its public part, which a random decryption cannot do.

:::{figure} ../_static/figures/keyfinders/openssh_unshield.svg
:alt: At the top, a pale band is the scanned window, one page-aligned, VA-contiguous run, drawn not to scale. From left to right it holds other members of struct sshkey, then the four trailing members shielded_private (a pointer), shielded_len (a multiple of 16), shield_prekey (a pointer) and shield_prekey_len, which equals 16384. A brace says that the four members are 32 bytes, 8-byte aligned and 64-bit little endian. Further right are the 16 KiB random pre-key and the shielded blob of shielded_len bytes. Two nested arcs show that shield_prekey points to the pre-key and shielded_private points to the blob. An arrow labelled candidates goes from the struct down to the first row. The first row, left to right: _locate finds a page-aligned base where the pre-key opens block 1 to a key type; key_and_iv takes the SHA-512 of the 16384-byte pre-key; the 64-byte digest is split into the AES-256 key (bytes 0 to 31) and the IV (bytes 32 to 47); unshield decrypts the blob with AES-256-CTR. An arrow from the blob in the window also goes to unshield. The plaintext goes down to the second row, which runs right to left: prove parses one private serialisation and then the padding 01 02 03 and so on; a dashed red arrow from this step says that a plaintext that is not a key serialisation gives no hit. Next, the public key is re-derived: Ed25519 seed to public key, ECDSA d times G equals Q, RSA n equals p times q, e times d congruent to 1, and iqmp. A note says that for Ed25519 the struct's ed25519_pk member must hold the same public key (struct-pk). A verdict diamond leads to three outcomes: proven, every check passes, shown as a key box with a heavy border, reached by a green arrow; unverified, for DSA, XMSS, certificate and FIDO sk- keys; and rejected, a check failed, reached by a dashed red arrow. A brace groups the three outcomes, and an arrow labelled each verdict goes to the hit box. The hit is openssh_shielded_key, 32 bytes at shielded_private, with key_type, verdict, checks, fingerprint (SHA256:), public_key, prekey_offset, shielded_offset and proof, and never private key bytes. A legend at the bottom explains the yellow struct sshkey members, the sky live data, the proven key, the heavy output border and the dashed failed-check arrow.
:width: 100%
:align: center

`openssh_shielded_key`: find the four shield members, unshield the blob with the pre-key from the same window, and prove the key by re-deriving its public key.
:::

The figure shows how one `struct sshkey` in the scanned window becomes a hit
with a verdict.

## Pseudo-code

This is simplified pseudo-code. The engine is shared with the Volatility 3
plugin `memdiver.ssh_hostkeys`.

```python
def find_shielded_keys(data):                  # one page-aligned, VA-contiguous window
    matches, known_bases = [], []
    for cand in candidates(data):               # 8-aligned u64 16384 (shield_prekey_len) after 3 plausible members
        base = locate(data, cand, known_bases)  # known bases first, then every page-aligned base
        if base is None:                        # pre-key or blob outside the window, or no base
            continue                            # whose pre-key opens block 1 to a key-type name
        remember(known_bases, base)
        prekey = read(cand.prekey_va - base, 16384)
        digest = sha512(prekey)
        plaintext = aes256_ctr(digest[:32], digest[32:48],
                               read(cand.shielded_va - base, cand.shielded_len))
        try:
            key = prove(plaintext)              # parse one serialisation, 01 02 03 ... padding, re-derive
        except ValueError:
            continue                            # not a private serialisation: no hit
        if key.type == "ssh-ed25519" and struct_ed25519_pk(cand) not in (None, key.public):
            key.verdict = "rejected"            # struct-pk failed (only turns proven into rejected)
        matches.append(Match(offset=cand.offset, length=32, label="openssh_shielded_key", ...))
    return sorted(matches, key=lambda m: m.offset)
```

Real code: {gh}`algorithms/keyfinders/openssh_shielded_key.py` (`find_shielded_keys`, `_locate`)
and the engine {gh}`vol3plugins/linux/secrets/openssh_shield.py` (`candidates`, `key_and_iv`,
`unshield`, `prove`, `examine`). The plugin is {gh}`vol3plugins/memdiver/ssh_hostkeys.py`.

The checks per key type come from `prove`. `struct-pk` comes from `examine`.

| Key type | Checks (names as in `checks`) |
|---|---|
| `ssh-ed25519` | `lengths`, `sk-tail=pk`, `seed->pk`, `padding`, `struct-pk` (when the struct's `ed25519_pk` pointer is readable) |
| `ecdsa-sha2-nistp256/384/521` | `curve`, `Q-on-curve`, `d-range`, `dG=Q`, `padding` |
| `ssh-rsa` | `n=pq`, `ed=1-mod-lambda`, `iqmp`, `padding` |
| `ssh-dss`, FIDO `sk-` | `padding` only. The verdict is `unverified`. Without the padding there is no hit. |
| XMSS, `-cert-v01` certificates | none. The verdict is `unverified`. |

## Proof

Each hit carries the `proof` block of {gh}`algorithms/keyfinders/proof.py` (`proof_metadata`):

| `verdict` | `proof` | `proof_class` | `proof_detail` |
|---|---|---|---|
| `proven` | `proven` | `D` | `live key, role unknown` |
| `unverified` | `unverified` | `D` | `candidate key, role unknown` |
| `rejected` | `unverified` | `D` | `candidate key, role unknown` |

`proven` means that every check passed: the plaintext is one private
serialisation with its padding, and its private part re-derives its public key.
It does not prove which connection used the key, or that the process still used
it at capture time. Read `verdict`, not only `proof`: a `rejected` hit also has
`proof: unverified`. See [Key proof](../user_guide/keyfinders.md#key-proof) and
[Verify the hit](../user_guide/keyfinders.md#verify-the-hit).

## Parameters

None. The finder does not read `context.extra`.

## Output

`Match.label = "openssh_shielded_key"`. The match covers the 32 bytes of the four
members, starting at `shielded_private`. `Match.confidence` is 1.0 for `proven`,
0.5 for `unverified` and 0.25 for `rejected`. The metadata keys are:

| Key | Meaning |
|---|---|
| `key_type` | The OpenSSH key type name, for example `ssh-ed25519`. |
| `key_size` | Bits, or the curve name for ECDSA, or `-`. |
| `verdict` | `proven`, `unverified` or `rejected`. |
| `checks` | The checks as text. A failed check has a leading `!`. |
| `fingerprint` | `SHA256:...`, as `ssh-keygen -l` prints it. |
| `public_key` | The `.pub` line. |
| `detail` | Why the verdict was given. |
| `prekey_offset`, `shielded_offset`, `shielded_len` | Where the pre-key and the blob are, in the window's coordinates. |
| `proof`, `proof_class`, `proof_detail` | The proof block (see Proof). |

The hits never carry private key bytes. The result metadata has `keys` and
`proven` (counts).

## Traps

- The struct, its pre-key and its blob must be in one page-aligned,
  VA-contiguous window. A heap split by an uncaptured page is not searched across
  the gap. See [Key proof](../user_guide/keyfinders.md#key-proof).
- 64-bit processes only. The finder reads the members as 64-bit little-endian
  words.
- A `rejected` hit is a decrypted key whose check failed, for example after a bit
  flip. An `unverified` hit is a key type that the finder cannot check. Neither is
  a proven key.
- To write the proven keys as OpenSSH key files, use the Volatility 3 plugin
  [memdiver.ssh_hostkeys](../vol3/plugins/memdiver_ssh_hostkeys.md). The finder
  does not export them.

## Sources and further reading

- The OpenSSH 8.1 release notes (2019) say that private keys in memory are now
  encrypted with a key derived from a 16 KB random pre-key, against
  Spectre, Meltdown, Rowhammer and RAMBleed.
  [OpenSSH 8.1 release notes](https://www.openssh.com/txt/release-8.1)
- Sophos Naked Security (2019) explains how the shield is built: the SHA-512 of
  the pre-key gives an AES-256-CTR key and IV.
  [Serious Security: Rambleed attacks blunted the OpenSSH way](https://news.sophos.com/en-us/2019/06/25/serious-security-rambleed-attacks-blunted-the-openssh-way/)
- Stewart Sentanoe and Hans P. Reiser (2022) extract SSH session keys from VM
  memory to decrypt SSH traffic. This finder targets the long-lived host and agent
  keys instead.
  [SSHkex: Leveraging virtual machine introspection for extracting SSH keys and decrypting SSH network traffic](https://doi.org/10.1016/j.fsidi.2022.301337)
