# memdiver.ssh_hostkeys

## Description

Recovers the long-lived private keys of OpenSSH processes (sshd host keys, `ssh-agent` identities) and proves each one from the image alone. OpenSSH 8.1 and later keeps such keys *shielded*. The SHA-512 of a 16 KiB random pre-key gives an AES-256-CTR key (bytes 0-31) and IV (bytes 32-47). The private serialisation, padded `01 02 03 ...`, is encrypted with them. `struct sshkey` ends with the members `shielded_private`, `shielded_len`, `shield_prekey` and `shield_prekey_len` (always 16384).

The pre-key and the blob live in the same process, so a memory image holds everything needed to unshield the key. The plugin finds each `struct sshkey` by those four trailing members, reads the pre-key and the blob, and decrypts the blob. It needs neither MemDiver nor a crypto library (standard library and Volatility 3 only, checked under a bare vol by `make validate`).

## Proof

A key is `proven` only when both hold:

- the plaintext parses as exactly one OpenSSH private serialisation followed by its `01 02 03 ...` padding, and
- the private part re-derives the public key, as follows:
  - Ed25519: the public key comes from the 32-byte seed. The stored 64-byte secret must end with it. The struct's own `ed25519_pk` member must point at the same key when the member is found (check `struct-pk`).
  - ECDSA (P-256, P-384, P-521): `d * G == Q` with `Q` on the curve.
  - RSA: `n == p * q`, `e * d == 1 mod lcm(p-1, q-1)` and `iqmp * q == 1 mod p`.

A decrypted key whose check fails is `rejected`. DSA, XMSS, certificate (`-cert-v01`) and FIDO `sk-` keys are named `unverified` rows, never proven. For a FIDO key only a key handle is in memory, and the private key stays in the authenticator.

## Requirements

A `.msl` process slice (one process, no ISF), or a Linux image with `-s <ISF dir>` (without symbols: a `refused` row `no_kernel`). On an image the default scope is every process named `sshd`, `sshd-session`, `sshd-auth`, `ssh-agent` or `ssh`. When there is none, one `none` row (`no_openssh_process`) says so. This is not an error.

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan instead of the OpenSSH ones (image only) |
| `--comm NAME [NAME ...]` | process names (task comm, exact match) instead of the OpenSSH ones, a union with `--pid` |
| `--all` | scan every process with an address space |
| `--all-regions` | also read non-writable mappings (default: writable only) |
| `--max-mb N` | read at most N MiB per process |
| `--export-dir DIR` | write every distinct proven key as an OpenSSH private key file, plus `fingerprints.json` (see Export below). Never overwrites |

On a `.msl` slice `--pid`, `--comm` and `--all` are ignored.

## Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys --pid 10005
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys --all
vol -p "$P" -f sshd.msl memdiver.ssh_hostkeys
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh_hostkeys --export-dir ./hostkeys
ssh-keygen -y -f ./hostkeys/ssh-ed25519-<16 hex>.key      # prints the public key of an exported key
```

Measured on the public captures v2b and v2c (Volatility 2.27.0, warm symbol cache): 24 proven rows on each. These are the 3 host keys (RSA-3072, ECDSA P-256, Ed25519) in each of the 8 key-holding `sshd` processes (2 listeners and 6 `[priv]` monitors). The post-auth session children hold none. There is one fingerprint per key type per capture. The Ed25519 fingerprint equals the `Server host key` that the capture's OpenSSH client logged. A run takes about 11 to 13 s on a warm symbol cache. The first run on an image builds the cache and takes about 80 to 120 s. `--all` scanned 67 (v2b) and 78 (v2c) processes and proved nothing outside `sshd`. On an extracted sshd `.msl` slice: about 2.3 s, 3 proven rows.

## Output Columns (Table Format)

The default terminal report groups the fields for each recovery record on labeled lines. Use `-r json` before the plugin name to get these columns.

`PID`, `Process`, `ShieldVA` (the address of the struct's `shielded_private` member), `KeyType` (for example `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`), `Size` (bits, or the curve name), `Verdict` (`proven`, `rejected`, `unverified`, plus `summary`, `none`, `written` and `refused`), `Checks` (the checks run, a failed one marked `!`, for example `!struct-pk`), `Fingerprint` (the public key's `SHA256:` fingerprint as `ssh-keygen -l` prints it), `Detail`. There is one row per key.

Each process ends with a `summary` row (bytes read, shield candidates, keys, seconds). Rows never hold private key bytes. Refusal codes (`Verdict` `refused`, `Detail` `<code>: ...`): `no_kernel`, `pid_not_found`, `comm_not_found`, `output_exists`, `export_failed`. Refusals are rows, not tracebacks.

## Export (`--export-dir`)

`--export-dir DIR` (created with mode 0700 when missing) writes the following files for every distinct proven key. There is one set of files per public key, however many processes hold it.

- An unencrypted OpenSSH private key file `<type>-<first 16 hex digits of the SHA-256 of the public key blob>.key` (mode 0600, `ssh-keygen -y -f` loads it).
- Its `.pub` line.
- One `fingerprints.json`. Per key it holds the type, size, fingerprint, public key line, checks, file name, and the holders with pid, process and `shield_va`. It holds no private bytes.

Only proven keys are exported. Existing files are never overwritten. If any target name exists, nothing is written and the run ends in a `refused` row `output_exists`. A successful export adds one `written` row with the directory and the key count. The `.key` files hold the private keys unencrypted.

## Validation

`make validate` checks it on captures v2b and v2c: 24 proven rows per capture (see [Validation](../VALIDATION.md)). In the robustness matrix `scripts/vol3_matrix.py` the plugin is an opt-in `--extra` column with target feature `ssh`. The default columns are unchanged. The same engine is the MemDiver key finder `openssh_shielded_key` (`memdiver keys scan <dump> --finder openssh_shielded_key`).

## Limits

- Only shielded keys are found: a `struct sshkey` with its four shield members, as OpenSSH 8.1 and later keeps long-lived keys. Session keys are `memdiver.ssh`'s job.
- 64-bit little-endian processes only (the four members are read as 8-byte little-endian values).
- DSA, XMSS, certificate and FIDO `sk-` keys are `unverified`, never proven.
