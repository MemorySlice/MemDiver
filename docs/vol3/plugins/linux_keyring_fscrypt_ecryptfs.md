# linux.keyring, linux.fscrypt and linux.ecryptfs

The default terminal report groups the fields for each record on labeled lines. Use `-r json` before the plugin name to get the columns listed below.

## linux.keyring

### Description

Walks the kernel key serial tree and decodes every key payload. For each key it reports type, description, owner, permissions and state. It also reports a `Semantics` interpretation. The interpretation covers `user`/`logon` payloads, fscrypt v1 master keys (`logon fscrypt:<descriptor>`), cryptsetup volume keys (`user cryptsetup:<uuid>-d0`) and eCryptfs authentication tokens.

Three cross-proofs promote a decoded payload to `proven`. They are the eCryptfs token signature, the dm-crypt volume key (agreement with `linux.dmcrypt` for the same device) and the fscrypt v1 descriptor (`SHA-512(SHA-512(key))[:8]`).

### Requirements

A Linux kernel image with an ISF. fscrypt v1 and v2 master keys live in the superblock keyring, not in the key serial tree. Use `linux.fscrypt` for them.

### Options

| Option | Description |
|---|---|
| `--export keyctl` | write `keyring.proc_keys.txt` in `/proc/keys` format (every key, not filtered by reader permission as the live file is) |
| `--dump-dir` | write every readable payload and decoded secret to the output directory |
| `--no-dmcrypt-cross` | skip the `linux.dmcrypt` cross-check of cryptsetup volume keys |
| `--verbose` | full payloads plus `Holders` (tasks whose credentials hold the keyring) and `Detail` |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.keyring
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.keyring --export keyctl --dump-dir
```

### Output Columns (Table Format)

`Serial`, `Type`, `Description`, `UID`, `GID`, `Perm`, `State`, `Flags`, `Datalen`, `Expiry`, `LastUsed`, `Semantics`, `Status`, `Payload`, `Offset(V)`. Verbose adds `Holders` and `Detail`.

## linux.fscrypt

### Description

Lists fscrypt master keys of every superblock keyring and proves them. It walks `super_blocks`, then `s_master_keys` (the `fscrypt_keyring` hash table), then each `fscrypt_master_key` and its `mk_decrypted_inodes`.

- **v1 policy:** the raw 64-byte master key is in memory. The plugin proves it by re-deriving every open inode's per-file key and comparing it with the AES schedule in the inode's transform (`+per-file-schedule`). It also uses the descriptor oracle when the descriptor was derived from the key.
- **v2 policy:** the kernel wipes the raw key and keeps only the HKDF state. The plugin recovers the HMAC-SHA512 inner and outer midstates from the hash transform and re-derives the key identifier from them (`oracle:identifier`).

### Requirements

A Linux kernel image with an ISF for kernel 6.1 or later (older kernels get an explicit `error:unsupported-pre-6.1-keyring`). Structure offsets come from the ISF. An announced guess never proves.

### Options

| Option | Description |
|---|---|
| `--export json` | write `fscrypt.json`: v1 raw keys, v2 midstates, per-inode checks |
| `--verbose` | add a `Detail` column and one child row per decrypted inode |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.fscrypt --verbose
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.fscrypt --export json
```

### Output Columns (Table Format)

`Superblock`, `Device`, `FsType`, `Policy` (v1 or v2), `KeyRef` (descriptor or identifier), `Modes`, `KeySize`, `KeyHex` (v1 master key), `Secret`, `Inodes` (matched/total decrypted inodes), `Proven`, `Offsets` (provenance), `Offset(V)`.

## linux.ecryptfs

### Description

Lists eCryptfs files and recovers each per-file encryption key (FEK). It walks eCryptfs superblocks, their inodes and `ecryptfs_inode_info.crypt_stat`. It joins every row to `linux.keyring` through the mount's authentication-token signature.

Proofs combine. They are the root IV rule (`MD5(FEK)[:iv_bytes] == root_iv`, applied only for 16-byte IVs), the AES key schedule in the transform, and the tag-3 packet in the lower file's first page. The tag-3 packet unwraps to the FEK under the keyring-proven FEKEK.

### Options

| Option | Description |
|---|---|
| `--export {json,fek,fekek}` | `ecryptfs.json` (one entry per file, keys included), `ecryptfs_fek.csv` (proven FEKs), `ecryptfs_fekek.txt` (keyring-proven FEKEKs) |
| `--no-schedule` | skip the transform key-schedule proof |
| `--btf-method {auto,symbols,both,off}` | as for `linux.dmcrypt` |

### Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.ecryptfs
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.ecryptfs --export fek
```

### Output Columns (Table Format)

`Mount`, `Source`, `Superblock`, `Inode`, `Path`, `Size`, `LowerInode`, `LowerInodeAddr`, `LowerPath`, `Cipher`, `KeySize`, `KeyHex`, `KeySigs`, `MountAuthTok`, `Proven`, `Detail`, `Offsets`, `CryptStat(V)`. A typical proven row ends in `oracle:ecryptfs-root-iv+tfm-schedule+ecryptfs-tag3`. If the tag-3 check fails while the root IV passes, the FEK stays proven. `MountAuthTok` then flags that the pairing with the keyring token is not confirmed.
