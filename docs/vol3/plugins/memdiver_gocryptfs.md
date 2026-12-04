# memdiver.gocryptfs.GocryptfsKeys

## Description

Recovers the two live keys of a mounted gocryptfs vault. The content key is kept behind a `cipher.AEAD` (AES-256-GCM or XChaCha20-Poly1305). The EME filename key is kept behind a `cipher.Block` (AES-256). The plugin finds the Go module (`pcHeader`, `runtime.firstmoduledata`) without symbols. The wanted static itabs are matched on their type names. `cipher.AEAD` needs a concrete type containing `gcm` or `xchacha20poly1305`. `cipher.Block` needs a concrete type naming `aes`. 

The plugin then searches the writable mappings for the interface values. An XChaCha key is the 32 bytes at the data pointer. An AES key is recovered only from a 240-byte AES-256 key schedule (natural or word-swapped, encryption or equivalent-inverse). 

The plugin looks for the schedule at the targets of the object's pointer words. It also looks in a bounded window at the data pointer and one pointer level deeper. So it does not depend on Go-release field layouts. The plugin also reads the read-only mappings, because the module's types and itabs live there. 

The plugin uses only Volatility and the Python standard library. To recover the master key for the gocryptfs `-masterkey` option, see the [bundled synthesized plugin](synthesized.md#bundled-gocryptfs-plugin).

## Proof

Each distinct key is tried against every `--vault`:

| Verdict | Proof |
|---|---|
| `oracle:gocryptfs-eme-names` | the vault root's encrypted names decrypt (EME, the root `gocryptfs.diriv`) to valid PKCS#7-padded names with at least 40 bits of evidence |
| `oracle:gocryptfs-content` | block 0 of a vault content file opens under the key (AES-GCM or XChaCha20-Poly1305 tag, as the vault's `gocryptfs.conf` says) |
| `rejected` | a vault was given and every applicable check on every vault failed |
| `unverified` | no vault, too little name evidence, no applicable check (for example an XChaCha key against an AES-GCM vault), or an AES-SIV vault (not supported) |

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs (default on an image: every task whose comm is `gocryptfs`) |
| `--vault DIR [DIR ...]` | host paths of gocryptfs cipher directories, all after ONE `--vault`. A repeated `--vault` replaces the list, so only the last value counts. Every key is tried against every vault |
| `--all-regions`, `--max-mb N` | as for `memdiver.ssh`. The read-only mappings are always read as well, within their own `--max-mb` budget |
| `--export json` | write `gocryptfs.json` (per process: stats, reason, rows. Key hex only for proven rows) |
| `--export-unverified` | also export the key of rows that are not proven |

## Examples

```bash
vol -p "$P" -f run_0001/memslicer.msl memdiver.gocryptfs --vault run_0001/cipher
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.gocryptfs --pid 11970 --vault ./vault_11970
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.gocryptfs
```

The tests used two Go 1.22.1 process slices, one for an AES-GCM vault and one for an XChaCha vault. Each run produced two verified rows, `content` and `eme-names`. Both key values matched the keys derived from the reference master key with HKDF. Each run took about 4 seconds on Volatility 3 versions 2.27.0 and 2.28.2.

On the public v2b Linux image, the plugin verified both derived keys for PID 11970 against that process's vault. Each run used a new Volatility cache. The runs took 97 to 115 seconds including symbol loading.

## Output Columns (Table Format)

The default terminal report groups the fields for each recovery record on labeled lines. Use `-r json` before the plugin name to get these columns.

`PID`, `Process`, `Role` (`content` or `eme-names`: the proven role, else the hint from the interface), `Cipher` (`aes-gcm`, `xchacha`, `aes`), `Interface`, `Concrete`, `Address` (the interface word), `KeyAddress` (the schedule or key), `Key` (hex), `Proven`, `Scope`, `Detail` (per vault the checks run and their results, the schedule encoding, the copy count).

## Limits

- 64-bit little-endian Go 1.18 or later only (the `go_itab` locator).
- AES-SIV vaults (64-byte content key) are not supported: their keys are `unverified`.
- A process without the Go module or without the wanted itabs gives no rows. The reason is logged.
- The tested inputs are Linux images and process slices of the Go gocryptfs program. The plugin needs the read-only mappings that contain Go runtime metadata. The Windows implementation, cppcryptfs, uses C++ and has a different memory layout. See [gocryptfs platform support](https://nuetzlich.net/gocryptfs/).
