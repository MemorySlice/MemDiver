# memdiver.keyscan

## Description

A protocol-blind sweep for symmetric keys. It finds every AES-128/192/256 key whose whole encryption key schedule is stored beside it, in natural byte order or as 32-bit-swapped words. It also finds every ChaCha20 context whose cached key-stream block re-computes from the stored key. OpenSSL 3 provider contexts and libtomcrypt states are proven that way. OpenSSH `chacha_ctx` pairs keep no cached block, so they are reported `unverified`. HMAC midstates are not scanned, because they are not self-checking. 

It works without MemDiver (standard library and Volatility 3 only). It works on a `.msl` slice (no ISF) and on selected processes of a full Linux image.

## Proof wording

A proven row is memory-only proof class D: the key's own stored state re-computes from it. It says `live key, role unknown`. A live key of that algorithm is in that process, but the session, peer or direction it serves is not known. Keys that library self-tests use (`00 01 02 ...`, the SP 800-38A AES keys) are shown as `test-vector`, never as live. 

A ChaCha20 state whose structure is right but whose block is gone is `unverified` (`candidate key, role unknown`). `make validate` checks it on captures v2b and v2c under both trees. The server session processes prove the same ChaCha20 key halves that `memdiver.ssh` proves for them (see [VALIDATION.md](../VALIDATION.md)).

## Requirements

A `.msl` process slice, or a Linux image plus `--pid` and/or `--comm` and `-s <ISF dir>` like the other `memdiver.*` process plugins. Without symbols the plugin refuses with `no_kernel`. The plugin never sweeps every process. On a `.msl` slice `--pid` and `--comm` are ignored.

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to scan (image only) |
| `--comm NAME [NAME ...]` | process names (task comm, exact match). A union with `--pid` |
| `--all-regions` | also read non-writable mappings (default: writable only) |
| `--max-mb N` | read at most N MiB per process |
| `--max-seconds N` | stop scanning a process after N seconds (default 120, `0` = no limit). An `incomplete` row says how far it got |
| `--export json` | write the proven keys, with the key in hex, to `--export-file` |
| `--export-file FILE` | Path for `--export json`. A relative path starts in the current working directory. The default is `keyscan.json`. If the file exists, the plugin reports `output_exists`. |
| `--export-unverified` | also export unverified keys |

## Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.keyscan
vol -p "$P" -f samples/ssh_wolfssh_client.msl memdiver.keyscan --export json
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.keyscan --pid 10138
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.keyscan --comm sshd dropbear
```

Measured 2026-11-16 in staging runs. Volatility 2.27.0 and 2.28.2 gave identical results. `samples/ssh_libssh_client.msl` gives 5 proven keys and 1 test vector. `samples/ssh_wolfssh_client.msl` gives 2 proven keys (word-swapped). Each takes about 0.55 s. 

On capture v2b, sshd (pid 10138) gives 7 proven keys (4 ChaCha20 halves from the OpenSSL provider, 3 AES). Dropbear (pid 10052) gives 4 (libtomcrypt) and agetty gives none. The scan costs about 0.4 s per 10 MiB.

## Output Columns (Table Format)

The default terminal report groups the fields for each recovery record on labeled lines. Use `-r json` before the plugin name to get these columns.

`PID`, `Process`, `VA`, `Algorithm`, `Bits`, `Encoding`, `Fingerprint` (first 4 bytes in hex and the length, no row shows key bytes), `Status` (`proven`, `unverified`, `test-vector`, plus `summary`, `incomplete`, `written` and `refused`), `Proof`, `Copies` (raw copies of the key as stored, anywhere in the memory read), `Scope` (`process:<pid>` or `msl:<pid>`), `Detail`.

Each process ends with a `summary` row. Refusal codes: `no_kernel`, `no_selection`, `pid_not_found`, `comm_not_found`, `output_exists`, `export_failed`. Refusals are rows, not tracebacks.

## Export

`--export json` writes one document with, per process, the scan stats and the keys with `key_hex` (like `ssh_keys.json` of `memdiver.ssh`). Test-vector keys are exported with a flag.

## Limits

One slice can give a proven key. One slice cannot give an anchor plugin. A plugin that carries over to other images needs at least 2 dumps (see [Synthesis](../SYNTHESIS.md) and [How many dumps you need](../POINTER_PATHS.md#how-many-dumps-you-need)).
