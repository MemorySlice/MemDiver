# linux.dmcrypt

[Try the worked example on a public capture](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md#example-3). See [Linux image setup](../USAGE.md#run-a-plugin-on-a-linux-memory-image) for the symbol directory and process-list check.

## Description

Lists active dm-crypt devices and recovers each volume key from memory. It walks the device-mapper structures and finds the `crypt_config` of every `crypt` target (a kernel-module type with no ISF entry). It reads the raw key out of the key material in the crypto transform: the expanded AES key schedule, or the Serpent or Twofish context. AES, Serpent and Twofish are supported in XTS and CBC mode, with the IV modes `plain64`, `plain`, `plain64be` and `essiv:<hash>`. With the LUKS2 keyring path the kernel wipes `crypt_config.key` after setup. For this reason the transform is the source of truth.

Handles LUKS1, LUKS2 and VeraCrypt volumes opened through dm-crypt. Cipher strings in the kernel-API form `capi:<chain>(<cipher>)-<iv>` are accepted. A VeraCrypt cascade (for example AES-Twofish-Serpent) opens as stacked dm-crypt devices, one per cipher. The plugin links the layers and proves the whole chain at once (see the proof labels below). Rows stay one per device.

## Requirements

- A Linux kernel image and its ISF. The reference captures are x86_64 (4-level and 5-level paging). AArch64 works only through a third-party Volatility fork.
- Offsets for `crypt_config` and the device-mapper core. An explicit
  `--offsets` file takes precedence. Otherwise, the plugin uses validated
  BTF from the capture when available, then the built-in table. A guessed
  offset on the key path prevents a proven result.
- No crypto library. For the page-cache proof the plugin needs the loop or block device pages to be resident.

To save a dmsetup table, add `--export dmsetup` after the plugin name. With
`--nosymbols`, use `--export masterkey` to save recovered key material. Use `-o out` before the plugin name to select the output directory.

## Options

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with `crypt_config` (and optional dm core) member offsets (use the offset file supplied with the capture, if available) |
| `--export {masterkey,dmsetup,json,cryptsetup}` | write raw key files or `dmsetup` lines (both proven keys only), a JSON report, or open scripts |
| `--export-unverified` | with `--export masterkey` or `dmsetup`, also write keys that are not proven (each `dmsetup` line then follows a `# status: <name> <status> (<oracle>)` comment) |
| `--verbose` | include driver and check details for each mapping. Structured output adds the `Status`, `Driver`, `Detail`, `O2`, and `O3` columns |
| `--btf-method {auto,symbols,both,off}` | module struct offsets from in-memory BTF: `auto`/`symbols` = walk only. `both` = walk plus a physical header scan that must agree. `off` = table or `--offsets` only |
| `--nosymbols` | do not walk device-mapper: scan physical memory for AES key schedules and Serpent/Twofish contexts, pair them, and prove them against LUKS headers found in memory (see below). Runs with or without a matching ISF |
| `--nosymbols-max-bytes N` | with `--nosymbols`, scan at most `N` bytes of physical memory (default 0 = all) |

## Without symbols: `--nosymbols`

When the device-mapper structures cannot be walked (no ISF for the kernel, an ISF without the `dm_mod`/`dm_crypt` types, wrong offsets), `--nosymbols` recovers keys from the physical layer alone. The plugin warns with this suggestion whenever the walk is impossible or no symbol table matched.

1. Every 4-byte-aligned AES-128/192/256 encryption schedule in physical memory is found (MemDiver's numpy finder when it is importable, a standard-library prefilter otherwise. Both give the same hits). `O1` is checked on each: the whole kernel `crypto_aes_ctx` (`O1:schedule`) or only `key_enc` (`O1:key_enc`). Serpent and Twofish contexts are found by the same pass.
2. Schedules are paired. XTS halves are paired by the fixed distance inside the driver context (x86 AES-NI: tweak at 0, data at 496. arm64 CE: data at 0, tweak at 488. Two packed contexts 484 bytes apart with the half order unknown). ESSIV is paired as a data key plus a schedule whose key is the SHA-256 of it. Serpent and Twofish XTS halves live in two separate transforms. The plugin tries same-cipher pairs against a resident LUKS header's digest instead (at most 64 PBKDF2 runs per header).
3. LUKS1/LUKS2 headers in physical memory (page-cached by `cryptsetup open`) are parsed. The candidates that fit each header's cipher and key size are tested against its digest (`O2`, at most 64 PBKDF2 runs per UUID). A match is `proven` and the row carries the header UUID.

Output has the same columns.

The first row is `mode: nosymbols` with the scan summary in `Source`. The next rows are one row per resident LUKS header (named `luks<N>-<uuid prefix>`: `proven`, or `none` with the reason). Then comes every XTS/ESSIV pair that no header accepted (`nosym-xts-<n>`, `nosym-essiv-<n>`) as `unverified:nosymbols`. VeraCrypt and plain dm-crypt have no header digest. The page-cache proof (`O3`) needs the kernel structures. Their keys are therefore never `proven` in this mode.

They appear among the unverified rows next to other XTS users (fscrypt per-file keys, for example). `Offset(V)` is the physical address of the first schedule (or of the header). Only `--export masterkey` (proven keys, and `--export-unverified` adds the rest) and `--export json` work, because `dmsetup`/`cryptsetup` need the dm table.

## Examples

```bash
# Every device, its key and proof
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.dmcrypt

# No usable symbols: keys from the physical layer, LUKS keys proven by their header digest
vol -p "$P" -f ubuntu.lime linux.dmcrypt --nosymbols --verbose

# Verification report and lines byte-compatible with `dmsetup table --showkeys`
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.dmcrypt --export dmsetup --verbose

# Per device: a raw key file and a cryptsetup open script
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.dmcrypt --export cryptsetup
```

With symbols, `--verbose` in the default `vol` renderer shows a verification summary, mapping parameters, and a detailed block for each mapping with its recovered key. Structured renderers such as `-r json` and `-r csv` expose the columns below.

## Output Columns (Table Format)

| Column | Description |
|---|---|
| `Name`, `UUID`, `DM` | dm device name, dm UUID, `major:minor` |
| `Target` | target type (`crypt`) |
| `Cipher`, `IV`, `SectorSize` | cipher string, IV mode, sector size |
| `Device` | underlying device |
| `KeySize`, `Key` | key length in bytes and the key in hex |
| `Source` | where the key came from (for example `tfm-schedule`) |
| `Oracle` | the proof label, for example `O1+O2+O3:luks-digest+xfs` |
| `Offset(V)` | virtual address of the `crypt_config` |

The proof label records the checks that passed.

- **O1, transform state.** Verify the AES key schedule against the candidate
  key, or rebuild the captured Serpent or Twofish context. The label
  distinguishes a complete AES context from an encryption-only schedule.
- **O2, LUKS digest.** Compare the candidate's PBKDF2 digest with the digest
  in the resident LUKS header for this device.
- **O3, page cache.** Decrypt a backing-device unit and compare it with
  resident plaintext. If the first unit is available, a validated filesystem
  header can also provide evidence.

For a cascade, the plugin decrypts the bottom layer's ciphertext through
each layer in order. A successful check can prove all layers. The label
includes the chain depth, for example `O1+O3:pagecache-pair:cascade(3)`.
A mismatch gives `conflict:pagecache` when the check cannot identify which
layer is wrong. If a layer lacks a key, the other layers can report
`unverified:partial-key`.

The verbose `Status` column distinguishes proven, unverified, conflict,
rejected, and no-key results. The `Detail` column explains the evidence
or refusal. A partial key can lack bytes such as an IV seed or MAC key
that the transform does not hold. It takes an O2 or O3 pass on a full-length
candidate to prove such a key. A page-cache conflict can occur when a
dirty plaintext page has a stale backing page.

## Exports

| Mode | File | Content |
|---|---|---|
| `masterkey` | `dmcrypt.<name>.masterkey` | raw key, proven keys only |
| `dmsetup` | `dmcrypt_dmsetup.txt` | one `dmsetup table --showkeys` line per proven device (`--export-unverified`: every device, unproven ones after a `# status:` comment) |
| `json` | `dmcrypt.json` | full report including the `o3` field |
| `cryptsetup` | `<stem>.volume-key`, `<stem>.open.sh` | LUKS: `cryptsetup open --type luksN --volume-key-file`. Plain: `--type plain`. VeraCrypt: a `dmsetup create` replay, because tcrypt needs the header password |

```{note}
A LUKS2 `dmsetup` line refers to its key by keyring name (`:64:logon:cryptsetup:<uuid>-d0`) instead of hex. To replay it, load the recovered master key into the keyring under exactly that name first. The `cryptsetup` export does not have this problem. On containers, VeraCrypt replay also needs `DM_DISABLE_UDEV=1`.
```
