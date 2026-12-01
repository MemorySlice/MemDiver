# memdiver.extract

## Description

Writes a per-process `.msl` slice from a full Linux memory image, so you can give one process to `memdiver.ssh`, `memdiver.wireguard_go`, `msl.verify` or MemDiver itself. You then need no multi-gigabyte image and no ISF. It is the Volatility front end of MemDiver's image-to-`.msl` extractor. The call `memdiver.sibling_diff --export-msl` also makes it.

The slice records the image sha256 and the pid in its provenance note, so the capture identity is the same as for other extracted slices. The plugin writes no share-class block. Share classes need the sibling group, so use `memdiver.sibling_diff --export-msl` for that.

## Requirements

A Linux image with symbols and MemDiver (`pip install memdiver`), imported only when the plugin runs. The plugin refuses a `.msl` input because it is already a slice.

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs to extract |
| `--comm NAME [NAME ...]` | process names (task comm, exact match). The result is a union with `--pid` |
| `--out FILE` | output file. Select exactly one process |
| `--out-dir DIR` | output directory for several processes: `<comm>.<pid>.msl` |
| `--group` | classify the share-class block against all selected processes (at least 2, otherwise refusal `group_needs_two`), so the written `.msl` set supports `frames=private` without the image |
| `--threads` | also write one MSL Thread Context block per thread (main thread first): the user registers the kernel saved at the top of each thread's kernel stack (`pt_regs`, x86_64), plus `fs_base` / `gs_base` from `task->thread`. Off by default, so the slice is then written exactly as before. You need it to learn thread-rooted pointer paths from extracted slices |

The plugin refuses an empty selection and never extracts every process. It never overwrites an existing file.

`frames=private` now works on image-extracted `.msl` files alone. When every input carries a share-class block, the blocks classify the frames and no image is reopened. Raw or mixed inputs still refuse with `frames_unavailable`. A set of self-only blocks (each naming only its own process) refuses with a hint to re-extract the members together. `memdiver image extract --share-pids PIDS` is the same classification from the MemDiver CLI.

Measured 2026-11-20 on capture v2b. The group was 4 Dropbear sessions extracted with `--group`. Private frames keep 475,136 of 9,846,784 bytes (4.83 %), and all 8 ground-truth key pages fall inside the private set.

## Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.extract --pid 10138 --out sshd.10138.msl
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.extract --comm dropbear --out-dir ./slices
vol -p "$P" -f sshd.10138.msl memdiver.ssh
```

## Output Columns (Table Format)

One row per file. The columns are `Status` (`written` or `refused`), `Code` (the refusal name, `-` when written), `PID`, `COMM`, `Path`, `Regions`, `Bytes` (file size), `SHA256` (of the file) and `Detail`. Refusal codes: `memdiver_not_installed`, `no_selection`, `pid_not_found`, `no_kernel`, `out_needs_one_process`, `no_output`, `output_exists`, `input_is_msl`, `image_not_a_file`, `group_needs_two`. Refusals are rows, not tracebacks.
