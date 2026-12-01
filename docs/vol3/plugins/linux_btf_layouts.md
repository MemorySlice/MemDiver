# linux.btf_layouts

## Description

Reads the kernel's own in-memory BTF and lists the layouts of module structures (default set: WireGuard, `dm_crypt`, `dm_mod`). `linux.wireguard`, `linux.dmcrypt` and `linux.ecryptfs` use the same code when they need offsets. The result is **trusted only when it comes from the `btf_modules` symbol walk with all cross-checks passing**. A result found only by scanning for BTF headers is shown for information and never trusted.

## Options

| Option | Description |
|---|---|
| `--module NAME` | module whose BTF to read (`vmlinux` for the base BTF) |
| `--struct NAME [NAME ...]` | struct names (default: the plugin set) |
| `--method {auto,symbols,scan,both}` | `symbols` = walk, `scan` = BTF header scan, `auto` = walk else scan, `both` = both must agree |
| `--export` | write `btf_offsets.<module>.json`, accepted by `--offsets` of the other plugins |

## Example

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.btf_layouts --module wireguard --export
```
