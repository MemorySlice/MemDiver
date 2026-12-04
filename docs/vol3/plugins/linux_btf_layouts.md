# linux.btf_layouts

## Description

Reads the kernel's own in-memory BTF and lists the layouts of selected structures of **one kernel module per run**. It does not list all BTF types. The default module is `wireguard` (the kernel module `wireguard.ko`, not the userspace wireguard-go). Built-in struct sets exist for three modules:

| Module | Default structs |
|---|---|
| `wireguard` | `wg_device`, `wg_peer`, `noise_handshake`, `noise_keypair`, `noise_static_identity`, `noise_keypairs`, `noise_symmetric_key`, `cookie_checker`, `cookie`, `index_hashtable_entry`, `allowedips_node` |
| `dm_crypt` | `crypt_config` |
| `dm_mod` | `hash_cell`, `mapped_device`, `dm_table`, `dm_target`, `target_type`, `dm_dev` |

For any other module, and for `vmlinux`, give the struct names with `--struct`. Without `--struct` the plugin logs `no default structs` and prints no rows.

A module that is built into the kernel has no BTF of its own. Read its structs from the base BTF with `--module vmlinux --struct ...`. On the Ubuntu 6.8.0-136 capture `dm_mod` is built in, so `--module dm_mod` finds no BTF, but `--module vmlinux --struct mapped_device dm_table` works.

`linux.wireguard`, `linux.dmcrypt` and `linux.ecryptfs` use the same code when they need offsets. The result is **trusted only when it comes from the `btf_modules` symbol walk with all cross-checks passing**. A result found only by scanning for BTF headers is shown for information and never trusted.

## Options

| Option | Description |
|---|---|
| `--module NAME` | module whose BTF to read (default `wireguard`, `vmlinux` for the base BTF) |
| `--struct NAME [NAME ...]` | struct names (default: the built-in set of the module). Required for `vmlinux` and for modules without a built-in set |
| `--method {auto,symbols,scan,both}` | `symbols` = walk, `scan` = BTF header scan, `auto` = walk else scan, `both` = both must agree |
| `--export` | write `btf_offsets.<module>.json`, accepted by `--offsets` of the other plugins |

## Example

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.btf_layouts --module wireguard --export
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.btf_layouts --module dm_crypt
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.btf_layouts --module vmlinux --struct cred mapped_device
```
