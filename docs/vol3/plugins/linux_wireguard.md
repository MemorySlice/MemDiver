# linux.wireguard

[Try the worked example on a public capture](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md#example-4). See [Linux image setup](../USAGE.md#run-a-plugin-on-a-linux-memory-image) for the symbol directory and process-list check.

## Description

Lists WireGuard interfaces and peers of the in-kernel implementation and recovers their keys from memory alone. It walks every network namespace for `net_device` objects whose link ops are `wireguard`. It derives `wg_device` from the device private area. It locates the static identity with a self-validating test: a 64-byte block where `X25519(block[32:64])·G == block[0:32]`.

Recovered: interface private and public keys, peers, preshared keys, in-flight ephemeral private keys, endpoints, allowed IPs, listen port and handshake state. The plugin also recovers transport (send/receive) keys with their provenance. When a leftover data message proves them, it adds the packet evidence (`O_pkt`).

## Requirements

- A Linux kernel image with an ISF. The reference captures are x86_64.
- WireGuard struct offsets from the in-memory BTF, an exact built-in entry (60 x86_64 kernel entries from distribution module BTF), or `--offsets`.
- No crypto library. The X25519 ladder falls back to pure Python, and `cryptography` only speeds it up.

The default CLI view summarizes interfaces, peers, handshake state, and verification.
Add `--details` to append key values and structure provenance. Select `-r json`,
`-r csv`, or `-r pretty` before the plugin name for the flat rows. To save a
Wireshark keylog and transport JSON, add `--export keylog` after the plugin name. Use `-o out` before the plugin name to select the output directory.

## Options

| Option | Description |
|---|---|
| `--offsets FILE` | JSON with WireGuard module struct offsets (use the offset file supplied with the capture, if available) |
| `--export {keylog,showconf,json}` | write a Wireshark key log plus transport JSON, `wg showconf` files, or a JSON report |
| `--export-unverified` | also export material that is not proven (for transport keys: the key bytes of every direction in `wireguard.wg-transport.json`) |
| `--no-packet-residue` | skip `O_pkt`, the physical scan for WireGuard data messages that prove transport keys (saves about 2 s on a 4 GiB image. Every transport key is then `unverified`) |
| `--details` | include identity keys, transport state, and verification evidence in the default terminal report |
| `--verbose` | add a `Detail` column: offset provenance, counters, origin |
| `--btf-method {auto,symbols,both,off}` | as for `linux.dmcrypt` |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below). Default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps). Usable with `--dump-packets`. Default off |

## Examples

```bash
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.wireguard
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.wireguard --export showconf
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out linux.wireguard --export keylog
vol -p "$P" -s symbols --offline -f ubuntu.lime linux.wireguard --dump-packets wg_packets --dump-pcap wg.pcapng
```

## Output Columns (Table Format)

| Column | Description |
|---|---|
| `Interface`, `NetNS` | interface name and network namespace id |
| `ListenPort` | listen port |
| `LocalPrivate`, `LocalPublic` | the interface static key pair |
| `Peer`, `PSK`, `Ephemeral` | peer public key, preshared key, in-flight ephemeral private key |
| `Endpoint`, `AllowedIPs` | peer endpoint and allowed IPs |
| `HandshakeState`, `Slot` | handshake state, and the keypair slot a transport key came from |
| `LocalIndex`, `RemoteIndex`, `Initiator` | session indices and role |
| `SendKey`, `RecvKey`, `Birthdate`, `Valid` | transport keys and their provenance |
| `Verified` for a keypair row | `O_pkt(recv+send)` when both directions are proven by packet residue, `O_pkt(recv)` or `O_pkt(send)` for one. `Detail` (with `--verbose`) then gives layout, counter, physical address and copies |
| `Status`, `Verified` | row status and the proof label |
| `Offset(V)` | virtual address of the structure |

## Exports

| Mode | Files |
|---|---|
| `keylog` | `wireguard.keylog` in Wireshark's WireGuard grammar (`LOCAL_STATIC_PRIVATE_KEY`, `REMOTE_STATIC_PUBLIC_KEY`, `LOCAL_EPHEMERAL_PRIVATE_KEY`, `PRESHARED_KEY`. The PSK line follows its ephemeral line. Without a resident ephemeral the PSK appears as a comment) and `wireguard.wg-transport.json` (per keypair `send_status`, `recv_status`, `send_evidence`, `recv_evidence`, with key bytes only for directions proven by `O_pkt`. All directions with `--export-unverified`) |
| `showconf` | `wireguard.<netns>.<ifname>.conf` in `wg showconf` format |
| `json` | `wireguard.json` (keypairs carry the same per-direction status and evidence) |

The kernel wipes ephemerals at session start, so an ephemeral key exists only while a handshake is in flight. The preshared key is reported `PSK:bound-to-proven-peer`. It sits in the handshake of a peer whose identity is proven. No memory-only oracle can judge the PSK itself, because transport keys do not prove it and the derivation needs the zeroed ephemerals. 

Transport keys are proven only when a data message sealed with them is still in memory. Otherwise they stay `unverified`. The Wireshark key log has no transport-key type and is unchanged.

`memdiver wireguard decrypt-pcap` decrypts a wire capture with the transport keys of `wireguard.wg-transport.json`. It writes the inner IP packets to a pcap. See [WireGuard transport decryption](../../quickstart/cli.md#wireguard-transport-decryption).

```bash
memdiver wireguard decrypt-pcap capture.pcap out/wireguard.wg-transport.json -o out/decrypted.pcap
```

## Packet export (`--dump-packets`, `--dump-pcap`)

Exports every WireGuard data message whose Poly1305 tag verified under a transport key the plugin reports as `proven` (`O_pkt`). It exports every verifying copy, not only the lowest one that the `Verified` label names. Each packet carries its physical address (`location.phys`, the O_pkt scan's layer), the direction (`send`/`recv`), a key label (interface, netns, `wg_peer` address, slot) and the key's SHA-256 fingerprint. With both tunnel ends in one image, a message verifies under the sender's send key and the receiver's receive key. It is then one packet with both labels in `keys`.

Times: the key's birth is `noise_symmetric_key.birthdate` (CLOCK_BOOTTIME ns). It is converted to wall time as boottime + `tk_core.timekeeper.offs_real` - `offs_boot`. `packets.json` lists each peer's `wg_peer.walltime_last_handshake` (CLOCK_REALTIME). The kernel keeps no per-packet time, so each packet timestamp is the key's birth plus its order times 1 µs.

One extra row per option follows the table: `Slot` `packet-export` or `pcap-export`, `Status` `written` or `refused`, `Verified` the path, packet count and reason. 

Framing and timestamps are synthetic. The plugin never reads a pcap, and an export is never a verification input. Nothing is ever overwritten (an existing `packets.json` / `<n>.bin` in `DIR` or an existing `FILE` is refused). No key byte reaches an export file, because keys are named by the first 8 hex digits of their SHA-256.
