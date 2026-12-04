# memdiver.wireguard_go

[Try the worked example on a public capture](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md#example-2). See [Linux image setup](../USAGE.md#run-a-plugin-on-a-linux-memory-image) for the symbol directory and process-list check.

## Description

Recovers keys of userspace WireGuard: the `wireguard-go` daemon and programs built on its `device` package (Tailscale, wireguard-android, wireguard-apple). Rows:

| Kind | Proof |
|---|---|
| `static-private` | `oracle:x25519-pubkey`: `X25519(private)·G` equals the public key stored right after it |
| `peer-public` | `oracle:x25519-dh-consistency`: `X25519(static_private, remoteStatic) == precomputedStaticStatic` |
| `ephemeral-private` | `oracle:noise-chaining-key` when the handshake is in `initiationCreated` (chaining key recomputed), else `unverified` |
| `preshared` | `oracle:noise-chaining-key` in a `responseCreated` handshake. `bound:peer-handshake` when bound to a proven peer of a trusted handshake. Else `unverified` |
| `send`, `receive` | `oracle:packet-residue` (`O_pkt`, as for `linux.wireguard`) when a WireGuard data message in the same process's memory reproduces the key's ChaCha20-Poly1305 tag. Else `unverified`. `Detail` starts with a stable label (`O_pkt(recv+send)`, `O_pkt(send); recv:unverified (no packet residue found)`), then form, counter, address and copies. Absence of residue is never evidence against a key |

A peer counts as trusted only with the device back-pointer and the mac1-key adjacency. `rejected` appears only for a trusted structure that contradicts its own proof.

To save a Wireshark keylog and transport JSON, add `--export keylog` after the plugin name. Use `-o out` before the plugin name to select the output directory.

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs (default on an image: `wireguard-go`, `tailscaled`, `com.wireguard*`) |
| `--all-regions`, `--max-mb N` | as for `memdiver.ssh` |
| `--details` | show Base64 values, keypair state, packet evidence, and recovery provenance in the text report |
| `--no-fallback` | skip the layout-free adjacency search for handshakes that no `Peer.device` back-pointer reaches |
| `--export {json,showconf,keylog}` | `wireguard_go.json`, `wireguard_go.<pid>.<n>.conf`, or `wireguard_go.keylog` plus `wireguard_go.wg-transport.json` (per keypair `send_status`, `recv_status`, `send_evidence`, `recv_evidence`, `status`, `verified`). Key bytes are written only for proven directions, or for all of them with `--export-unverified` |
| `--no-packet-residue` | skip `O_pkt`, the search for data messages that prove transport keys (every transport key is then `unverified`) |
| `--export-unverified` | also export material that is not proven |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below). Default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps). Usable with `--dump-packets`. Default off |

## Examples

```bash
vol -p "$P" -f samples/wireguard_go_initiator.msl memdiver.wireguard_go
vol -p "$P" -f samples/wireguard_go_psk.msl -o out memdiver.wireguard_go --export keylog
vol -p "$P" -f wg.msl memdiver.wireguard_go --dump-packets wg_packets --dump-pcap wg.pcapng
```

`memdiver wireguard decrypt-pcap` decrypts a wire capture with the exported transport keys. It reads `wireguard_go.wg-transport.json` (`--export keylog`) or `wireguard_go.json` (`--export json`) and writes the inner IP packets to a pcap. See [WireGuard transport decryption](../../quickstart/cli.md#wireguard-transport-decryption).

```bash
memdiver wireguard decrypt-pcap capture.pcap out/wireguard_go.wg-transport.json -o out/decrypted.pcap
```

## Output

The default `quick` renderer summarizes the recovered material and verification. Add
`--details` to see the individual records. Both views list the actual paths of
completed exports. Select `-r json`, `-r csv`, or `-r pretty` before the plugin name
to get the flat table.

### Flat table columns

`PID`, `Process`, `Kind`, `Key`, `Peer`, `Slot`, `LocalIndex`, `RemoteIndex`, `Address`, `Copies`, `Proven`, `Locator`, `Scope`, `Detail`.

## Packet export (`--dump-packets`, `--dump-pcap`)

Exports every WireGuard data message in the process whose tag verified under a transport key proven by `O_pkt`. Every verifying copy is exported. Each packet has its virtual address and layer, the PID and process, the direction (`send`/`recv`) and a key label (`Peer` address, slot). For times, the key's birth is `Keypair.created` (a Go `time.Time`: wall clock plus the monotonic reading since process start). `packets.json` lists each peer's `lastHandshakeNano` (Unix ns). Each packet timestamp is the key's birth plus its order times 1 µs.

One extra row per option follows the table: `Kind` `packet-export` or `pcap-export`, `Copies` the packet count, `Proven` `written` or `refused`, `Locator` the option, `Scope` the path, `Detail` the reason. Framing and timestamps are synthetic. No pcap is ever read. An export is never a verification input. Nothing is ever overwritten (an existing `packets.json` / `<n>.bin` in `DIR` or an existing `FILE` is refused). No key byte reaches an export file, because keys are named by the first 8 hex digits of their SHA-256.
