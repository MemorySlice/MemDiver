# memdiver wireguard decrypt-pcap: WireGuard Transport Decryption with Keys from Memory

`memdiver wireguard decrypt-pcap` decrypts the transport messages of a WireGuard wire capture with the transport keys that MemDiver's Volatility 3 plugins extract from memory, and writes the inner IP packets to a pcap that Wireshark opens directly.

## Purpose

Wireshark decrypts WireGuard transport data only when its key log holds the ephemeral private key of the handshake. A finished handshake zeroes that key, while the send and receive keys of the session stay in memory. `linux.wireguard` and `memdiver.wireguard_go` export those transport keys; this command applies them to the capture. It is a step outside Wireshark: Wireshark has no setting for WireGuard transport keys.

## Requirements

- Python 3.8 or later.
- The `cryptography` package (ChaCha20-Poly1305). MemDiver depends on it, so `pip install memdiver` provides it; on its own, `pip install cryptography`.
- MemDiver: `pip install memdiver` installs the command.

## Location

- Code: `memdiver.core.decryption_helper.wireguard` (`core/decryption_helper/wireguard/`): capture input, key exports, decryption, counts.
- Command line surface: `memdiver.cli._wireguard_decrypt_pcap` (`memdiver wireguard decrypt-pcap`).
- `tools/wireguard/decrypt_pcap.py`: a thin wrapper for checkouts. It takes the same arguments, prints the same output and returns the same exit status as the command. It runs the MemDiver of the checkout it ships in.

## Inputs and Output

| Argument | Content |
|---|---|
| `capture` | Wire capture of the WireGuard underlay: pcap or pcapng; Ethernet, Linux cooked v1/v2 or raw IP; IPv4 or IPv6 |
| `key_export` | `wireguard.wg-transport.json` (`linux.wireguard --export keylog`), `wireguard_go.wg-transport.json` (`memdiver.wireguard_go --export keylog`), or `wireguard_go.json` (`memdiver.wireguard_go --export json`) |
| `-o`, `--output` | pcap of the decrypted inner IP packets: LINKTYPE_RAW, the timestamp of each wire packet, WireGuard's zero padding removed, keepalives skipped |

Exit status: 0 when packets were decrypted, 1 when none was (the reason goes to stderr: no transport key in the export, no matching receiver index in the capture, or no valid tag), 2 for an unusable input (for example the Wireshark `.keylog` instead of the `.wg-transport.json`).

The command prints counts per receiver index, never key bytes.

## Usage

```bash
# Transport keys of kernel WireGuard (plus the Wireshark key log) from a memory image
mkdir -p out
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f memory.lime -o out linux.wireguard --export keylog

# Decrypt the capture with them
memdiver wireguard decrypt-pcap capture.pcap out/wireguard.wg-transport.json -o out/decrypted.pcap

# Open the inner packets
wireshark -r out/decrypted.pcap
```

For wireguard-go, run `memdiver.wireguard_go --export keylog` and pass `out/wireguard_go.wg-transport.json`.

## Example Output

The wireguard-go initiator sample of this repository (`samples/`), with the keys `memdiver.wireguard_go --export keylog` wrote to `out/initiator/`:

```bash
# Decrypt the transport messages with the transport keys from memory
memdiver wireguard decrypt-pcap samples/wg_initiator_20260808_125548.pcap \
    out/initiator/wireguard_go.wg-transport.json -o out/initiator/wg_initiator_decrypted.pcap
```

```
WireGuard messages: initiation 2, response 2, transport 327
transport packets decrypted: 279 of 327 (0 keepalive(s))
inner packets: ICMP 271, UDP 8
  receiver 0x36aa5c6f: 140 of 140
  receiver 0x3d116496: 139 of 139
  receiver 0x22c38ab7: 0 of 23
  receiver 0xc96ab469: 0 of 25
wrote 279 decrypted packet(s) to out/initiator/wg_initiator_decrypted.pcap
```

Receiver indices with `0 of N` belong to sessions whose keys were no longer in memory. Measured results on the reference captures: kernel WireGuard (v2f) 482 of 1661, wireguard-go (v2g) 490 of 1661; see [vol3plugins/VALIDATION.md](../../vol3plugins/VALIDATION.md) entries 2 and 4 and [samples/README.md](../../samples/README.md).

## Method

A type-4 message is `type (1) | reserved (3) | receiver index (4, LE) | counter (8, LE) | ciphertext + Poly1305 tag`. The receiver index selects the keys: the receiver's receive key (its local index) and the sender's send key (its remote index) both open it. The nonce is four zero bytes followed by the counter; there is no associated data. Only packets whose tag verifies are written.

In a checkout, `python tools/wireguard/decrypt_pcap.py` replaces `memdiver wireguard decrypt-pcap` in these commands.

Tests: `tests/test_wireguard_decrypt_pcap.py` (decrypter) and `tests/test_wireguard_decrypt_pcap_cli.py` (command and wrapper).
