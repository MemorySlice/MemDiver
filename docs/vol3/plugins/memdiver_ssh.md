# memdiver.ssh

## Description

Recovers SSH session keys from processes and proves them from memory. It reads the writable mappings of the selected processes, locates implementation-specific structures, and reports encryption keys, IVs and MAC keys per direction. Keys are graded in tiers:

| Tier | Meaning | `Proven` |
|---|---|---|
| A | The exchange secret `K`, hash `H` and `session_id` are in memory, and at least two RFC 4253 keys derived from them are found in the same memory. Paramiko drops its `K` int at NEWKEYS, so the encoded `K` that its exchange-hash input left resident is tried first | `oracle:ssh-kdf-consistency` |
| B | OpenSSH `newkeys`/`sshenc` structure is valid and client and sshd agree per direction, but `K` is wiped | AES keys and HMAC-SHA2 keys `oracle:derived-state` (schedule or midstates resident in the process). ChaCha keys `oracle:derived-state` (cached key-stream block of both halves) or `oracle:packet-residue` (a leftover packet). IVs `unverified` |
| C | An AES schedule or a ChaCha20 state pair is resident (Dropbear, libssh2) | AES keys `oracle:derived-state`. ChaCha keys `oracle:derived-state` or `oracle:packet-residue`, as for B. A Dropbear server's AES-CTR key in its `key_context` (`ses.keys`) gets its direction and a MAC-key row (proven memory-only, e.g. `oracle:packet-residue`) |
| C, bound | A process with no `K` of its own (a Paramiko server after NEWKEYS, a Dropbear session) holds a key that another process **of the same run** proves by Tier A. C/D are cipher state (AES schedule, ChaCha20 blocks, or an unbound tier C row). E/F are bytes present, only for a session whose C or D is bound | `peer-bound:<pid>` (the proving process). The row takes that key's letter and direction. It is never a KDF proof in this process |

Implementations, clients and servers: OpenSSH (`ssh` client, `sshd` server), Dropbear (`dropbear` server, `dbclient`), libssh, wolfSSH, Paramiko and Go `x/crypto/ssh`.

## Requirements

A `.msl` process capture, or a Linux image (with ISF) plus `--pid` and/or `--comm`. Without either on an image, the plugin scans every task named like an OpenSSH, Dropbear or wolfSSH server (`sshd`, `sshd-session`, `sshd-auth`, `dropbear`, `wolfsshd`) or an OpenSSH/Dropbear client (`ssh`, `dbclient`, `scp`, `sftp`). A program built on an SSH library runs under its own name. Only `--pid` or `--comm` selects it. Paramiko clients and servers run as `python3`, and a libssh program runs under its program name.

`--export keylog` and `--export wireshark` without `--pid` or `--comm` scan every process of the image instead, so such library programs are exported too. A process whose memory holds no SSH identification string or KEX name is skipped after the read. A log line says that every process is scanned. `--export json` keeps the default selection.

The plugin needs no MemDiver and no crypto library, because `hashlib` does the key derivation.

## Options

| Option | Description |
|---|---|
| `--pid PID [PID ...]` | process IDs |
| `--comm NAME [NAME ...]` | process names (task `comm`, exact match), instead of the default set. With `--pid` the result is a union. Default off (the default selection is unchanged) |
| `--implementation {auto,openssh,dropbear,libssh,wolfssh,paramiko,go}` | only run the locators of one implementation |
| `--all-regions` | also read non-writable mappings |
| `--max-mb N` | read at most N MiB per process |
| `--show-unbound` | also list AES schedules that no SSH structure binds (tier C) |
| `--export {json,keylog,wireshark}` | `ssh_keys.json`, `ssh_keys.newkeys.log` in the OpenSSH keylog-patch `NEWKEYS` format, or `ssh_keys.wireshark.log` for Wireshark's SSH dissector (see Wireshark export below) |
| `--export-unverified` | also export keys that are not proven |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below). Default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps). Usable with `--dump-packets`. Default off |

## Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
vol -p "$P" -f samples/ssh_wolfssh_client.msl -o out memdiver.ssh.SSHKeys --export keylog
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --pid 11559
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --comm sshd dropbear ssh python3 --pid 11587
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --dump-packets ssh_packets --dump-pcap ssh.pcapng
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --pid 11587 --export wireshark
tshark -r capture.pcap -o ssh.keylog_file:out/ssh_keys.wireshark.log -d tcp.port==2200,ssh -Y ssh
```

## Both ends of a connection (`peer-bound`)

Run both processes of a connection in one run (`--comm` / `--pid`). A process that proves its own keys (Tier A) is left as it is. A process without a `K` of its own is read once more. Examples are a Paramiko server after NEWKEYS whose encoded `K` is gone, and a Dropbear session.

The plugin looks for every key C-F that another process of the run proves by Tier A. C/D must be an unbound tier C row of that key, or the key as cipher state (its AES schedule or ChaCha20 cached blocks, derived state). E/F (the MAC keys) are bound only when their bytes are present and the same session's C or D was bound.

A bound row takes the proven key's letter, direction and algorithm, stays tier C and says `peer-bound:<pid>`.

Its `Detail` names the proving process and what is resident here. This is the derived-state evidence, or the copies of the MAC key, e.g. `1 CPython bytes object (free)` for a freed pymalloc block. It is never a KDF proof in this process. Keys that a structure already binds (OpenSSH tier B, Dropbear ChaCha and AES-CTR `key_context` halves) are not touched. The default selection (no Paramiko or libssh process) binds nothing, so its output is unchanged.

## Output Columns (Table Format)

`PID`, `Process`, `Implementation`, `Tier`, `Direction`, `Kind` (key, IV or MAC with a letter A-F where applicable), `Cipher`, `KeyHex`, `Length`, `Address`, `Copies`, `Proven`, `Scope` (`process:<pid>`, `msl:<pid>` or `physical`), `Detail`. The `Detail` column says whether the plugin read the lengths and algorithm names from memory (negotiated) or inferred them.

## Packet export (`--dump-packets`, `--dump-pcap`)

Exports every SSH binary packet whose tag verified under a proven key row (any `Proven` value but `unverified`/`rejected`). `chacha20-poly1305@openssh.com` keys are checked by their Poly1305 tag (as on the wire, or Dropbear's in-place decrypted form). `hmac-sha2-256` MAC keys are checked by a plaintext packet with its tag, or by a ciphertext decrypted with one of the process's AES keys.

Each packet carries its virtual address and layer, the PID and process, and the row's direction (`c2s`/`s2c`). It also carries a session named by the fingerprints of the process's proven c2s/s2c keys, so the client and the server of one connection are one session.

Times are read only where the structure is anchored. For OpenSSH 9.6 this is `session_state.rekey_time` (`monotime()` seconds = CLOCK_BOOTTIME, set at the key exchange). For Dropbear 2022.83 it is the three equal monotonic-second fields beside `ses.keys` (session start / last key exchange). On a Linux image they get a wall time through `tk_core.timekeeper.offs_real`.

A `.msl` slice has no kernel, so they stay boot-relative and the export says so.

In the pcapng each session is one synthetic TCP stream. It carries the decrypted binary packets after one synthetic identification string per direction (not from memory, labelled), so Wireshark shows the message codes. Ciphertext and tag stay in `<n>.wire.bin`.

One extra row per option follows the table: `Kind` `packet-export` or `pcap-export`, `Length` the packet count, `Proven` `written` or `refused`, `Scope` the path, `Detail` the reason.

Framing and timestamps are synthetic. No pcap is ever read. An export is never a verification input. Nothing is ever overwritten (an existing `packets.json` / `<n>.bin` in `DIR` or an existing `FILE` is refused). No key byte reaches an export file, because keys are named by the first 8 hex digits of their SHA-256.

## Wireshark export (`--export wireshark`)

Writes `ssh_keys.wireshark.log` (mode 0600) in the format of Wireshark's `ssh.keylog_file` preference: one `<KEXINIT cookie> SHARED_SECRET <K>` line per cookie. It writes lines for every shared secret `K` that a Tier A proof stands on (`oracle:ssh-kdf-consistency`: keys re-derived from `K`, `H` and `session_id` are in the same memory). The session's 16-byte `SSH_MSG_KEXINIT` cookie must also be **located** in the same process from the implementation's own layout:

| Implementation | Cookie source |
|---|---|
| libssh | `ssh_crypto_struct.server_kex` / `client_kex` (`struct ssh_kex_struct`), the two structs right before the elected `kex_methods[]`. Each side counts only when its offered name lists contain the elected kex, host-key and cipher names |
| Paramiko | `Transport.local_kex_init` / `remote_kex_init`: live bytes objects holding one whole KEXINIT payload. They are referenced from the same attribute storage as the proven `K` int or, after NEWKEYS (the proof from the encoded `K`), as the proven `H` bytes object. A KEXINIT that Paramiko already freed is referenced by nothing and gives no cookie (on v2b, one of the [test captures](../VALIDATION.md#test-captures), each Paramiko client still holds its own, client-side one) |

`K` is proven. The cookie is only Wireshark's lookup key (it looks the server's cookie up first, then the client's). A wrong cookie matches no session in the capture, so it can make Wireshark decrypt nothing, never decrypt wrongly.

`K` is written as Wireshark parses it (packet-ssh.c `ssh_keylog_hash_write_secret`). This is the encoding that entered `H` without its 4-byte length: the mpint body (with its 0x00 sign byte) for DH/ECDH/curve25519, and the raw string for the sntrup761/mlkem768 hybrids. So Wireshark hashes exactly the proven `K`. Wireshark re-derives the session keys from `K` and the key exchange in the capture. It takes no session keys.

The plugin writes no line in three cases.

The first case is a proven `K` whose cookie is not located (Go `x/crypto/ssh`, wolfSSH and a resident OpenSSH `K` keep no cookie after the key exchange). The second is a `K` longer than Wireshark's 512 bytes. The third is a session whose process holds no `K` at all (OpenSSH and Dropbear free or zero it after the key exchange, and a Paramiko server whose encoded `K` is gone).

Their Tier B/C or `peer-bound` session keys are in the other exports.

The client of such a session usually has the line, because Wireshark decrypts the connection from either end's `K`.

The table gets one `wireshark-secret` row per proven `K` (`Length` the K bytes, `Address` the first cookie, `Copies` the cookie count, `Proven` `exported` / `not-exported`, `Detail` the K fingerprint `sha256:<16 hex>` and the cookies with their addresses). It also gets one `wireshark-export` summary row (`Length` the line count, `Scope` the file) that counts the processes holding session keys without a resident `K`.

Rows carry the fingerprint, never `K`.

Comment lines start with `# `, which Wireshark skips.

The plugin reads no pcap. `K` and the cookie come from memory, and the capture is only what Wireshark decrypts afterwards. `--export` takes one format per run.
