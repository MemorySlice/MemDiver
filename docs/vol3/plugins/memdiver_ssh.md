# memdiver.ssh

[Try the worked example on a public capture](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md#example-1). See [Linux image setup](../USAGE.md#run-a-plugin-on-a-linux-memory-image) for the symbol directory and process-list check.

## Description

Recovers SSH session keys from processes and proves them from memory. It reads the writable mappings of the selected processes, locates implementation-specific structures, and reports encryption keys, IVs and MAC keys per direction. Keys are graded in tiers:

| Tier | Meaning | `Proven` |
|---|---|---|
| A | The exchange secret `K`, hash `H` and `session_id` are in memory, and at least two RFC 4253 keys derived from them are found in the same memory. Paramiko drops its `K` int at NEWKEYS, so the encoded `K` that its exchange-hash input left resident is tried first | `oracle:ssh-kdf-consistency` |
| B | OpenSSH `newkeys`/`sshenc` structure is valid and client and sshd agree per direction, but `K` is wiped | AES keys and HMAC-SHA2 keys `oracle:derived-state` (schedule or midstates resident in the process). ChaCha keys `oracle:derived-state` (cached key-stream block of both halves) or `oracle:packet-residue` (a leftover packet). IVs `unverified` |
| C | An AES schedule or a ChaCha20 state pair is resident (Dropbear, libssh2) | AES keys `oracle:derived-state`. ChaCha keys `oracle:derived-state` or `oracle:packet-residue`, as for B. A Dropbear server's AES-CTR key in its `key_context` (`ses.keys`) gets its direction and a MAC-key row (proven memory-only, e.g. `oracle:packet-residue`) |
| C, bound | A process with no `K` of its own (a Paramiko server after NEWKEYS, a Dropbear session) holds a key that another process **of the same run** proves by Tier A. C/D are cipher state (AES schedule, ChaCha20 blocks, or an unbound tier C row). E/F are bytes present, only for a session whose C or D is bound | `peer-bound:<pid>` (the proving process). The row takes that key's letter and direction. It is never a KDF proof in this process |

Implementations, clients and servers: OpenSSH (`ssh` client, `sshd` server), Dropbear (`dropbear` server, `dbclient`), libssh, wolfSSH, Paramiko and Go `x/crypto/ssh`.

### Fast mode (`--fast`)

By default the Tier A proof is exhaustive: every `(K, H, session_id)` candidate is expanded to the full 64 bytes of each key A–F and searched. `--fast` is an opt-in triage mode that is faster but not exhaustive:

- Candidates whose `H` or `session_id` length matches no known kex hash are dropped, and candidates with `session_id == H` (the first kex) go first.
- Each candidate is screened with only the first hash block of each of the six keys (6 hashes instead of the full expansion). These prefixes are searched aligned (normal and word-swapped) and in the window around the candidate's struct.
- Only candidates with a hit are fully derived and then checked by the same pipeline as the default proof, so every `oracle:ssh-kdf-consistency` row it reports is proven the same way.
- Once an exchange (`session_id`, `H`) is fully proven, further tuples of it are skipped. With one screening batch per process this rarely triggers.

Accepted losses: a key found only as its second 32-byte half (e.g. a lone `chacha20-poly1305` K1 copy) is missed; duplicate tuples of an already settled exchange give no extra rows; a rekey tuple whose `session_id` came from an earlier kex with a different hash size is dropped.

On the v2f traffic image (`--export wireshark`, all 69 processes, 32 analysed) the run took 80.1 s by default and 66.7 s with `--fast`, with `--view rows` output and `ssh_keys.wireshark.log` byte-identical to the default. Most of the remaining time is the candidate regex scans, the window search around structs and Volatility's VMA listing; `--comm` narrows the latter. Use the default for evidence and validation work, and `--fast` for triage on large images.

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
| `--fast` | faster, not exhaustive Tier A proof: screen each `(K, H, session_id)` candidate by the first hash block of its keys and skip exchanges already proven. May miss a key found only as its second half (see [Fast mode](#fast-mode---fast)). Default off (exhaustive proof) |
| `--export {json,keylog,wireshark}` | `ssh_keys.json`, `ssh_keys.newkeys.log` in the OpenSSH keylog-patch `NEWKEYS` format, or `ssh_keys.wireshark.log` for Wireshark's SSH dissector (see Wireshark export below) |
| `--export-unverified` | also export keys that are not proven |
| `--dump-packets DIR` | write every packet whose tag verified under a proven key: `<n>.bin` (plaintext), `<n>.wire.bin` (wire form) and `packets.json` (see Packet export below). Default off |
| `--dump-pcap FILE` | write the same packets as pcapng (synthetic framing and timestamps). Usable with `--dump-packets`. Default off |
| `--view {sessions,rows}` | `sessions` (the default): a tree grouped by SSH session, then endpoint process, then key, with short key fingerprints, plus the report file `ssh_keys.report.txt` (see Output below). `rows`: the flat table of one row per key with full key hex and the full `Detail` (see Output Columns below), and no report file. Use `rows` for scripts, `-r json` and `-r csv`. Both views write the same export files |
| `--full-keys` | sessions view: print the full key hex instead of the `first8…last4` fingerprint (`K2=first4…last4/K1=first4…last4` for a ChaCha20 key). Default off |
| `--no-report` | sessions view: do not write `ssh_keys.report.txt`. The `summary` node then keeps the long export notes and the tier legend. Default off |

## Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
vol -p "$P" -f samples/ssh_libssh_client.msl -r pretty memdiver.ssh.SSHKeys --full-keys
vol -p "$P" -f samples/ssh_libssh_client.msl -r json memdiver.ssh.SSHKeys --view rows | jq '.[] | select(.Proven != "unverified")'
vol -p "$P" -f samples/ssh_wolfssh_client.msl -o out memdiver.ssh.SSHKeys --export keylog
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --pid 11559
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --comm sshd dropbear ssh python3 --pid 11587
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --dump-packets ssh_packets --dump-pcap ssh.pcapng
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --pid 11587 --export wireshark
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --export wireshark --fast
vol -p "$P" -s symbols --offline -f ubuntu.lime -r pretty -o out memdiver.ssh.SSHKeys --no-report
tshark -r capture.pcap -o ssh.keylog_file:out/ssh_keys.wireshark.log -d tcp.port==2200,ssh -Y ssh
```

## Both ends of a connection (`peer-bound`)

Run both processes of a connection in one run (`--comm` / `--pid`). A process that proves its own keys (Tier A) is left as it is. A process without a `K` of its own is read once more. Examples are a Paramiko server after NEWKEYS whose encoded `K` is gone, and a Dropbear session.

The plugin looks for every key C-F that another process of the run proves by Tier A. C/D must be an unbound tier C row of that key, or the key as cipher state (its AES schedule or ChaCha20 cached blocks, derived state). E/F (the MAC keys) are bound only when their bytes are present and the same session's C or D was bound.

A bound row takes the proven key's letter, direction and algorithm, stays tier C and says `peer-bound:<pid>`.

Its `Detail` (`--view rows`) names the proving process and what is resident here. This is the derived-state evidence, or the copies of the MAC key, e.g. `1 CPython bytes object (free)` for a freed pymalloc block. It is never a KDF proof in this process. Keys that a structure already binds (OpenSSH tier B, Dropbear ChaCha and AES-CTR `key_context` halves) are not touched. The default selection (no Paramiko or libssh process) binds nothing, so its output is unchanged.

## Output

By default (`--view sessions`) the plugin prints a tree with one node per SSH session. The keys that the two ends of a connection hold are joined into one session, even when the ends are different processes or implementations (for example a Paramiko client and its Dropbear server). The table holds short fingerprints only. The full key hex, every address and the full proof text are in the report file `ssh_keys.report.txt` (see Report file below).

The sample below is an excerpt of a real run on the v2f image (an OpenSSH client and server with `chacha20-poly1305@openssh.com`), `-o out` and `--export wireshark`, under `-r pretty`. `...` marks rows left out.

```text
    | Session |                        Endpoint | Tier |       Key |            Cipher |                     Value |        Address |         Proof |                                      Where
*   |      #1 |   openssh 10000 ↔ openssh 10137 |    B |   session | chacha20-poly1305 |                       N/A |            N/A |         state |                                        N/A
**  |         |               ssh/openssh 10000 |    B |  endpoint |               N/A |                       N/A |            N/A |         state |    newkeys[] 0x5afd2bc41988; no resident K
*** |         |                                 |    B |   s2c key |                   | K2=6400…9660/K1=d75c…1b74 | 0x5afd2bc504b0 |         state |
...
*   | summary |                             N/A |  N/A |   summary |               N/A |                       N/A |            N/A |           N/A |                                        N/A
**  |         |                                 |  N/A |      note |               N/A |                       N/A |            N/A |           N/A |         wireshark: 10 lines, 9 proven K ->
**  |         |                                 |  N/A |      note |               N/A |                       N/A |            N/A |           N/A |                  out/ssh_keys.wireshark.log
**  |         |                                 |  N/A |      note |               N/A |                       N/A |            N/A |           N/A |                 full keys + proof details:
**  |         |                                 |  N/A |      note |               N/A |                       N/A |            N/A |           N/A |                    out/ssh_keys.report.txt
```

The asterisks are not data. They are Volatility's tree depth markers: `*` a session (or the `summary` node), `**` an endpoint (or a note), `***` a key. The default renderer (`quick`) prints them too, but it separates the cells with tabs and never aligns the columns, so the tree is hard to read in a terminal. Use `-r pretty` for aligned columns. On the v2f image the pretty table is about 200 characters wide.

The tree has three levels and a trailing `summary` node. The `Key` column names the role of a row:

| Level | `Key` | What the row shows |
|---|---|---|
| 0 | `session` | `Session` `#<n>`. `Endpoint` the processes of the session (`impl pid`, joined by `↔`, at most four, then `+N more`). `Tier` and `Proof` the strongest of all its keys. `Cipher` the short cipher names (`chacha20-poly1305` for `chacha20-poly1305@openssh.com`, several joined by `/`). A session row has no `Value` and no `Address` |
| 1 | `endpoint` | one process of the session: `Endpoint` `comm/impl pid` (just `comm pid` when they agree). `Tier` its strongest tier. `Proof` its distinct proofs, strongest first. `Where` the locator of its keys, e.g. `newkeys[] 0x…` (OpenSSH), `key_context 0x…` (Dropbear) or `H 0x…` (Tier A, the address of the exchange hash), and `no resident K` for a Tier B/C process without a KDF proof of its own |
| 2 | direction and kind, e.g. `c2s key/C`, `s2c mac/F`, `c2s iv/A` (just the kind when the direction is unknown) | one key: `Value` the fingerprint `first8…last4` of the hex, `Address` the first address, `Proof` the short proof. `Cipher` only when it differs from the session's cipher (e.g. `hmac-sha2-256` on a MAC row, or every row of a session with several ciphers), otherwise empty |
| `summary` | `note` | with the report file: one short note per export file (`wireshark: 10 lines, 9 proven K -> out/ssh_keys.wireshark.log`, `json: 12 key(s) -> …`, `packets: 12 packets -> …`, `pcap: … packets -> …`), and last `full keys + proof details: out/ssh_keys.report.txt`. With `--no-report`: the long export notes (`wireshark: N proven K exported (pids …); M not exported`, the `wireshark-export` summary, the `packet-export` / `pcap-export` results), then the tier legend. Notes wrap at 45 characters (the width of `Where` under `-r pretty`), between `;`-separated parts where they fit, otherwise between words. A path is never split, and a path below the working directory is shown relative to it (`out/…`) |

Rows are joined into a session when they hold the same cipher or MAC key bytes (IVs never join a session, because OpenSSH keeps the advanced CTR counter in its IV buffer), or when one process holds them under the same locator. A process with no locator puts all its rows in one session. Columns that do not apply to a level (for example `Value` and `Address` of a session or an endpoint, everything but the text of a note) hold Volatility's not-applicable value: `N/A` in the `quick`, `-r pretty` and `-r csv` renderers, `null` in `-r json`. A `-` is a real value: no known tier, cipher, key or proof. An empty `Cipher` on a key row is the session's cipher.

A `chacha20-poly1305@openssh.com` key is 64 bytes, `K_2 || K_1` in OpenSSH order, so its fingerprint names both halves: `K2=<first4>…<last4>/K1=<first4>…<last4>`. `--full-keys` prints the full hex instead.

The `Proof` column shortens the `Proven` value:

| `Proof` | `Proven` (rows view, report) | Meaning |
|---|---|---|
| `kdf` | `oracle:ssh-kdf-consistency` | Tier A: the keys are re-derived from `K`, `H` and `session_id` in the same memory |
| `state` | `oracle:derived-state` | the key's AES schedule, HMAC midstates or ChaCha20 key-stream block is resident |
| `residue` | `oracle:packet-residue` | a leftover packet's tag verifies under the key |
| `peer:<pid>` | `peer-bound:<pid>` | the key is the one that process `<pid>` of the same run proves by Tier A (see Both ends of a connection) |
| `unverified`, `rejected` | the same | no proof applies, or a trusted Tier A struct contradicts its keys |

The tier legend (in the report, or in the `summary` node with `--no-report`) reads: tier A = KDF re-derived from `K`/`H`; B = struct-consistent; C = key schedule or peer-bound. Class D is a memory-only proof (`state`, `residue`).

### Report file (`ssh_keys.report.txt`)

Each sessions-view run writes `ssh_keys.report.txt` to the output directory (`-o`, through Volatility's file handler). `--no-report` suppresses it, and `--view rows` never writes it. When that name is taken, Volatility's file handler picks another one, and the last note names the file actually written. It is aligned plain text (proof notes and sections wrap at 100 characters) with everything the table shortens:

- a header: the image name, the number of sessions and processes, and the count per tier;
- per session, its full cipher names, tier and proof; per process, its tier, locator, `no resident K` and capture scope;
- per key, direction, kind and letter, full cipher name, length, the **full key hex** (a ChaCha20 key as a `K2` line and a `K1` line), every address up to three (else the first and `(+n more)`), the copy count `x<n>` and the short proof;
- per process, each distinct full `Proven` verdict with its `Detail` once (`proof …` lines). When a process has several, its key rows point to them as `[n]`;
- an `Exports` section with the long export notes and a `Legend` section (tiers, short proofs, `c2s`/`s2c`, key letters, IVs, `K2`/`K1`).

The excerpt below is illustrative: the plugin's report code rendered it from synthetic rows (made-up key bytes, addresses and image name, from the test suite). The `Legend` section is shortened.

```text
MemDiver SSH session keys — dump.lime
2 session(s), 4 process(es); tiers: A=1 B=1

Session #1  chacha20-poly1305@openssh.com  tier B (state)
  ssh/openssh  pid 10000  tier B  newkeys 0x1000  no resident K  scope writable
    c2s  key  chacha20-poly1305@openssh.com  64B  K2 eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff00010203040506070809  @0x1000 @0x1100  x2  state
                                                  K1 0a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20212223242526272829
    s2c  key  chacha20-poly1305@openssh.com  64B  K2 f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f10  @0x1000 @0x1100  x2  state
                                                  K1 1112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30
      proof oracle:derived-state: chacha20 state of K2/K1 found
  sshd/openssh  pid 10137  tier B  newkeys 0x1000  no resident K
    ...

Session #2  aes256-ctr  hmac-sha2-256  tier A (kdf)
  python3/paramiko  pid 11641  tier A  H 0x7816eeebc7d0  scope writable
    c2s  iv/A   aes256-ctr     16B  0708090a0b0c0d0e0f10111213141516                                  @0x7816e8009424 @0x7816e8019424 @0x7816e8029424  x3  kdf
    ...
    s2c  mac/F  hmac-sha2-256  32B  2a2b2c2d2e2f303132333435363738393a3b3c3d3e3f40414243444546474849  @0x7816e8009424 @0x7816e8019424 @0x7816e8029424  x3  kdf
      proof oracle:ssh-kdf-consistency: tier A: keys ABCDEF re-derived (RFC 4253, sha256) from K
        (256 bytes) and H at 0x7816eeebc7d0; session_id equals H; every derived key found resident
        in this process's writable memory
  dropbear  pid 11648  tier C  key_context 0x5832e4a29ba0  no resident K
    c2s  key/C  aes256-ctr     32B  15161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f3031323334  @0x5832e4a29ba0 (+4 more)  x5  peer:11641 [1]
    s2c  key/D  aes256-ctr     32B  1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b  @0x5832e4a29ba0 (+4 more)  x5  peer:11641 [2]
    c2s  mac/E  hmac-sha2-256  32B  232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142  @0x5832e4a29ba0 (+4 more)  x5  peer:11641 [3]
      proof [1] peer-bound:11641: bound to pid 11641 C
      proof [2] peer-bound:11641: bound to pid 11641 D
      proof [3] peer-bound:11641: bound to pid 11641 E

Exports
  exports: ssh_keys.json, ssh_keys.newkeys.log (4 proven keys); ssh_keys.wireshark.log: 1 K line(s)
  pid 10000 ssh: 2 key row(s) proven by oracle:derived-state

Legend
  tier A  KDF consistency: K/H/session_id found in the process and RFC 4253 keys re-derived from
    them found in the same memory
  tier B  OpenSSH newkeys/sshenc structure validated (struct-consistent)
  ...
  [n] after a proof refers to the endpoint's numbered proof note (full Proven verdict and detail);
    @addr lists every copy up to 3, else the first and (+n more)
```

The report holds full key hex, like `--full-keys` and the rows view. Treat it like the key log files.

Tips:

- `-r pretty` aligns the columns: `vol -p "$P" -f capture.msl -r pretty memdiver.ssh.SSHKeys`.
- Scripts should use `--view rows`, which has one stable row per key with the full hex: `vol ... -r json memdiver.ssh.SSHKeys --view rows | jq '.[] | {PID, Kind, Proven}'`, or `vol ... -r csv memdiver.ssh.SSHKeys --view rows > keys.csv`. Do not parse the report file.
- A terminal can wrap the long `Detail` of the rows view, so `Copies` and `Proven` can look glued together (`1oracle:derived-state`). That is wrapping, not data. Use the sessions view, `-r pretty` or `-r csv`.

## Output Columns (Table Format, `--view rows`)

`PID`, `Process`, `Implementation`, `Tier`, `Direction`, `Kind` (key, IV or MAC with a letter A-F where applicable), `Cipher`, `KeyHex`, `Length`, `Address`, `Copies`, `Proven`, `Scope` (`process:<pid>`, `msl:<pid>` or `physical`), `Detail`. The `Detail` column says whether the plugin read the lengths and algorithm names from memory (negotiated) or inferred them. The rows view is the flat table of earlier versions, unchanged.

`--export json` writes the same rows to `ssh_keys.json`. Each row also has `context`: the per-process locator its keys came from (`newkeys[] 0x…`, `key_context 0x…`, `H 0x…`, empty when unknown), which the sessions view uses to group the rows.

## Packet export (`--dump-packets`, `--dump-pcap`)

Exports every SSH binary packet whose tag verified under a proven key row (any `Proven` value but `unverified`/`rejected`). `chacha20-poly1305@openssh.com` keys are checked by their Poly1305 tag (as on the wire, or Dropbear's in-place decrypted form). `hmac-sha2-256` MAC keys are checked by a plaintext packet with its tag, or by a ciphertext decrypted with one of the process's AES keys.

Each packet carries its virtual address and layer, the PID and process, and the row's direction (`c2s`/`s2c`). It also carries a session named by the fingerprints of the process's proven c2s/s2c keys, so the client and the server of one connection are one session.

Times are read only where the structure is anchored. For OpenSSH 9.6 this is `session_state.rekey_time` (`monotime()` seconds = CLOCK_BOOTTIME, set at the key exchange). For Dropbear 2022.83 it is the three equal monotonic-second fields beside `ses.keys` (session start / last key exchange). On a Linux image they get a wall time through `tk_core.timekeeper.offs_real`.

A `.msl` slice has no kernel, so they stay boot-relative and the export says so.

In the pcapng each session is one synthetic TCP stream. It carries the decrypted binary packets after one synthetic identification string per direction (not from memory, labelled), so Wireshark shows the message codes. Ciphertext and tag stay in `<n>.wire.bin`.

One extra row per option follows the table: `Kind` `packet-export` or `pcap-export`, `Length` the packet count, `Proven` `written` or `refused`, `Scope` the path, `Detail` the reason. In the sessions view the same result is a short `summary` note, `packets: 12 packets -> <path>` / `pcap: 12 packets -> <path>` (or `<name> refused: <reason>`). With `--no-report` it is the long note `<kind> <written|refused> <path>: <reason>`, which is also in the report's `Exports` section.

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

The table gets one `wireshark-secret` row per proven `K` (`Length` the K bytes, `Address` the first cookie, `Copies` the cookie count, `Proven` `exported` / `not-exported`, `Detail` the K fingerprint `sha256:<16 hex>` and the cookies with their addresses). It also gets one `wireshark-export` summary row (`Length` the line count, `Scope` the file) that counts the processes holding session keys without a resident `K`. These are the rows of `--view rows`. The sessions view prints one short `summary` note, `wireshark: <lines> lines, <N> proven K -> <path>` (with `; <M> K: no line` when a proven `K` has no located cookie). The long form, the `wireshark-secret` rows condensed into `wireshark: N proven K exported (pids …); M not exported` plus the `wireshark-export` row, is in the report's `Exports` section, or in the `summary` node with `--no-report`.

Rows carry the fingerprint, never `K`.

Comment lines start with `# `, which Wireshark skips.

The plugin reads no pcap. `K` and the cookie come from memory, and the capture is only what Wireshark decrypts afterwards. `--export` takes one format per run.
