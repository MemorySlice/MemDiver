# memdiver.ssh

[Try the worked example on a public capture](https://github.com/MemorySlice/MemDiver/blob/main/vol3plugins/VALIDATION.md#example-1). See [Linux image setup](../USAGE.md#run-a-plugin-on-a-linux-memory-image) for the symbol directory and process-list check.

## Description

Recovers SSH session keys from processes and proves them from memory. It reads the writable mappings of the selected processes, locates implementation-specific structures, and reports encryption keys, IVs and MAC keys per direction. Keys are graded in tiers:

| Tier | Meaning | `Proven` |
|---|---|---|
| A | The exchange secret `K`, hash `H` and `session_id` are in memory, and at least two RFC 4253 keys derived from them are found in the same memory. Paramiko drops its `K` int at NEWKEYS, so the encoded `K` that its exchange-hash input left resident is tried first | `oracle:ssh-kdf-consistency` |
| B | The OpenSSH `newkeys` and `sshenc` fields identify a key and its direction. The shared secret K can be absent. | AES keys and HMAC-SHA2 keys `oracle:derived-state` (schedule or midstates resident in the process). ChaCha keys `oracle:derived-state` (cached key-stream block of both halves) or `oracle:packet-residue` (a leftover packet). IVs `unverified` |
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

On the v2f traffic image (`--export wireshark`, all 69 processes, 32 analysed) the run took 80.1 s by default and 66.7 s with `--fast`, with `-r json` output and `ssh_keys.wireshark.log` byte-identical to the default. Most of the remaining time is the candidate regex scans, the window search around structs and Volatility's VMA listing; `--comm` narrows the latter. Use the default for evidence and validation work, and `--fast` for triage on large images.

## Requirements

A `.msl` process capture, or a Linux image (with ISF) plus `--pid` and/or `--comm`. Without either on an image, the plugin scans every task named like an OpenSSH, Dropbear or wolfSSH server (`sshd`, `sshd-session`, `sshd-auth`, `dropbear`, `wolfsshd`) or an OpenSSH/Dropbear client (`ssh`, `dbclient`, `scp`, `sftp`). A program built on an SSH library runs under its own name. Only `--pid` or `--comm` selects it. Paramiko clients and servers run as `python3`, and a libssh program runs under its program name.

`--export keylog` and `--export wireshark` without `--pid` or `--comm` scan every process of the image instead, so such library programs are exported too. A process whose memory holds no SSH identification string or KEX name is skipped after the read. A log line says that every process is scanned. `--export json` keeps the default selection.

The plugin needs no MemDiver and no crypto library, because `hashlib` does the key derivation.

To save a Wireshark SSH keylog, add `--export wireshark` after the plugin name. Use `-o out` before the plugin name to select the output directory.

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
| `--details` | after the overview, print one block per session with its key records, value fingerprints, addresses, verification, provenance and export status (see [Session details](#session-details---details)). Default off |
| `--full-keys` | print the full key hex in the `Value` column of the details. Default off |
| `--no-report` | do not write `ssh_keys.report.txt`. Nothing else changes. Default off |
| `--summary {auto,always,never}` | the overview on stderr when a machine renderer (`-r json`, `-r csv`, `-r pretty`) is used (see [Summary on stderr](#summary-on-stderr)). `auto` prints it only when the plugin runs from the `vol` command line with stderr on a terminal. `always` prints it in every case, e.g. for `&> run.log`. `never` turns it off. Default `auto` |

## Examples

```bash
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys
vol -p "$P" -f samples/ssh_libssh_client.msl memdiver.ssh.SSHKeys --details --full-keys
vol -p "$P" -f samples/ssh_libssh_client.msl -r json memdiver.ssh.SSHKeys | jq '.[] | select(.Proven != "unverified")'
vol -p "$P" -f samples/ssh_wolfssh_client.msl -o out memdiver.ssh.SSHKeys --export keylog
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --pid 11559
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --comm sshd dropbear ssh python3 --pid 11587
vol -p "$P" -s symbols --offline -f ubuntu.lime memdiver.ssh.SSHKeys --dump-packets ssh_packets --dump-pcap ssh.pcapng
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --pid 11587 --export wireshark
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --export wireshark --fast
vol -p "$P" -s symbols --offline -f ubuntu.lime -o out memdiver.ssh.SSHKeys --details --no-report
vol -p "$P" -s symbols --offline -f ubuntu.lime -r json -o out memdiver.ssh.SSHKeys --export wireshark --summary always > rows.json 2> run.log
tshark -r capture.pcap -o ssh.keylog_file:out/ssh_keys.wireshark.log -d tcp.port==2200,ssh -Y ssh
```

## Both ends of a connection (`peer-bound`)

Run both processes of a connection in one run (`--comm` / `--pid`). A process that proves its own keys (Tier A) is left as it is. A process without a `K` of its own is read once more. Examples are a Paramiko server after NEWKEYS whose encoded `K` is gone, and a Dropbear session.

The plugin looks for every key C-F that another process of the run proves by Tier A. C/D must be an unbound tier C row of that key, or the key as cipher state (its AES schedule or ChaCha20 cached blocks, derived state). E/F (the MAC keys) are bound only when their bytes are present and the same session's C or D was bound.

A bound row takes the proven key's letter, direction and algorithm, stays tier C and says `peer-bound:<pid>`.

Its `Detail` (`-r json`) names the proving process and what is resident here. This is the derived-state evidence, or the copies of the MAC key, e.g. `1 CPython bytes object (free)` for a freed pymalloc block. It is never a KDF proof in this process. Keys that a structure already binds (OpenSSH tier B, Dropbear ChaCha and AES-CTR `key_context` halves) are not touched. The default selection (no Paramiko or libssh process) binds nothing, so its output is unchanged.

## Output

Under the `vol` command line with the default renderer (`quick`), the plugin prints a text overview. `--details` adds one block per session after it. With a machine renderer (`-r json`, `-r csv`, `-r pretty`, `-r none`) and in library use, the plugin always gives the flat rows (see [Machine output](#machine-output)).

### Overview

The overview counts the processes, lists the sessions and sums up the recovered material. The keys that the two ends of a connection hold are joined into one session, even when the ends are different processes or implementations (for example a Paramiko client and its Dropbear server).

The sample below is from a real run on the v2f image (`-o out --export wireshark`). `...` marks sessions left out.

```text
memdiver.ssh.SSHKeys

Processes: 69 read, 32 analysed, 23 with recovered material
Sessions:  12

ID   Processes                          Cipher             Best check  Unverified  Key log
1    openssh:10000 <-> openssh:10137    chacha20-poly1305  Structure   0           Keys only
2    openssh:10048 <-> dropbear:10059   chacha20-poly1305  Structure   0           Keys only
3    python3:11584 <-> libssh:11595     aes256-ctr         KDF         0           Exported
...
12   openssh:12374                      chacha20-poly1305  Structure   0           Keys only

Material records: 108
  Cipher keys:     46
  MAC keys:        36
  IVs:             26 (8 unverified)

Legend (labels in the Best check column and in --details):
  KDF        Matches keys re-derived from the shared secret K (RFC 4253).
  Structure  Lies in a known key structure whose fields are consistent.
  Best check: the strongest check any record of the session passed.
  Records can have a weaker check; --details lists each record.

Wireshark:
  Exported:  9 sessions, 10 SHARED_SECRET entries
  Skipped:   3 sessions; no K in memory, traffic keys recovered
  Decrypt keys-only sessions with --export json --export-unverified and memdiver ssh decrypt-pcap, or in Wireshark with memdiver ssh keyfile and memdiver ssh lua-path

Files:
  Key log:   out/ssh_keys.wireshark-9.log
  Report:    out/ssh_keys.report-2.txt
```

- `Processes`: the processes read, the processes analysed and the processes with recovered material. An export without `--pid`/`--comm` reads every process, then analyses only those whose memory holds an SSH identification string or KEX name.
- The session table: one row per session. `Processes` names its processes as `impl:pid`. `Best check` is the strongest verification of its records. `Unverified` counts its unverified records. `Key log` says whether the session is in the Wireshark key log. `Exported` means it is. `Keys only` means the traffic keys were recovered but no `K` was found in memory. OpenSSH and Dropbear clear `K` after the key exchange. Other servers, for example Paramiko, can hold no encoded `K`. Wireshark's key log takes only `K`. These keys still decrypt the session with `memdiver ssh decrypt-pcap`. `Skipped` means the session is not in the key log for another reason.
- `Material records`: the key records per kind, with the unverified ones in brackets.
- `Verification`: the meaning of each check that occurs.
- `Wireshark`: only with `--export wireshark`. The sessions exported and skipped, with the reason. `no K in memory, traffic keys recovered` counts the `Keys only` sessions. A last line then says how to decrypt them. `shared secret K not recovered` counts the sessions with no `K` and no checked traffic key.
- `Files`: one line per file the run wrote, with its path. When a name is taken, Volatility's file handler picks another one (`ssh_keys.wireshark-9.log`), and this line names the file actually written.

When no key is found, the overview says so and suggests `--all-regions` or `--comm`/`--pid`.

### Session details (`--details`)

`--details` prints one block per session after the overview. The block has the session's ciphers, its key records, a legend, the provenance per process and the export status. The `Value` column holds a fingerprint. `--full-keys` prints the full hex instead.

```text
Session 8
Cipher: aes256-ctr
MAC:    hmac-sha2-256

PID    Process   Direction  Material  Value              Address         Verification
11698  paramiko  c2s        key/C     29409f2e...afc1    0x769e7000ae70  KDF match
11698  paramiko  c2s        mac/E     2cd1f57a...56d0    0x769e754b9400  KDF match
11698  paramiko  c2s        iv/A      9ab6a60b...8d65    0x769e7000ae24  KDF match
11860  openssh   c2s        key       29409f2e...afc1    0x587e8ad3cc70  Structure
11860  openssh   c2s        mac       2cd1f57a...56d0    -               Structure
11860  openssh   c2s        iv        9ab6a60b...8d75    -               Unverified

c2s = client to server; s2c = server to client
A-F = SSH key-derivation labels; - = address not reported

Provenance:
  PID 11698: H at 0x769e754b8640; shared secret K recovered
  PID 11860: newkeys[] at 0x587e8ad52238; shared secret K not recovered

Export:
  Included in Wireshark key log using the verified K from PID 11698.
```

The OpenSSH IV differs from the Paramiko IV. OpenSSH keeps the advanced CTR counter in its IV buffer, so its bytes are not the derived IV. That is why the structure check does not cover it.

A `chacha20-poly1305@openssh.com` key is 64 bytes, `K_2 || K_1` in OpenSSH order.

### Verification labels

The `Verification` column of `--details` names the check of each record. It comes from the record's `Proven` value:

| Verification | Meaning | `Proven` |
|---|---|---|
| `KDF match` | Tier A: the key is re-derived from `K`, `H` and `session_id` in the same memory | `oracle:ssh-kdf-consistency` |
| `Peer KDF (PID n)` | the key equals a key that process `n` of the same run proves by KDF (see Both ends of a connection) | `peer-bound:<pid>` |
| `Structure` | The fields in the OpenSSH key structure are consistent. A comparison with the peer requires evidence from that peer. | a tier B `key` or `mac` row |
| `Cipher state` | the key's AES schedule, HMAC midstates or ChaCha20 key-stream block is resident | `oracle:derived-state` |
| `Packet tag` | a leftover packet's tag verifies under the key | `oracle:packet-residue` |
| `Unverified` | the material was found, but no check confirmed it, so treat it as a candidate (for example a Tier B IV, which holds the advanced CTR counter) | `unverified` |
| `Rejected` | a trusted Tier A structure contradicts the key | `rejected` |

`Best check` in the overview is the strongest label of a session's records, in this order. It uses the short names `KDF` and `Peer KDF`.

The `Legend` block at the end of the overview is not a result. It explains only the labels that occur in this run's `Best check` column and `--details` records. The `Unverified` column of the session table counts the records with the label `Unverified`.

### Summary on stderr

With a machine renderer and stderr on a terminal, the overview is printed on **stderr**. It follows the rows, and stdout holds only the rows (clean for `-r json` and `-r csv`). `--summary` controls this. `auto` (the default) prints it only when the plugin runs from the `vol` command line with stderr on a terminal, so redirected stderr, library use and tests stay quiet. MemDiver's web UI and tools run `vol` with stderr piped, so they get no overview. `always` prints it in every case, for example to keep it in a log with `&> run.log`. `never` turns it off.

### Report file (`ssh_keys.report.txt`)

The text mode writes `ssh_keys.report.txt` to the output directory (`-o`, through Volatility's file handler). `--no-report` suppresses it. A machine renderer (`-r json`) never writes it. When that name is taken, Volatility's file handler picks another one, and the `Report` line of the overview names the file actually written. It is aligned plain text (proof notes and sections wrap at 100 characters) with everything the overview shortens:

- a header: the title with the image name, then the overview;
- per session, its full cipher names, tier and proof; per process, its tier, locator, `no resident K` and capture scope;
- per key, direction, kind and letter, full cipher name, length, the **full key hex** (a ChaCha20 key as a `K2` line and a `K1` line), every address up to three (else the first and `(+n more)`), the copy count `x<n>` and the short proof;
- per process, each distinct full `Proven` verdict with its `Detail` once (`proof …` lines). When a process has several, its key rows point to them as `[n]`;
- an `Exports` section with the long export notes and a `Legend` section (tiers, short proofs, `c2s`/`s2c`, key letters, IVs, `K2`/`K1`).

The excerpt below is illustrative: the plugin's report code rendered it from synthetic rows (made-up key bytes, addresses and image name, from the test suite). The overview and the `Legend` section are shortened.

```text
MemDiver SSH session keys — dump.lime
memdiver.ssh.SSHKeys
...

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

The report holds full key hex, like `--full-keys` and the flat rows. Treat it like the key log files.

### Machine output

`-r json`, `-r csv` and `-r pretty` give the flat rows: one stable row per key with the full hex. Scripts should use them: `vol ... -r json memdiver.ssh.SSHKeys | jq '.[] | {PID, Kind, Proven}'`, or `vol ... -r csv memdiver.ssh.SSHKeys > keys.csv`. Do not parse the overview or the report file.

A terminal can wrap the long `Detail` column, so `Copies` and `Proven` can look glued together (`1oracle:derived-state`). That is wrapping, not data. Use `-r pretty` or `-r csv`.

#### Output columns (-r json, -r csv, -r pretty)

`PID`, `Process`, `Implementation`, `Tier`, `Direction`, `Kind` (key, IV or MAC with a letter A-F where applicable), `Cipher`, `KeyHex`, `Length`, `Address`, `Copies`, `Proven`, `Scope` (`process:<pid>`, `msl:<pid>` or `physical`), `Detail`. The `Detail` column says whether the plugin read the lengths and algorithm names from memory (negotiated) or inferred them. These rows are the flat table of earlier versions, unchanged.

`--export json` writes the same rows to `ssh_keys.json`. Each row also has `context`: the per-process locator its keys came from (`newkeys[] 0x…`, `key_context 0x…`, `H 0x…`, empty when unknown), which the overview uses to group the rows into sessions.

## Packet export (`--dump-packets`, `--dump-pcap`)

Exports every SSH binary packet whose tag verified under a proven key row (any `Proven` value but `unverified`/`rejected`). `chacha20-poly1305@openssh.com` keys are checked by their Poly1305 tag (as on the wire, or Dropbear's in-place decrypted form). `hmac-sha2-256` MAC keys are checked by a plaintext packet with its tag, or by a ciphertext decrypted with one of the process's AES keys.

Each packet carries its virtual address and layer, the PID and process, and the row's direction (`c2s`/`s2c`). It also carries a session named by the fingerprints of the process's proven c2s/s2c keys, so the client and the server of one connection are one session.

Times are read only where the structure is anchored. For OpenSSH 9.6 this is `session_state.rekey_time` (`monotime()` seconds = CLOCK_BOOTTIME, set at the key exchange). For Dropbear 2022.83 it is the three equal monotonic-second fields beside `ses.keys` (session start / last key exchange). On a Linux image they get a wall time through `tk_core.timekeeper.offs_real`.

A `.msl` slice has no kernel, so they stay boot-relative and the export says so.

In the pcapng each session is one synthetic TCP stream. It carries the decrypted binary packets after one synthetic identification string per direction (not from memory, labelled), so Wireshark shows the message codes. Ciphertext and tag stay in `<n>.wire.bin`.

One extra row per option follows the flat rows: `Kind` `packet-export` or `pcap-export`, `Length` the packet count, `Proven` `written` or `refused`, `Scope` the path, `Detail` the reason. The overview has no such row. A written file is a line under `Files` in the overview. A refused one is listed there as not written, with its reason. The long note `<kind> <written|refused> <path>: <reason>` of either is in the report's `Exports` section.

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

Their Tier B/C or `peer-bound` session keys are in the other exports. In the overview such a session without `K` shows `Keys only` in the `Key log` column. Its traffic keys still decrypt it. Write them with `--export json --export-unverified`, then use `memdiver ssh decrypt-pcap`. OpenSSH Tier B keys are `Unverified`, so `--export json` alone leaves them out. For Wireshark, write the key file with `memdiver ssh keyfile` and load the Lua dissector that `memdiver ssh lua-path` names. See [SSH session decryption](../../quickstart/cli.md#ssh-session-decryption).

The client of such a session usually has the line, because Wireshark decrypts the connection from either end's `K`.

The table gets one `wireshark-secret` row per proven `K` (`Length` the K bytes, `Address` the first cookie, `Copies` the cookie count, `Proven` `exported` / `not-exported`, `Detail` the K fingerprint `sha256:<16 hex>` and the cookies with their addresses). It also gets one `wireshark-export` summary row (`Length` the line count, `Scope` the file) that counts the processes holding session keys without a resident `K`. These rows are in the flat rows (`-r json`, `-r csv`, `-r pretty`). The overview has no such rows. Its `Wireshark` section counts the sessions exported and skipped, with the reason, the session table's `Key log` column marks each session, and `Files` has the `Key log` path. The long form, the `wireshark-secret` rows condensed into `wireshark: N proven K exported (pids …); M not exported` plus the `wireshark-export` row, is in the report's `Exports` section.

Rows carry the fingerprint, never `K`.

Comment lines start with `# `, which Wireshark skips.

The plugin reads no pcap. `K` and the cookie come from memory, and the capture is only what Wireshark decrypts afterwards. `--export` takes one format per run.
