<a id="memdiver-volatility-3-plugins-full-validation-on-the-reference-captures"></a>

# MemDiver: Worked Validation Examples

## Introduction

Use the [plugin overview](README.md#forensic-applications) to choose an investigation question. Use this guide to test the answer on the reference data. Each example lists the files, the commands, the recorded results, and the evidence you can use to check them.

For a first run, start with the bundled samples. For a full-image test, choose an example below and download the files in its input list. The [sample inventory](#sample-artifacts) identifies the files in each dataset.

## Choose an example

Choose the result you want to reproduce. The small demonstration uses files already in the repository.

| Goal | Example | Inputs and expected outcome |
|---|---|---|
| Try recovery and rejection of an altered candidate | [Small demonstration](#small-demonstration) | The intact repository sample contains two copies of one key. The plugin rejects the changed copy in the tampered sample. |
| Recover SSH keys and decrypt captured traffic | [1. SSH](#example-1) | Use stock Wireshark on the v2f traffic for nine AES connections. Use the helper for two ChaCha connections. |
| Recover userspace WireGuard material | [2. wireguard-go](#example-2) | Use the Linux v2g image to test handshake decryption and authenticated transport decryption for retained keypairs |
| Recover keys and read encrypted files | [3. VeraCrypt, LUKS, fscrypt and eCryptfs](#example-3) | Use the Linux v2b image to check [LUKS volume keys](#check-the-luks1-and-luks2-volume-keys) and [fscrypt and eCryptfs keys](#run-linuxfscrypt-and-linuxecryptfs-on-the-same-image). The container archive includes four planted files per target. |
| Recover kernel WireGuard material | [4. Kernel WireGuard](#example-4) | Use the Linux v2f image to check the traffic accessible with retained keys |
| Discover keys and synthesize from one Windows image | [5. Windows image](#example-5) | Learn locators on three `ssh.exe` processes in the public Windows image. Check the fourth process. |
| Learn from process dumps and reuse the plugin on an image | [6. Windows minidumps](#example-6) | Use four public minidumps. Test the fourth process both as a slice and within the image |
| Learn within a Linux image and transfer to another capture | [7. Linux image](#example-7) | Use v2b and v2c. Test a held-out process and then new sessions under five-level paging |
| Learn from several separately captured sessions | [8. Linux slices](#example-8) | Use the wireguard-go or libssh process dataset. Hold one run or session out of locator learning |
| Repeat a small example through the interface | [9. Optional UI walkthrough](#example-9) | Use bundled gocryptfs slices to find a key, generate a plugin, and run it. |
| Build a plugin for one key in the workbench | [10. Linux image in the UI](#example-10) | Find a key in v2b and test the generated plugin on a fourth process. |

## Small demonstration

The [README quick start](README.md#synthesized-gocryptfs-plugin) runs a committed generated plugin on the intact and tampered gocryptfs samples. It needs no additional full-image dataset download or kernel symbol file. The [sample guide](../samples/README.md) supplies the full commands, expected keys, and further process-plugin examples.

This first check demonstrates candidate verification and the rejection of a modified key copy. It uses the sessions from which the example plugin was learned. For evaluation on a process excluded from learning, continue with examples 5–8.

## How to read the results

There are two separate questions in every example:

1. **What evidence supports this candidate?** The plugin's output names the verification check: for example a stored key digest, an authenticated packet fragment retained in memory, or a derivation relationship.
2. **How was the result evaluated?** The example identifies an acquisition-time record, encrypted artefact, or other reference against which the output was compared.

| Reference evidence | Interpretation |
|---|---|
| Guest-recorded keys or values | A comparison with information logged by the guest or instrumented application during capture preparation |
| Encrypted files or separately recorded traffic | A practical check using the recovered material, such as successful authentication or matching hashes of recovered files |
| Independent implementation of a cryptographic check on the same memory | A second check of the relationship in memory. A guest key log provides a separate source of evidence. |
| Values pinned from an earlier analysis | A regression reference whose origin must be read alongside the comparison |

The Windows examples have no acquisition-time keylog. Their reference fingerprints come from recovered candidates checked with a separate cryptographic implementation and one-bit-flip controls. The sections label this explicitly as **reference evidence**.

An oracle is a candidate-checking routine. Its `proven` label means that its named check succeeded. Authentication of ciphertext, agreement with a digest, and consistency with a stored key schedule support different conclusions. A key schedule alone does not establish a connection identity or continued use of the key.

The examples give separate counts for rows, distinct key values, key slots, sessions, and packets. A row can represent one copy of a key in memory. Both peers can have a copy of the same key. A key slot identifies the function of a key in a session. For example, one slot holds the key that encrypts data from the client to the server.

In the tables, `key_id` shows the first 16 hexadecimal digits of the SHA-256 hash of the key bytes. Three dots (`...`) show where an example omits part of the output.

A self-test uses inputs that MemDiver used to learn the locators. A held-out test uses a process or capture that supplied no examples for locator learning. Before locator learning, discovery can examine all selected inputs, including the held-out input. A transfer test uses the same generated plugin on a separate capture.

Known-key synthesis accepts known keys for the inputs that MemDiver uses to learn the locators. The blind-discovery examples start without known keys.

## Before running a full-image example

### Install the source and tools

In an activated Python 3.11-or-later virtual environment install memdiver:

```bash
python -m pip install -e "memdiver[image]"
# or clone it with at least the following version: https://github.com/MemorySlice/MemDiver/releases/tag/v1.3.5
python -m pip install -e ".[image]"
vol -p "$(memdiver vol3 plugin-dir)" -h
```

Use MemDiver 1.3.5 to follow these examples with Volatility 3 Framework 2.28.2 (we tested it also on 2.27.0), and Wireshark/TShark 4.6.10. Example 9 retains its recorded browser run. See [Compatibility](https://memoryslice.github.io/MemDiver/vol3/COMPATIBILITY.html) for version coverage. Timings below are measurements from the recorded environment, not runtime guarantees.

### Download only the data for your example

- [Linux dataset — 10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019): Linux images, symbols, capture metadata, traffic, encrypted containers, and process datasets.
- [Windows dataset — 10.5281/zenodo.24726133](https://doi.org/10.5281/zenodo.24726133): the redacted Windows 10 ChaCha image, four minidumps, symbols, and redaction information.

Each example lists the files it needs. Check each download against the full hash in the record's `SHA256SUMS`. After XZ decompression, check the resulting file against `SHA256SUMS.decompressed` where supplied. For a `.tar.xz` file, the second hash covers the `.tar` file before extraction. Keep the directory layout in the [sample inventory](#sample-artifacts). The [corpus download tool](../scripts/fetch_reference_corpus.py) performs both checks and prepares this layout.

Each Linux image used here is about 4.3 GB uncompressed. The Windows raw image is about 35.4 GB. The minidumps are about 27.6 MB each. Allow space for both compressed inputs and their unpacked copies. The small repository example does not need these images.

### Set paths and symbols

The commands use paths relative to a working directory containing the unpacked inputs. `symbols` is the Volatility symbol directory and `out` is a writable output directory. Set them to your actual paths or arrange the files as shown. Run the independent examples in separate working directories to keep similarly named outputs separate.

For Linux, put the matching ISF under `symbols/linux/`. Pass the parent directory `symbols` to `-s`. The Windows examples use the `symbols/windows/ntkrnlmp.pdb/...` layout included with that dataset. The exact filenames are in the [inventory](#sample-artifacts). See [full-image setup](https://memoryslice.github.io/MemDiver/vol3/USAGE.html) for a reusable command pattern.

Commands containing `<plugin dir>`, `<MemDiver>`, or similar markers show a path to substitute. In particular, use the directory reported by synthesis when loading a generated plugin. The plugin-directory separator is `;` on every operating system.

### Keep plugin inputs separate from evaluation inputs

The recovery plugins use the memory image and, where required, symbols or encrypted artefacts. External pcaps in examples 1, 2, and 4 are used afterwards to demonstrate decryption with the exported material. A plugin's packet-residue check instead reads packet bytes retained in memory.

Traffic decryption requires the tools named in each example. Example 3's mount demonstration uses a Linux environment with loop devices and device-mapper, provided by the documented privileged Docker setup. The helper scripts and acquisition tools are linked beside the relevant commands.

---

<a id="example-1"></a>

## 1. SSH Session Keys (`memdiver.ssh`)

| What you need to know | Details |
|---|---|
| **Question** | Can recovered SSH material enable authenticated decryption of the recorded connections? |
| **Required files** | v2f image (`ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime`), shared Linux ISF, `secrets.json` for comparison, and v2f `traffic.tar`. The ChaCha decryption uses the `memdiver ssh` commands. It no longer needs `ssh_wireshark_demo.tar.gz`. |
| **Reference** | Guest logs supply the key reference for nine AES connections. Authenticated decryption checks the two ChaCha connections. |
| **Recorded result** | All 63 logged session values are present in the plugin output or key log. Stock Wireshark decrypts the nine AES connections. `memdiver ssh decrypt-pcap` decrypts the two ChaCha connections. |
| **Boundary** | Availability of SSH session keys does not guarantee that the shared secret required by the stock Wireshark key-log format is still resident. |


<a id="ground-truth"></a>

### Reference Evidence

Capture v2f contains eleven SSH connections on the loopback interface. The packet capture is `ssh_lo.pcap`. One endpoint of each of the nine AES connections logged its shared secret K and six derived values. For the other two connections, the guest recorded the negotiated algorithms.

| Port | Client | Server | Connections | Cipher | Ground truth |
|------|--------|--------|-------------|--------|--------------|
| 22 | OpenSSH 9.6p1 `ssh` | OpenSSH 9.6p1 `sshd` | 1 | chacha20-poly1305, sntrup761x25519 KEX | algorithms only |
| 2022 | OpenSSH `ssh` | Dropbear 2022.83 | 1 | chacha20-poly1305, curve25519 KEX | algorithms only |
| 2200 | libssh 0.10.6 client | Paramiko 2.12.0 | 1 | aes256-ctr, hmac-sha2-256 | K and keys A to F from the Paramiko peer's `_compute_key` |
| 2023 | Paramiko client | Dropbear 2022.83 (forked sessions) | 4 | aes256-ctr, hmac-sha2-256 | K, IV, encryption and MAC keys logged by the client |
| 2201 | Paramiko client | OpenSSH 9.6p1 (re-exec sessions) | 4 | aes256-ctr, hmac-sha2-256 | K, IV, encryption and MAC keys logged by the client |

See `ssh`, `ssh_tier_a`, and `siblings` in the v2f `.secrets.json` file. Its `keys[]` list contains the 63 reference values for the AES connections. Both ChaCha connections have `session_keys: unavailable-without-instrumentation`. Authenticated packet decryption checks the recovered ChaCha keys.

<a id="running-the-plugin"></a>

### Run SSHKeys

From a clean working directory, set `corpus` to the directory containing the v2f files. Point it at either your downloaded archives or your unpacked copy. The commands below unpack only the files needed for this step.

```bash
corpus=/path/to/linux-corpus
stem=ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic
mkdir -p symbols/linux out

if [ -f "$corpus/$stem.lime" ]; then
    image="$corpus/$stem.lime"
else
    xz -dc "$corpus/$stem.lime.xz" > "$stem.lime"
    image="$PWD/$stem.lime"
fi

if [ -f "$corpus/$stem.isf.json" ]; then
    cp "$corpus/$stem.isf.json" "symbols/linux/$stem.json"
else
    xz -dc "$corpus/$stem.isf.json.xz" > "symbols/linux/$stem.json"
fi

vol -q --offline -p "$(memdiver vol3 plugin-dir)" \
    -s symbols -f "$image" linux.pslist
```

When `linux.pslist` lists processes such as `systemd`, Volatility has identified the kernel and loaded its symbol table. If SSHKeys reports `no kernel was identified`, check that the matching ISF is inside `symbols/linux/` and that `-s` points to `symbols`. Volatility selects the ISF automatically from the kernel banner.

```bash
vol -q --offline -p "$(memdiver vol3 plugin-dir)" \
    -s symbols -f "$image" -o out memdiver.ssh.SSHKeys --export wireshark
```

`--export wireshark` writes an SSH key log to the directory set by `-o`. Use `--pid` or `--comm` to limit the scan. [SSHKeys options](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_ssh.html)

The all-process warning is expected when you omit `--pid` and `--comm`. The plugin checks each process for an SSH identification string or key exchange name before analysing it. This command writes `out/ssh_keys.wireshark.log`. A run with Volatility 3 Framework 2.28.2 exported 10 `SHARED_SECRET` entries. TShark 4.6.7 verified good MACs on 59 frames across nine streams using that log.

To inspect one OpenSSH process in the terminal, select PID 11860 in v2f.

```bash
vol -q --offline -p "$(memdiver vol3 plugin-dir)" -s symbols -f "$image" \
    -o out memdiver.ssh.SSHKeys --pid 11860
```

The default terminal report starts with the session and its strongest check. This excerpt ends at the material counts.

```text
Volatility 3 Framework 2.28.2

memdiver.ssh.SSHKeys

Processes: 1 read, 1 analysed, 1 with recovered material
Sessions:  1

ID  Processes      Cipher      Best check  Unverified  Key log
1   openssh:11860  aes256-ctr  Structure   2           -

Material records: 6
  Cipher keys:     2
  MAC keys:        2
  IVs:             2 (2 unverified)
```

The two IV records are unverified. Use `--details` to see the check for each key. The JSON from the all-process command above also contains the per-record results. A matching key schedule supports the key value. The OpenSSH structure supplies the session association. A packet MAC or authentication tag supplies separate evidence for that packet.

### Validation of Extracted Keys

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| libssh K (port 2200) | 07c95a235160cd9f | 07c95a235160cd9f | Yes |
| libssh IV A / B | c4009442dc56d5ae / b8645eb2b1e67371 | c4009442dc56d5ae / b8645eb2b1e67371 | Yes |
| libssh encryption key C / D | 64e445a2c1e37bf4 / 68ad25460da27274 | 64e445a2c1e37bf4 / 68ad25460da27274 | Yes |
| libssh MAC key E / F | f8f9cf37519363f8 / acb64e656e329e78 | f8f9cf37519363f8 / acb64e656e329e78 | Yes |
| Dropbear group, 4 sessions (port 2023) | 28 values (K, IV, enc, MAC) | 28 of 28 | Yes |
| OpenSSH group, 4 sessions (port 2201) | 28 values (K, IV, enc, MAC) | 28 of 28 | Yes |
| OpenSSH session 1, enc c2s / s2c | c8a8090638822f0b / c690e14726fd22d9 | c8a8090638822f0b / c690e14726fd22d9 | Yes |
| OpenSSH session 1, MAC c2s / s2c | 6a47cf96f20e5f08 / 382c407090a2c34e | 6a47cf96f20e5f08 / 382c407090a2c34e | Yes |
| Shared secrets K in the key log | 9 (one per aes256-ctr connection) | 9 proven, 10 `SHARED_SECRET` lines | Yes |
| chacha20-poly1305 keys (ports 22, 2022) | not logged | 2 x 64 bytes per connection, `derived-state` | Checked by decryption |

All 63 reference values occur in the plugin output or its key log. This count excludes session identifiers. Four shared secrets have a leading zero byte in the SSH `mpint` encoding. Remove that byte before comparing those values with the 32-byte guest records.

### SSH Decryption in Wireshark

Wireshark uses each KEXINIT cookie to look up a shared secret. The export contains ten `<KEXINIT cookie> SHARED_SECRET <K>` entries for nine AES connections. The first two entries contain different cookies for the same libssh shared secret. The comments give the fingerprint of each shared secret. This excerpt shows test keys from v2f.

```
# memdiver.ssh Wireshark SSH key log (tshark -o ssh.keylog_file:<this file>)
# <KEXINIT cookie> SHARED_SECRET <K>: K proven by oracle:ssh-kdf-consistency; the cookie is located in the same process, a lookup key only
# pid 11595 libssh_client: libssh K sha256:07c95a235160cd9f (32 bytes) proven; cookie(s) located: ...
d887521869f18d6159abd93a50ea8642 SHARED_SECRET 5b364cccb5e57d76b1fa901d6fa05324771d862db20c63e7ec389b4900c9787f
5de047d7896dff693d9ba5981f9bd875 SHARED_SECRET 5b364cccb5e57d76b1fa901d6fa05324771d862db20c63e7ec389b4900c9787f
# pid 11641 python3: python/paramiko K sha256:3cff7c78e1948ccf (32 bytes) proven; cookie(s) located: ...
858691999b3d584ba8c73998c9264a64 SHARED_SECRET 26dceef6a450501bf85799dbe82d12d3abd32eb46ea6ee278ad371d192eb686c
...
# 10 SHARED_SECRET line(s) for 9 proven K with a located cookie; 0 proven K without one: no line; 14 process(es) hold session keys without a resident K (OpenSSH/Dropbear free or zero K after the KEX, a Paramiko server may hold no encoded K): no line; ...
```

Extract the packet capture in the same working directory. Use the first command for the downloaded archive or the second for an unpacked tar:

```bash
tar -xf "$corpus/$stem.traffic.tar.xz" ./ssh_lo.pcap

```

Opening `ssh_lo.pcap` without keys shows the key exchange in clear and every later packet as an encrypted payload. Figure 1 shows the libssh connection (TCP stream 2).

![Figure 1: SSH connection before key import](figures/01_ssh_encrypted.png)

*Figure 1: The libssh to Paramiko connection on port 2200. After NEWKEYS, Wireshark lists only encrypted packets. Without the decryption keys, the encapsulated payload remains inaccessible.*

To load the keys, open Edit, then Preferences, then Protocols, then SSH, and set the key log file to `out/ssh_keys.wireshark.log` (Figure 2). On the command line the same setting is `-o ssh.keylog_file:out/ssh_keys.wireshark.log`.

![Figure 2: Wireshark SSH key log preference](figures/02_ssh_prefs_keylog.png)

*Figure 2: The SSH protocol preferences with the key log written by `memdiver.ssh`. Each key entry associates a recovered shared secret K with a KEXINIT cookie.*

With the key log loaded, Wireshark derives the session keys from K and decrypts the nine aes256-ctr connections. Look for `MAC Status: Good` and decoded messages after `NEWKEYS`. The MAC verifies that the derived keys authenticate the packet. Decoded `Channel Data` shows the plaintext they recovered. The key log itself only records what the plugin exported.

```bash
# MAC status per TCP stream and server port
tshark -r ssh_lo.pcap -o ssh.keylog_file:out/ssh_keys.wireshark.log -Y 'ssh.mac.status' \
       -T fields -e tcp.stream -e tcp.dstport -e ssh.mac.status
```

59 packets on streams 2 to 10 report `[MAC Status: Good]`. Without the key log the same filter matches nothing. Figures 3 and 4 show the decrypted libssh connection and the command output the server sent back.

[check: TShark MAC verification (C-SSH8)](../tests/test_vol3plugins_corpus_gate.py#L6399 "test_C_SSH8_wireshark_key_log_decrypts_the_wire_capture")

![Figure 3: Decrypted SSH connection](figures/03_ssh_decrypted_overview.png)

*Figure 3: Following key import, Wireshark decrypts the SSH connection and displays the encapsulated messages: service request, user authentication, channel open and channel data.*

![Figure 4: Detailed view of a decrypted SSH packet](figures/04_ssh_decrypted_detail.png)

*Figure 4: Frame 114, Channel Data from the server: `memdiver-gt-server exec: echo memdiver-libssh-session`, MAC Good, sequence number 5.*

The stock SSH dissector needs the shared secret K. The OpenSSH and Dropbear endpoints cleared K after the exchange. Their session keys are still in memory. In the SSHKeys overview these sessions show `Keys only` in the `Key log` column. A search of the whole image found no K and no X25519 ephemeral private key for these two sessions. Thus no `SHARED_SECRET` line is possible for them. The `memdiver ssh` commands decrypt them with the session keys. [SSH session decryption](https://memoryslice.github.io/MemDiver/quickstart/cli.html#ssh-session-decryption)

First export the session keys as JSON. OpenSSH Tier B keys are `Unverified`, so add `--export-unverified`. The default process name set does not include every client in v2f. `--comm` replaces that set, so name all SSH processes:

```bash
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f "$image" \
    -o out memdiver.ssh.SSHKeys --export json --export-unverified \
    --comm ssh sshd dropbear python3 libssh_client
```

`memdiver ssh decrypt-pcap` writes a plaintext listing of every decrypted message (mode 0600). It checks every Poly1305 tag and HMAC. The console gets a summary per connection. The capture must be a classic libpcap file.

```bash
memdiver ssh decrypt-pcap out/ssh_keys.json ssh_lo.pcap --out out/ssh_listing.txt
```

On v2f it decrypts all 11 connections, 178 packets in total. Every tag and MAC verifies. This includes the two chacha20-poly1305 connections that the Wireshark key log cannot open.

To see the same packets in Wireshark, write the key file with `memdiver ssh keyfile` and load the Lua dissector that `memdiver ssh lua-path` names:

```bash
memdiver ssh keyfile out/ssh_keys.json ssh_lo.pcap --out ssh_session_keys.txt
tshark -X lua_script:"$(memdiver ssh lua-path)" -o sshdec.keyfile:ssh_session_keys.txt -r ssh_lo.pcap \
       -Y sshdec.msg_type -T fields -e frame.number -e tcp.stream -e sshdec.direction \
       -e sshdec.seq -e sshdec.msg_name -e sshdec.summary
```

```
14	0	s2c	0	EXT_INFO	extensions=server-sig-algs,publickey-hostbound@openssh.com,ping@openssh.com
16	0	c2s	0	EXT_INFO	extensions=ext-info-in-auth@openssh.com
18	0	c2s	1	SERVICE_REQUEST	service=ssh-userauth
20	0	s2c	1	SERVICE_ACCEPT	service=ssh-userauth
22	0	c2s	2	USERAUTH_REQUEST	user=gtuser service=ssh-connection method=none
...
26	0	c2s	4	USERAUTH_REQUEST	user=gtuser service=ssh-connection method=publickey-hostbound-v00@openssh.com key=ssh-ed25519 signature=yes
28	0	s2c	5	USERAUTH_SUCCESS	
...
42	1	s2c	0	EXT_INFO	extensions=server-sig-algs
46	1	c2s	0	SERVICE_REQUEST	service=ssh-userauth
...
```

The Lua dissector decrypts 57 frames (59 messages) on the OpenSSH connection and 55 on the Dropbear connection. Together with the nine AES streams, this covers all eleven connections. Figure 5 shows the OpenSSH public-key authentication.

![Figure 5: OpenSSH chacha20-poly1305 decrypted by the Lua dissector](figures/05_ssh_lua_openssh_chacha.png)

*Figure 5: The OpenSSH connection on port 22 (chacha20-poly1305, sntrup761x25519 KEX) decrypted with the session keys from memory. Frame 26 is the signed USERAUTH_REQUEST.*

---

<a id="example-2"></a>

## 2. wireguard-go (`memdiver.wireguard_go`)

| What you need to know | Details |
|---|---|
| **Question** | Which recorded WireGuard traffic can be decrypted with material recovered from the userspace implementation? |
| **Required files** | v2g image (`ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.lime`), shared Linux ISF, its `.secrets.json` reference file, and the traffic archive containing `wggo_gtgvA.pcap`. |
| **Reference** | The guest's `wg show` output and valid tags on the separately recorded traffic. |
| **Recorded result** | The supplied transport-decryption helper authenticates 490 of 1661 transport messages. Two are keepalives, leaving 488 inner packets in the output. |
| **Boundary** | Only retained keypairs cover those packets. The steps distinguish stock Wireshark handshake decryption from the separate transport-key helper. |


<a id="ground-truth-1"></a>

### Reference Evidence

Capture v2g contains two `wireguard-go` processes (PIDs 8068 and 8080, commit `f333402bd9cb`, Go 1.25.14). Each process ran in its own network namespace. A virtual Ethernet link connected the namespaces. The tunnel used a preshared key. The initiator sent ping requests through the tunnel for about 14 minutes. The peers exchanged keys seven times. The packet capture `wggo_gtgvA.pcap` contains 1675 packets from the link.

Before the memory capture, the guest ran `wg show <interface> dump` for each device. The `wireguard` section of the v2g `.secrets.json` file lists each device's static keys and listen port. It also lists each peer's public key, preshared key, endpoint, and allowed IP addresses. The `keys[]` list includes the private keys and preshared key. Use authenticated packets to check the transport keys. The guest command does not export them.

<a id="run-wireguard-go"></a>

### Running the Plugin

```bash
# Keys of every wireguard-go process, plus a Wireshark WireGuard key log
mkdir -p out
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.lime \
    -o out memdiver.wireguard_go --export keylog
```

`--export keylog` writes the WireGuard key log and transport JSON to `out`. [wireguard-go options](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_wireguard_go.html)

The default terminal report starts as follows. Use `--details` for the individual checks and their source addresses. Use `-r json` before the plugin name to save the structured rows.

```text
Volatility 3 Framework 2.28.2

memdiver.wireguard_go

Processes:        2 wireguard-go processes
Peer pairs:       1
Key generations:  current, previous

Peer  Processes      Generation  Transport records  Verification
1     8068 <-> 8080  current     4                  Packet oracle
1     8068 <-> 8080  previous    4                  Packet oracle
```

The send key in one process matches the receive key in the other, with the indices reversed. A `packet-residue` result means the key authenticated a ChaCha20-Poly1305 packet still in the process's buffers.

### Validation of Extracted Keys

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Static private key, initiator (pid 8068) | e0bd2e666f33ae86 | e0bd2e666f33ae86 | Yes |
| Static private key, responder (pid 8080) | 1098bd99e33f3c6b | 1098bd99e33f3c6b | Yes |
| Public key, initiator | f9f259126219213c | f9f259126219213c (peer of 8080) | Yes |
| Public key, responder | 4936f31781d0abda | 4936f31781d0abda (peer of 8068) | Yes |
| Preshared key | a485c14789f23889 | a485c14789f23889 (both processes) | Yes |
| Transport keys | not recorded | 4 keypairs (2 per process, mirrored), 8 rows | Checked by decryption |

### WireGuard Decryption in Wireshark

Wireshark expects the preshared key to follow an ephemeral private key in its key log. The plugin found no resident ephemeral private key. It omitted the preshared key from this export.

```
# memdiver.wireguard_go keylog (Wireshark WireGuard key log format)
# wireguard-go-0 netns 8068 peer <b64> handshake zeroed
LOCAL_STATIC_PRIVATE_KEY = <b64>
REMOTE_STATIC_PUBLIC_KEY = <b64>
# PRESHARED_KEY not written: Wireshark links a PSK to the preceding LOCAL_EPHEMERAL_PRIVATE_KEY and no proven ephemeral is resident (the PSK is in the showconf/json exports)
# wireguard-go-0 netns 8080 peer <b64> handshake zeroed
LOCAL_STATIC_PRIVATE_KEY = <b64>
REMOTE_STATIC_PUBLIC_KEY = <b64>
...
```

#### Initial State: Encrypted Traffic

Extract the capture from the v2g traffic archive.

```bash
tar -xJf ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.traffic.tar.xz ./wggo_gtgvA.pcap
# Alternatively, if you already decompressed the .xz file into a .tar file:
# tar -xf ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.traffic.tar ./wggo_gtgvA.pcap
 ```

Open `wggo_gtgvA.pcap` in Wireshark. Before key import, the static key and timestamp are encrypted in each of the seven handshake initiations. All 1661 transport payloads are also encrypted (Figure 6).

![Figure 6: WireGuard capture before key import](figures/06_wggo_encrypted.png)

*Figure 6. Frame 1 contains a handshake initiation. Wireshark shows the encrypted static key and timestamp. The transport packets below it show the receiver index and counter.*

#### Importing the Keys into Wireshark

1. Open **Edit > Preferences > Protocols > WireGuard**.
2. Set **Key log filename** to `out/wireguard_go.keylog`.

The key log supplies all four static keys. Figure 7 also shows how to enter the same values manually. Use type `Private` for each `LOCAL_STATIC_PRIVATE_KEY`. Use type `Public` for each `REMOTE_STATIC_PUBLIC_KEY`.

![Figure 7: WireGuard key configuration in Wireshark](figures/07_wggo_prefs_keys.png)

*Figure 7. The WireGuard preferences show the key log path and the static key table. The rows contain the two private keys and the two peer public keys.*

#### What Wireshark Decrypts: the Handshakes

```bash
# Handshake initiations whose static key Wireshark could decrypt
tshark -r wggo_gtgvA.pcap -o wg.keylog_file:out/wireguard_go.keylog -Y 'wg.type==1 && wg.static' \
       -T fields -e frame.number -e ip.src -e ip.dst -e wg.sender -e wg.timestamp.value
```

```
1	10.198.0.1	10.198.0.2	0x44a10e5e	2026-11-30T18:19:38.486539264Z
252	10.198.0.1	10.198.0.2	0x78af4428	2026-11-30T18:21:38.939524096Z
495	10.198.0.1	10.198.0.2	0x8893601d	2026-11-30T18:23:39.251658240Z
738	10.198.0.1	10.198.0.2	0xd8a1e0c6	2026-11-30T18:25:39.553648128Z
981	10.198.0.1	10.198.0.2	0xa5cde9c7	2026-11-30T18:27:40.184549376Z
1224	10.198.0.1	10.198.0.2	0x9e0035ad	2026-11-30T18:29:41.033554432Z
1466	10.198.0.1	10.198.0.2	0x22961471	2026-11-30T18:31:41.738197504Z
```

Wireshark decrypts the initiator's static key and timestamp in all seven initiations. It identifies the receiver's static key in all 14 handshake messages. The same filter matches seven initiations when the four keys come from the static key table alone.

![Figure 8: Decrypted WireGuard handshake](figures/08_wggo_decrypted_handshake.png)

*Figure 8. After key import, frame 1 shows the initiator's static public key and the decrypted TAI64N timestamp.*

#### Decrypted Traffic: a Step outside Wireshark

The static keys expose handshake fields. To read the tunnel traffic, use the transport keys in `out/wireguard_go.wg-transport.json`. The repository includes a Python helper for this step. It checks each message's ChaCha20-Poly1305 tag with the recovered key and packet counter. It writes the authenticated inner IP packets to a new capture with the original timestamps. The helper uses MemDiver's `cryptography` dependency. [Helper source](../core/decryption_helper/wireguard/) · [Usage](../tools/wireguard/README.md)

Run the plugin once to create the two exports. [Run wireguard-go](#run-wireguard-go)

Run the following commands in the directory that contains `wggo_gtgvA.pcap` and `out`. The commands use the installed `memdiver` command.

```bash
# Decrypt the transport messages.
memdiver wireguard decrypt-pcap wggo_gtgvA.pcap out/wireguard_go.wg-transport.json \
    -o out/wggo_gtgvA_decrypted.pcap

# Open the capture of the inner packets.
wireshark -r out/wggo_gtgvA_decrypted.pcap
```

The decryption helper prints these counts.

```
WireGuard messages: initiation 7, response 7, transport 1661
transport packets decrypted: 490 of 1661 (2 keepalive(s))
inner packets: ICMP 488
  receiver 0x535fb2fb: 125 of 125
  receiver 0x44a10e5e: 124 of 124
  receiver 0x8e004c63: 121 of 121
  receiver 0x78af4428: 120 of 120
  receiver 0x22961471: 0 of 103
  receiver 0x4b5b0aa0: 0 of 121
  receiver 0x6335c16b: 0 of 121
  receiver 0x72308c64: 0 of 121
  receiver 0x8893601d: 0 of 120
  receiver 0x9e0035ad: 0 of 120
  receiver 0xa5cde9c7: 0 of 120
  receiver 0xc38078d6: 0 of 121
  receiver 0xd018e840: 0 of 104
  receiver 0xd8a1e0c6: 0 of 120
wrote 488 decrypted packet(s) to out/wggo_gtgvA_decrypted.pcap
```

The four receiver indices with resident keys account for all 490 messages with valid tags. No recovered key authenticated packets for the other ten indices. Two authenticated messages are empty keepalives. The output contains 488 inner packets.

[check: image and packets (C-WGGO3)](../tests/test_vol3plugins_corpus_gate.py#L6476 "test_C_WGGO3_wireguard_go_image_proven_and_wire_decrypted")

![Figure 9: WireGuard transport packets decrypted with keys from memory](figures/09_wggo_decrypted_transport.png)

*Figure 9. Wireshark displays the decrypted ICMP echo requests and replies between 10.202.0.1 and 10.202.0.2. Frame 1 shows the first inner packet.*

---

<a id="example-3"></a>
<a id="3-veracrypt-container-linuxdmcrypt"></a>

## 3. VeraCrypt, LUKS, fscrypt and eCryptfs on v2b

| What you need to know | Details |
|---|---|
| **Question** | Which keys can the three plugins recover from one capture, and do they decrypt the original files? |
| **Required files** | For recovery, use the 4-level v2b `.lime` image and matching `.isf.json`. Use the same capture's `.secrets.json` to compare keys and its `.containers.tar` for the file checks. The full mount proof also uses `.ps_at_dump.txt`. |
| **Reference** | The guest recorded the LUKS volume keys, fscrypt master keys and policy references, and the SHA-256 hashes of the planted files. |
| **Recorded result** | The file hashes matched for VeraCrypt, LUKS1, LUKS2, fscrypt v1, fscrypt v2 and eCryptfs, four files each. |
| **Boundary** | The VeraCrypt page-cache check requires kernel symbols and the mounted container's dm-crypt state. The fscrypt v2 check uses the kernel's retained HKDF state. |


<a id="ground-truth-2"></a>

### Reference Evidence

Capture v2b contains three dm-crypt devices. The VeraCrypt container, `veracrypt.hc`, is a 64 MiB FAT volume that uses AES and SHA-512. The guest opened it on `/dev/loop2` with `cryptsetup open --type tcrypt --veracrypt`. It mounted the mapping `/dev/mapper/gt_veracrypt`. It wrote three text files and a 64 KiB binary file.

The `gt_veracrypt` entry under `dmcrypt[]` in the v2b `.secrets.json` file records the volume key and the original device table. The `.containers.tar` archive contains the encrypted container and the file hashes in `samples.sha256`. The check below uses the plugin export to open the container.

```
gt_veracrypt: 0 130560 crypt aes-xts-plain64 <d9c158feff10f3b2> 256 7:2 256
```

The table maps 130560 sectors on loop device 7:2. The IV offset and the data offset are each 256 sectors. The 128 KiB header and 128 KiB backup header lie outside the mapped data area.


### Run `linux.dmcrypt` on VeraCrypt and LUKS

Start in a clean working directory. Set `corpus` to the absolute path of your unpacked Linux corpus, or run from the corpus directory itself.

```bash
stem="${corpus:-$PWD}/ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
plugins=$(memdiver vol3 plugin-dir)
mkdir -p symbols/linux out
ln -s "$stem.isf.json" symbols/linux/v2b.json

vol -q --offline -p "$plugins" -s symbols -f "$stem.lime" -o out \
    linux.dmcrypt --export dmsetup --verbose
```

`--export dmsetup` writes one table line per device with a proven key. `--verbose` adds verification details. [dm-crypt options](https://memoryslice.github.io/MemDiver/vol3/plugins/linux_dmcrypt.html)

The default renderer prints a mapping overview. This excerpt from the verbose run ends after the three mappings.

```text
Volatility 3 Framework 2.28.2

linux.dmcrypt

Summary
  Mappings:          3
  Recovered keys:    3
  Status:            all 3 reported as proven

  LUKS digest:       2 passed, 1 not applicable
  Decryption checks: 3 passed
                     1 XFS structure check
                     2 resident plaintext page matches


Mapping overview

DM    Name          Cipher                Key(B)  Sector(B)  Verification
dm-1  gt_luks1      aes-cbc-essiv:sha256  32      512        LUKS digest + XFS
dm-0  gt_luks2      aes-xts-plain64       64      4096       LUKS digest + page match
dm-2  gt_veracrypt  aes-xts-plain64       64      512        page match
```

The VeraCrypt record gives the following decryption check.

```text
Decryption:   PASS - resident plaintext match
      Source:     loop-backing unit at dm sector 0
      Reference:  resident dm page
      Compared:   512 bytes
      Result:     decrypted data matches the resident page
```

`out/dmcrypt_dmsetup.txt` holds one line per device in `dmsetup table --showkeys` format. This excerpt uses fingerprints in place of the two raw keys.

```
gt_luks1: 0 651264 crypt aes-cbc-essiv:sha256 <a6064c51dfc3a142> 0 7:1 4096
gt_luks2: 0 98304 crypt aes-xts-plain64 :64:logon:cryptsetup:9816e907-8cf1-4d7e-9b81-56d47449a884-d0 0 7:0 32768 1 sector_size:4096
gt_veracrypt: 0 130560 crypt aes-xts-plain64 <d9c158feff10f3b2> 256 7:2 256
```

For VeraCrypt, the plugin first checks the kernel's cipher state (O1). It then decrypts the first data sector from the loop device's page cache (O3). All 512 bytes match the plaintext in device-mapper's page cache.

### Validation of Extracted Keys

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Cipher | aes-xts-plain64 | aes-xts-plain64 (IV plain64) | Yes |
| Key size | 64 bytes | 64 bytes | Yes |
| Volume key | d9c158feff10f3b2 | d9c158feff10f3b2 | Yes |
| Start / length (sectors) | 0 / 130560 | 0 / 130560 | Yes |
| IV offset / data offset (sectors) | 256 / 256 | 256 / 256 | Yes |
| Backing device | 7:2 (`/dev/loop2`) | 7:2 (loop2) | Yes |
| Whole `dmsetup` line | `dm_table_showkeys` | `gt_veracrypt:` line of `dmcrypt_dmsetup.txt` | Exact match |

### Check the LUKS1 and LUKS2 volume keys

Both LUKS keys passed their header digest checks. With the LUKS1 key, the plugin also decrypted an XFS structure. With the LUKS2 key, it reproduced a plaintext page in memory.

Both exported device tables matched the guest records exactly. The LUKS2 table names its key by a kernel keyring reference. Use the binary `masterkey` export to compare both keys directly with the guest's `dmcrypt[]` records.

```bash
vol -q --offline -p "$plugins" -s symbols -f "$stem.lime" -o out \
    linux.dmcrypt --export masterkey

python - "$stem.secrets.json" <<'PY'
import json
import sys
from pathlib import Path

records = {r["name"]: r for r in json.loads(Path(sys.argv[1]).read_text())["dmcrypt"]}
for name in ("gt_luks1", "gt_luks2"):
    recovered = Path(f"out/dmcrypt.{name}.masterkey").read_bytes()
    if recovered != bytes.fromhex(records[name]["volume_key_hex"]):
        raise SystemExit(f"{name}: key mismatch")
    print(f"{name}: {len(recovered)} bytes match the guest record")
PY
```

The comparison reports 32 matching bytes for `gt_luks1` and 64 for `gt_luks2`.

### Run `linux.fscrypt` and `linux.ecryptfs` on the same image

```bash
vol -q --offline -p "$plugins" -s symbols -f "$stem.lime" -o out \
    linux.fscrypt --verbose --export json
vol -q --offline -p "$plugins" -s symbols -f "$stem.lime" -o out \
    linux.ecryptfs --export fek
```

The last line of each terminal report gives the path written by that run, such as `Exported: out/fscrypt.json` or `Exported: out/ecryptfs_fek.csv`. If the file already exists, use the numbered filename shown there.

| Target | Recovered material | Recorded check on v2b |
|---|---|---|
| fscrypt v1 | Raw master key in `out/fscrypt.json` | Matched `fscrypt[].master_key_hex` for policy v1. The derived descriptor matched the guest record, and the per-file key schedules matched for 5/5 inodes. |
| fscrypt v2 | HKDF state in `out/fscrypt.json`. The kernel wipes the raw v2 master key. | The recovered state reproduced the guest's v2 identifier (`key_ref_hex`), and the per-file key schedules matched for 5/5 inodes. |
| eCryptfs | Four per-file encryption keys in `out/ecryptfs_fek.csv` | Each of the three text files and the binary file under `/mnt/gt_ecryptfs` passed both the root-IV and cipher key-schedule checks (`oracle:ecryptfs-root-iv+tfm-schedule`). |

The fscrypt inode counts describe checks in memory. The file check below counts the four planted files in each policy directory. [Kernel keyring, fscrypt and eCryptfs validation](../docs/vol3/VALIDATION.md#kernel-keyring-fscrypt-and-ecryptfs)

<a id="opening-the-container-with-the-recovered-key"></a>

### Open the VeraCrypt container with the recovered key

Continue in the working directory containing `out/dmcrypt_dmsetup.txt`. Set `repo` to the absolute path of your MemDiver checkout. Extract the VeraCrypt container and reference hashes, then build the Linux test image with the supplied [Dockerfile](../tools/vol3_capture/mount_proof/Dockerfile).

```bash
repo=/path/to/MemDiver
mkdir -p containers
if [ -f "$stem.containers.tar" ]; then
    tar -xf "$stem.containers.tar" -C containers veracrypt.hc samples.sha256
else
    tar -xJf "$stem.containers.tar.xz" -C containers veracrypt.hc samples.sha256
fi

docker build -t memdiver-mount-proof:1 "$repo/tools/vol3_capture/mount_proof"
```


Run the check in a privileged Linux container with loop devices and device-mapper. The helper replaces the guest's backing device number with the loop device number for this run. The exit handlers release the mount, mapping, and loop device.

```bash
docker run --rm -i --privileged -v /dev:/dev \
    -v "$PWD/containers:/work/containers:ro" -v "$PWD/out:/work/out" \
    -v "$repo/tools/vol3_capture:/tools:ro" memdiver-mount-proof:1 bash -s <<'MOUNT'
set -eu
LOOP=$(losetup -r -f --show /work/containers/veracrypt.hc)
trap 'losetup -d "$LOOP"' EXIT
MM=$(lsblk -dno MAJ:MIN "$LOOP" | tr -d ' ')
TABLE=$(python3 /tools/mount_proof_userspace.py dm-line \
    --dmsetup /work/out/dmcrypt_dmsetup.txt --name gt_veracrypt --device "$MM")
dmsetup create --noudevsync --readonly mp_veracrypt --table "$TABLE"
trap 'dmsetup remove --noudevsync mp_veracrypt; losetup -d "$LOOP"' EXIT
dmsetup mknodes mp_veracrypt
mkdir -p /mnt/dm_veracrypt
mount -o ro /dev/mapper/mp_veracrypt /mnt/dm_veracrypt
trap 'umount /mnt/dm_veracrypt; dmsetup remove --noudevsync mp_veracrypt; losetup -d "$LOOP"' EXIT
blkid -o value -s TYPE /dev/mapper/mp_veracrypt
ls -l /mnt/dm_veracrypt
cat /mnt/dm_veracrypt/gt_veracrypt_1.txt
python3 /tools/mount_proof_userspace.py hashcheck \
    --samples /work/containers/samples.sha256 --results /work/out/results.jsonl \
    --target veracrypt --method dmsetup --root /mnt/dm_veracrypt
MOUNT
```

The read-only mount produced this output.

```text
vfat
total 67
-rwxr-xr-x 1 root root    39 Nov 12 12:27 gt_veracrypt_1.txt
-rwxr-xr-x 1 root root    39 Nov 12 12:27 gt_veracrypt_2.txt
-rwxr-xr-x 1 root root    39 Nov 12 12:27 gt_veracrypt_3.txt
-rwxr-xr-x 1 root root 65536 Nov 12 12:27 gt_veracrypt_blob.bin
memdiver ground truth veracrypt file 1
veracrypt dmsetup 4/4 MATCH
```

All four SHA-256 hashes match the guest's `samples.sha256`. The helper appends that result to `out/results.jsonl`. A separate userspace check decrypted the FAT16 volume with the exported key and matched the same four hashes.

### Verify the files for all targets

The v2b `.containers.tar` also contains `luks1.img`, `luks2.img`, `fscrypt.img` and the encrypted files in `ecryptfs_lower/`. From the MemDiver checkout, run the full mount proof with the absolute `stem` set above and the decompressed `.tar` alongside the image. It uses privileged Docker for the kernel mounts and writes the hash comparisons to `$proof/results.jsonl`. The script also checks gocryptfs and uses the guest process list to locate its daemon.

```bash
proof=$(mktemp -d)
tools/vol3_capture/mount_proof.sh --stem "$stem" --work "$proof"
```

| Target | How the recovered key was used | Files matching `samples.sha256` |
|---|---|---|
| LUKS1 and LUKS2 | Opened the encrypted images with the recovered volume keys and read the XFS and ext4 filesystems, respectively. | 4/4 per volume |
| fscrypt v1 | Added the recovered master key to the mounted filesystem's keyring and read the v1 directory. | 4/4 |
| fscrypt v2 | Derived per-file keys from the exported HKDF state and decrypted the contents in userspace. | 4/4 |
| eCryptfs | Decrypted each lower file with its exported per-file key. | 4/4 |

[Full mount proof results](../docs/vol3/VALIDATION.md#mount-proof) · [check: containers and files (C-MOUNT1)](../tests/test_vol3plugins_corpus_gate.py#L2466 "test_C_MOUNT1_recovered_keys_open_the_real_containers") · [Mount verification script](../tools/vol3_capture/mount_proof.sh)

---

<a id="example-4"></a>

## 4. Kernel WireGuard (`linux.wireguard`)

| What you need to know | Details |
|---|---|
| **Question** | Which traffic is accessible with keys recovered from kernel WireGuard? |
| **Required files** | v2f image (`ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime`), shared Linux ISF, its `.secrets.json` reference file, and the traffic archive containing `wg_gtvethA.pcap`. |
| **Reference** | Guest configuration records and authenticated decryption of the separately recorded traffic. |
| **Recorded result** | The transport-decryption helper decrypts 482 of 1661 transport messages using the retained current and previous keypairs. |
| **Boundary** | The transport check covers packets with a valid tag under a recovered key. The peer record identifies the preshared key. Its value has no independent verification in memory. |


<a id="ground-truth-3"></a>

### Reference Evidence

Capture v2f also runs kernel WireGuard: interface `wg0` in two network namespaces (`gtwgA`, `gtwgB`) with a preshared key, pinging through the tunnel with rekeys, and a third peer at 192.0.2.1 that never answers, so one handshake was in flight when the image was taken. tcpdump captured the underlay into `wg_gtvethA.pcap` (1837 packets). The guest recorded both devices with `wg show all dump` into `secrets.json` (`wireguard`, and the private keys and preshared key in `keys[]`).

### Running the Plugin

```bash
# Every WireGuard interface, plus a Wireshark key log and the transport keys
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime \
    -o out linux.wireguard --export keylog
```

`--export keylog` writes the key log and transport JSON to `out`. [Kernel WireGuard options](https://memoryslice.github.io/MemDiver/vol3/plugins/linux_wireguard.html)

The default terminal report starts as follows. Use `--details` for the individual checks and their source addresses. Use `-r json` before the plugin name to save the structured rows.

```text
Volatility 3 Framework 2.28.2

linux.wireguard.WireGuard

Summary
  Interfaces:       2 in 2 network namespaces
  Peer records:     3
  Matched pairs:    1 reciprocal pair, represented by P1 and P2
  Additional peer:  P3, with a handshake initiation in progress

  Transport keys:   4 keypair records, 8 key observations, 4 distinct values
  Ephemeral keys:   1 verified
  Preshared keys:   2 peer-bound observations, 1 distinct value

Interfaces

ID  Interface  NetNS       Listen port
I1  wg0        4026532321  51820
I2  wg0        4026532264  51820

Peers

Peer  Local  Remote endpoint   Allowed IPs    Transport slots   Verification
P1    I1     10.199.0.1:51820  10.200.0.1/32  current,previous  Packet oracle
P2    I2     10.199.0.2:51820  10.200.0.2/32  current,previous  Packet oracle
P3    I2     192.0.2.1:51820   10.200.0.3/32  none reported     Ephemeral: O_ck
```

### Validation of Extracted Keys

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Private key, `gtwgA` | 6a83fb7c0a9584c0 | 6a83fb7c0a9584c0 | Yes |
| Private key, `gtwgB` | 1e4995ea0a4d40d9 | 1e4995ea0a4d40d9 | Yes |
| Public key, `gtwgA` / `gtwgB` | ed76b343f2a66e9c / 57c8d54d78a08b33 | ed76b343f2a66e9c / 57c8d54d78a08b33 | Yes |
| Public key of the unreachable peer | f7cf802be5dd8f8d | f7cf802be5dd8f8d | Yes |
| Preshared key A to B | 2c19bbb0d1342893 | 2c19bbb0d1342893 (both ends) | Yes |
| Endpoints, allowed IPs | 10.199.0.2:51820 10.200.0.2/32, 10.199.0.1:51820 10.200.0.1/32, 192.0.2.1:51820 10.200.0.3/32 | same | Yes |
| Transport keys | not recorded | 2 keypairs per end, mirrored | Checked by decryption |

### WireGuard Decryption in Wireshark

The key log carries both static private keys with their peers' public keys and, for the in-flight handshake, the ephemeral private key:

```
# linux.wireguard keylog (Wireshark WireGuard key log format)
# wg0 netns 4026532321 peer <b64> handshake zeroed
LOCAL_STATIC_PRIVATE_KEY = <b64>
REMOTE_STATIC_PUBLIC_KEY = <b64>
# PRESHARED_KEY not written: Wireshark links a PSK to the preceding LOCAL_EPHEMERAL_PRIVATE_KEY and no proven ephemeral is resident (the PSK is in the showconf/json exports)
# wg0 netns 4026532264 peer <b64> handshake zeroed
LOCAL_STATIC_PRIVATE_KEY = <b64>
REMOTE_STATIC_PUBLIC_KEY = <b64>
# PRESHARED_KEY not written: ...
# wg0 netns 4026532264 peer <b64> handshake created_initiation
LOCAL_STATIC_PRIVATE_KEY = <b64>
REMOTE_STATIC_PUBLIC_KEY = <b64>
LOCAL_EPHEMERAL_PRIVATE_KEY = <b64>
```

#### Initial State: Encrypted Traffic

Figure 10 shows an initiation to the live peer before key import (`-Y 'ip.dst!=192.0.2.1'` hides the 162 retries to the unreachable peer).

![Figure 10: Kernel WireGuard handshake before key import](figures/10_kwg_encrypted.png)

*Figure 10: Frame 2 of `wg_gtvethA.pcap`, a Handshake Initiation from `gtwgA` with encrypted static key and timestamp. Without the decryption keys, the encapsulated payload remains inaccessible.*

#### Importing the Keys into Wireshark

Open Edit, then Preferences, then Protocols, then WireGuard. Under "WireGuard static keys", Edit, add one row per static key: the two `LOCAL_STATIC_PRIVATE_KEY` values as type `Private`, the three `REMOTE_STATIC_PUBLIC_KEY` values as type `Public`. Set "Key log filename" to `out/wireguard.keylog`: the ephemeral private key of the in-flight handshake is accepted only there. On the command line: `-o wg.keylog_file:out/wireguard.keylog`.

![Figure 11: WireGuard key configuration in Wireshark](figures/11_kwg_prefs_keys.png)

*Figure 11: The WireGuard preferences with the static keys table open (framed) and the key log file set. Each row is one key extracted by `linux.wireguard`: the private keys of `gtwgA` and `gtwgB` and the public keys of their peers, including the unreachable peer. The key log adds the ephemeral private key.*

#### What Wireshark Decrypts: the Handshakes

```bash
# Handshake initiations whose static key Wireshark could decrypt
tshark -r wg_gtvethA.pcap -o wg.keylog_file:out/wireguard.keylog -Y 'wg.type==1 && wg.static' \
       -T fields -e frame.number -e ip.src -e ip.dst -e wg.sender -e wg.timestamp.value
```

```
2	10.199.0.1	10.199.0.2	0xfd449db8	2026-11-20T07:52:52.654311424Z
276	10.199.0.1	10.199.0.2	0x67820105	2026-11-20T07:54:52.704643072Z
542	10.199.0.1	10.199.0.2	0x47de1faf	2026-11-20T07:56:52.973078528Z
808	10.199.0.1	10.199.0.2	0x672a2492	2026-11-20T07:58:53.251658240Z
884	10.199.0.1	192.0.2.1	0xf812c98c	2026-11-20T07:59:26.889192448Z
1075	10.199.0.1	10.199.0.2	0xc1e4267b	2026-11-20T08:00:53.536870912Z
1341	10.199.0.1	10.199.0.2	0x943ce682	2026-11-20T08:02:53.838860800Z
1608	10.199.0.1	10.199.0.2	0x6dc42349	2026-11-20T08:04:54.100663296Z
```

Wireshark decrypted the static key and timestamp in 8 of 169 initiations. The static keys were sufficient for all seven initiations to the live peer. Frame 884 went to 192.0.2.1. It also required the exported ephemeral key for sender index `0xf812c98c`, which the plugin reported as `created_initiation`. The available keys did not decrypt these fields in the other 161 initiations to that peer.

![Figure 12: Decrypted kernel WireGuard handshake](figures/12_kwg_decrypted_handshake.png)

*Figure 12: The initiation of Figure 10 after key import, with the static public key and timestamp decrypted.*

#### Decrypted Traffic: a Step outside Wireshark

The exported key log contains one ephemeral private key for the handshake to the unreachable peer. The capture has no response or transport data for that handshake. To authenticate the live peer's transport packets, use the keys in `out/wireguard.wg-transport.json` with the helper from [Example 2](#run-wireguard-go). [Decryption helper](../core/decryption_helper/wireguard/) · [Usage](../tools/wireguard/README.md)

```bash
# 1. Every WireGuard interface: Wireshark key log + transport keys
mkdir -p out
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime \
    -o out linux.wireguard --export keylog

# 2. The wire capture from the tar
tar -xf ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.traffic.tar ./wg_gtvethA.pcap

# 3. Decrypt the transport messages with the memory-proven transport keys
memdiver wireguard decrypt-pcap wg_gtvethA.pcap out/wireguard.wg-transport.json \
    -o out/wg_gtvethA_decrypted.pcap

# 4. Open the decrypted inner packets
wireshark -r out/wg_gtvethA_decrypted.pcap
```

Step 3 prints (expected: 482 of 1661):

```
WireGuard messages: initiation 169, response 7, transport 1661
transport packets decrypted: 482 of 1661 (2 keepalive(s))
inner packets: ICMP 480
  receiver 0x56897525: 121 of 121
  receiver 0xbd8abfdd: 121 of 121
  receiver 0x47de1faf: 120 of 120
  receiver 0x672a2492: 120 of 120
  receiver 0x37c06032: 0 of 121
  receiver 0x67820105: 0 of 120
  receiver 0x678b4de1: 0 of 104
  receiver 0x6dc42349: 0 of 103
  receiver 0x7044acf3: 0 of 121
  receiver 0x943ce682: 0 of 120
  receiver 0x9ea39107: 0 of 121
  receiver 0xc1e4267b: 0 of 120
  receiver 0xf9b87956: 0 of 125
  receiver 0xfd449db8: 0 of 124
wrote 480 decrypted packet(s) to out/wg_gtvethA_decrypted.pcap
```

The helper authenticated 482 of 1661 transport messages. It verified every tag for the four receiver indices of the current and previous keypairs (`0x56897525`, `0xbd8abfdd`, `0x47de1faf`, and `0x672a2492`). Two messages were empty keepalives. Figure 13 shows the 480 inner packets in Wireshark.

[check: traffic packets (C-WG5)](../tests/test_vol3plugins_corpus_gate.py#L6448 "test_C_WG5_kernel_transport_keys_decrypt_the_wire_capture")

![Figure 13: Kernel WireGuard transport packets decrypted with keys from memory](figures/13_kwg_decrypted_transport.png)

*Figure 13: `out/wg_gtvethA_decrypted.pcap` in Wireshark: the inner packets of the tunnel, ICMP echo requests and replies between 10.200.0.1 and 10.200.0.2, decrypted by `memdiver wireguard decrypt-pcap` with the transport keys extracted by `linux.wireguard`. Frame 1 is expanded.*

---

<a id="example-5"></a>

## 5. Windows Full Image: Discovery and Synthesis without Process Dumps

| What you need to know | Details |
|---|---|
| **Question** | Can one Windows image supply the processes for blind discovery, locator learning, and a held-out test? |
| **Required files** | Public `win10_x64.raw` and its Windows symbol file. The discovery command does not take minidumps or known keys. |
| **Learning and evaluation** | Learn locators on PIDs 796, 6128, and 9212. Evaluate the generated plugin on PID 5996. |
| **Reference** | Key fingerprints established from the companion process dumps with independent cryptographic rechecks and one-bit-flip controls. No acquisition-time keylog exists. |
| **Recorded result** | Discovery verifies two directional keys in each of four processes. The generated plugin verifies both keys in the held-out process. |
| **Boundary** | The learned paths start at thread stacks and are marked fragile. The test establishes behaviour for the captured thread states. |


<a id="ground-truth-4"></a>

### Reference Evidence

The Windows set comes from one running Windows 10 22H2 x64 system with four OpenSSH_for_Windows 9.5p1 `ssh.exe` clients connected to a throwaway server. The live system recorded, per session, the PID (from `Win32_Process` creation times) and the negotiated algorithms from `ssh -v`: `curve25519-sha256`, `chacha20-poly1305@openssh.com` in both directions. No keylog was captured. The reference keys are therefore fingerprints of keys proven independently on each process: `memdiver.ssh` on each minidump, each key re-checked by decrypting a captured packet residue with the `cryptography` library (a valid Poly1305 tag), and a copy of each key with one bit flipped must prove nothing.

| Session | PID | c2s key | s2c key |
|---------|-----|---------|---------|
| 1 | 9212 | e076a746c8680b32 | fdd44bd93cfdb8d9 |
| 2 | 796 | f8ec9f4cc7f8bafa | c9cac8e508cc1914 |
| 3 | 6128 | 766da1de1013615f | 3ae7942418be3ed8 |
| 4 | 5996 | d38a73607600dc7e | 9e5aa05dbebddd40 |

This example selects processes by name from the full image. Discovery uses the selected processes as input for both candidate generation and verification.

### Running Discovery and Synthesis

`memdiver vol3 discover --image` extracts every `ssh.exe` process from the image through its VAD tree, aligns the four process views by virtual address, finds key candidates that differ between the processes, and keeps only keys an oracle proves from memory. With `--synthesize` it learns where the keys sit on three processes and writes a Volatility 3 plugin. `--hold-out` keeps the fourth process back to test that plugin:

```bash
# Blind discovery over the ssh.exe processes of the image, synthesis, proof on held-out pid 5996
memdiver vol3 discover --image win10_x64.raw -s symbols \
    --isf symbols/windows/ntkrnlmp.pdb/F57E740B088E5056E8AF0772F1CC5BEB-1.json.xz \
    --comm ssh.exe --case case --synthesize win10_img --hold-out 5996 --json -o discover_image.json
```

`--comm ssh.exe` selects the SSH processes. `--isf` supplies the matching Windows symbols, and `--case` sets the case directory for process views. `--hold-out 5996` selects PID 5996 for verification and excludes it from locator learning. Discovery suggests a verifier from the first capture. `--json -o` writes the JSON and prints a completion report to stderr. [Discovery options and oracle selection](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_sibling_diff.html#memdiver-vol3-discover)

The following excerpt comes from the completion report on stderr. The JSON file records the evidence for each finding.

```text
Result: RECOVERED
a key was proven by an oracle from memory alone

Discovery
  Input captures:      4
  Proven key records:  8
  Verification:        automatic

Synthesis
  Status:              done
  Plugin written:      win10_img
  Pairing:             pointer paths
  Learned labels:      enc_1, enc_2
  Locator:             thread_path
  Proven key lengths:  64 bytes
  Learning captures:   796, 6128, 9212
  Held-out capture:     5996

Plugin verification
  Overall:             PASS
  Learning captures:   PASS
  Held-out capture:    PASS
  Proven hits:         8 across 4 verification targets
  One verified hit per label in each verification target
  enc_1 is reached only from an offset to a thread's stack pointer: fragile, it holds only while the thread blocks in the same place
  enc_2 is reached only from an offset to a thread's stack pointer: fragile, it holds only while the thread blocks in the same place
```

Each process contributes two proven 64-byte ChaCha20-Poly1305 keys (`ks:chacha20-poly1305`: both 32-byte halves of the key are found next to each other, and `packet-residue`: the key opens an SSH packet still in the process's buffers). The generated plugin reaches both keys through pointer paths that start at a thread's stack pointer. The tool reports this kind of path as fragile, because it holds only while the thread waits in the same place.

### Validation of Extracted Keys

[check: image-only synthesis and held-out verification (C-XOS3)](../tests/test_vol3plugins_corpus_gate.py#L6545 "test_C_XOS3_image_only_discover_synthesizes_and_proves_the_held_out_pid")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| `ssh.exe` processes | 4 (9212, 796, 6128, 5996) | 4 | Yes |
| Cipher | chacha20-poly1305@openssh.com | `ks:chacha20-poly1305`, 64-byte keys | Yes |
| PID 9212 c2s / s2c | e076a746c8680b32 / fdd44bd93cfdb8d9 | e076a746c8680b32 / fdd44bd93cfdb8d9 | Yes |
| PID 796 c2s / s2c | f8ec9f4cc7f8bafa / c9cac8e508cc1914 | f8ec9f4cc7f8bafa / c9cac8e508cc1914 | Yes |
| PID 6128 c2s / s2c | 766da1de1013615f / 3ae7942418be3ed8 | 766da1de1013615f / 3ae7942418be3ed8 | Yes |
| PID 5996 c2s / s2c | d38a73607600dc7e / 9e5aa05dbebddd40 | d38a73607600dc7e / 9e5aa05dbebddd40 | Yes |
| Held-out PID 5996, synthesized plugin | 2 keys | 2 rows proven, `--pid` honoured | Yes |

### Proof on the Held-Out Process

During `--hold-out`, the tool runs the generated plugin on the image restricted to the held-out process, with no key given:

```bash
plugin_dir=$(python3 -c "import json; print(json.load(open('discover_image.json'))['synthesis']['result']['plugin_dir'])")
# The synthesized plugin on the held-out process of the full image
vol -s symbols --offline -p "$(memdiver vol3 plugin-dir);$plugin_dir" -f win10_x64.raw \
    win10_img.MemDiverSynthWin10Img --pid 5996
```

The default report identifies the two distinct key values.

```text
Volatility 3 Framework 2.28.2

win10_img.MemDiverSynthWin10Img

Summary
  Processes:           1
  Expected labels:     enc_1, enc_2
  Label coverage:      2/2 labels recovered in each process
  Distinct key values: 2
  Memory locations:    2
  Locator:             pointer_path
  Verification:        Packet residue

Recovered keys

Scope         Label  Bytes  Key ID            Locations  Locator       Verification
process:5996  enc_1  64     9e5aa05dbebddd40  1          pointer_path  Packet residue
process:5996  enc_2  64     d38a73607600dc7e  1          pointer_path  Packet residue
```

It proves both keys of PID 5996 by `packet-residue` at `0x17763d4cc40` and `0x17763d4d460`, the addresses where entry 6 finds the keys with fingerprints d38a73607600dc7e and 9e5aa05dbebddd40. No minidump, keylog or packet capture is needed at any step.

---

<a id="example-6"></a>

## 6. Windows Process Dumps: Synthesis from Three Minidumps

| What you need to know | Details |
|---|---|
| **Question** | Can locators learned from three minidumps recover keys in the fourth process, both as a slice and within the full image? |
| **Required files** | All four public SSH minidumps. The final image test additionally needs `win10_x64.raw` and its Windows symbols. |
| **Learning and evaluation** | Use sessions 1–3 as learners and session 4, PID 5996, for evaluation. |
| **Reference** | The independently rechecked fingerprints from [example 5](#example-5). |
| **Recorded result** | The same generated plugin verifies the two held-out keys on the imported `.msl` and the full image. |
| **Boundary** | This is known-key synthesis: learner keys come from the SSH extractor. The separate blind-discovery route is also identified below. |


<a id="ground-truth-5"></a>

### Reference Evidence

This check uses the four `ssh.exe` minidumps from the Windows system in example 5. It uses the same reference key fingerprints.

### Running the Plugins

Start in a working directory that contains the four public `.DMP` files. Convert each minidump to a Memory Slice.

```bash
for dump in ssh_session[1-4]_pid*.DMP
do
    memdiver import "$dump" -o "${dump%.DMP}.msl" -y
done
```

Save the SSH rows for sessions 1 to 3. Reserve session 4 for the test.

```bash
for slice in ssh_session[1-3]_pid*.msl
do
    vol -q -r json -p "$(memdiver vol3 plugin-dir)" -f "$slice" \
        memdiver.ssh.SSHKeys > "${slice%.msl}.json"
done
```

Create one list of learner keys for each SSH direction. Keep the sessions in the same order as the synthesis inputs. Each learner must supply one distinct 64-byte key per direction with a valid packet tag.

```bash
python - <<'PY'
import json
from pathlib import Path

keys = {"c2s": [], "s2c": []}
for session in ("ssh_session1_pid9212", "ssh_session2_pid796", "ssh_session3_pid6128"):
    rows = json.loads(Path(session + ".json").read_text())
    for direction, values in keys.items():
        matches = {r["KeyHex"] for r in rows if r["Direction"] == direction
                   and r["Kind"] == "key" and r["Length"] == 64
                   and r["Proven"] == "oracle:packet-residue"}
        if len(matches) != 1:
            raise SystemExit(f"{session}: expected one verified key for {direction}")
        values.append(matches.pop())

entries = [{"label": "enc_" + direction, "key_hex": values} for direction, values in keys.items()]
Path("keys_learners.json").write_text(json.dumps(entries, indent=2))
PY
```

Learn the locators from sessions 1 to 3. Use the fourth slice as the test input.

```bash
# Synthesize from three dumps, prove on the held-out dump
memdiver vol3 synthesize --name win_ssh_heldout --keys-file keys_learners.json --keys-kind ssh \
    ssh_session1_pid9212.msl ssh_session2_pid796.msl ssh_session3_pid6128.msl \
    --prove-path ssh_session4_pid5996.msl -o synth_heldout.json
```

The following excerpt comes from stderr.

```text
memdiver: proven=True proven_hits=16 targets=['msl:proven', 'msl:proven', 'msl:proven', 'ssh_session4_pid5996.msl:proven']
memdiver: 2 pointer path(s) for 2 label(s) are identical in all 3 sources
memdiver: label enc_c2s has no common module-rooted pointer path; the plugin finds it by its value path
memdiver: label enc_s2c has no common module-rooted pointer path; the plugin finds it by its value path
```

`--keys-file` supplies the labeled learner keys. `--keys-kind ssh` selects the SSH oracle preset. `--prove-path` tests the plugin on the fourth slice, which is outside the learner list. [Synthesis and verification guide](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html#self-test-verify-on-msl-verify-on-a-full-image)

The first three targets are the learning slices. The last target names the slice passed to `--prove-path`. The hit count includes matches under more than one label. To run blind discovery on these four slices, use `memdiver vol3 discover ssh_session[1-4]_pid*.msl --residue`. This check recovers all eight keys.

### Validation of Extracted Keys

[check: held-out minidump (C-XOS2)](../tests/test_vol3plugins_corpus_gate.py#L5896 "test_C_XOS2_x64_plugin_learned_on_three_proves_the_held_out_dump") · [check: same plugin on the image (C-XOS2)](../tests/test_vol3plugins_corpus_gate.py#L5956 "test_C_XOS2_image_held_out_plugin_proves_the_keys_by_pid")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Learner PID 9212 c2s / s2c | e076a746c8680b32 / fdd44bd93cfdb8d9 | e076a746c8680b32 / fdd44bd93cfdb8d9 | Yes |
| Learner PID 796 c2s / s2c | f8ec9f4cc7f8bafa / c9cac8e508cc1914 | f8ec9f4cc7f8bafa / c9cac8e508cc1914 | Yes |
| Learner PID 6128 c2s / s2c | 766da1de1013615f / 3ae7942418be3ed8 | 766da1de1013615f / 3ae7942418be3ed8 | Yes |
| Held-out PID 5996, `.msl` | d38a73607600dc7e / 9e5aa05dbebddd40 | d38a73607600dc7e / 9e5aa05dbebddd40 | Yes |
| Held-out PID 5996, full image `--pid 5996` | d38a73607600dc7e / 9e5aa05dbebddd40 | d38a73607600dc7e / 9e5aa05dbebddd40 | Yes |

### Proof on the Held-Out Dump and on the Image

```bash
plugin_dir=$(python3 -c "import json; print(json.load(open('synth_heldout.json'))['plugin_dir'])")
# The synthesized plugin on the held-out minidump
vol -q -p "$(memdiver vol3 plugin-dir);$plugin_dir" -f ssh_session4_pid5996.msl \
    win_ssh_heldout.MemDiverSynthWinSshHeldout
# The same plugin on the full image, restricted to the held-out process
vol -q -s symbols --offline -p "$(memdiver vol3 plugin-dir);$plugin_dir" -f win10_x64.raw \
    win_ssh_heldout.MemDiverSynthWinSshHeldout --pid 5996
```

The generated plugin finds two distinct keys at two locations in both the minidump (`msl:5996`) and the image (`process:5996`). The learner labels share a locator that reaches both addresses. Each label can report both keys. Use the independent session reference to identify their directions. Both runs report the keys d38a73607600dc7e (at `0x17763d4cc40`) and 9e5aa05dbebddd40 (at `0x17763d4d460`), proven by `packet-residue`. A plugin learned from three minidumps therefore also works on a full physical image of the same system.

---

<a id="example-7"></a>

## 7. Linux Full Image: Sibling Processes and a Second Capture

Can three OpenSSH sessions teach a plugin to identify the four session keys in a fourth process and in a second capture? The v2b and v2c images contain OpenSSH 9.6p1 sessions using AES-256-CTR and HMAC-SHA-256. Use the decompressed images and their shared Linux ISF. The reference files are needed only for the independent check at the end.

### Discover the slots on v2b

Run these commands from a working directory containing the images and the `symbols` directory. The first run creates `synth/memdiver_disc1_openssh.py`. Use a fresh destination when repeating synthesis. The report below abbreviates the absolute working directory as `/work/example7`.

```bash
v2b=ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime
v2c=ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.lime
plugins="$(memdiver vol3 plugin-dir)"
vol -q --offline -s symbols -p "$plugins" -f "$v2b" memdiver.discover \
    --comm sshd --synthesize-dir synth --synth-name memdiver_disc1_openssh
```

```text
Volatility 3 Framework 2.28.2

memdiver.discover

Result: RECOVERED
  a key was proven by an oracle from memory alone

Discovery (sshd:0)
  28 key observations across 4 processes
  16 observations in 4 matched slots
  Additional observations: 12 (AES schedule (keyscan))
  Ranked differential regions: 13
  Verification: AES key schedule, HMAC-SHA256 derived state, AES schedule (keyscan)

Processes
  PID 11794: 7 observations, 4 matched, locator learner
  PID 11848: 7 observations, 4 matched, locator learner
  PID 11892: 7 observations, 4 matched, locator learner
  PID 11948: 7 observations, 4 matched, held out of locator learning

Synthesis
  Plugin written: /work/example7/synth/memdiver_disc1_openssh.py
  Pairing: rank   Labels: mac_1, mac_2, enc_1, enc_2
  Learned locators: pointer_path
  Held-out verification (11948): PASS

Diagnostics
  module_relative alignment compared 1044480 bytes per dump; 3489792 bytes (45.5% of the input) were present in some dumps but not all and were not compared.
  module_relative_unkeyed: module_relative alignment left 3461120 captured bytes unaligned: anonymous memory outside heap and module .bss has no ASLR-invariant key across independent processes
  consensus_private_frames: frames=private: 7667712 of 28741632 captured bytes lie in frames private to one member; 21073920 bytes in shared/special frames were excluded from the comparison (they cannot hold a per-instance value, but may hold a group secret)
  vol3_recipe.pointer_path: 12 pointer path(s) for 4 label(s) are identical in all 3 sources
```

Discovery inspected all four session processes. Each supplied four observations in shared slots and three further AES observations with a valid key schedule and an unknown session role. Only PIDs 11794, 11848, and 11892 supplied locator-learning examples. The four slot labels identify encryption or MAC roles. The peer records below establish their directions.

### Test the generated plugin on the held-out v2b process

```bash
plugin_dirs="$plugins;synth"
plugin=memdiver_disc1_openssh.MemDiverSynthDisc1Openssh
vol -q --offline -s symbols -p "$plugin_dirs" -f "$v2b" "$plugin" --pid 11948
```

The grouped rows from the default renderer show how four key values account for six addresses.

```text
Scope          Label  Bytes  Key ID            Locations  Locator       Verification
process:11948  enc_1  32     a56cafc22ec46d51  2          pointer_path  Derived state
process:11948  enc_2  32     8daf32a8cd3060e5  2          pointer_path  Derived state
process:11948  mac_1  32     9e2d584214d8c204  1          pointer_path  Derived state
process:11948  mac_2  32     8036f8be96fda9e1  1          pointer_path  Derived state
```

The verification basis in the same report identifies the evidence for each label.

```text
Verification basis
  enc_1: AES key-schedule match
  enc_2: AES key-schedule match
  mac_1: HMAC-SHA256 derived-state match
  mac_2: HMAC-SHA256 derived-state match
```

### Test the same plugin on v2c

The second capture uses five-level paging and different process addresses. Run the file written on v2b against the four v2c session PIDs.

```bash
vol -q --offline -s symbols -p "$plugin_dirs" -f "$v2c" "$plugin" \
    --pid 11827 11869 11917 11967
```

```text
Summary
  Processes:           4
  Expected labels:     enc_1, enc_2, mac_1, mac_2
  Label coverage:      4/4 labels recovered in each process
  Distinct key values: 16
  Memory locations:    24
  Locator:             pointer_path
  Verification:        Derived state

Recovered keys

Scope          Label  Bytes  Key ID            Locations  Locator       Verification
process:11827  enc_1  32     15a2b415bb80e0ee  2          pointer_path  Derived state
process:11827  enc_2  32     e57b2af198b7b54f  2          pointer_path  Derived state
process:11827  mac_1  32     a8ea116847ac934c  1          pointer_path  Derived state
process:11827  mac_2  32     6ed9cf5d3e730fc4  1          pointer_path  Derived state
process:11869  enc_1  32     4c1d625e1eb1cdf1  2          pointer_path  Derived state
process:11869  enc_2  32     66cd7ace7d58b94d  2          pointer_path  Derived state
process:11869  mac_1  32     4c6fe44eb1c86873  1          pointer_path  Derived state
process:11869  mac_2  32     32e7fef8e51fd68d  1          pointer_path  Derived state
process:11917  enc_1  32     2e0d39f200f20122  2          pointer_path  Derived state
process:11917  enc_2  32     e7505a3b380a2b8a  2          pointer_path  Derived state
process:11917  mac_1  32     a9c44d99f33416c2  1          pointer_path  Derived state
process:11917  mac_2  32     00d39719a62e8775  1          pointer_path  Derived state
process:11967  enc_1  32     e1a30002c8289efd  2          pointer_path  Derived state
process:11967  enc_2  32     e07c334d61871208  2          pointer_path  Derived state
process:11967  mac_1  32     104cbaab6f203491  1          pointer_path  Derived state
process:11967  mac_2  32     2c0451838c8dcd44  1          pointer_path  Derived state
```

Each process has two addresses for each encryption key and one for each MAC key. The 24 locations contain 16 distinct key values. Both captures use the same application setup.

### Inspect the detailed evidence

Append `--details` to a generated-plugin command to see full key values, addresses and oracle evidence.

```bash
vol -q --offline -s symbols -p "$plugin_dirs" -f "$v2c" "$plugin" \
    --pid 11827 11869 11917 11967 --details
```

The `enc_2` row for PID 11917 includes address `0x56ba59750060`. The AES oracle found one matching schedule in natural byte order.

Discovery also accepts `--details`. Its report uses SHA-256 fingerprints throughout. To repeat the learning and held-out checks, give the detailed run its own destination. Omit both synthesis options to inspect discovery alone.

```bash
vol -q --offline -s symbols -p "$plugins" -f "$v2b" memdiver.discover \
    --comm sshd --details --synthesize-dir synth-details --synth-name memdiver_disc1_openssh
```

The summary comes first. Two of the seven detailed observations for PID 11948 follow. The state-hit count is available when the oracle records it.

```text
  PID 11948  0x62bd4b358dc0  32 bytes  9e2d584214d8c204  mac_1
    ds:hmac-sha256@r8+0/32  sources=differential  state hits=2
    derived-state:hmac-sha256:le; 2 hit(s)
  PID 11948  0x62bd4b33e410  32 bytes  52b5bed5089472be  additional
    ks:aes@va/32  sources=keyscan  state hits=unavailable
    live key, role unknown (aes-schedule natural)
```

The slot definitions give the differential rank, offset, length, member PIDs and verification chain.

```text
Slot definitions
  mac_1  mac@r8+0/32  members=11794,11848,11892,11948  distinct values=4  verification=ds:hmac-sha256
  mac_2  mac@r9+0/32  members=11794,11848,11892,11948  distinct values=4  verification=ds:hmac-sha256
  enc_1  enc@r11+0/32  members=11794,11848,11892,11948  distinct values=4  verification=ds:aes
  enc_2  enc@r12+0/32  members=11794,11848,11892,11948  distinct values=4  verification=ds:aes
```

The coverage lines use a separate denominator for each search.

```text
Coverage
  Private frames selected for differential: 7,667,712 / 28,741,632 bytes (26.7%)
  Frames excluded from differential: 21,073,920 / 28,741,632 bytes (73.3%)
  Initial differential alignment (module_relative): 1,044,480 bytes/member × 4 = 4,177,920 / 7,667,712 bytes (54.5%)
  Outside initial alignment: 3,489,792 / 7,667,712 bytes (45.5%)
  Keyscan of readable memory: 28,741,632 / 28,741,632 bytes (100.0%)
```

Initial alignment compared the common part of the private frames selected for the differential. The `module_relative_unkeyed` diagnostic accounts for 3,461,120 bytes of anonymous memory without a stable alignment key. Keyscan separately read all 28,741,632 readable bytes across the four processes.

The final lines give the generated plugin’s per-label results on the excluded process.

```text
Held-out verification by label
  PID 11948  mac_1: PASS  hits=1  oracle:derived-state
  PID 11948  mac_2: PASS  hits=1  oracle:derived-state
  PID 11948  enc_1: PASS  hits=2  oracle:derived-state
  PID 11948  enc_2: PASS  hits=2  oracle:derived-state
```

### Optional structured output

To save discovery rows and keep the terminal summary, use Volatility’s `-o` before the plugin name and discovery’s `--json` after it. Add the same options to the original synthesis invocation to save the `plugin` row in that execution. A second synthesis invocation with the same destination reports `output_exists` before learning begins.

```bash
mkdir -p out
vol -q --offline -s symbols -p "$plugins" -f "$v2b" -o out memdiver.discover \
    --comm sshd --json v2b-discovery.json
jq 'group_by(.Row) | map({row: .[0].Row, count: length})' out/v2b-discovery.json
```

The discovery-only export contains 28 `key` rows and one `verdict` row. For scripts, Volatility’s stock `-r json` renderer writes the flat rows to stdout. The generated plugin also supports `--export --export-path FILE` with the default renderer. Its JSON file contains per-location evidence under `rows`. This example uses the stock renderer to select one v2c row.

```bash
vol -q -r json --offline -s symbols -p "$plugin_dirs" -f "$v2c" "$plugin" \
    --pid 11827 11869 11917 11967 > out/v2c-transfer.json
jq '.[] | select(.Scope == "process:11917" and .KeyOffset == 95358364745824)
    | {Scope, KeyOffset, KeyLength, Proven, Detail}' out/v2c-transfer.json
```

<a id="ground-truth-6"></a>

### Reference evidence

Each OpenSSH session served one Paramiko 2.12.0 client. The clients used `curve25519-sha256@libssh.org` for key exchange and recorded the session keys during capture preparation. In each image’s `.secrets.json`, the `siblings[]` entries with group `openssh` and role `session` contain `ssh.session_keys` for both directions. The table gives the first 16 hexadecimal digits of SHA-256 over each v2b reference key.

| PID (v2b) | Role | enc c2s | enc s2c | MAC c2s | MAC s2c |
|-----------|------|---------|---------|---------|---------|
| 11794 | learner | 57dc6eca1767bbe8 | 85d07c2fa9d4eda7 | e67b90328e60199f | 6d3b66258bf45ec1 |
| 11848 | learner | 4d93552e96417619 | 93446e40fb293954 | 6a3f4cbecf28aaa0 | 8037e6c2bdff98b0 |
| 11892 | learner | 74c2b35f6a283445 | 22276a840dee0712 | 3bfd14b1ac8b1d85 | bf7d1edc12232ec7 |
| 11948 | held out | a56cafc22ec46d51 | 8daf32a8cd3060e5 | 8036f8be96fda9e1 | 9e2d584214d8c204 |

The four held-out fingerprints and all 16 v2c fingerprints match the peer records for their respective PIDs. On PID 11948, for example, `mac_1` matches the recorded server-to-client MAC key and `mac_2` matches the client-to-server MAC key. The corpus test also checks for rows outside the reference set. [Held-out and transfer checks (C-DISC1)](../tests/test_vol3plugins_corpus_gate.py#L5408 "test_C_DISC1_plugin_from_blind_keys_proves_the_held_out_and_another_image")

The same procedure recovered 16 of 16 keys for the four Dropbear sessions on v2b and v2c and four of four gocryptfs master keys on each image. [Additional capture results and timings](https://memoryslice.github.io/MemDiver/vol3/VALIDATION.html)

---

<a id="example-8"></a>

## 8. Linux Process Dumps: Synthesis from N Memory Slices

| What you need to know | Details |
|---|---|
| **Question** | Can discovery and locator learning work across separately captured process sessions? |
| **Choose a dataset** | Example 8a uses wireguard-go lifecycle dumps. Example 8b uses five libssh client slices. |
| **Evaluation split** | One run or session is excluded from learning the generated plugin's locators. |
| **Boundary** | These are process-capture experiments and do not require a Linux full-image translation layer. |


Both checks use Linux arm64 process captures. The [corpus download tool](../scripts/fetch_reference_corpus.py) creates the directories used below. For a manual download, put the five archives for your example in an empty working directory. For 8a, select the five `wireguard-go-lifecycle.run_*.tar.xz` files. For 8b, select `ssh-msl-corpus.S_libssh_r1.tar.xz` through `ssh-msl-corpus.S_libssh_r5.tar.xz`. After the [checksum checks](#download-only-the-data-for-your-example), extract each archive into its own directory.

```bash
for archive in *.tar.xz
do
    unit=${archive%.tar.xz}
    directory="${unit%%.*}/${unit#*.}"
    mkdir -p "$directory"
    tar -xJf "$archive" -C "$directory"
done
```

### 8a. wireguard-go, Five Runs per Role

| What you need to know | Details |
|---|---|
| **Inputs** | Five runs, each with an initiator and responder `post_active` process dump and its memory map. Convert them to `.msl` as described below. |
| **Reference** | Residency reports derived from the instrumented processes' key logs. The public dataset contains the reference fingerprints. |
| **Recorded result** | 20 directional key slots across ten slices. Paired peers hold the same key bytes in opposite roles. The generated plugins verify both directions in the held-out run. |


<a id="ground-truth-7"></a>

#### Reference Evidence

Each of the five runs used an instrumented wireguard-go 0.0.20250522 initiator and responder. The experiment sent traffic through the tunnel. It recorded each process at fixed points in the key lifecycle. This example uses each process's `post_active` dump (about 75.6 MB). The matching `.dump.maps.txt` file gives the address of each memory region. The residency report in each run gives the SHA-256 prefixes of the epoch-0 send and receive keys. The initiator's send key is the responder's receive key.

| Run | Initiator send / receive | Responder send / receive |
|-----|--------------------------|--------------------------|
| 20260808_125548 | 50e90b200e209f32 / e3a3bc5d274b7eff | e3a3bc5d274b7eff / 50e90b200e209f32 |
| 20260810_120411 | a51149a90875f573 / 780fca8a75940059 | 780fca8a75940059 / a51149a90875f573 |
| 20260821_140530_copyfate1 | 5dcf154d4f4fe4b6 / 43f5ff59db20dba6 | 43f5ff59db20dba6 / 5dcf154d4f4fe4b6 |
| 20260821_141224_copyfate2 (held out) | df0abb63032c86ad / 2eb38cd5f16982fb | 2eb38cd5f16982fb / df0abb63032c86ad |
| 20261112_124707_psk | 332cbdf65eb6451e / c786acc263c06d6d | c786acc263c06d6d / 332cbdf65eb6451e |

#### Running Discovery and Synthesis

Start in a working directory that contains the extracted `wireguard-go-lifecycle` directory. Convert the five `post_active` dumps for each role. The conversion helper reads the memory map for each dump. The event log supplies the process ID. [Corpus conversion helper](../tests/_wg_go_corpus.py)

```bash
repo=$(dirname "$(memdiver vol3 plugin-dir)")
PYTHONPATH="$repo" python - <<'PY'
from pathlib import Path
from tests._wg_go_corpus import import_dump, pid

output = Path("wg_slices")
output.mkdir(exist_ok=True)
for run in sorted(Path("wireguard-go-lifecycle").glob("run_*")):
    for role in ("initiator", "responder"):
        dump, = (run / role / "dumps").glob("*_post_active.dump")
        import_dump(dump, output / f"{role}_{run.name}.msl", pid_value=pid(run, role))
PY
```

Run discovery once per role. For each role, inputs 1, 2, 3, and 5 supply the learner keys. Input 4 tests the generated plugin.

```bash
for role in initiator responder
do
    memdiver vol3 discover wg_slices/"${role}"_run_*.msl --oracle-kind packet-residue \
        --oracle-param protocol=wireguard --length 32 --top 100000 \
        --synthesize "memdiver_wggo_${role}" --hold-out 3 --json -o "wg_${role}.json"
done
```

- `--oracle-kind packet-residue` checks whether a candidate key authenticates a packet retained in the capture. `--oracle-param protocol=wireguard` selects WireGuard packets. [How to choose an oracle](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_sibling_diff.html#choosing-an-oracle)
- `--length 32` tests 32-byte candidates. `--top 100000` keeps up to 100,000 ranked regions for the differential search.
- `--synthesize` names the generated plugin for each role. `--hold-out 3` reserves the fourth input in filename order, from `run_20260821_141224_copyfate2`, for plugin verification. Discovery still examines all five inputs. The fourth capture is excluded from locator learning.
- `--json -o wg_initiator.json` saves the full JSON and prints a completion report on stderr. Omit both options for readable output on stdout. Add `--details` for per-capture verification.

See the [`memdiver vol3 discover` command guide](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_sibling_diff.html#memdiver-vol3-discover) for all options.

The following excerpt comes from the initiator run on stderr.

```text
Result: RECOVERED
a key was proven by an oracle from memory alone

Discovery
  Input captures:      5
  Proven key records:  10
  Verification:        wireguard packet-residue

Synthesis
  Status:              done
  Plugin written:      memdiver_wggo_initiator
  Pairing:             pointer paths
  Learned labels:      key_1, key_2
  Locator:             value paths
  Proven key lengths:  32 bytes
  Learning captures:   0, 1, 2, 4
  Held-out capture:     3

Plugin verification
  Overall:             PASS
  Learning captures:   PASS
  Held-out capture:    PASS
  Proven hits:         10 across 5 verification targets
  One verified hit per label in each verification target
```

The `pr:wireguard` check uses a 32-byte key to reproduce the Poly1305 tag of a transport packet in process memory. For example, one 96-byte IPv4 packet has counter 32 and receiver index `0x36aa5c6f`. Both locators start at `wireguard-go+0x188800`.

Run the generated plugin for each role on its held-out slice.

```bash
for role in initiator responder
do
    plugin_dir=$(python -c 'import json, sys; print(json.load(open(sys.argv[1]))["synthesis"]["result"]["plugin_dir"])' "wg_${role}.json")
    vol -p "$(memdiver vol3 plugin-dir);$plugin_dir" \
        -f "wg_slices/${role}_run_20260821_141224_copyfate2.msl" "memdiver_wggo_${role}"
done
```

The default report for the initiator shows one verified key per learned label.

```text
Volatility 3 Framework 2.28.2

memdiver_wggo_initiator.MemDiverSynthWggoInitiator

Summary
  Processes:           1
  Expected labels:     key_1, key_2
  Label coverage:      2/2 labels recovered in each process
  Distinct key values: 2
  Memory locations:    2
  Locator:             pointer_path
  Verification:        Packet residue

Recovered keys

Scope   Label  Bytes  Key ID            Locations  Locator       Verification
msl:42  key_1  32     df0abb63032c86ad  1          pointer_path  Packet residue
msl:42  key_2  32     2eb38cd5f16982fb  1          pointer_path  Packet residue
```

#### Validation of Extracted Keys

[check: discovery (C-WGGO4)](../tests/test_vol3plugins_corpus_gate.py#L6820 "test_C_WGGO4_blind_discover_over_five_runs_synthesizes_a_plugin") · [check: held-out run (C-WGGO4)](../tests/test_vol3plugins_corpus_gate.py#L6854 "test_C_WGGO4_synthesized_plugin_proves_the_held_out_run")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Directional key slots found by blind discovery | 2 per process, 20 in 10 slices | 20 of 20, no further key | Yes |
| Held-out initiator send / receive | df0abb63032c86ad / 2eb38cd5f16982fb | df0abb63032c86ad / 2eb38cd5f16982fb | Yes |
| Held-out responder send / receive | 2eb38cd5f16982fb / df0abb63032c86ad | 2eb38cd5f16982fb / df0abb63032c86ad | Yes |
| Proof | none given | `oracle:packet-residue` on every row | Yes |

### 8b. libssh Client, Five Sessions

| What you need to know | Details |
|---|---|
| **Inputs** | Five libssh client `.small.msl` slices. Each session directory contains a `gt.json` file for the independent check. |
| **Reference** | The Paramiko server's key-derivation hook logged values A–F. This discovery experiment evaluates encryption and MAC keys C–F. |
| **Recorded result** | All 20 expected C–F slots are recovered. The generated plugin verifies all four expected keys in held-out session r5. |
| **Boundary** | Additional schedule-consistent AES values are reported separately from the expected SSH session keys. This discovery example does not evaluate IVs A and B. |


<a id="ground-truth-8"></a>

#### Reference Evidence

Five sessions of a libssh 0.10.6 client against a Paramiko 5.1.0 server (`curve25519-sha256@libssh.org`, aes256-ctr, hmac-sha2-256) were captured as Memory Slices of the client's heap and stack (`.small.msl`, 643 KB of memory each). The server's key-derivation hook logged the RFC 4253 keys A to F of each session into `gt.json`. The checked keys are C, D (encryption) and E, F (MAC). A and B are IVs. This discovery experiment has no applicable IV verification check. The separate Tier A SSH extractor examples can verify A–F when the required derivation inputs are resident.

| Session | C (enc c2s) | D (enc s2c) | E (MAC c2s) | F (MAC s2c) |
|---------|-------------|-------------|-------------|-------------|
| r1 | b4fc9cede8c4c3ea | 53aa74534ec6ff90 | 855aa537bb84e86f | 1737f561df4e250f |
| r2 | 6f2db67c8e7aec13 | e100c22183a8dcf2 | 0816ac61c44b5c78 | 6e3bc78381323274 |
| r3 | a8ec0e89639aac34 | afcb880561c9c26a | b9bd98d4975d2235 | fd3008a17c26cedb |
| r4 | daa54ab77dd19278 | a42632168440d717 | fe44a809dca0938d | 6b0b52b943c8fd4d |
| r5 (held out) | 4a18cd195328a321 | 3a634f0b8502a753 | a562d1a727672655 | 8db278d37abd965f |

#### Running Discovery and Synthesis

Start in a working directory that contains the extracted `ssh-msl-corpus` directory. The pattern selects one client slice from each of the five session directories in order, from r1 to r5.

```bash
memdiver vol3 discover ssh-msl-corpus/S_libssh_r[1-5]/*_client_*.small.msl \
    --residue --synthesize memdiver_libssh_synth --hold-out 4 --json -o discover.json
```

`--residue` enables packet-residue verification alongside the suggested verifier. `--hold-out 4` selects the fifth input, the r5 slice. Discovery examines it, and synthesis excludes it from locator learning before testing the plugin on it. `--synthesize` names the plugin. `--json -o` saves the JSON and prints a completion report to stderr. [Discovery options and oracle selection](https://memoryslice.github.io/MemDiver/vol3/plugins/memdiver_sibling_diff.html#memdiver-vol3-discover)

The completion report on stderr gives the learning split and the verification result. A hit is an observation. Multiple observations can identify the same bytes.

```text
Result: RECOVERED
a key was proven by an oracle from memory alone

Discovery
  Input captures:      5
  Proven key records:  75
  Verification:        automatic

Synthesis
  Status:              done
  Plugin written:      memdiver_libssh_synth
  Pairing:             rank
  Learned labels:      mac_1, enc_1, mac_2, enc_2, enc_3, enc_4, enc_5, enc_6, enc_7, enc_8, enc_9, enc_10, enc_11, enc_12, enc_13
  Locator:             thread_path, value_path
  Proven key lengths:  32 bytes
  Learning captures:   0, 1, 2, 3
  Held-out capture:     4

Plugin verification
  Overall:             PASS
  Learning captures:   PASS
  Held-out capture:    PASS
  Proven hits:         1129 across 5 verification targets
```

```bash
plugin_dir=$(python3 -c "import json; print(json.load(open('discover.json'))['synthesis']['result']['plugin_dir'])")
# The synthesized plugin on the held-out session
vol -p "$(memdiver vol3 plugin-dir);$plugin_dir" -f ssh-msl-corpus/S_libssh_r5/S_libssh_r5_client_pid15.small.msl \
    memdiver_libssh_synth.MemDiverSynthLibsshSynth
```

The summary below comes from the default terminal report on r5.

```text
Volatility 3 Framework 2.28.2

memdiver_libssh_synth.MemDiverSynthLibsshSynth

Summary
  Processes:           1
  Expected labels:     enc_1, enc_10, enc_11, enc_12, enc_13, enc_2, enc_3, enc_4, enc_5, enc_6, enc_7, enc_8, enc_9, mac_1, mac_2
  Label coverage:      15/15 labels recovered in each process
  Distinct key values: 8
  Memory locations:    13
  Locator:             pointer_path
  Verification:        Derived state, Packet residue
```

The JSON renderer returns 121 observations at 13 addresses. Several learned labels reach the same address. Of the eight distinct values, four match the encryption and MAC keys C to F in the guest reference. The other four values have matching AES schedules, including the public sequence `00 01 ... 1f`. A matching schedule alone does not establish use in this SSH session.

#### Validation of Extracted Keys

[check: discovery (C-DISC2)](../tests/test_vol3plugins_corpus_gate.py#L6714 "test_C_DISC2_blind_discover_over_five_libssh_slices_synthesizes_a_plugin") · [check: held-out slice (C-DISC2)](../tests/test_vol3plugins_corpus_gate.py#L6742 "test_C_DISC2_synthesized_plugin_proves_cdef_on_the_held_out_slice")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Keys C to F found by blind discovery | 20 (4 per session) | 20 of 20 | Yes |
| Held-out r5, C / D | 4a18cd195328a321 / 3a634f0b8502a753 | 4a18cd195328a321 / 3a634f0b8502a753 | Yes |
| Held-out r5, E / F | a562d1a727672655 / 8db278d37abd965f | a562d1a727672655 / 8db278d37abd965f | Yes |
| IVs A, B | 16 bytes each | not reported | Not checked |

---

<a id="example-9"></a>

## 9. Reproduce with the Web UI

| What you need to know | Details |
|---|---|
| **Purpose** | An optional interface walkthrough of the bundled gocryptfs recovery and synthesis example. |
| **Required files** | The two bundled gocryptfs slices and their oracle samples. |
| **Recorded result** | The demonstrated run emits a plugin and verifies two key copies in each of the two input sessions. |
| **Scope** | This records one successful UI path and tests the plugin on its learning inputs. It is not a held-out evaluation or a claim that every UI workflow behaves identically. |

For evaluating the underlying recovery and synthesis, first use the [command-line sample workflow](../samples/README.md#reproducing-with-memdiver). The walkthrough below preserves the recorded steps and screenshots, including the distinction between running the emitted plugin and pressing the separate **Synthesize** button.


This entry repeats the gocryptfs plugin synthesis of the [bundled samples](../samples/README.md#reproducing-with-memdiver) in the MemDiver web UI. No key is given. The pipeline finds the key with the vault oracle, emits a plugin, proves the plugin on both dumps and runs it under stock `vol`. The figures come from a recorded browser run of these steps (see the [appendix](#web-ui-figures)).

### What You Need

- The two gocryptfs dumps `samples/gocryptfs_aes.msl.gz` and `samples/gocryptfs_xchacha.msl.gz`.
- The two vault oracle samples `samples/gocryptfs_aes.oracle` and `samples/gocryptfs_xchacha.oracle`.
- MemDiver with Volatility 3 (`pip install "memdiver[image]"`) and `vol` on the `PATH`. The recorded run used Volatility 3 Framework 2.27.0.

```bash
# Unpack the two gocryptfs dumps next to the archives
gunzip -k samples/gocryptfs_aes.msl.gz samples/gocryptfs_xchacha.msl.gz

# Start the web UI, then open http://127.0.0.1:8080
memdiver web
```

The recorded run used copies of the four files in `/tmp/memdiver-walkthrough/samples/`, so the figures show that folder. On macOS the server shows the resolved path `/private/tmp/...`. Use the absolute paths of your own files in the steps below.

### Steps

1. Select **New Session**. Enter the path of `gocryptfs_aes.msl` in **Enter path to file or directory**, then select **Next**.
2. In the Regions step, select **Inspect Only**, then **Open Workspace**.
3. Select **Key hunt** in the left rail. Select the recipe **Start blank**.
4. In **Select memory dumps**, paste the absolute paths of the two `.msl` files, one per line. Select **Add paths**.
5. Make sure that the list shows "2 dumps selected" and that dump 1 (aes) has the **REFERENCE** badge (Figure 14). Select **Next: Oracle →**.
6. In the **Upload** tab, go to the panel **Add a built-in format oracle**. Set **Format** to `gocryptfs-gcm`.
7. Set **Sample path (e.g. a vault or cipher directory)** to the path of `gocryptfs_aes.oracle`. Select **Add format oracle**.
8. Under **UPLOADED ORACLES**, the row `format:gocryptfs-gcm` shows **SHAPE 2** and **UNARMED**. Select **Arm oracle**. The badge changes to **ARMED** (Figure 15).
9. In **Oracle samples for the other dumps (optional)**, set **Sample for gocryptfs_xchacha.msl** to the path of `gocryptfs_xchacha.oracle` (Figure 16). Select **Next: Thresholds →**.
10. In the **Volatility 3 plugin** panel, tick **Emit a Volatility 3 plugin from the best hit** (Figure 17). Select **Run pipeline**.
11. When the run shows **SUCCEEDED**, select the phase button **Plugin**. In the export form, expand **2 laboratory captures** (Figure 18).
12. Go to the panel **Plugin proven by this run** at the top of the Plugin phase (Figure 19).
13. Set **Dump** to `gocryptfs_xchacha.msl (2 proven hit(s))`. Select **Run under vol** (Figure 20).
14. Set **Dump** to `gocryptfs_aes.msl (2 proven hit(s))`. Select **Run under vol** again.

`gocryptfs-gcm` checks a candidate key against the encrypted sample for each capture. **Arm oracle** enables that check for the run. [Oracle reference](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html#the-nine-format-kinds)

The **Enable oracle uploads** panel stays off in step 6. A built-in format oracle runs no uploaded code, so it needs no upload consent. The **Emit a Volatility 3 plugin from the best hit** box is not ticked by default. Without it, the run produces no plugin.

![Figure 14: Two gocryptfs dumps added to the key hunt](figures/ui_01_dumps_added.png)

*Figure 14: The Dumps step with the two gocryptfs dumps added. Dump 1 (aes) is the reference: only its bytes are verified against the oracle. The Run preview on the right counts 2 captures.*

![Figure 15: The built-in gocryptfs format oracle, armed](figures/ui_02_format_oracle_armed.png)

*Figure 15: The Oracle step after **Add format oracle** and **Arm oracle**. The row `format:gocryptfs-gcm` is selected and armed, and the Run preview names it as the oracle.*

![Figure 16: The oracle sample for the second dump](figures/ui_03_oracle_samples.png)

*Figure 16: The panel **Oracle samples for the other dumps (optional)** with the xchacha vault sample. With this sample the format oracle also proves the key of the second dump.*

![Figure 17: The plugin option in the Thresholds step](figures/ui_04_thresholds_emit.png)

*Figure 17: The Thresholds step with **Emit a Volatility 3 plugin from the best hit** ticked. The brute-force settings above it keep their defaults (stride 1, exhaustive).*

![Figure 18: The export form, filled in from the run](figures/ui_05_plugin_phase_prefilled.png)

*Figure 18: The Plugin phase after the run. The export form lists both dumps with their own proven key (masked, 32 B) and their own oracle sample. The plugin name is `memdiver_gocryptfs` and the oracle is `gocryptfs-gcm`.*

![Figure 19: The plugin that the run proved](figures/ui_06_proven_plugin.png)

*Figure 19: The panel **Plugin proven by this run**: the plugin folder, the vol plugin name `memdiver_plugin.MemDiverSynthPlugin`, "Proven: yes · 4 proven hit(s) · oracle gocryptfs-gcm" and "Self-test: 2 row(s), 2 proven."*

![Figure 20: The proven plugin run under vol on the xchacha dump](figures/ui_07_vol_output.png)

*Figure 20: **Run under vol** on `gocryptfs_xchacha.msl`. The plugin argument `--oracle-sample` points to the xchacha vault sample. Result: "2 row(s), 2 proven, 1.8 s." on Volatility 3 Framework 2.27.0.*

### The Plugin Proven by This Run

The panel **Plugin proven by this run** runs the plugin that the pipeline already emitted and proved. It does not build a new plugin. **Plugin folder** shows where the run wrote the plugin: `<MemDiver task store>/<task id>/emit_plugin`, by default `~/.memdiver/tasks/<task id>/emit_plugin`. **Copy** copies that path. For the reference dump the plugin needs no arguments, because it carries its own oracle sample. For the xchacha dump the panel adds `--oracle-sample` with the sample from step 9.

The server ran this command for the xchacha dump (not shown on screen):

```bash
# The vol call behind "Run under vol" for the xchacha dump (paths shortened)
vol -q -r json -p '<memdiver>/vol3plugins;<task store>/<task id>/emit_plugin' \
    -f /private/tmp/memdiver-walkthrough/samples/gocryptfs_xchacha.msl memdiver_plugin.MemDiverSynthPlugin \
    --oracle-sample /private/tmp/memdiver-walkthrough/samples/gocryptfs_xchacha.oracle
```

The export form below the panel has its own **Synthesize** button. It builds a new plugin from the byte pattern around the key and checks that pattern before it builds anything. On these two dumps that check always refuses the pattern. **Synthesize** needs at least as many dumps as the pattern check requires, so these steps use the plugin that the run proved instead.

### Result

The pipeline took 9.1 s from **Run pipeline** to the result screen. The **Localize** phase lists two hits, `0x000bc220 (32 B)` and `0x000bc4a0 (32 B)`, both "Verified via oracle script". The offsets count from the start of the heap arena at `0xc000000000`. The hunt-run list on the left holds this one run, marked **Completed**.

Each **Run under vol** took 1.8 s and returned 2 rows, both proven by `oracle:gocryptfs-gcm`:

| Dump | KeyOffset (UI, decimal) | KeyOffset (hex) | PatternOffset (hex) | KeyEntropy | Detail | Scope |
|---|---|---|---|---|---|---|
| `gocryptfs_xchacha.msl` | 824633836192 | `0xc00001c2a0` | `0xc00001c260` | 4.875 | via anchor, xchacha block 0 authenticated | msl:65361 |
| `gocryptfs_xchacha.msl` | 824633836832 | `0xc00001c520` | `0xc00001c4e0` | 4.875 | via anchor, xchacha block 0 authenticated | msl:65361 |
| `gocryptfs_aes.msl` | 824634491424 | `0xc0000bc220` | `0xc0000bc1e0` | 4.9375 | via anchor, aes-gcm block 0 authenticated | msl:65219 |
| `gocryptfs_aes.msl` | 824634492064 | `0xc0000bc4a0` | `0xc0000bc460` | 4.9375 | via anchor, aes-gcm block 0 authenticated | msl:65219 |

The UI shows the offsets in decimal. The default `vol` text renderer shows them in hex. A second browser run on Volatility 3 Framework 2.28.2 confirmed the key and pattern offsets in all four rows. Each row has **KeyLength** 32 and **StaticRatio** 0.8. [Command-line results](../samples/README.md#gocryptfs-the-synthesized-plugin)

### Validation of Extracted Keys

The UI masks **KeyHex** as `•••• (32 B)`. The full values below come from the JSON response of the same runs. The expected values are `master_key_hex` in `samples/samples.json`.

| Field | Expected | Extracted | Match |
|---|---|---|---|
| aes master key | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` | Yes |
| xchacha master key | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` | Yes |
| Proven hits of the emitted plugin | 4 (two key copies per dump, as in the command-line synthesis) | 4 | Yes |

The recorded browser walkthrough took 17.2 s.

---

<a id="example-10"></a>

## 10. Find an SSH key and build a plugin in the workbench

Can a plugin learned from three SSH sessions find a key in a fourth session? This example uses the v2b image, its symbol file, and its reference file. The three filenames start with `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic`. Use the reference file only to check the results. [Sample inventory](#sample-artifacts) · [Linux dataset](https://doi.org/10.5281/zenodo.24723019)

### Open the image

1. Start `memdiver web`.
2. Open `http://127.0.0.1:8080` in your browser.
3. Select **New Session**.
4. Enter the resolved path of the v2b `.lime` file.
5. Select **Memory image**.
6. Select **Next**.
7. Enter the path of the matching `.isf.json` file.
8. Select **Apply**.
9. Enter a case name.
10. Select **Open kernel view**. [Memory image guide](https://memoryslice.github.io/MemDiver/quickstart/image.html)

### Find the key

1. Select **Processes**.
2. Select **Find siblings**.
3. In the `sshd` group that contains PID 11794, select **Find and prove keys**.
4. In the results for PID 11794, find the row with the fingerprint `6d3b6625` and the check `ds:hmac-sha256`.

The workbench found the 32-byte key at virtual address `0x5950e9320dc0` in PID 11794. The complete key ID is `6d3b66258bf45ec1`. The label `mac_1` identifies this key position across the four sessions.

![Figure 21. The discovery result and the Export plugin button for each checked key](figures/ui_sibling_discovery.png)

*Figure 21. The workbench reports 28 keys in four processes. Sixteen match the SSH session keys in the reference file. The other 12 match AES key schedules. The schedules alone do not identify their use.*

### Build the plugin

1. Select **Export plugin** on the row for `mac_1`.
2. In **Dumps holding the key**, remove the process view for PID 11948.
3. Check that the list contains only PIDs 11794, 11848, and 11892.
4. Enter `memdiver_disc1_openssh_mac_1` for the plugin name.
5. Check that **Oracle** shows **derived-state**.
6. Check that **Derived-state chain** shows **hmac-sha256**.
7. Select **Synthesize**. [Plugin synthesis and verification](https://memoryslice.github.io/MemDiver/vol3/SYNTHESIS.html#the-generated-plugin)

![Figure 22. Three process views and the HMAC check in the synthesis dialog](figures/ui_sibling_training.png)

*Figure 22. Three process views remain after the removal of PID 11948. Each contains a different 32-byte key for the same key label.*

8. Check the three **full image** results. Each has one proven key.
9. Select **Register proven plugin**.
10. Select **Close**.

![Figure 23. The registered plugin and its three full-image results](figures/ui_sibling_registered.png)

*Figure 23. Each full-image test used one learner PID. The self-test on the reference buffer returned eight rows and verified none. The three full-image tests verified one key each. The run did not use a negative control.*

### Test the fourth session

1. Select **vol3**.
2. In the **Case** group, select `memdiver_disc1_openssh_mac_1`.
3. Enter `--pid 11948` in **Plugin arguments**.
4. Select **Run under vol**.
5. Read the result in **VOL3 RUNS**. [Run a case plugin](https://memoryslice.github.io/MemDiver/user_guide/vol3.html#run-any-plugin-from-the-vol3-tab)

![Figure 24. The generated plugin returns one verified row for the excluded process](figures/ui_sibling_heldout.png)

*Figure 24. The plugin ran on PID 11948 under Volatility 3 Framework 2.28.2. The result shows one proven row in 6.8 seconds. The table shows the key address in decimal and masks the key bytes.*

The generated plugin returned one row for `process:11948`. The `Proven` column showed `oracle:derived-state`. The candidate reproduced the HMAC-SHA256 state in this process.

| Process | Use | Key address | Key ID |
|---|---|---|---|
| 11794 | First learner | `0x5950e9320dc0` | `6d3b66258bf45ec1` |
| 11948 | Test after learning | `0x62bd4b358dc0` | `9e2d584214d8c204` |

The recovered 32 bytes match `ssh.session_keys.s2c.mac_key_hex` for PID 11948 in the reference file. This identifies the server-to-client MAC key for that session. Discovery inspected all four sessions. Only PIDs 11794, 11848, and 11892 supplied keys for locator learning. [Reference fingerprints](#example-7)



---

## Sample Artifacts

### Bundled files

The small demonstration and Example 9 use files from the repository. The slice names below identify the gzip files as distributed. Check them before you decompress them. From the repository root, run `(cd samples && shasum -a 256 -c SHA256SUMS)`. [Sample guide](../samples/README.md) · [Sample checksums](../samples/SHA256SUMS)

| Use | File under `samples/` | Purpose |
|---|---|---|
| Small demonstration and Example 9 | `gocryptfs_aes.msl.gz` and `gocryptfs_aes.oracle` | AES-GCM process slice and encrypted file sample |
| Small demonstration | `gocryptfs_aes_tampered.msl.gz` | Negative control with one changed key copy. Use the same AES oracle sample. |
| Small demonstration | `plugins/memdiver_gocryptfs.py` | Generated plugin for the intact and tampered slices |
| Example 9 | `gocryptfs_xchacha.msl.gz` and `gocryptfs_xchacha.oracle` | Second process slice and its encrypted file sample |
| Example 9 | `samples.json` | Reference master key for each intact slice |

### Linux and Windows datasets

Use the full hashes in the record to check each file. The prefixes below help identify the unpacked inputs. Sizes use decimal units.

The Linux captures (v2b, v2c, v2f, v2g) are LiME images of a 4 GiB QEMU guest, acquired with [LEMON](https://github.com/eurecom-s3/lemon). They share one kernel and one symbol file, generated with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) from the kernel's debug `vmlinux`. The Windows set is a full physical image of a Windows 10 22H2 x64 system, acquired with [WinPmem](https://github.com/Velocidex/WinPmem), plus minidumps of four `ssh.exe` processes taken from the same running system.

| Entry | Artifact | Filename | Size | SHA-256 (short) |
|-------|----------|----------|------|-----------------|
| 1, 4 | Memory image | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime` | 4.3 GB | `dca2a2f513f070f8` |
| 1 to 4, 7 | Symbol file (all Linux images) | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.isf.json` | 64.5 MB | `acbbb018a9339772` |
| 1, 4 | Ground truth | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.secrets.json` | 174 KB | `9c8a1ddd2b64c704` |
| 1, 4 | Packet captures (tar) | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.traffic.tar` | 430 KB | `8caf2e20782c05a9` |
| 1 | SSH capture (in the tar) | `ssh_lo.pcap` | 74 KB | `6dcdbc703a7f8a1e` |
| 1 | Earlier standalone Lua demo for chacha20-poly1305 SSH (not needed, `memdiver ssh` ships it) | `ssh_wireshark_demo.tar.gz` | 27 KB | `87ecb581306f6364` |
| 4 | WireGuard capture (in the tar) | `wg_gtvethA.pcap` | 344 KB | `b509fa55c255fa39` |
| 2 | Memory image | `ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.lime` | 4.3 GB | `f34b53dbc51a02e20` |
| 2 | Ground truth | `ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.secrets.json` | 4.6 KB | `e1b744da248d07f1` |
| 2 | Packet capture (tar) | `ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.traffic.tar` | 317 KB | `0ab6eb0ef432ef94` |
| 2 | wireguard-go capture (in the tar) | `wggo_gtgvA.pcap` | 311 KB | `e54dbe2715af07d3` |
| 3, 7, 10 | Memory image | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime` | 4.3 GB | `9282731c2666ed62` |
| 3, 10 | Matching symbol file | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.isf.json` | 64.5 MB | `acbbb018a9339772` |
| 3, 7, 10 | Ground truth | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.secrets.json` | 173 KB | `fbf68aafd4c6e48b` |
| 3 | Encrypted containers (tar) | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.containers.tar` | 178 MB | `22dac289a9b80b1e` |
| 3 | Guest process list (full mount proof) | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.ps_at_dump.txt` | 16.4 KB | `9ed7615186fed5ef` |
| 3 | VeraCrypt container (in the tar) | `veracrypt.hc` | 67 MB | `5ba314f738577c99` |
| 3 | Reference file hashes (in the tar) | `samples.sha256` | 2.8 KB | `5aabf0003834cb09` |
| 7 | Memory image | `ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.lime` | 4.3 GB | `60479e1c28d740f9` |
| 7 | Ground truth | `ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.secrets.json` | 189 KB | `bd1578cee263197b` |
| 5, 6 | Memory image | `win10_x64.raw` | 35.4 GB | `a426bd73b0ee1c26` |
| 5, 6 | Symbol file | `symbols/windows/ntkrnlmp.pdb/F57E740B088E5056E8AF0772F1CC5BEB-1.json.xz` | 592 KB | `533a4b71f4fde380` |
| 6 | Minidump, session 1 | `ssh_session1_pid9212.DMP` | 27.6 MB | `71471ec43981a4cc` |
| 6 | Minidump, session 2 | `ssh_session2_pid796.DMP` | 27.6 MB | `7dbf7a27cbcbb74e` |
| 6 | Minidump, session 3 | `ssh_session3_pid6128.DMP` | 27.6 MB | `e3f9be56af465dde` |
| 6 | Minidump, session 4 | `ssh_session4_pid5996.DMP` | 27.6 MB | `e98dc27178971390` |
| 8a | Process dumps, 5 runs × 2 roles | `wireguard-go-lifecycle/run_<id>/<role>/dumps/*_post_active.dump` and its `.dump.maps.txt` file | Dumps 75.4 to 75.9 MB each | Per-run `SHA256SUMS` |
| 8a | Held-out run, initiator | `run_20260821_141224_copyfate2`, `20260821_141239_452185_post_active.dump` | 75.6 MB | `d9c61d022d357afb` |
| 8a | Held-out run, responder | `run_20260821_141224_copyfate2`, `20260821_141239_722038_post_active.dump` | 75.6 MB | `bfddadef6311d401` |
| 8a | PID for each dump | `<role>/lldb_results/events_wireguard-go-<role>.jsonl` in each run | Varies | Per-run `SHA256SUMS` |
| 8a | Reference fingerprints | `<role>/lldb_results/residency_wireguard-go-<role>.json` or `residency_<role>.json` in each run | Varies | Per-run `SHA256SUMS` |

Example 8b uses these five directories under `ssh-msl-corpus/`. Each slice is 655 KB. Each session has its own 1.9 KB reference file. Use the reference files to check the discovery result for all five sessions.

| Directory | Slice filename | Slice SHA-256 prefix | SHA-256 prefix of this directory's `gt.json` |
|---|---|---|---|
| `S_libssh_r1/` | `S_libssh_r1_client_pid15.small.msl` | `e1981952760d0ae2` | `2362734e90c0e46d` |
| `S_libssh_r2/` | `S_libssh_r2_client_pid17.small.msl` | `bcc0b547aacc9fe4` | `2fd9205ae5c437c9` |
| `S_libssh_r3/` | `S_libssh_r3_client_pid15.small.msl` | `c71d896469466cd3` | `67e22533df44fe36` |
| `S_libssh_r4/` | `S_libssh_r4_client_pid15.small.msl` | `b491a6fdaeed0c2d` | `5e7a26a5dbeb445e` |
| `S_libssh_r5/` (held out) | `S_libssh_r5_client_pid15.small.msl` | `01d2aaf8d9f1cb7e` | `9b2475b240d02530` |

The Linux release replaces one word in an SSH authorised-key comment with a filler of the same length. Each image's `.meta.json` gives the affected ranges and the acquisition hash. The Windows record lists each replacement in `REDACTION.md`. These replacements preserve the session keys used in the examples. [Linux record](https://doi.org/10.5281/zenodo.24723019) · [Windows record](https://doi.org/10.5281/zenodo.24726133)

The four Linux images use the same kernel symbols. To set up the symbol directory with the v2b file, run these commands from the directory that contains the decompressed ISF. If you downloaded the ISF for a different capture, set `stem` to its filename without `.isf.json`.

```bash
stem=ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic
mkdir -p symbols/linux
ln -s "$PWD/$stem.isf.json" "symbols/linux/$stem.json"
```

Pass `-s symbols` to Volatility when you run it from this directory.

---

## Appendix: Artifact Generation

### Linux images (v2b, v2c, v2f, v2g)

The QEMU rig ran Ubuntu 24.04 (noble `release-20260801`, kernel 6.8.0-136-generic) with 4096 MiB of RAM and two vCPUs. The acquisition script copied the stage directory into the guest. It ran `secrets_stage.sh` and took a process snapshot. LEMON then acquired the memory image. The rig collected the reference data and packet captures. It recorded the file hashes in `<stem>.meta.json`. The host generated the shared symbol file from the Ubuntu debug `vmlinux` with dwarf2json. [Capture tools](../tools/vol3_capture/README.md)

`secrets_stage.sh` plants known secrets and records each one from the guest's own view before the dump (`dmsetup table --showkeys`, `wg show all dump`, `/proc/keys`, the keys logged by the planting programs). Items 1 to 10 run by default. The others are opt-in:

| Item | What is planted | Used by |
|------|-----------------|---------|
| 1 to 3 | LUKS2, LUKS1 and VeraCrypt containers, opened and mounted | entry 3 |
| 4 | Kernel WireGuard between two network namespaces, plus an unreachable peer | entry 4 |
| 8, 10 | OpenSSH and Dropbear sessions, a libssh client with a Paramiko peer that logs K and keys A to F | entry 1 |
| 11 (`--siblings`) | Four Dropbear, four OpenSSH and three gocryptfs sibling processes, each SSH connection made by a Paramiko client that logs its keys | entries 1 and 7 |
| 12 (`--lineage-cases`) | Fork-lineage cases | v2c |
| 16 (`--capture-traffic`) | tcpdump on `lo` and on the WireGuard underlay, live through the dump | entries 1, 2 and 4 |
| 17 (`--wireguard-go`, `--wireguard-go-only`) | Two `wireguard-go` processes (upstream commit f333402, go1.25.14) with a preshared key, ping and rekeys | entry 2 |

Capture v2f was taken with `--secrets-stage-args "--siblings" --secrets-capture-traffic`, capture v2g with the command below (paths shortened):

```bash
# Capture v2g: wireguard-go only, with the underlay pcap
bash ./acquire_dump.sh --distro ubuntu-24.04 --kernel 6.8.0-136-generic --arch x86_64 \
  --image ubuntu-24.04-server-cloudimg-amd64.img --tool lemon \
  --vm-name ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic \
  --qemu-memory 4096 --qemu-cpus 2 --qemu-cpu "max,la57=off" \
  --out-dir acquired_traffic_demo --secrets-stage vol3_capture/secrets_stage.sh \
  --secrets-stage-args "--wireguard-go-only" --secrets-capture-traffic \
  --isf-from ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.isf.json
```

After the dump of v2b, `export_containers.sh` froze the planted mounts and wrote the encrypted containers and `samples.sha256` into `<stem>.containers.tar`. tcpdump, its buffers and the pcap pages are part of the v2f and v2g images. The external packet captures are used for the decryption demonstrations. The recovery plugins do not read them to decide their verification results. [`tools/vol3_capture/README.md`](../tools/vol3_capture/README.md) documents every item, the capture metadata schema `memdiver-secrets-gt/1` and the mount proof.

### Windows 10 x64 set

The Windows system was a Windows 10 Education 22H2 x64 installation (build 19045.6456) with the bundled OpenSSH_for_Windows 9.5p1. The capture sequence:

1. Start a throwaway SSH server (one disposable account and key) reachable from the Windows system on port 2222.
2. In PowerShell, start four `ssh.exe -v -T -o BatchMode=yes ... -p 2222 throwaway@127.0.0.1 "while :; do date; uname -a; sleep 2; done"` sessions with `Start-Process` and record each PID from `Win32_Process`. The `-v` logs show `curve25519-sha256` and `chacha20-poly1305@openssh.com` in both directions.
3. While all four sessions are live, write a minidump of each process with `MiniDumpWriteDump`, type `0x1826` (full memory, handle data, unloaded modules, memory info, thread info).
4. Still live, acquire the full physical image with `winpmem acquire` (raw format, file offset = physical address).
5. Copy the files off and place the kernel symbol file for `ntkrnlmp.pdb` GUID `F57E740B088E5056E8AF0772F1CC5BEB-1` under `symbols/windows/`.

No keylog was captured. Before publication, identity strings (computer name, domain, addresses, SIDs, account names), credential material, host private keys and account tokens were overwritten in place with fillers of the same length. The bytes around each `ssh.exe` key were excluded from the overwrite and verified unchanged. `REDACTION.md` in the Windows record ([10.5281/zenodo.24726133](https://doi.org/10.5281/zenodo.24726133)) lists every range, and discovery on the redacted files proves the same eight keys at the same addresses.

### wireguard-go process dumps

The five wireguard-go runs come from the keys-in-flux framework ([fkie-cad/keys-in-flux-paper-material](https://github.com/fkie-cad/keys-in-flux-paper-material), `WireGuard/`), started with `./run_experiment.sh --strict`. Each run starts two instrumented wireguard-go processes (0.0.20250522, go1.25.14, linux/arm64) in Docker, establishes a tunnel, sends traffic and writes 14 lifecycle dumps per role with a `.maps.txt` metadata file and an in-process key log. Each run directory has a `PROVENANCE.md` and a `SHA256SUMS`. Only the `post_active` dump of each role is used here. In three runs, `/proc/self/mountinfo` text left in the Go heap exposed a host path. It was overwritten with fillers of the same length (described in the README of the Linux record, [10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019)), and every key offset was verified unchanged. The key logs and pcaps are not published. Each run's residency report identifies every key by a SHA-256 prefix instead.

### SSH process slices

The five libssh sessions were made by the `ssh_corpus_m7` rig (`rig/run_all.sh`, `rig/run_session.sh`, `make_gt.py`). For each session a container (Debian bookworm, `--cap-add SYS_PTRACE`) starts a Paramiko 5.1.0 server whose key-derivation hook logs keys A to F, connects a libssh 0.10.6 client, and captures the live client twice with `memslicer acquire <pid> -b gdb`: the whole process (`.full.msl`) and its heap and stack (`.small.msl`), each checked with `memslicer verify`. `make_gt.py` writes `gt.json` from the hook log and checks it against the session (no rekey between the two captures).

### Web UI figures

Run the browser tests from the repository root. Activate the Python environment from [Install the source and tools](#install-the-source-and-tools). Check that `vol` is on your `PATH`. Use a Node.js version supported by the frontend and install the locked npm packages. [Node.js version](../frontend/package.json) · [npm workspace setup](https://memoryslice.github.io/MemDiver/contributing/index.html#js-install-npm-workspaces)

```bash
npm ci
npx playwright install chromium
```

On a Linux host that also needs Chromium system libraries, use `npx playwright install --with-deps chromium` for the browser installation.

The Example 9 test unpacks the bundled samples in `/tmp/memdiver-walkthrough`. Start with that path unused. The test removes the directory after the run. The command below saves Figures 14 to 20 under `vol3plugins/figures/`. [Bundled-sample browser test](../tests/e2e/specs/vol3-ui-walkthrough.spec.ts)

```bash
CI=1 MEMDIVER_E2E_HOME=/tmp/memdiver-walkthrough/home \
  npx playwright test -c tests/e2e/playwright.config.ts vol3-ui-walkthrough
```

For Figures 21 to 24, set `MEMDIVER_SECRETS_CORPUS` to the directory that contains the v2b image, its symbol file, and its reference file. The first test finds the SSH keys. The second test uses that result to build the plugin and check the held-out process. It saves four PNG files in `$MEMDIVER_CORPUS_FIGURES`. [Example 10](#example-10) · [Linux full-image browser test](../tests/e2e/specs/corpus/07-linux-siblings.spec.ts)

```bash
export MEMDIVER_SECRETS_CORPUS=/path/to/corpus
export MEMDIVER_E2E_HOME="$(mktemp -d)"
export MEMDIVER_CORPUS_FIGURES="$MEMDIVER_E2E_HOME/figures"
mkdir -p "$MEMDIVER_CORPUS_FIGURES"
CI=1 npx playwright test -c tests/e2e/playwright.corpus.config.ts 07-linux-siblings \
  -g 'Find and prove keys on|Export ONE session-key'
```
