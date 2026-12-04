<a id="memdiver-volatility-3-plugins-full-validation-on-the-reference-captures"></a>

# MemDiver: Worked Validation Examples

## Introduction

This guide follows recovered keys through to a result an investigator can assess: authenticated traffic, readable files, or a generated plugin that works on a process excluded from learning. Each example identifies the input, the evidence used to check the result, the command, and the recorded output.

The examples are part of **MemDiver: Key Recovery, Verification, and Plugin Synthesis**. Use the [plugin overview](README.md) to choose a plugin and understand its requirements.

## Choose an example

Choose the result you want to reproduce. The small demonstration uses files already in the repository.

| Goal | Example | Inputs and expected outcome |
|---|---|---|
| Try recovery and rejection of an altered candidate | [Small demonstration](#small-demonstration) | Repository samples; one valid key in two memory locations, with the modified copy rejected in the tamper case |
| Recover SSH keys and decrypt captured traffic | [1. SSH](#example-1) | Linux v2f image and recorded traffic; nine AES connections decrypt in stock Wireshark, with a separate helper for the two ChaCha connections |
| Recover userspace WireGuard material | [2. wireguard-go](#example-2) | Linux v2g image; demonstrate handshake decryption and authenticated transport decryption for retained keypairs |
| Open an encrypted container | [3. VeraCrypt](#example-3) | Linux v2b image and encrypted container; recover the key and match the four planted files against their reference hashes |
| Recover kernel WireGuard material | [4. Kernel WireGuard](#example-4) | Linux v2f image; demonstrate the traffic accessible with retained keys |
| Discover keys and synthesize from one Windows image | [5. Windows image](#example-5) | Four `ssh.exe` processes in the public Windows image; learn locators on three and check the fourth |
| Learn from process dumps and reuse the plugin on an image | [6. Windows minidumps](#example-6) | Four public minidumps; test the fourth process both as a slice and within the image |
| Learn within a Linux image and transfer to another capture | [7. Linux image](#example-7) | v2b and v2c; test a held-out process and then new sessions under five-level paging |
| Learn from several separately captured sessions | [8. Linux slices](#example-8) | wireguard-go or libssh process datasets; hold one run or session out of locator learning |
| Repeat a small example through the interface | [9. Optional UI walkthrough](#example-9) | Bundled gocryptfs slices; one recorded interface path for discovery, synthesis, and execution |

## Small demonstration

The [README quick start](README.md#usage-examples) runs a committed generated plugin on the intact and tampered gocryptfs samples. It needs no additional full-image dataset download or kernel symbol file. The [sample guide](../samples/README.md) supplies the full commands, expected keys, and further process-plugin examples.

This first check demonstrates candidate verification and the rejection of a modified key copy. It uses the sessions from which the example plugin was learned. For evaluation on a process excluded from learning, continue with examples 5–8.

## How to read the results

There are two separate questions in every example:

1. **What evidence supports this candidate?** The plugin's output names the verification check: for example a stored key digest, an authenticated packet fragment retained in memory, or a derivation relationship.
2. **How was the result evaluated?** The example identifies an acquisition-time record, encrypted artefact, or other reference against which the output was compared.

| Reference evidence | Interpretation |
|---|---|
| Guest-recorded keys or values | A comparison with information logged by the guest or instrumented application during capture preparation |
| Encrypted files or separately recorded traffic | A practical check using the recovered material, such as successful authentication or matching hashes of recovered files |
| Independent implementation of a cryptographic check on the same memory | Corroboration of the relationship found in memory; this is not an acquisition-time keylog |
| Values pinned from an earlier analysis | A regression reference whose origin must be read alongside the comparison |

The Windows examples have no acquisition-time keylog. Their reference fingerprints come from recovered candidates checked with a separate cryptographic implementation and one-bit-flip controls. The sections label this explicitly as **reference evidence**.

An oracle is a candidate-checking routine. Its `proven` label means that its named check succeeded. Authentication of ciphertext, agreement with a digest, and consistency with a stored key schedule support different conclusions. A key schedule alone does not establish a connection identity or continued use of the key.

**Units matter.** A row may be one memory copy of a key. A key slot is a role within a session, such as the client-to-server encryption key. The same key bytes may also occur at both peers. Rows, distinct key values, slots, sessions, and packets are counted separately below. The tables often show `key_id`: the first 16 hexadecimal digits of SHA-256, not the key bytes. Output is shortened where `...` appears.

**Learning and evaluation are also distinct.** A self-test uses inputs that contributed to learning. A held-out process or capture is excluded from learning the locators. A transfer test applies the same generated plugin to a separate capture. The discovery stage can inspect the selected group before locator learning; “held out” here describes the locator-learning split. Known-key synthesis accepts learner keys, while the blind-discovery examples do not receive known keys.

## Before running a full-image example

### Install the source and tools

Use the source revision named in the submission. From that clone, in an activated Python 3.11-or-later virtual environment:

```bash
python -m pip install -e ".[image]"
vol -p "$(memdiver vol3 plugin-dir)" -h
```

Use MemDiver 1.3.4 to follow these examples. The recorded walkthroughs used MemDiver 1.3.0 with Volatility 3 Framework 2.27.0 and Wireshark/TShark 4.6.10. Volatility 2.28.2 is also supported. See [Compatibility](../docs/vol3/COMPATIBILITY.md) for version coverage. Timings below are measurements from the recorded environment, not runtime guarantees.

### Download only the data for your example

- [Linux dataset — 10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019): Linux images, symbols, capture metadata, traffic, encrypted containers, and process datasets.
- [Windows dataset — 10.5281/zenodo.24726133](https://doi.org/10.5281/zenodo.24726133): the redacted Windows 10 ChaCha image, four minidumps, symbols, and redaction information.

Each example starts with its required inputs. The [file inventory](#sample-artifacts) lists full names, uncompressed sizes, and identifying hash prefixes. Verify the full checksums supplied by the records. Work with the decompressed files and extracted archives; retain the archive layout where a helper expects it.

Each Linux image used here is about 4.3 GB uncompressed. The Windows raw image is about 35.4 GB; the minidumps are about 27.6 MB each. Allow space for both compressed inputs and their unpacked copies. The small repository example does not need these images.

### Set paths and symbols

The commands use paths relative to a working directory containing the unpacked inputs. `symbols` is the Volatility symbol directory and `out` is a writable output directory. Set them to your actual paths or arrange the files as shown. Run the independent examples in separate working directories to keep similarly named outputs separate.

For Linux, put the matching ISF under `symbols/linux/`. Pass the parent directory `symbols` to `-s`. The Windows examples use the `symbols/windows/ntkrnlmp.pdb/...` layout included with that dataset. The exact filenames are in the [inventory](#sample-artifacts). See [full-image setup](../docs/vol3/USAGE.md) for a reusable command pattern.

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
| **Required files** | v2f image (`ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime`), shared Linux ISF, `secrets.json` for comparison, and v2f `traffic.tar`; the ChaCha demonstration additionally uses `ssh_wireshark_demo.tar.gz`. |
| **Reference** | Logged session material for nine AES connections; authenticated decryption for the two ChaCha connections, whose keys were not logged. |
| **Recorded result** | All 63 logged session values are present in the plugin output or key log. Stock Wireshark decrypts the nine AES connections; the two ChaCha connections use the separate demo helper. |
| **Boundary** | Availability of SSH session keys does not guarantee that the shared secret required by the stock Wireshark key-log format is still resident. |


<a id="ground-truth"></a>

### Reference Evidence

Capture v2f holds eleven SSH connections over the loopback interface, all captured by tcpdump into `ssh_lo.pcap` while the image was taken. The guest recorded, for each connection, the keys that one end of the connection logged itself:

| Port | Client | Server | Connections | Cipher | Ground truth |
|------|--------|--------|-------------|--------|--------------|
| 22 | OpenSSH 9.6p1 `ssh` | OpenSSH 9.6p1 `sshd` | 1 | chacha20-poly1305, sntrup761x25519 KEX | algorithms only |
| 2022 | OpenSSH `ssh` | Dropbear 2022.83 | 1 | chacha20-poly1305, curve25519 KEX | algorithms only |
| 2200 | libssh 0.10.6 client | Paramiko 2.12.0 | 1 | aes256-ctr, hmac-sha2-256 | K and keys A to F from the Paramiko peer's `_compute_key` |
| 2023 | Paramiko client | Dropbear 2022.83 (forked sessions) | 4 | aes256-ctr, hmac-sha2-256 | K, IV, encryption and MAC keys logged by the client |
| 2201 | Paramiko client | OpenSSH 9.6p1 (re-exec sessions) | 4 | aes256-ctr, hmac-sha2-256 | K, IV, encryption and MAC keys logged by the client |

For the two chacha20-poly1305 connections no session key was logged (`session_keys: unavailable-without-instrumentation`). Their keys are checked by decryption only. The ground truth is in `secrets.json` under `ssh`, `ssh_tier_a` and `siblings`, and every key is also listed in `keys[]`: 63 session values for the nine aes256-ctr connections (K plus six derived values each).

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
    -s symbols -f "$image" -r json -o out memdiver.ssh.SSHKeys --export wireshark > rows.json
```

`--export wireshark` writes an SSH key log to the directory set by `-o`. Use `--pid` or `--comm` to limit the scan. [SSHKeys options](../docs/vol3/plugins/memdiver_ssh.md)

The all-process warning is expected when you omit `--pid` and `--comm`. The plugin checks each process for an SSH identification string or key exchange name before analysing it. This command writes `out/ssh_keys.wireshark.log`, and `-r json` gives the flat rows in `rows.json`. Without `-r json` the plugin prints a short session overview instead. A repeat run with Volatility 3 Framework 2.28.2 exported 10 `SHARED_SECRET` entries. TShark 4.6.7 verified good MACs on 59 frames across nine streams using that log.

The run took 190 s and reported 117 rows over 23 processes. The excerpt shows `rows.json` as a table: the OpenSSH and Dropbear chacha20-poly1305 sessions, the libssh client and its Paramiko peer, and one session each of the Dropbear and OpenSSH groups (columns `Address`, `Copies`, `Scope` and `Detail` omitted):

```
WARNING  volatility3.plugins.memdiver.ssh: memdiver.ssh: --export wireshark without --pid/--comm: scanning all 69 processes (those holding an SSH identification string or KEX name are analysed); use --comm to narrow

PID	Process	Implementation	Tier	Direction	Kind	Cipher	Key	Length	Proven
10000	ssh	openssh	B	s2c	key	chacha20-poly1305@openssh.com	sha256:7a1daa4498185ef7	64	oracle:derived-state
10000	ssh	openssh	B	c2s	key	chacha20-poly1305@openssh.com	sha256:a0442fd11badd34e	64	oracle:derived-state
10048	ssh	openssh	B	s2c	key	chacha20-poly1305@openssh.com	sha256:e97e61522f020772	64	oracle:derived-state
10048	ssh	openssh	B	c2s	key	chacha20-poly1305@openssh.com	sha256:1fb84daba5761bd5	64	oracle:derived-state
10059	dropbear	dropbear	C	c2s	key	chacha20-poly1305@openssh.com	sha256:1fb84daba5761bd5	64	oracle:derived-state
10059	dropbear	dropbear	C	s2c	key	chacha20-poly1305@openssh.com	sha256:e97e61522f020772	64	oracle:derived-state
11584	python3	?	C	c2s	key/C	aes256-ctr	sha256:64e445a2c1e37bf4	32	peer-bound:11595
...
11595	libssh_client	libssh	A	c2s	iv/A	aes256-ctr	sha256:c4009442dc56d5ae	16	oracle:ssh-kdf-consistency
11595	libssh_client	libssh	A	s2c	iv/B	aes256-ctr	sha256:b8645eb2b1e67371	16	oracle:ssh-kdf-consistency
11595	libssh_client	libssh	A	c2s	key/C	aes256-ctr	sha256:64e445a2c1e37bf4	32	oracle:ssh-kdf-consistency
11595	libssh_client	libssh	A	s2c	key/D	aes256-ctr	sha256:68ad25460da27274	32	oracle:ssh-kdf-consistency
11595	libssh_client	libssh	A	c2s	mac/E	hmac-sha2-256	sha256:f8f9cf37519363f8	32	oracle:ssh-kdf-consistency
11595	libssh_client	libssh	A	s2c	mac/F	hmac-sha2-256	sha256:acb64e656e329e78	32	oracle:ssh-kdf-consistency
11648	dropbear	dropbear	C	c2s	key	aes256-ctr	sha256:6acd306d6307ef8b	32	oracle:derived-state
11648	dropbear	dropbear	C	c2s	mac	hmac-sha2-256	sha256:7a5786a47b9ff0b5	32	oracle:packet-residue
11648	dropbear	dropbear	C	s2c	key	aes256-ctr	sha256:41a30b2128ce64ef	32	oracle:derived-state
11648	dropbear	dropbear	C	s2c	mac	hmac-sha2-256	sha256:d367aa7cf48b20a1	32	oracle:packet-residue
11860	sshd	openssh	B	c2s	key	aes256-ctr	sha256:c8a8090638822f0b	32	oracle:derived-state
11860	sshd	openssh	B	c2s	mac	hmac-sha2-256	sha256:6a47cf96f20e5f08	32	oracle:derived-state
11860	sshd	openssh	B	s2c	key	aes256-ctr	sha256:c690e14726fd22d9	32	oracle:derived-state
11860	sshd	openssh	B	s2c	mac	hmac-sha2-256	sha256:382c407090a2c34e	32	oracle:derived-state
...
```

The `Proven` column names the check that ties each key to memory: `ssh-kdf-consistency` recomputes the RFC 4253 key derivation from the resident shared secret K and exchange hash. `derived-state` decrypts with the key and finds the cipher state the process keeps next to it. `packet-residue` verifies a MAC or AEAD tag on packet bytes still in the process. The OpenSSH and Dropbear ends of one connection report the same key (pids 10048 and 10059 above).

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

All 63 ground-truth values (the session identifier excepted) occur in the plugin output or its key log. Four of the nine K values are 33 bytes in the key log: they keep the leading zero byte of the SSH `mpint` encoding, and with it stripped they equal the 32-byte ground truth.

### SSH Decryption in Wireshark

The key log holds one `<KEXINIT cookie> SHARED_SECRET <K>` line per connection, the format of Wireshark's SSH dissector. The comment lines carry the fingerprint of each K. The capture's keys are lab data, so the first lines are shown in full:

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
tar -xJf "$corpus/$stem.traffic.tar.xz" ./ssh_lo.pcap
# If you already unpacked the tar:
# tar -xf "$corpus/$stem.traffic.tar" ./ssh_lo.pcap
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

[check: TShark MAC verification (C-SSH8)](../tests/test_vol3plugins_corpus_gate.py#L6373 "test_C_SSH8_wireshark_key_log_decrypts_the_wire_capture")

![Figure 3: Decrypted SSH connection](figures/03_ssh_decrypted_overview.png)

*Figure 3: Following key import, Wireshark decrypts the SSH connection and displays the encapsulated messages: service request, user authentication, channel open and channel data.*

![Figure 4: Detailed view of a decrypted SSH packet](figures/04_ssh_decrypted_detail.png)

*Figure 4: Frame 114, Channel Data from the server: `memdiver-gt-server exec: echo memdiver-libssh-session`, MAC Good, sequence number 5.*

Wireshark's SSH key log carries only the shared secret K. OpenSSH and Dropbear free or zero K after the key exchange, so the key log has no line for the OpenSSH (port 22) and Dropbear (port 2022) connections, and they stay encrypted in the stock dissector. Their session keys are in memory and proven. The Zenodo record ships a demonstration Lua post-dissector for them in `ssh_wireshark_demo.tar.gz` (`ssh_session_keys.lua`, the key-file converter `ssh_keyfile_from_memdiver.py` and usage notes). It takes the session keys from the plugin's JSON export:

```bash
# JSON export, then the Lua demo key file
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime \
    -o out memdiver.ssh.SSHKeys --export json
python -I ssh_keyfile_from_memdiver.py out/ssh_keys.json ssh_lo.pcap --out ssh_session_keys.txt
tshark -X lua_script:ssh_session_keys.lua -o sshdec.keyfile:ssh_session_keys.txt -r ssh_lo.pcap \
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

The demo decrypts 57 messages of the OpenSSH connection and 55 of the Dropbear connection, all eleven connections of the capture together with the stock dissector. Figure 5 shows the OpenSSH public-key authentication.

![Figure 5: OpenSSH chacha20-poly1305 decrypted by the Lua demo](figures/05_ssh_lua_openssh_chacha.png)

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

Capture v2g runs only userspace WireGuard: two `wireguard-go` processes (pids 8068 and 8080, commit `f333402bd9cb`, go1.25.14) in two network namespaces, joined by a veth underlay with a preshared key on the tunnel. The initiator pinged its peer through the tunnel for about 14 minutes, long enough for seven handshakes (one rekey every two minutes). tcpdump captured the underlay into `wggo_gtgvA.pcap` (1675 packets).

Before the dump, the guest recorded each device with `wg show <interface> dump`: private and public key, listen port, and per peer the public key, preshared key, endpoint and allowed IPs. These values are in `secrets.json` under `wireguard`, the private keys and the preshared key also in `keys[]`. Transport keys are not exposed by `wg` and are not in the ground truth.

### Running the Plugin

```bash
# Keys of every wireguard-go process, plus a Wireshark WireGuard key log
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.lime \
    -o out memdiver.wireguard_go --export keylog
```

`--export keylog` writes the WireGuard key log and transport JSON to `out`. [wireguard-go options](../docs/vol3/plugins/memdiver_wireguard_go.md)

The default summary reports two processes, one reciprocal peer pair, and 14 material
records. The current and previous generations each have four packet-verified transport
records. The footer lists the WireGuard keylog and transport JSON paths. Append
`--details` to see individual values, packet evidence, and provenance. Use `-r json`
before the plugin name for the flat rows.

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

The key log uses Wireshark's WireGuard format. The preshared key is not written, because Wireshark expects it right after an ephemeral private key and no ephemeral key was resident:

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

Without keys, Wireshark shows the seven handshake initiations with an encrypted static key and timestamp, and all 1661 transport messages as encrypted payloads (Figure 6).

![Figure 6: WireGuard capture before key import](figures/06_wggo_encrypted.png)

*Figure 6: Frame 1 of `wggo_gtgvA.pcap`, a Handshake Initiation. The initiator's static key and timestamp are encrypted, and the transport messages below it carry only receiver index and counter in clear. Without the decryption keys, the encapsulated payload remains inaccessible.*

#### Importing the Keys into Wireshark

Open Edit, then Preferences, then Protocols, then WireGuard. Under "WireGuard static keys", Edit, add one row per static key: each `LOCAL_STATIC_PRIVATE_KEY` of the key log as type `Private`, each `REMOTE_STATIC_PUBLIC_KEY` as type `Public`. Set "Key log filename" to `out/wireguard_go.keylog`. The key log alone gives the same result, since it carries the same four keys. On the command line: `-o wg.keylog_file:out/wireguard_go.keylog`.

![Figure 7: WireGuard key configuration in Wireshark](figures/07_wggo_prefs_keys.png)

*Figure 7: The WireGuard preferences with the static keys table open (framed) and the key log file set. Each row is one key extracted by `memdiver.wireguard_go`: the static private keys of pids 8068 and 8080 and their peers' public keys.*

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

All 7 of 7 initiations decrypt, and Wireshark identifies the static key of the receiver in all 14 handshake messages (Figure 8). With the four static keys in the table and no key log, the same filter also matches 7 initiations.

![Figure 8: Decrypted WireGuard handshake](figures/08_wggo_decrypted_handshake.png)

*Figure 8: The initiation of Figure 6 after key import: the initiator's static public key and the TAI64N timestamp are decrypted.*

#### Decrypted Traffic: a Step outside Wireshark

Wireshark decrypts transport data only with the ephemeral keys of a handshake, which a finished handshake zeroes. The static keys alone never open a transport message. The transport keys from memory are in `out/wireguard_go.wg-transport.json`. [`tools/wireguard/decrypt_pcap.py`](../tools/wireguard/decrypt_pcap.py) (in the MemDiver repository, not in the wheel, [usage](../tools/wireguard/README.md)) is a decryption step outside Wireshark: it opens each transport message with those keys (ChaCha20-Poly1305, the counter as nonce, no other input) and writes the inner IP packets with their original timestamps to a new pcap. It needs only the `cryptography` package, which MemDiver installs, and prints counts, never keys. The automated check uses the same code through [`tests/_wg_pcap_decrypt.py`](../tests/_wg_pcap_decrypt.py).

The complete sequence, from a directory holding the image, the symbol directory and the capture tar, with a MemDiver checkout in `MemDiver/` (the plugin command is the one from [Running the Plugin](#running-the-plugin), and the first run took 114 s, a repeat with warm caches 10 s):

```bash
# 1. Keys of every wireguard-go process: Wireshark key log + transport keys
mkdir -p out
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.lime \
    -o out memdiver.wireguard_go --export keylog

# 2. The wire capture from the tar
tar -xf ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.traffic.tar ./wggo_gtgvA.pcap

# 3. Decrypt the transport messages with the memory-proven transport keys
python MemDiver/tools/wireguard/decrypt_pcap.py wggo_gtgvA.pcap out/wireguard_go.wg-transport.json \
    -o out/wggo_gtgvA_decrypted.pcap

# 4. Open the decrypted inner packets
wireshark -r out/wggo_gtgvA_decrypted.pcap
```

Step 3 prints (expected: 490 of 1661):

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

490 of 1661 transport packets decrypt with a valid tag: every packet of the four keypairs still in memory (receiver indices 0x535fb2fb, 0x44a10e5e, 0x8e004c63, 0x78af4428). The other ten indices belong to keypairs replaced by earlier rekeys. The two keepalives carry no inner packet, so the output holds 488 packets. Opened in Wireshark, it shows the encapsulated protocol (Figure 9).

[check: image and packets (C-WGGO3)](../tests/test_vol3plugins_corpus_gate.py#L6450 "test_C_WGGO3_wireguard_go_image_proven_and_wire_decrypted")

![Figure 9: WireGuard transport packets decrypted with keys from memory](figures/09_wggo_decrypted_transport.png)

*Figure 9: `out/wggo_gtgvA_decrypted.pcap` in Wireshark: the inner packets of the tunnel, ICMP echo requests and replies between 10.202.0.1 and 10.202.0.2, decrypted by `decrypt_pcap.py` with the transport keys extracted by `memdiver.wireguard_go`. Frame 1 is expanded.*

---

<a id="example-3"></a>

## 3. VeraCrypt Container (`linux.dmcrypt`)

| What you need to know | Details |
|---|---|
| **Question** | Can the recovered volume key open the encrypted container and recover the original files? |
| **Required files** | v2b image (`ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime`), shared Linux ISF, its `.secrets.json` reference file, and `containers.tar` containing `veracrypt.hc` and `samples.sha256`. |
| **Reference** | The guest-recorded volume key and the hashes of four planted files. |
| **Recorded result** | The exported dm-crypt configuration opens the VeraCrypt container read-only; all four file hashes match. |
| **Boundary** | This example uses the mounted container's dm-crypt state and page-cache evidence. The no-symbols scan does not provide the same VeraCrypt verification. |


<a id="ground-truth-2"></a>

### Reference Evidence

Capture v2b holds three dm-crypt devices. This entry uses the VeraCrypt one. The guest created a 64 MiB VeraCrypt container (`veracrypt.hc`: AES, SHA-512, FAT), opened it with `cryptsetup open --type tcrypt --veracrypt` on `/dev/loop2` as `/dev/mapper/gt_veracrypt`, mounted it and wrote three text files and a 64 KiB blob into it. Before the dump the guest recorded `dmsetup table --showkeys` and the volume key in `secrets.json` (`dmcrypt[]` entry `gt_veracrypt`: `cipher`, `key_bytes`, `volume_key_hex`, `dm_table_showkeys`, but the passphrase field `passphrase` is never used here). After the dump the container itself was exported to `<stem>.containers.tar`, together with `samples.sha256`, the SHA-256 of every planted file.

```
gt_veracrypt: 0 130560 crypt aes-xts-plain64 <d9c158feff10f3b2> 256 7:2 256
```

The table maps 130560 sectors (64 MiB minus the 128 KiB header and the 128 KiB backup header) with an IV offset and data offset of 256 sectors onto loop device 7:2.

### Running the Plugin

```bash
# Every dm-crypt device, its key and proof, plus dmsetup lines
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime \
    -o out linux.dmcrypt --export dmsetup --verbose
```

`--export dmsetup` writes one table line per device with a proven key. `--verbose` adds verification details. [dm-crypt options](../docs/vol3/plugins/linux_dmcrypt.md)

The run took 91 s. The excerpt omits `UUID`, `Offset(V)`, `Driver` and `Detail`.

```
Name	DM	Target	Cipher	IV	SectorSize	Device	KeySize	Key	Source	Oracle	Status	O2	O3
gt_luks1	dm-1	crypt:0+651264	aes-cbc-essiv:sha256	essiv:sha256	512	7:1 (loop1)	32	sha256:a6064c51dfc3a142	crypt_config.key	O1+O2+O3:luks-digest+xfs	proven	pass: digest 0 matched (header @0x107f23000)	pass: loop-backing unit 0 decrypts to xfs ...
gt_luks2	dm-0	crypt:0+98304	aes-xts-plain64	plain64	4096	7:0 (loop0)	64	sha256:1a20b1d0760b874a	tfm-schedule	O1+O2+O3:luks-digest+pagecache-pair	proven	pass: digest 0 matched (header @0x109958000)	pass: loop-backing unit at dm sector 0 decrypts to the resident dm page (4096 bytes)
gt_veracrypt	dm-2	crypt:0+130560	aes-xts-plain64	plain64	512	7:2 (loop2)	64	sha256:d9c158feff10f3b2	crypt_config.key	O1+O3:pagecache-pair	proven	n/a: not a LUKS device	pass: loop-backing unit at dm sector 0 decrypts to the resident dm page (512 bytes)
```

`out/dmcrypt_dmsetup.txt` holds one line per device in `dmsetup table --showkeys` format (key shown as fingerprint):

```
gt_luks1: 0 651264 crypt aes-cbc-essiv:sha256 <a6064c51dfc3a142> 0 7:1 4096
gt_luks2: 0 98304 crypt aes-xts-plain64 :64:logon:cryptsetup:9816e907-8cf1-4d7e-9b81-56d47449a884-d0 0 7:0 32768 1 sector_size:4096
gt_veracrypt: 0 130560 crypt aes-xts-plain64 <d9c158feff10f3b2> 256 7:2 256
```

A VeraCrypt volume has no LUKS header to check a key against, so the key is proven by the other two checks: the kernel crypto driver bound to the device (`xts-aes-aesni`) matches the cipher (O1), and decrypting the first sector of the loop device's page-cache copy with the key gives the decrypted page the device-mapper keeps in memory (O3).

### Validation of Extracted Keys

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Cipher | aes-xts-plain64 | aes-xts-plain64 (IV plain64) | Yes |
| Key size | 64 bytes | 64 bytes | Yes |
| Volume key | d9c158feff10f3b2 | d9c158feff10f3b2 | Yes |
| Start / length (sectors) | 0 / 130560 | 0 / 130560 | Yes |
| IV offset / data offset (sectors) | 256 / 256 | 256 / 256 | Yes |
| Backing device | 7:2 (`/dev/loop2`) | 7:2 (loop2) | Yes |
| Whole `dmsetup` line | `dm_table_showkeys` | `gt_veracrypt:` line of `dmcrypt_dmsetup.txt` | Yes, string-equal |

The lines of the two LUKS devices are string-equal to their ground truth as well.

### Opening the Container with the Recovered Key

The practical recovery check opens the real container using the exported line and compares recovered files with the guest-recorded hashes. The container comes from the record's `<stem>.containers.tar`. The device-mapper commands run in a privileged Docker container built from [`tools/vol3_capture/mount_proof/Dockerfile`](../tools/vol3_capture/mount_proof/Dockerfile). Only the backing device number of the line changes, to the loop device of the Docker VM:

```bash
# Inside the privileged container: attach the container read-only
LOOP=$(losetup -r -f --show /work/containers/veracrypt.hc)
MM=$(lsblk -dno MAJ:MIN $LOOP)
# The plugin's dmsetup line with the backing device replaced
TABLE=$(python3 /tools/mount_proof_userspace.py dm-line --dmsetup dmcrypt_dmsetup.txt --name gt_veracrypt --device $MM)
dmsetup create --noudevsync --readonly mp_veracrypt --table "$TABLE"
dmsetup mknodes mp_veracrypt
# Mount read-only and read a planted file
mount -o ro /dev/mapper/mp_veracrypt /mnt/dm_veracrypt
cat /mnt/dm_veracrypt/gt_veracrypt_1.txt
```

```
# dmsetup table mp_veracrypt
0 130560 crypt aes-xts-plain64 <d9c158feff10f3b2> 256 7:0 256
# blkid -o value -s TYPE /dev/mapper/mp_veracrypt
vfat
# ls -l /mnt/dm_veracrypt
total 67
-rwxr-xr-x 1 root root    39 Nov 12 12:27 gt_veracrypt_1.txt
-rwxr-xr-x 1 root root    39 Nov 12 12:27 gt_veracrypt_2.txt
-rwxr-xr-x 1 root root    39 Nov 12 12:27 gt_veracrypt_3.txt
-rwxr-xr-x 1 root root 65536 Nov 12 12:27 gt_veracrypt_blob.bin
# cat /mnt/dm_veracrypt/gt_veracrypt_1.txt
memdiver ground truth veracrypt file 1
# python3 mount_proof_userspace.py hashcheck --target veracrypt --method dmsetup --root /mnt/dm_veracrypt
veracrypt dmsetup 4/4 MATCH
```

The recovered key opens a readable FAT filesystem. The four file hashes match the guest’s capture-time record in `samples.sha256`, confirming that the recovered plaintext is correct. Unmount and release the device afterwards (`umount`, `dmsetup remove`, `losetup -d`): loop and device-mapper devices belong to the Docker VM and are shared by every container. [`tools/vol3_capture/mount_proof.sh`](../tools/vol3_capture/mount_proof.sh) runs the same steps for all containers of v2b (LUKS1, LUKS2, VeraCrypt, fscrypt, eCryptfs, gocryptfs) and also opens the VeraCrypt volume without device-mapper, in Python, from the dmsetup line alone.

[check: containers and files (C-MOUNT1)](../tests/test_vol3plugins_corpus_gate.py#L2465 "test_C_MOUNT1_recovered_keys_open_the_real_containers") · [Mount verification script](../tools/vol3_capture/mount_proof.sh)

---

<a id="example-4"></a>

## 4. Kernel WireGuard (`linux.wireguard`)

| What you need to know | Details |
|---|---|
| **Question** | Which traffic is accessible with keys recovered from kernel WireGuard? |
| **Required files** | v2f image (`ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime`), shared Linux ISF, its `.secrets.json` reference file, and the traffic archive containing `wg_gtvethA.pcap`. |
| **Reference** | Guest configuration records and authenticated decryption of the separately recorded traffic. |
| **Recorded result** | The transport-decryption helper decrypts 482 of 1661 transport messages using the retained current and previous keypairs. |
| **Boundary** | Earlier keypairs are no longer available. A preshared key bound to a verified peer is not itself oracle-proven. |


<a id="ground-truth-3"></a>

### Reference Evidence

Capture v2f also runs kernel WireGuard: interface `wg0` in two network namespaces (`gtwgA`, `gtwgB`) with a preshared key, pinging through the tunnel with rekeys, and a third peer at 192.0.2.1 that never answers, so one handshake was in flight when the image was taken. tcpdump captured the underlay into `wg_gtvethA.pcap` (1837 packets). The guest recorded both devices with `wg show all dump` into `secrets.json` (`wireguard`, and the private keys and preshared key in `keys[]`).

### Running the Plugin

```bash
# Every WireGuard interface, plus a Wireshark key log and the transport keys
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime \
    -o out linux.wireguard.WireGuard --export keylog
```

`--export keylog` writes the key log and transport JSON to `out`. [Kernel WireGuard options](../docs/vol3/plugins/linux_wireguard.md)

The default report shows two interfaces, one reciprocal peer pair, and an additional
peer with an initiation in flight. Its four transport keypair records contain eight key
observations representing four distinct values. The footer lists the keylog and transport
JSON. Append `--details` for identity and handshake material, transport state and provenance.
Select `-r json` before the plugin name to inspect the flat rows and their `Verified` labels.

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

8 of the 169 initiations decrypt: all 7 sent to the live peer and the one in-flight initiation to 192.0.2.1 (sender index 0xf812c98c, the handshake the plugin reports as `created_initiation`). The other 161 are retries to the unreachable peer with ephemeral keys that are no longer in memory. With only the static keys table, the 7 initiations to the live peer decrypt, but frame 884 needs the ephemeral key from the key log (Figure 12).

![Figure 12: Decrypted kernel WireGuard handshake](figures/12_kwg_decrypted_handshake.png)

*Figure 12: The initiation of Figure 10 after key import, with the static public key and timestamp decrypted.*

#### Decrypted Traffic: a Step outside Wireshark

The handshakes to the live peer are finished, so their ephemeral keys are gone and Wireshark cannot derive their transport keys. The in-flight handshake never got a response and has no transport data. The transport keys in `out/wireguard.wg-transport.json` open the data packets with the same decryption step outside Wireshark as in entry 2 ([`tools/wireguard/decrypt_pcap.py`](../tools/wireguard/decrypt_pcap.py), [usage](../tools/wireguard/README.md)). The complete sequence, laid out as in entry 2:

```bash
# 1. Every WireGuard interface: Wireshark key log + transport keys
mkdir -p out
vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols -f ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime \
    -o out linux.wireguard.WireGuard --export keylog

# 2. The wire capture from the tar
tar -xf ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.traffic.tar ./wg_gtvethA.pcap

# 3. Decrypt the transport messages with the memory-proven transport keys
python MemDiver/tools/wireguard/decrypt_pcap.py wg_gtvethA.pcap out/wireguard.wg-transport.json \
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

482 of 1661 transport packets decrypt and pass ChaCha20-Poly1305 tag verification: every packet of the current and previous keypair (receiver indices 0x56897525, 0xbd8abfdd, 0x47de1faf, 0x672a2492). Older keypairs were wiped by the kernel after rekeying. Figure 13 shows the output in Wireshark.

[check: traffic packets (C-WG5)](../tests/test_vol3plugins_corpus_gate.py#L6422 "test_C_WG5_kernel_transport_keys_decrypt_the_wire_capture")

![Figure 13: Kernel WireGuard transport packets decrypted with keys from memory](figures/13_kwg_decrypted_transport.png)

*Figure 13: `out/wg_gtvethA_decrypted.pcap` in Wireshark: the inner packets of the tunnel, ICMP echo requests and replies between 10.200.0.1 and 10.200.0.2, decrypted by `decrypt_pcap.py` with the transport keys extracted by `linux.wireguard`. Frame 1 is expanded.*

---

<a id="example-5"></a>

## 5. Windows Full Image: Discovery and Synthesis without Process Dumps

| What you need to know | Details |
|---|---|
| **Question** | Can one Windows image supply the processes for blind discovery, locator learning, and a held-out test? |
| **Required files** | Public `win10_x64.raw` and its Windows symbol file; the discovery command does not take minidumps or known keys. |
| **Learning and evaluation** | Learn locators on PIDs 796, 6128, and 9212; evaluate the generated plugin on PID 5996. |
| **Reference** | Key fingerprints established from the companion process dumps with independent cryptographic rechecks and one-bit-flip controls. No acquisition-time keylog exists. |
| **Recorded result** | Discovery verifies two directional keys in each of four processes; the generated plugin verifies both keys in the held-out process. |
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

`--comm ssh.exe` selects the SSH processes. `--isf` supplies the matching Windows symbols, and `--case` sets the case directory for process views. `--hold-out 5996` selects PID 5996 for verification and excludes it from locator learning. Discovery suggests a verifier from the first capture. `--json -o` writes the JSON and prints a completion report to stderr. [Discovery options and oracle selection](../docs/vol3/plugins/memdiver_sibling_diff.md#memdiver-vol3-discover)

The recorded run took 129 s.

```
22:52:11 memdiver.engine.consensus WARNING virtual_address alignment compared 22716416 bytes per dump; 17522688 bytes (16.2% of the input) were present in some dumps but not all and were not compared.
oracle packet-residue: 202 candidate(s) to verify, est 1010.00 s (202 x 5e+06 us); budget left 120.00 s
```

```json
"verdict": "recovered",
"proven_by": ["ks:chacha20-poly1305+packet-residue"],
"synthesis": {"status": "done", "held_out": 5996, "learners": [796, 6128, 9212], "pairing": "pointer_path",
  "labels": [{"label": "enc_1", "slot": "enc@ptr:thread[sp]+0x14a0 -> +0x128 -> +0x20 -> key+0x0/64"},
             {"label": "enc_2", "slot": "enc@ptr:thread[sp]+0x14c0 -> +0x130 -> +0x20 -> key+0x0/64"}],
  "result": {"self_test": {"found": true, "proven": 2, "rows": 2}, "proven_hits": 8, "held_out_proven": true, ...}}
```

Each process contributes two proven 64-byte ChaCha20-Poly1305 keys (`ks:chacha20-poly1305`: both 32-byte halves of the key are found next to each other, and `packet-residue`: the key opens an SSH packet still in the process's buffers). The generated plugin reaches both keys through pointer paths that start at a thread's stack pointer. The tool reports this kind of path as fragile, because it holds only while the thread waits in the same place.

### Validation of Extracted Keys

[check: image-only synthesis and held-out verification (C-XOS3)](../tests/test_vol3plugins_corpus_gate.py#L6519 "test_C_XOS3_image_only_discover_synthesizes_and_proves_the_held_out_pid")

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
# The synthesized plugin on the held-out process of the full image
vol -s symbols --offline -p "$(memdiver vol3 plugin-dir);<plugin dir>" -f win10_x64.raw \
    win10_img.MemDiverSynthWin10Img --pid 5996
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
| **Reference** | The independently rechecked fingerprints described in example 5; no acquisition-time keylog. |
| **Recorded result** | The same generated plugin verifies the two held-out keys on the imported `.msl` and the full image. |
| **Boundary** | This is known-key synthesis: learner keys come from the SSH extractor. The separate blind-discovery route is also identified below. |


<a id="ground-truth-5"></a>

### Reference Evidence

This check uses the four `ssh.exe` minidumps from the Windows system in example 5. It uses the same reference key fingerprints.

### Running the Plugins

Convert each minidump into a Memory Slice (`.msl`) and recover the keys of the three learner dumps with the stock `memdiver.ssh` plugin:

```bash
# Minidump to .msl (about 3 s each)
memdiver import ssh_session1_pid9212.DMP -o ssh_session1_pid9212.msl -y
# Session keys of one dump, as JSON
vol -q -p "$(memdiver vol3 plugin-dir)" -o sshkeys/ssh_session1_pid9212 -f ssh_session1_pid9212.msl \
    memdiver.ssh.SSHKeys --export json
```

Each learner dump gives two rows: tier B, locator `openssh:newkeys`, `chacha20-poly1305@openssh.com`, 64 bytes, `oracle:packet-residue`. Write their keys into a keys file (a JSON list with one entry per label, one key per learner dump in dump order: `[{"label": "enc_c2s", "key_hex": [...]}, {"label": "enc_s2c", "key_hex": [...]}]`) and synthesize a plugin from the three learners, proving it on the fourth:

```bash
# Synthesize from three dumps, prove on the held-out dump
memdiver vol3 synthesize --name win_ssh_heldout --keys-file keys_learners.json --keys-kind ssh \
    ssh_session1_pid9212.msl ssh_session2_pid796.msl ssh_session3_pid6128.msl \
    --prove-path ssh_session4_pid5996.msl -o synth_heldout.json
```

```
memdiver: proven=True proven_hits=10 targets=['msl:proven', 'msl:proven', 'msl:proven', 'full_image:proven']
memdiver: 2 pointer path(s) for 2 label(s) are identical in all 3 sources
memdiver: label enc_c2s has no common module-rooted pointer path; the plugin finds it by its value path
memdiver: label enc_s2c has no common module-rooted pointer path; the plugin finds it by its value path
```

`--keys-file` supplies the labeled learner keys. `--keys-kind ssh` selects the SSH oracle preset. `--prove-path` tests the plugin on the fourth slice, which is outside the learner list. [Synthesis and verification guide](../docs/vol3/SYNTHESIS.md#self-test-verify-on-msl-verify-on-a-full-image)

The run took 38 s. The last target is the held-out `.msl`. Blind discovery without given keys also works on the four slices (`memdiver vol3 discover <4 .msl> --residue`) and recovers all eight keys.

### Validation of Extracted Keys

[check: held-out minidump (C-XOS2)](../tests/test_vol3plugins_corpus_gate.py#L5870 "test_C_XOS2_x64_plugin_learned_on_three_proves_the_held_out_dump") · [check: same plugin on the image (C-XOS2)](../tests/test_vol3plugins_corpus_gate.py#L5930 "test_C_XOS2_image_held_out_plugin_proves_the_keys_by_pid")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Learner PID 9212 c2s / s2c | e076a746c8680b32 / fdd44bd93cfdb8d9 | e076a746c8680b32 / fdd44bd93cfdb8d9 | Yes |
| Learner PID 796 c2s / s2c | f8ec9f4cc7f8bafa / c9cac8e508cc1914 | f8ec9f4cc7f8bafa / c9cac8e508cc1914 | Yes |
| Learner PID 6128 c2s / s2c | 766da1de1013615f / 3ae7942418be3ed8 | 766da1de1013615f / 3ae7942418be3ed8 | Yes |
| Held-out PID 5996, `.msl` | d38a73607600dc7e / 9e5aa05dbebddd40 | d38a73607600dc7e / 9e5aa05dbebddd40 | Yes |
| Held-out PID 5996, full image `--pid 5996` | d38a73607600dc7e / 9e5aa05dbebddd40 | d38a73607600dc7e / 9e5aa05dbebddd40 | Yes |

### Proof on the Held-Out Dump and on the Image

```bash
# The synthesized plugin on the held-out minidump
vol -q -p "$(memdiver vol3 plugin-dir);plugin_heldout" -f ssh_session4_pid5996.msl \
    win_ssh_heldout.MemDiverSynthWinSshHeldout
# The same plugin on the full image, restricted to the held-out process
vol -q -s symbols --offline -p "$(memdiver vol3 plugin-dir);plugin_heldout" -f win10_x64.raw \
    win_ssh_heldout.MemDiverSynthWinSshHeldout --pid 5996
```

On the minidump the plugin returns two rows (Scope `msl:5996`, 36 s), on the image two rows (Scope `process:5996`, 2.2 s). Both runs report the keys d38a73607600dc7e (at `0x17763d4cc40`) and 9e5aa05dbebddd40 (at `0x17763d4d460`), proven by `packet-residue`. A plugin learned from three minidumps therefore also works on a full physical image of the same system.

---

<a id="example-7"></a>

## 7. Linux Full Image: Sibling Processes and a Second Capture

| What you need to know | Details |
|---|---|
| **Question** | Can a plugin learned from one Linux image recover verified session keys in an excluded process and a separate capture? |
| **Required files** | v2b image (`ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime`) and v2c image (`ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.lime`), the shared Linux ISF, and the `.secrets.json` reference files. |
| **Learning and evaluation** | Learn on three v2b OpenSSH sessions; test the fourth v2b session and all four v2c sessions. |
| **Reference** | Keys logged by the Paramiko peers. The blind discovery command receives a process name, not those key values. |
| **Recorded result** | The held-out v2b session yields its four expected key slots. On v2c the same plugin verifies all 16 expected key slots across four sessions. |
| **Boundary** | The second image changes addresses and paging depth. It uses the same application setup; this is not evidence of compatibility with an arbitrary new OpenSSH version. |


<a id="ground-truth-6"></a>

### Reference Evidence

Capture v2b holds four OpenSSH 9.6p1 session processes (`sshd: gtuser`, pids 11794, 11848, 11892, 11948), each serving one Paramiko 2.12.0 client over `curve25519-sha256@libssh.org`, aes256-ctr and hmac-sha2-256. The client's key-derivation hook logged the session keys in the guest. They are in `secrets.json` under `siblings[]` (group `openssh`, role `session`, field `ssh.session_keys`). Capture v2c, a separate capture of the same guest setup with five-level paging, holds four more OpenSSH sessions of the same kind with different keys. The ground truth is used only to score the output. The only input to the run is the process name.

| PID (v2b) | Role | enc c2s | enc s2c | MAC c2s | MAC s2c |
|-----------|------|---------|---------|---------|---------|
| 11794 | learner | 57dc6eca1767bbe8 | 85d07c2fa9d4eda7 | e67b90328e60199f | 6d3b66258bf45ec1 |
| 11848 | learner | 4d93552e96417619 | 93446e40fb293954 | 6a3f4cbecf28aaa0 | 8037e6c2bdff98b0 |
| 11892 | learner | 74c2b35f6a283445 | 22276a840dee0712 | 3bfd14b1ac8b1d85 | bf7d1edc12232ec7 |
| 11948 | held out | a56cafc22ec46d51 | 8daf32a8cd3060e5 | 8036f8be96fda9e1 | 9e2d584214d8c204 |

### Running Discovery and Synthesis

The `memdiver.discover` plugin runs the same blind discovery inside Volatility: it compares the processes with the given name, keeps keys an oracle proves from memory, learns pointer paths on all but one process and writes a plugin into `--synthesize-dir`:

```bash
# Blind discovery over the sshd processes of v2b, plugin synthesis with one held-out process
vol -q -r json --offline -s symbols -p "$(memdiver vol3 plugin-dir)" \
    -f ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime -o out \
    memdiver.discover.Discover --comm sshd --synthesize-dir synth --synth-name memdiver_disc1_openssh
```

`--comm sshd` selects the sibling group. `--synthesize-dir` sets the plugin output directory, and `--synth-name` names the plugin. `-r json` selects Volatility’s JSON renderer. [Volatility discovery plugin options](../docs/vol3/plugins/memdiver_discover.md)

The run took 415 s on Volatility 2.27.0 and returned 28 key rows, a verdict row and a plugin row (JSON rendered as a table, columns trimmed, `key_id` is the fingerprint):

```
PID    VA              Len Label                    key_id
11794  0x5950e9319880  32  ds:aes@r11+0/32          57dc6eca1767bbe8
11794  0x5950e93476d0  32  ds:aes@r12+0/32          85d07c2fa9d4eda7
11794  0x5950e9320dc0  32  ds:hmac-sha256@r8+0/32   6d3b66258bf45ec1
11794  0x5950e9344ed0  32  ds:hmac-sha256@r9+0/32   e67b90328e60199f
11794  0x5950e9306410  32  ks:aes@va/32             19e944ae774a71a3
11794  0x5950e930f610  32  ks:aes@va/32             d95830647a89291e
11794  0x5950e932b460  32  ks:aes@va/32             ac17404405b991e2
...
verdict  Group sshd:0  Status recovered  Oracle ds:aes,ds:hmac-sha256,ks:aes  Source differential+keyscan
         Detail "a key was proven by an oracle from memory alone; 28 key(s) in 4 member(s), 4 slot(s)"
plugin   Status written  Source synthesis  Proven True
         Detail "labels mac_1,mac_2,enc_1,enc_2; learners [11794, 11848, 11892]; held out 11948; held_out_proven True; pairing rank"
```

`ds:aes` and `ds:hmac-sha256` are derived-state proofs: the AES key schedule or the HMAC inner and outer state computed from the candidate lies in the same process. The three `ks:aes` rows per process are additional AES-256 values with matching full key schedules. Their role is unknown. The documented scoring accepts these separately corroborated values; they are not counted among the expected SSH session-key slots.

Then run the generated plugin on the second capture, given only the four OpenSSH session PIDs:

```bash
# The v2b-learned plugin on capture v2c
vol -q -r json --offline -s symbols -p "$(memdiver vol3 plugin-dir);synth" \
    -f ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.lime \
    memdiver_disc1_openssh.MemDiverSynthDisc1Openssh --pid 11827 11869 11917 11967
```

```
KeyOffset        Key               Len Proven                Scope          Detail
0x597185a1a160   15a2b415bb80e0ee  32  oracle:derived-state  process:11827  via pointer_path; path enc_1; derived-state:aes:natural; 1 hit(s)
0x597185a44c20   e57b2af198b7b54f  32  oracle:derived-state  process:11827  via pointer_path; path enc_2; derived-state:aes:natural; 1 hit(s)
0x597185a0d7c0   6ed9cf5d3e730fc4  32  oracle:derived-state  process:11827  via pointer_path; path mac_2; derived-state:hmac-sha256:le; 3 hit(s)
0x597185a20d60   a8ea116847ac934c  32  oracle:derived-state  process:11827  via pointer_path; path mac_1; derived-state:hmac-sha256:le; 2 hit(s)
...
```

The run on v2c took 10 s and returned 24 rows. It found each AES key at two addresses and each HMAC key at one.

### Validation of Extracted Keys

[check: held-out process and second image (C-DISC1)](../tests/test_vol3plugins_corpus_gate.py#L5407 "test_C_DISC1_plugin_from_blind_keys_proves_the_held_out_and_another_image")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Session keys, v2b blind run | 16 (4 sessions x enc/MAC x c2s/s2c) | 16 of 16 proven, no wrong row | Yes |
| Learner 11794 enc c2s / s2c | 57dc6eca1767bbe8 / 85d07c2fa9d4eda7 | 57dc6eca1767bbe8 / 85d07c2fa9d4eda7 | Yes |
| Learner 11794 MAC c2s / s2c | e67b90328e60199f / 6d3b66258bf45ec1 | e67b90328e60199f / 6d3b66258bf45ec1 | Yes |
| Held-out 11948 enc c2s / s2c | a56cafc22ec46d51 / 8daf32a8cd3060e5 | a56cafc22ec46d51 / 8daf32a8cd3060e5 | Yes |
| Held-out 11948 MAC c2s / s2c | 8036f8be96fda9e1 / 9e2d584214d8c204 | 8036f8be96fda9e1 / 9e2d584214d8c204 | Yes |
| Held-out 11948, synthesized plugin | 4 keys | `held_out_proven True` | Yes |
| v2c pid 11827 enc c2s / s2c | 15a2b415bb80e0ee / e57b2af198b7b54f | 15a2b415bb80e0ee / e57b2af198b7b54f | Yes |
| v2c pid 11827 MAC c2s / s2c | 6ed9cf5d3e730fc4 / a8ea116847ac934c | 6ed9cf5d3e730fc4 / a8ea116847ac934c | Yes |
| v2c, all four sessions | 16 keys | 16 of 16 proven, no row outside the ground truth | Yes |

The same procedure with `--comm dropbear --residue` (four Dropbear sessions, 16 of 16 keys on v2b, v2c and v2b to v2c) and `--comm gocryptfs` (4 of 4 master keys each) gives the same result. [docs/vol3/VALIDATION.md](../docs/vol3/VALIDATION.md) lists those runs and the timings on Volatility 2.28.2.

---

<a id="example-8"></a>

## 8. Linux Process Dumps: Synthesis from N Memory Slices

| What you need to know | Details |
|---|---|
| **Question** | Can discovery and locator learning work across separately captured process sessions? |
| **Choose a dataset** | Example 8a uses wireguard-go lifecycle dumps. Example 8b uses five libssh client slices. |
| **Evaluation split** | One run or session is excluded from learning the generated plugin's locators. |
| **Boundary** | These are process-capture experiments and do not require a Linux full-image translation layer. |


These two checks use Linux arm64 process dumps from separate runs of wireguard-go and libssh.

### 8a. wireguard-go, Five Runs per Role

| What you need to know | Details |
|---|---|
| **Inputs** | Five runs, each with an initiator and responder `post_active` process dump and its memory map. Convert them to `.msl` as described below. |
| **Reference** | Residency reports derived from the instrumented processes' keylogs; the published dataset supplies fingerprints rather than the original keylogs. |
| **Recorded result** | 20 directional key slots across ten slices. Paired peers hold the same key bytes in opposite roles. The generated plugins verify both directions in the held-out run. |


<a id="ground-truth-7"></a>

#### Reference Evidence

Five runs of the keys-in-flux WireGuard experiment each started an instrumented wireguard-go 0.0.20250522 initiator and responder, built a tunnel, sent traffic and dumped both processes at fixed points of the key lifecycle. This entry uses the `post_active` dump of each process (about 75.6 MB, with a `.maps.txt` metadata file), converted to `.msl` with one region per mapping at its real address (`import_dump` in [`tests/_wg_go_corpus.py`](../tests/_wg_go_corpus.py)). The expected keys are the epoch-0 send and receive keys. Each run directory holds a residency report (`keys-in-flux/residency/1`) with the SHA-256 prefix of every key, written by the experiment from the instrumented process. The initiator's send key is the responder's receive key.

| Run | Initiator send / receive | Responder send / receive |
|-----|--------------------------|--------------------------|
| 20260808_125548 | 50e90b200e209f32 / e3a3bc5d274b7eff | e3a3bc5d274b7eff / 50e90b200e209f32 |
| 20260810_120411 | a51149a90875f573 / 780fca8a75940059 | 780fca8a75940059 / a51149a90875f573 |
| 20260821_140530_copyfate1 | 5dcf154d4f4fe4b6 / 43f5ff59db20dba6 | 43f5ff59db20dba6 / 5dcf154d4f4fe4b6 |
| 20260821_141224_copyfate2 (held out) | df0abb63032c86ad / 2eb38cd5f16982fb | 2eb38cd5f16982fb / df0abb63032c86ad |
| 20261112_124707_psk | 332cbdf65eb6451e / c786acc263c06d6d | c786acc263c06d6d / 332cbdf65eb6451e |

#### Running Discovery and Synthesis

```bash
# Blind discovery over the five initiator slices, synthesis, proof on run index 3
memdiver vol3 discover ./initiator_run_*.msl --oracle-kind packet-residue \
    --oracle-param protocol=wireguard --length 32 --top 100000 \
    --synthesize memdiver_wggo_initiator --hold-out 3 --json -o wg_initiator.json
```

- `--oracle-kind packet-residue` checks whether a candidate key authenticates a packet retained in the capture. `--oracle-param protocol=wireguard` selects WireGuard packets. [How to choose an oracle](../docs/vol3/plugins/memdiver_sibling_diff.md#choosing-an-oracle)
- `--length 32` tests 32-byte candidates. `--top 100000` keeps up to 100,000 ranked regions for the differential search.
- `--synthesize memdiver_wggo_initiator` names the generated plugin. `--hold-out 3` reserves the fourth input, `initiator_run_20260821_141224_copyfate2.msl`, for plugin verification. Discovery still examines all five inputs. The fourth capture is excluded from locator learning.
- `--json -o wg_initiator.json` saves the full JSON and prints a completion report on stderr. Omit both options for readable output on stdout. Add `--details` for per-capture verification.

See the [`memdiver vol3 discover` command guide](../docs/vol3/plugins/memdiver_sibling_diff.md#memdiver-vol3-discover) for all options.

The run took 296 s (the responder run 297 s). Summary of `wg_initiator.json`:

```
verdict recovered ("a key was proven by an oracle from memory alone"), proven_by ['pr:wireguard']
member 0 initiator_run_20260808_125548.msl          proven: 50e90b200e209f32 @0x40004275f0 ; e3a3bc5d274b7eff @0x4000094c98
member 1 initiator_run_20260810_120411.msl          proven: a51149a90875f573 @0x400041ec60 ; 780fca8a75940059 @0x400041cc98
member 2 initiator_run_20260821_140530_copyfate1.msl proven: 5dcf154d4f4fe4b6 @0x4001d155f0 ; 43f5ff59db20dba6 @0x400049ec98
member 3 initiator_run_20260821_141224_copyfate2.msl proven: df0abb63032c86ad @0x400048ac60 ; 2eb38cd5f16982fb @0x400041cc98
member 4 initiator_run_20261112_124707_psk.msl      proven: 332cbdf65eb6451e @0x4000489c60 ; c786acc263c06d6d @0x4000109c98
synthesis: status done, held_out 3, learners [0, 1, 2, 4]
  labels key_1 = [wireguard-go+0x188800]@T+0x18 -> key+0x0/32 ; key_2 = [wireguard-go+0x188800]@T+0x28 -> key+0x0/32
  locators key_1/key_2: value_path ; self_test rows 10 ; proven_hits 10 ; held_out_proven true
```

`pr:wireguard` is the packet-residue oracle: the 32-byte key reproduces the Poly1305 tag of a transport packet still in the process (for example `counter=32`, receiver index `0x36aa5c6f`, a 96-byte IPv4 packet). Both labels are reached from the same global of the binary (`wireguard-go+0x188800`).

```bash
# The synthesized plugin on the held-out run
vol -p "$(memdiver vol3 plugin-dir);plugins" -f initiator_run_20260821_141224_copyfate2.msl \
    memdiver_wggo_initiator.MemDiverSynthWggoInitiator
```

```
KeyOffset     Key               KeyLength Proven                Detail                                                         Scope
0x400001c5a0  df0abb63032c86ad  32        oracle:packet-residue via pointer_path; path key_1; packet-residue:W:ciphertext:counter=28:... 96-byte packet (IPv4)  msl:42
0x400001c5c0  2eb38cd5f16982fb  32        oracle:packet-residue via pointer_path; path key_2; packet-residue:W:ciphertext:counter=27:... 96-byte packet (IPv4)  msl:42
```

#### Validation of Extracted Keys

[check: discovery (C-WGGO4)](../tests/test_vol3plugins_corpus_gate.py#L6794 "test_C_WGGO4_blind_discover_over_five_runs_synthesizes_a_plugin") · [check: held-out run (C-WGGO4)](../tests/test_vol3plugins_corpus_gate.py#L6828 "test_C_WGGO4_synthesized_plugin_proves_the_held_out_run")

| Field | Reference | Plugin | Match |
|-------|--------------|--------|-------|
| Directional key slots found by blind discovery | 2 per process, 20 in 10 slices | 20 of 20, no further key | Yes |
| Held-out initiator send / receive | df0abb63032c86ad / 2eb38cd5f16982fb | df0abb63032c86ad / 2eb38cd5f16982fb | Yes |
| Held-out responder send / receive | 2eb38cd5f16982fb / df0abb63032c86ad | 2eb38cd5f16982fb / df0abb63032c86ad | Yes |
| Proof | none given | `oracle:packet-residue` on every row | Yes |

### 8b. libssh Client, Five Sessions

| What you need to know | Details |
|---|---|
| **Inputs** | Five libssh client `.small.msl` slices, with `gt.json` for the evaluation reference. |
| **Reference** | The Paramiko server's key-derivation hook logged values A–F. This discovery experiment evaluates encryption and MAC keys C–F. |
| **Recorded result** | All 20 expected C–F slots are recovered. The generated plugin verifies all four expected keys in held-out session r5. |
| **Boundary** | Additional schedule-consistent AES values are reported separately from the expected SSH session keys. This discovery example does not evaluate IVs A and B. |


<a id="ground-truth-8"></a>

#### Reference Evidence

Five sessions of a libssh 0.10.6 client against a Paramiko 5.1.0 server (`curve25519-sha256@libssh.org`, aes256-ctr, hmac-sha2-256) were captured as Memory Slices of the client's heap and stack (`.small.msl`, 643 KB of memory each). The server's key-derivation hook logged the RFC 4253 keys A to F of each session into `gt.json`. The checked keys are C, D (encryption) and E, F (MAC). A and B are IVs; this discovery experiment has no applicable IV verification check. The separate Tier A SSH extractor examples can verify A–F when the required derivation inputs are resident.

| Session | C (enc c2s) | D (enc s2c) | E (MAC c2s) | F (MAC s2c) |
|---------|-------------|-------------|-------------|-------------|
| r1 | b4fc9cede8c4c3ea | 53aa74534ec6ff90 | 855aa537bb84e86f | 1737f561df4e250f |
| r2 | 6f2db67c8e7aec13 | e100c22183a8dcf2 | 0816ac61c44b5c78 | 6e3bc78381323274 |
| r3 | a8ec0e89639aac34 | afcb880561c9c26a | b9bd98d4975d2235 | fd3008a17c26cedb |
| r4 | daa54ab77dd19278 | a42632168440d717 | fe44a809dca0938d | 6b0b52b943c8fd4d |
| r5 (held out) | 4a18cd195328a321 | 3a634f0b8502a753 | a562d1a727672655 | 8db278d37abd965f |

#### Running Discovery and Synthesis

```bash
# Blind discovery over five libssh slices, synthesis, proof on r5
memdiver vol3 discover S_libssh_r1_client_pid15.small.msl S_libssh_r2_client_pid17.small.msl \
    S_libssh_r3_client_pid15.small.msl S_libssh_r4_client_pid15.small.msl S_libssh_r5_client_pid15.small.msl \
    --residue --synthesize memdiver_libssh_synth --hold-out 4 --json -o discover.json
```

`--residue` enables packet-residue verification alongside the suggested verifier. `--hold-out 4` selects the fifth input, the r5 slice. Discovery examines it, and synthesis excludes it from locator learning before testing the plugin on it. `--synthesize` names the plugin. `--json -o` saves the JSON and prints a completion report to stderr. [Discovery options and oracle selection](../docs/vol3/plugins/memdiver_sibling_diff.md#memdiver-vol3-discover)

The run took 61 s:

```
verdict recovered ("a key was proven by an oracle from memory alone"), proven_by ['ds:aes', 'pr:ssh']
oracle source "suggested": "the process module is '/lib/aarch64-linux-gnu/libssh.so.4' (libssh -> ssh-kdf-consistency)"
synthesis: done, held_out 4, learners [0, 1, 2, 3], 15 labels (mac_1, mac_2: thread_path; enc_1..enc_13: value_path), refused {}
  self_test rows 18 ; proven_hits 229 ; held_out_proven True
```

```bash
# The synthesized plugin on the held-out session
vol -p "$(memdiver vol3 plugin-dir);libssh_plugin" -f S_libssh_r5_client_pid15.small.msl \
    memdiver_libssh_synth.MemDiverSynthLibsshSynth
```

The plugin returns 13 proven rows in 7 s. The four ground-truth keys:

```
KeyOffset       Key               Len Proven                Detail
0xaaaaee9e3f50  4a18cd195328a321  32  oracle:derived-state  path enc_1..enc_13; 1 hit(s)
0xaaaaee9e3cc0  3a634f0b8502a753  32  oracle:derived-state  path enc_1..enc_13; 1 hit(s)
0xaaaaee9e09b0  a562d1a727672655  32  oracle:packet-residue path mac_2; natural
0xaaaaee9e09e0  8db278d37abd965f  32  oracle:packet-residue path mac_1; natural
...
```

The other nine rows represent four further 32-byte AES values with matching key schedules, including the public sequence `00 01 ... 1f`. They are outside the expected SSH session-key set and are not scored as session keys. A matching schedule alone does not establish their operational use; the key scanner separately recognizes published test vectors.

#### Validation of Extracted Keys

[check: discovery (C-DISC2)](../tests/test_vol3plugins_corpus_gate.py#L6688 "test_C_DISC2_blind_discover_over_five_libssh_slices_synthesizes_a_plugin") · [check: held-out slice (C-DISC2)](../tests/test_vol3plugins_corpus_gate.py#L6716 "test_C_DISC2_synthesized_plugin_proves_cdef_on_the_held_out_slice")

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
| **Required files** | The two bundled gocryptfs slices and their oracle samples; no full-image dataset. |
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

`gocryptfs-gcm` checks a candidate key against the encrypted sample for each capture. **Arm oracle** enables that check for the run. [Oracle reference](../docs/vol3/SYNTHESIS.md#the-nine-format-kinds)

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
| `gocryptfs_aes.msl` | 824634491424 | `0xc0000bc220` | | 4.9375 | via anchor, aes-gcm block 0 authenticated | msl:65219 |
| `gocryptfs_aes.msl` | 824634492064 | `0xc0000bc4a0` | | 4.9375 | via anchor, aes-gcm block 0 authenticated | msl:65219 |

The UI shows **KeyOffset** and **PatternOffset** in decimal. The command-line `vol` prints the same values in hex. The rows are the same as the command-line run in the [samples guide](../samples/README.md#gocryptfs-the-synthesized-plugin) (`0xc00001c2a0` and `0xc00001c520` for xchacha, `0xc0000bc220` and `0xc0000bc4a0` for aes). All rows have **KeyLength** 32 and **StaticRatio** 0.8.

### Validation of Extracted Keys

The UI masks **KeyHex** as `•••• (32 B)`. The full values below come from the JSON response of the same runs. The expected values are `master_key_hex` in `samples/samples.json`.

| Field | Expected | Extracted | Match |
|---|---|---|---|
| aes master key | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` | `ee2813d66ee64fd0a1eb7b2efa58b92f5315fd27e6017d81693e552bf57859a2` | Yes |
| xchacha master key | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` | `b543ae0f4605f03ad252ec5953e6ad9a434676dec4e16daffa0a29b9785afd62` | Yes |
| Proven hits of the emitted plugin | 4 (two key copies per dump, as in the command-line synthesis) | 4 | Yes |

The recorded browser walkthrough took 17.2 s.

---

---

## Sample Artifacts

This inventory supports the example selector above. Sizes refer to uncompressed files; download sizes are smaller. The short hashes identify files, while the records' complete `SHA256SUMS` files are used for integrity verification.

The Linux captures (v2b, v2c, v2f, v2g) are LiME images of a 4 GiB QEMU guest, acquired with [LEMON](https://github.com/eurecom-s3/lemon). They share one kernel and one symbol file, generated with [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) from the kernel's debug `vmlinux`. The Windows set is a full physical image of a Windows 10 22H2 x64 system, acquired with [WinPmem](https://github.com/Velocidex/WinPmem), plus minidumps of four `ssh.exe` processes taken from the same running system.

| Entry | Artifact | Filename | Size | SHA-256 (short) |
|-------|----------|----------|------|-----------------|
| 1, 4 | Memory image | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.lime` | 4.3 GB | `dca2a2f513f070f8` |
| 1 to 4, 7 | Symbol file (all Linux images) | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.isf.json` | 64.5 MB | `acbbb018a9339772` |
| 1, 4 | Ground truth | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.secrets.json` | 174 KB | `9c8a1ddd2b64c704` |
| 1, 4 | Packet captures (tar) | `ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic.traffic.tar` | 430 KB | `8caf2e20782c05a9` |
| 1 | SSH capture (in the tar) | `ssh_lo.pcap` | 74 KB | `6dcdbc703a7f8a1e` |
| 1 | Lua demo for chacha20-poly1305 SSH | `ssh_wireshark_demo.tar.gz` | 27 KB | `87ecb581306f6364` |
| 4 | WireGuard capture (in the tar) | `wg_gtvethA.pcap` | 344 KB | `b509fa55c255fa39` |
| 2 | Memory image | `ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.lime` | 4.3 GB | `f34b53dbc51a02e20` |
| 2 | Ground truth | `ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.secrets.json` | 4.6 KB | `e1b744da248d07f1` |
| 2 | Packet capture (tar) | `ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic.traffic.tar` | 317 KB | `0ab6eb0ef432ef94` |
| 2 | wireguard-go capture (in the tar) | `wggo_gtgvA.pcap` | 311 KB | `e54dbe2715af07d3` |
| 3, 7 | Memory image | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.lime` | 4.3 GB | `9282731c2666ed62` |
| 3, 7 | Ground truth | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.secrets.json` | 173 KB | `fbf68aafd4c6e48b` |
| 3 | Encrypted containers (tar) | `ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic.containers.tar` | 178 MB | `22dac289a9b80b1e` |
| 3 | VeraCrypt container (in the tar) | `veracrypt.hc` | 67 MB | `5ba314f738577c99` |
| 7 | Memory image | `ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.lime` | 4.3 GB | `60479e1c28d740f9` |
| 7 | Ground truth | `ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic.secrets.json` | 189 KB | `bd1578cee263197b` |
| 5, 6 | Memory image | `win10_x64.raw` | 35.4 GB | `a426bd73b0ee1c26` |
| 5, 6 | Symbol file | `symbols/windows/ntkrnlmp.pdb/F57E740B088E5056E8AF0772F1CC5BEB-1.json.xz` | 592 KB | `533a4b71f4fde380` |
| 6 | Minidump, session 1 | `ssh_session1_pid9212.DMP` | 27.6 MB | `71471ec43981a4cc` |
| 6 | Minidump, session 2 | `ssh_session2_pid796.DMP` | 27.6 MB | `7dbf7a27cbcbb74e` |
| 6 | Minidump, session 3 | `ssh_session3_pid6128.DMP` | 27.6 MB | `e3f9be56af465dde` |
| 6 | Minidump, session 4 | `ssh_session4_pid5996.DMP` | 27.6 MB | `e98dc27178971390` |
| 8a | Process dumps, 5 runs x 2 roles | `run_<id>/<role>/..._post_active.dump` | 75.4 to 75.9 MB each | per-run `SHA256SUMS` |
| 8a | Held-out run, initiator | `run_20260821_141224_copyfate2`, `20260821_141239_452185_post_active.dump` | 75.6 MB | `d9c61d022d357afb` |
| 8a | Held-out run, responder | `run_20260821_141224_copyfate2`, `20260821_141239_722038_post_active.dump` | 75.6 MB | `bfddadef6311d401` |
| 8b | Memory Slice, session r1 | `S_libssh_r1_client_pid15.small.msl` | 655 KB | `e1981952760d0ae2` |
| 8b | Memory Slice, session r2 | `S_libssh_r2_client_pid17.small.msl` | 655 KB | `bcc0b547aacc9fe4` |
| 8b | Memory Slice, session r3 | `S_libssh_r3_client_pid15.small.msl` | 655 KB | `c71d896469466cd3` |
| 8b | Memory Slice, session r4 | `S_libssh_r4_client_pid15.small.msl` | 655 KB | `b491a6fdaeed0c2d` |
| 8b | Held-out slice | `S_libssh_r5_client_pid15.small.msl` | 655 KB | `01d2aaf8d9f1cb7e` |
| 8b | Ground truth of the held-out session | `S_libssh_r5/gt.json` | 1.9 KB | `9b2475b240d02530` |

The Linux artifacts are in the Zenodo record [10.5281/zenodo.24723019](https://doi.org/10.5281/zenodo.24723019). The Windows artifacts are in the separate Zenodo record [10.5281/zenodo.24726133](https://doi.org/10.5281/zenodo.24726133). Sizes are those of the uncompressed files. The records ship `.xz` copies and a `SHA256SUMS` for both forms. In the Linux images prepared for release one word of an SSH authorised-key comment was overwritten with a filler of the same length. The overwritten ranges and both hashes are in each `.meta.json` (`redactions`, `dump_sha256_as_acquired`). The Windows files were redacted the same way (same-length overwrites of identity strings, credentials and host keys, never of the `ssh.exe` key material). `REDACTION.md` in the Windows record ([10.5281/zenodo.24726133](https://doi.org/10.5281/zenodo.24726133)) lists every range. No plugin output below depends on the overwritten bytes.

For the Linux images, point `-s` at a directory that holds the symbol file as `linux/<stem>.json`, not at the download folder itself (it also holds JSON files that are not symbol tables):

```bash
# Symbol directory for one capture
mkdir -p symbols/linux && ln -s "$PWD/<stem>.isf.json" symbols/linux/<stem>.json
```

---

## Appendix: Artifact Generation

### Linux images (v2b, v2c, v2f, v2g)

The Linux images were produced with the capture tooling in [`tools/vol3_capture/`](../tools/vol3_capture/README.md) and a QEMU capture rig (`acquire_dump.sh`). The rig boots an Ubuntu 24.04 cloud image (noble `release-20260801`, kernel 6.8.0-136-generic) with 4096 MiB of RAM and 2 vCPUs, copies the stage directory into the guest and runs `secrets_stage.sh`, takes a process snapshot, acquires the image with LEMON, fetches the ground truth and packet captures, and writes `<stem>.meta.json` with the hashes of every file. The symbol file was built on the host with dwarf2json from the Ubuntu debug `vmlinux`. All four captures use the same one.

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

After the dump of v2b, `export_containers.sh` froze the planted mounts and wrote the encrypted containers and `samples.sha256` into `<stem>.containers.tar`. tcpdump, its buffers and the pcap pages are part of the v2f and v2g images. The external packet captures are used for the decryption demonstrations; the recovery plugins do not read them to decide their verification results. [`tools/vol3_capture/README.md`](../tools/vol3_capture/README.md) documents every item, the capture metadata schema `memdiver-secrets-gt/1` and the mount proof.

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

Figures 14 to 20 come from the browser test [`tests/e2e/specs/vol3-ui-walkthrough.spec.ts`](../tests/e2e/specs/vol3-ui-walkthrough.spec.ts), which runs the steps of entry 9 in the real UI with stock `vol`. The test unpacks the samples into `/tmp/memdiver-walkthrough` and removes that folder afterwards. Without `MEMDIVER_E2E_HOME` the test runs all checks but writes no figures.

```bash
# Regenerate Figures 14 to 20 (run from tests/e2e)
rm -rf /tmp/memdiver-walkthrough
CI=1 MEMDIVER_E2E_HOME=/tmp/memdiver-walkthrough/home npx playwright test vol3-ui-walkthrough
```
