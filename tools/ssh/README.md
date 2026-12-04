# SSH Session Decryption with Session Keys from Memory

The `memdiver ssh` commands decrypt captured SSH connections with the session keys that `memdiver.ssh.SSHKeys` recovers from memory. The code is the package `memdiver.core.decryption_helper.ssh_decrypt`. Its command line surface is in `memdiver.cli` (`cli/ssh.py`, `cli/_ssh_*.py`). It ships with `pip install memdiver`. The scripts in this folder are thin wrappers for a checkout.

## Purpose

Wireshark decrypts SSH only from the shared secret K. Its key log line is `<cookie> SHARED_SECRET <K>`. OpenSSH and Dropbear wipe K right after the key exchange. The derived session keys stay in memory. These are the cipher key, the IV and the MAC key of each direction. `memdiver.ssh.SSHKeys` recovers them. The tools here apply them to the capture. Wireshark has no setting for SSH session keys.

## Files

| Command | Checkout script | Content |
|---|---|---|
| `memdiver ssh decrypt-pcap` | `decrypt_ssh_session_keys.py` | Pure-Python decrypter. It writes a plaintext listing and checks every Poly1305 tag and HMAC. |
| `memdiver ssh keyfile` | `ssh_keyfile_from_memdiver.py` | Converter. It writes the key file that the Lua plugin reads. |
| `memdiver ssh lua-path` | - | Prints the path of `ssh_session_keys.lua`, the Wireshark and tshark Lua post-dissector (protocol `sshdec`). |

The command and its checkout script take the same arguments and print the same output. The Lua file has one copy. It is `core/decryption_helper/ssh_decrypt/ssh_session_keys.lua` in the repository. The scripts import `memdiver` when it is installed. Otherwise they load it from the repository root.

## Requirements

- Python 3.8 or later.
- The `cryptography` package. MemDiver depends on it.
- MemDiver, installed (`pip install memdiver`) or as a checkout.
- Workflow (b) only: Wireshark or tshark with Lua support.

## Inputs

1. The JSON export of the plugin. `--export-unverified` adds the rows that no key-derivation oracle proves. Examples are the OpenSSH IV fields and the bare Dropbear AES keys. The tools check every key against the wire.

   ```bash
   vol -q -p "$(memdiver vol3 plugin-dir)" -s symbols --offline -f memory.lime -o out \
       memdiver.ssh.SSHKeys --export json --export-unverified \
       --comm ssh sshd dropbear python3 libssh_client
   # -> out/ssh_keys.json
   ```

   Without `--comm` or `--pid` the JSON export reads only the default SSH processes. These are tasks named `sshd`, `sshd-session`, `sshd-auth`, `dropbear`, `wolfsshd`, `ssh`, `dbclient`, `scp` and `sftp`. A library client or server runs under the name of its program. Examples are Paramiko under `python3` and a libssh program under its own name. The default selection misses these processes. Name them with `--comm` (exact task names) or `--pid`. `--comm` replaces the default set, so name the default processes too. Only `--export keylog` and `--export wireshark` scan every process when neither option is set.

2. A classic libpcap capture of the SSH traffic. A pcapng file is refused. Convert it with `editcap -F pcap in.pcapng ssh_lo.pcap`. Link types: Ethernet, Linux cooked v1 and v2, raw IPv4 and IPv6.

## Workflow (a): Pure-Python Decryption

```bash
memdiver ssh decrypt-pcap out/ssh_keys.json ssh_lo.pcap --out out/ssh_listing.txt
# in a checkout, the same:
python -I tools/ssh/decrypt_ssh_session_keys.py out/ssh_keys.json ssh_lo.pcap --out out/ssh_listing.txt
```

The command writes the listing with mode 0600. The listing has one header per connection and one line per decrypted packet. A line holds the time, the direction, the sequence number, the message, the payload length, the verification and a short summary. Passwords are replaced by `<password redacted, N bytes>`. Key bytes are never printed. The console gets a summary per connection and the key sets that matched no connection. Both endpoints of a connection often hold the same keys. The decrypter merges the copies with the same direction, key and MAC key into one key set when it loads the export. The merged key set keeps every exported IV and every process that holds it.

## Workflow (b): tshark and Wireshark with the Lua Plugin

First write the key file. The pcap is an input here too. It ties each memory key to its connection. For AES-CTR it also gives the initial counter.

```bash
memdiver ssh keyfile out/ssh_keys.json ssh_lo.pcap --out ssh_session_keys.txt
# in a checkout, the same:
python -I tools/ssh/ssh_keyfile_from_memdiver.py out/ssh_keys.json ssh_lo.pcap --out ssh_session_keys.txt
```

Then decode with tshark.

```bash
tshark -X lua_script:"$(memdiver ssh lua-path)" -o sshdec.keyfile:ssh_session_keys.txt \
    -r ssh_lo.pcap -Y sshdec.msg_type \
    -T fields -e frame.number -e tcp.stream -e sshdec.direction -e sshdec.seq \
    -e sshdec.msg_name -e sshdec.summary
```

Add `-Y 'frame.number==22' -O sshdec -V` for the detail of one frame. In the Wireshark GUI, use `wireshark -X lua_script:"$(memdiver ssh lua-path)" -o sshdec.keyfile:ssh_session_keys.txt -r ssh_lo.pcap`. You can also copy the `.lua` file into the personal Lua plugins folder and set the key file under Preferences > Protocols > SSHDEC. The environment variable `MEMDIVER_SSH_KEYFILE` is the fallback for the key file. Each decrypted packet opens a "Decrypted SSH" byte tab.

Display filters: `sshdec`, `sshdec.msg_type==94`, `sshdec.data contains "text"`, `sshdec.user`, `sshdec.method`, `sshdec.command`, `sshdec.request`, `sshdec.channel`, `sshdec.payload`. The preference `sshdec.show_passwords` shows passwords in the tree. It is off by default. The raw `sshdec.payload` field always holds the bytes.

If a personal Lua plugin breaks tshark, run it with `HOME=<empty folder>`.

## Key-File Format

The file is text with mode 0600. It has one line per direction per connection. Lines that start with `#` are comments.

```
# memdiver-ssh-session-keys v1
<client ip:port> <server ip:port> <c2s|s2c> <cipher> cookie=<32 hex> mac=<name|-> key=<hex> [header_key=<64 hex>|iv=<32 hex>] pids=<pid,...>
```

- `cookie` is the cookie of the client `SSH_MSG_KEXINIT`. The plugin matches a line by the cookie first and by the endpoint pair second.
- For `chacha20-poly1305@openssh.com`, `key` is K_2 (the payload key, bytes 0 to 31 of the 64-byte key). `header_key` is K_1 (the length key, bytes 32 to 63).
- For `aesNNN-ctr`, `key` is the AES key and `iv` is the initial 128-bit counter.
- IPv6 endpoints are written as `[addr]:port`.

## Supported Algorithms

| Cipher | MAC | Python decrypter | Lua plugin |
|---|---|---|---|
| `chacha20-poly1305@openssh.com` | Poly1305 (implicit) | tag checked on every packet | tag not checked |
| `aes128-ctr`, `aes192-ctr`, `aes256-ctr` | `hmac-sha2-256`, `hmac-sha2-512`, `hmac-sha1` and their `-etm@openssh.com` forms | MAC checked when the MAC key is exported | MAC not checked |

AES-GCM, CBC, umac and compression are not implemented. Compressed payloads are listed as they are on the wire. Wireshark Lua has no HMAC or Poly1305 API, so the Lua plugin checks no tag.

## Method

The Python decrypter reassembles each TCP direction. It reads the identification lines and the cleartext packets up to the first `SSH_MSG_NEWKEYS`. It negotiates the algorithms from both `SSH_MSG_KEXINIT` messages as RFC 4253 section 7.1 does. With strict KEX (`kex-strict-c-v00@openssh.com` and `kex-strict-s-v00@openssh.com`) the sequence number starts at 0 after NEWKEYS. Without it the count of cleartext packets continues.

Each exported key set is tried on the first encrypted packet of each direction. A key set with a known direction is tried on that direction only:

- ChaCha20-Poly1305: the Poly1305 tag decides. The nonce is a 64-bit little-endian block counter followed by the 64-bit big-endian sequence number. Counter 0 opens the length and gives the Poly1305 key. Counter 1 opens the payload.
- AES-CTR with an IV and a MAC key: the HMAC over the sequence number and the packet decides. The decrypter tries each exported IV of the key set. A privilege-separated OpenSSH `sshd` holds the live CTR counter in its IV field, not the initial counter. If no exported IV opens the first packet, the decrypter rewinds each IV block by block (at most 4096 blocks) until the MAC of the first packet checks. It tries only the counters that decrypt the first block to a plausible packet start. An `-etm@openssh.com` MAC covers only the ciphertext and does not prove the counter. With such a MAC, every packet must also decrypt to a correct structure, and a rewind stops only at a packet boundary.
- AES-CTR with a bare key (Dropbear): the initial counter comes from known plaintext. The first client packet is `SSH_MSG_SERVICE_REQUEST "ssh-userauth"`. The first server packet is `SSH_MSG_SERVICE_ACCEPT` or `SSH_MSG_EXT_INFO`. With an exported MAC key the MAC of every packet is checked. Without a MAC key the packets are checked for structure only and are listed as `mac:unchecked`.

A direction stops at a rekey, at a hole in the TCP stream, or at the first packet whose tag, MAC or structure fails.

Tests: `tests/test_ssh_session_key_tools.py`. In a checkout without an installed `memdiver`, use `core/decryption_helper/ssh_decrypt/ssh_session_keys.lua` for the Lua path.
