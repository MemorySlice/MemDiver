"""Run the Volatility 3 checks used by ``make validate``.

Each claim ID identifies a pytest test. Most plugin results are checked
against guest tool output or the ground truth recorded before capture.
Other checks compare results with key logs from sample generation or with
results from other processes. The addresses and verdict labels in
``samples.json`` are regression references that MemDiver recorded when it
created the samples.

The committed sample data needs no corpus setting. Set
``MEMDIVER_SECRETS_CORPUS`` to run checks against the capture corpus. The claim
table lists the Volatility version, result, duration, and reason for every
collected claim. A result other than a pass makes the table report
``NOT A FULL VALIDATION``.

``make validate CORPUS_FETCH=1`` sets ``MEMDIVER_CORPUS_REQUIRED=1``.
In this mode a missing required capture or stock Volatility launcher causes
a failure. An empty directory supplied for an optional corpus also causes a
failure. An optional input that was omitted remains a skip. A failed,
errored, or unreported claim makes the session exit with status 1.

Claims
------
=========  ==============================================================================  ======
ID         Exact claim (what passing proves)                                                Data
=========  ==============================================================================  ======
C-MSL1     MSL layer parity: stock vol stacks the ``.msl`` slice (``MslStacker``) and       sample
           ``regexscan.RegExScan`` finds the master key at exactly the VAs where
           MemDiver's own ``MslDumpSource`` finds it (and where ``samples.json`` says);
           ``msl.info`` reports the captured PID, 1 region and ``Integrity valid``.
C-MSL2     Encrypted ``.msl``: with ``MEMDIVER_MSL_KEY_FILE`` the encrypted, zstd-          sample
           compressed copy gives the SAME plugin rows (offset, key, Proven, Scope) as the
           plaintext slice; without the key file no row is proven.
C-MSL3     Tamper evidence: one flipped byte in the first key copy makes ``msl.info``      sample
           report ``Integrity BROKEN`` and the synthesized plugin print that copy as
           ``rejected`` while the intact copy is still ``oracle:gocryptfs-gcm``.
C-MSL4     ``msl.*`` plugins: on every in-repo slice ``msl.pagemap`` / ``msl.modules`` /      sample
           ``msl.threads`` / ``msl.keyhints`` equal what MemDiver's own reader decodes
           (page-state runs, module set, thread ids, hint count); ``msl.verify`` says
           ``valid`` on every intact slice and ``tampered`` on the tampered one, naming the
           VAS_MAP block that follows the modified region as the one broken link. Under a
           BARE stock vol (``MEMDIVER_VOL3_BARE_VOL``: no MemDiver, no blake3) the same four
           plugins and ``msl.info`` (incl. the Integrity row) give identical rows, and
           ``msl.verify`` gives the same ``valid`` / ``tampered`` verdicts: every sample has
           a SHA-256 chain (HashAlgo 0x01), checked with the standard library alone.
C-SYN1     Synthesis: ``synthesize_vol3_plugin`` builds a plugin from the two in-repo     sample
           slices (aes-gcm + xchacha, one key each) whose own verdict is ``proven``;
           that fresh plugin, run under vol on each slice with the slice's vault oracle
           sample, proves exactly the slice's key at exactly its key VAs, Scope
           ``msl:<pid>``.
C-SYN2     No-MemDiver path: the committed ``samples/plugins/memdiver_gocryptfs.py`` run   sample
           under a stock vol whose interpreter has NEITHER MemDiver NOR a crypto library
           (``MEMDIVER_VOL3_BARE_VOL``; pure-Python oracle) proves both slices' keys with
           Scope ``msl:<pid>`` (the ``.msl`` is stacked by the slim pure-Python reader).
C-IMP1     Import hygiene: no module-level import outside stdlib + volatility3 in any      repo
           ``vol3plugins/**`` file or the sample plugin (AST rule); ``vol -p vol3plugins
           -h`` best-of-3 < 1.5 s and lists our plugins; importing every plugin the vol
           way leaves no ``memdiver`` module loaded.
C-DM1      ``linux.dmcrypt``: every dm-crypt device of the capture (LUKS1, LUKS2,           capture
           VeraCrypt) is found and its volume key equals the guest's ground truth byte
           for byte; ``--export dmsetup`` is identical to ``dmsetup table --showkeys``.
C-DM2      ``linux.dmcrypt`` proofs: every key is ``proven``; LUKS keys by                 capture
           ``O1+O2[+O3]:luks-digest[+<evidence>]`` (key schedule in the tfm context AND the
           on-disk LUKS digest from the page cache), VeraCrypt by ``O1+O3:<fs|pagecache-
           pair>`` (its loop-backing ciphertext pages decrypt to the resident dm plaintext
           page or to a filesystem head), never by ``O1`` alone.
C-DM3      Offsets from memory: with the built-in offset table hidden                     capture
           (``MEMDIVER_TEST_HIDE_OFFSET_TABLE=1``) the offsets come from the kernel's own
           in-memory module BTF and the dmsetup export is still identical.
C-DM4      ``linux.dmcrypt --nosymbols`` (no device-mapper walk, physical layer only):    capture
           both LUKS keys ``proven`` by ``O1+O2:luks-digest`` against the page-cached LUKS
           headers, VeraCrypt's key found but only ``unverified``, no other key proven.
C-DM5      AES-192-XTS (48-byte keys) on capture v2d: ``linux.dmcrypt`` gives the LUKS2    capture
           volume ``proven`` by ``O1+O2+O3:luks-digest+<evidence>`` and the plain volume
           (4096-byte sectors, ``iv_large_sectors``) ``proven`` by ``O1+O3``, both KeySize 48
           and byte-exact; every other device of v2d stays proven and byte-exact; with
           ``--nosymbols`` the LUKS2 AES-192 key is ``proven`` by ``O1+O2:luks-digest``.
           Checked against: guest ground truth (sidecar volume keys, ``dmsetup table``).
C-DM6      Serpent, Twofish and a cipher cascade on capture v2e: ``linux.dmcrypt`` gives   capture
           the LUKS2 serpent-xts and twofish-xts volumes (kernel keyring, so the raw key is
           wiped and rebuilt from ``serpent_ctx`` / ``twofish_ctx``) ``proven`` by
           ``O1+O2+O3:luks-digest+<evidence>``, the plain serpent-cbc-essiv volume by ``O1+O3``,
           and all three layers of the VeraCrypt AES-Twofish-Serpent cascade (three stacked
           dm-crypt devices) by ``O1+O3:<evidence>:cascade(3)``; every key byte-exact and every
           other device of v2e proven; with ``--nosymbols`` both LUKS2 serpent/twofish keys are
           ``proven`` by ``O1+O2:luks-digest`` and no proven key differs from the ground truth.
           Checked against: guest ground truth (sidecar volume keys, ``dmsetup table`` per layer).
C-WG1      ``linux.wireguard``: both interfaces' private keys, every peer public key,      capture
           endpoint, allowed IPs and the PSK equal ``wg show all dump``; identities and
           peers ``proven`` (O_id/O_mac1/O_dh + back-pointer); no guessed offsets.
C-WG2      WireGuard handshake state: the in-flight handshake (peer with no completed     capture
           handshake) is proven via O_ck (recomputed Noise chaining key); the PSK is
           ``PSK:bound-to-proven-peer``; every transport row is either ``proven`` with
           ``O_pkt(`` in Verified (packet residue, C-WG4) or ``unverified``: never proven
           any other way and never ``conflict``.
C-WG3      Keylog export: ``--export keylog`` is Wireshark's WireGuard grammar (only the   capture
           four key types, 44-char base64, PSK only right after an ephemeral line), its
           static private keys are the ground-truth ones, and the transport JSON
           (``wireguard.wg-transport.json``) holds a key only where that direction's
           status is ``proven``; every key it holds equals the mirror end's opposite-
           direction key (send == mirror recv: one packet seals both).
C-WG4      Kernel WireGuard transport keys proven by packet residue (O_pkt) on captures   capture
           v1 4-level, v1 LA57, v2b, v2c, v2d, v2e: every ``current`` keypair is
           ``proven`` in both directions; the ``previous`` slot's per-direction statuses
           equal the measured table (v1 4-level, v1 LA57, v2d: both unverified; v2b:
           gtwgA send / gtwgB recv proven, the others unverified; v2c, v2e: all proven);
           every proven direction is re-verified HERE, independently of the plugin: the
           evidence's physical address is mapped to a ``.lime`` file offset through the
           LiME segment headers, the header (type 4, receiver index = local index for
           recv / remote index for send, counter) is read back and the Poly1305 tag is
           recomputed with ``cryptography``'s ChaCha20Poly1305; ``--no-packet-residue``
           makes every transport row ``unverified`` and leaves the identity and handshake
           rows unchanged; no row is ``conflict``. Checked against: the capture's own
           bytes (raw ``.lime``) and ``cryptography``; the sidecar names the interfaces.
C-WG5      Optional, ``MEMDIVER_TRAFFIC_CORPUS``. ``linux.wireguard --export keylog`` on   corpus
           the v2f image: the exported transport keys (proven directions only) open 482 of
           the 1661 type-4 packets of the capture's ``wg_gtvethA.pcap`` (message types
           1/2/4 = 169/7/1661), every packet of each receiver index that has a key, none
           partially; ChaCha20-Poly1305 with ``cryptography`` and a stdlib pcap reader
           (``tests/_wg_pcap_decrypt.py``). The other receiver indices belong to keypairs no
           longer in memory. Checked against: the wire capture (AEAD tag of every packet).
C-KR1      ``linux.keyring``: the ``key_serial_tree`` walk reproduces the guest's          capture
           ``/proc/keys`` (type + FULL description per serial; at most 2 keys garbage-
           collected before the dump; every extra plugin row is a ``_ses``/``_uid.N``/
           ``_uid_ses.N`` keyring of a login after the snapshot, and is listed) and proves
           the eCryptfs auth token (``ecryptfs-sig``) whose payload starts with the
           ground-truth FEKEK.
C-KR2      ``linux.keyring`` on capture v2b: the ``user cryptsetup:<uuid>-d0`` key         capture
           (``cryptsetup --link-vk-to-keyring``) is ``proven`` by ``[dmcrypt-cross]``; its
           payload equals the sidecar's LUKS2 volume key AND the key ``linux.dmcrypt``
           proves for that device. The ``logon fscrypt:<desc>`` legacy key decodes as
           ``struct fscrypt_key`` (mode 1, size 64), its raw key equals the v1 master
           key and its descriptor is ``SHA-512(SHA-512(raw))[:8]`` (``[fscrypt-desc]``,
           recomputed here with hashlib).
C-FS1      ``linux.fscrypt`` v1: the master key equals ground truth and is proven by       capture
           re-deriving every open inode's per-file key against its tfm schedule.
C-FS2      ``linux.fscrypt`` v2: the exported HKDF-PRK HMAC-SHA512 midstates belong to      capture
           PRK = HKDF-Extract(0^64, ground-truth key): HMAC computed from them with the
           capture rig's own SHA-512 equals stdlib ``hmac`` keyed with that PRK, and
           HKDF-Expand from them gives the sidecar's key identifier (no plugin code in the
           check); the row is ``oracle:identifier+per-file-schedule``.
C-FS3      ``linux.fscrypt`` per-file proof is complete: every decrypted inode of both     capture
           policies matched and at least the 4 files the guest planted per policy were
           checked (``Inodes`` m/n with m == n >= 4); policy, device, fs type, modes and
           flags equal ground truth; offsets from the ISF.
C-FS4      ``linux.fscrypt`` v1 descriptor cross-check on capture v2b (descriptor       capture
           derived from the key): the v1 master key is proven by
           ``oracle:descriptor+per-file-schedule`` and equals ground truth; the
           descriptor equals ``SHA-512(SHA-512(key))[:8]`` (hashlib) and the sidecar's.
C-EC1      ``linux.ecryptfs``: exactly the 4 files the guest planted get a row (upper and  capture
           lower path), each FEK proven by
           ``oracle:ecryptfs-root-iv+tfm-schedule``; mount point, lower dir and the
           auth-token signature equal ground truth, and the auth token is joined to a
           ``keyring proven`` row of linux.keyring.
C-EC2      ``linux.ecryptfs`` tag-3 proof inside the plugin: on BOTH x86 captures, one     capture
           row for each of the 4 planted files, every FEK row is ``oracle:ecryptfs-root-iv+tfm-schedule+ecryptfs-tag3`` (the lower
           file's header, read from the page cache, unwraps to the FEK under the mount's
           FEKEK); ``--export fekek`` is exactly ``<sig> <fekek_hex>`` of the guest's
           ground truth; ``--export fek`` lists one row per file whose FEK equals the
           tag-3 packet of the lower header that STOCK ``linux.pagecache.InodePages
           --dump`` recovers, decrypted with the ground-truth FEKEK (AES-ECB).
C-LA57     5-level paging: the LA57 twin really runs 5 levels (sidecar                     capture
           ``page_table_levels`` 5 and ``mmap_above_47bit``, AND from the image: every
           task_struct VA vol reports needs more than 48 bits). With ``-p vol3plugins``
           (``LinuxLA57IntelStacker``) ``linux.pslist`` lists the processes (>= 100,
           incl. the gocryptfs daemon) and ``linux.dmcrypt`` gives the ground-truth keys,
           all proven. EVERY kernel plugin (``linux.dmcrypt``, also from in-memory BTF;
           ``linux.wireguard`` json + keylog; ``linux.keyring``; ``linux.fscrypt``;
           ``linux.ecryptfs``; ``linux.btf_layouts``; ``memdiver.ssh``;
           ``memdiver.page_sharing``; ``memdiver.wireguard_go``), run with the 4-level
           claims' arguments, passes their ground-truth checks against the LA57 capture's
           OWN sidecar and gives the verdicts of the 4-level capture (statuses, oracle
           labels, handshake states, key-type counts, sibling shapes, struct layouts;
           keys, PIDs, addresses and list order removed). WireGuard transport rows: packet
           residue is capture-dependent, so only the capture-independent part is compared
           (every ``current`` keypair ``proven`` by ``O_pkt(recv+send)``, every other slot's
           row count and non-O_pkt checks); every transport row of both captures is proven
           via O_pkt or unverified, never ``conflict``. STOCK ``linux.pagecache.Files``
           through our stacker lists every file the guest planted under its sidecar's
           mount points; without ``-p vol3plugins`` the same run exits 0 with 0 rows.
C-MOUNT1   Mount proof (capture v2b): ``tools/vol3_capture/mount_proof.sh`` runs the       capture
           plugins on the v2b image and, in Docker, opens the capture's REAL containers
           with only the plugin-exported keys: LUKS1/LUKS2/VeraCrypt via the exact
           ``--export dmsetup`` table (device path adjusted; LUKS2's keyring reference
           filled from ``--export masterkey``) AND via the generated ``--export
           cryptsetup`` scripts; fscrypt v1 via the kernel ioctl; gocryptfs via FUSE with
           the synthesized sample plugin's proven key; fscrypt v2 (HKDF-PRK midstates),
           eCryptfs (FEKs) and LUKS2/VeraCrypt also decrypted in userspace. Every planted
           file's sha256 equals ``samples.sha256`` and no loop device is left behind.
           Exactly the 12 (target, method) rows of VALIDATION.md, each 4/4 planted files.
           Runs on every tree (a multi-element vol argv goes through a ``/bin/sh``
           wrapper). Skips without the v2b stem or a working ``docker info``.
C-SSH1     ``memdiver.ssh.SSHKeys``. In-repo libssh + wolfSSH slices: Tier A               sample
           ``oracle:ssh-kdf-consistency`` for all six keys A-F, equal to ``samples.json``.
           Both x86 captures: the OpenSSH client and the                                    capture
           post-auth sshd each give Tier B rows for c2s and s2c whose 64-byte keys are
           identical across the two processes, cipher = the sidecar's; the Dropbear
           server's Tier C ChaCha pairs equal its OpenSSH client's keys per direction;
           ChaCha rows proven memory-only (``oracle:derived-state`` / ``oracle:packet-residue``),
           every other row ``unverified`` (K is wiped); checked against self-consistency
           (the sidecar holds no OpenSSH/Dropbear session keys). With ``MEMDIVER_SSH_CORPUS``
           (``.msl`` client slices + ``gt.json`` from the implementations' own key
           hooks): every Go/libssh/wolfSSH slice gives Tier A ``oracle:ssh-kdf-consistency``
           with >= 2 letters, every proven key equal to ground truth; Paramiko (drops
           the K int after NEWKEYS): the server slice proves A-F from the encoded K its     slices
           exchange-hash input left resident, equal to ground truth; the client slice,
           whose encoded K is gone, gives no proven row.
C-SSH2     ``memdiver.ssh.SSHKeys --pid`` on the x86 v2b full image: the libssh 0.10.6     capture
           client gives Tier A ``oracle:ssh-kdf-consistency`` for all six keys A-F, each
           byte-equal (and of equal length) to the sidecar's ``ssh_tier_a`` keys, cipher
           and MAC = the sidecar's negotiated names (``lengths: negotiated(libssh)``);
           its Paramiko server peer, run alone, gives no proven row (K int dropped after
           NEWKEYS, no encoded K resident in this capture; C-SSH7 binds its keys to the
           client's within one run). ``--export
           wireshark`` on the same client: one K in a 0600 key log, equal to the sidecar's K
           and re-deriving its keys A-F (hashlib), on two ``<cookie> SHARED_SECRET <K>``
           lines whose 16-byte KEXINIT cookies are read back at their addresses from the
           process's own ``memdiver.extract`` slice; rows carry the K fingerprint, never K;
           the Paramiko peer gives no line. No pcap is read.
C-SSH3     ``memdiver.ssh.SSHKeys`` on the v1 4-level, v1 LA57, v2b, v2c full images,       capture
           ChaCha20-Poly1305,
           from memory alone (the sidecar holds no ChaCha session key). All 10 ChaCha rows
           (OpenSSH client 4, sshd 4, Dropbear 2) are ``oracle:derived-state`` or
           ``oracle:packet-residue``. Corroboration without ground truth: each client's
           peer (the post-auth sshd of the OpenSSH session, the Dropbear session process)
           holds the same key per direction (c2s = c2s, s2c = s2c), and the four 32-byte
           halves of the two directions differ. Negative control, on each process's own
           ``memdiver.extract`` slice: the real key proves in-process, and two one-bit
           flips of it (one in each 32-byte half) prove nothing by either oracle.
C-SSH4     The AES and HMAC-SHA2 keys of the sibling sessions (paramiko clients, aes256-ctr)  capture
           on v2b and v2c: ``memdiver.ssh`` Tier B/C rows of the 4 Dropbear and 4 OpenSSH
           sshd session processes are exactly 8 Dropbear AES, 8 Dropbear HMAC-SHA2, 8 OpenSSH
           AES and 8 OpenSSH HMAC-SHA2 rows, each ``oracle:derived-state`` (a Dropbear MAC key
           ``oracle:packet-residue``: Dropbear keeps no HMAC midstate) and equal to the sidecar's
           ``siblings.<group>-<n>.{enc,mac}_{c2s,s2c}`` key of its group and direction; every
           Dropbear row has its direction from its own ``key_context`` half (``ses.keys``).
C-SSH5     Optional, ``MEMDIVER_IMAGE_CORPUS`` (a private ~20-image acquisition corpus,    corpus
           not published; unset it skips). ``memdiver.ssh.SSHKeys`` per image under each tree:
           every proven row belongs to an ``sshd`` / ``sshd-session`` child of ``sshd`` (the
           live acquisition session), the proven-row count and oracle are the pinned ones
           (no-session images 0; ARM64 / 0-task images are named known limits, a skip; a
           tree's named refusal is pinned), and each proven row re-verifies with ``cryptography``
           alone on its process's ``memdiver.extract`` slice: a cached ChaCha20 block next to
           each key half or a tag-valid packet (ChaCha20-Poly1305 / AES-GCM), while a
           one-bit-off key matches nothing. Self-consistency plus that independent re-check;
           there is no guest ground truth.
C-SSH6     ``memdiver.ssh_hostkeys.SSHHostKeys`` (OpenSSH >= 8.1 shielded private keys)     capture
           on v2b and v2c under both trees: exactly 24 proven rows per capture, 3 host keys
           (RSA-3072, ECDSA P-256, Ed25519) x 8 key-holding ``sshd`` (2 listeners and 6
           ``[priv]`` monitors; post-auth children hold none), each unshielded with its own
           16 KiB pre-key and proven by re-derivation (Ed25519 seed -> public key = the
           struct's ``ed25519_pk``; ECDSA d*G == Q on the curve; RSA n == p*q, e*d == 1 mod
           lcm, iqmp); one fingerprint per key type across the capture, the Ed25519 one
           equal to the ``Server host key`` the capture's OpenSSH client logged; ``--all``
           (every process) proves nothing outside an OpenSSH process; the 2.28.2 rows equal
           the 2.27.0 rows, and a BARE vol (no MemDiver, no crypto library; skipped when
           unset) gives the same rows. A synthetic ``.msl`` with three shielded keys made   synth
           by ``cryptography`` (Ed25519, P-256, RSA) proves each with its fingerprint; one
           bit flipped in a pre-key gives no key row, one in a blob's private field
           ``rejected``. Checked against: guest ground truth (the client log) and
           self-consistency.
C-SSH7     Both ends. ``memdiver.ssh.SSHKeys --comm sshd dropbear ssh python3 --pid         capture
           <libssh client>`` (a union) on v2b and v2c under both trees: for every sidecar
           connection with both ends in the image (``ssh_tier_a`` and the 8 sibling sessions),
           the client's proven key/MAC rows per direction EQUAL the server's proven or
           ``peer-bound`` ones; every lettered row of either end equals the sidecar's key of
           that letter (exact length): the libssh client and every Paramiko client prove A-F
           by ``oracle:ssh-kdf-consistency`` (Paramiko from the encoded K left after NEWKEYS);
           a K-less server (v2b's Paramiko server) gets C-F as
           ``peer-bound:<pid>`` Tier C rows (C/D held as cipher state, E/F bytes present),
           never Tier A, each naming a process that proves that key in the same run; the
           Dropbear sibling servers are self-proven instead (AES-CTR + MAC key per direction
           from their own ``key_context`` halves, memory-only). Of the
           23 in-image SSH ends (those 18, the main OpenSSH/Dropbear sessions' 4, the
           acquisition sshd) all 23 give proven rows: v2b 9 by KDF, 13 memory-only, 1
           peer-bound; v2c 10 / 13 / 0. Checked against guest ground truth (the sidecar).
C-SSH8     Optional, ``MEMDIVER_TRAFFIC_CORPUS`` (traffic-demo captures; unset it skips).    corpus
           ``memdiver.ssh.SSHKeys --export wireshark`` on the v2f image (no ``--pid``: every
           process) writes a key log with which stock TShark >= 4.6 (host, else the
           ``memdiver-wsdemo:audit46`` Docker image; neither skips) decrypts 9 of the 11 TCP
           connections of the capture's ``ssh_lo.pcap``: 59 frames, every SSH MAC ``Good``,
           0 bad; without the key log no MAC is checked. The two OpenSSH/Dropbear
           chacha20-poly1305 + sntrup761 sessions stay encrypted (stock Wireshark takes no
           key log for that KEX). Checked against: the wire capture (Wireshark's MAC check).
C-PKT1     Packets exported by ``--dump-packets DIR`` / ``--dump-pcap FILE`` of             capture
           ``memdiver.ssh`` (v2b 48, v2c 49 packets) and ``linux.wireguard`` (v2b 9, v2c 7,
           each with 2 key labels) re-verify from the written files alone: the Poly1305 (or
           AEAD / HMAC-SHA256) tag is recomputed from ``<n>.wire.bin`` with ``cryptography``
           and the keys of the plugin's own ``--export`` of the same run; no key bytes (raw,
           hex or an 8-byte prefix) in any exported file; the pcapng holds one block per
           packet plus labelled synthetic banners (``tshark`` only checks that it opens and
           counts the frames; skipped when absent). A second run into the same paths gives
           ``refused`` rows with exit 0.
C-SCAN1    ``memdiver.keyscan.KeyScan`` (protocol-blind AES / ChaCha20 sweep, memory-only   capture
           proof class D) on v2b and v2c under both trees: the OpenSSH sshd session process
           and the Dropbear session process prove exactly the 4 ChaCha20 key halves each that
           ``memdiver.ssh`` proves for the same pid in the same run; each of the 4 OpenSSH
           sibling sshd and 4 Dropbear sibling processes proves exactly its own c2s and s2c
           AES key (natural / word-swapped schedule), and together all 8 of the group's
           sidecar ``siblings.<group>-<n>.enc_{c2s,s2c}`` keys. A process without crypto
           (``agetty``) gives no key row; a random 1 MiB ``.msl`` gives 0 proven rows while
           the same buffer with one planted schedule gives exactly that key. Under a        sample
           BARE vol (``MEMDIVER_VOL3_BARE_VOL``; skipped when unset) the in-repo libssh
           (5 proven, 1 test-vector) and wolfSSH (2 proven, word-swapped) samples prove both
           AES cipher keys C and D of ``samples.json``. Checked against: guest ground truth
           (sidecar ``siblings.*``, ``samples.json``) and ``memdiver.ssh``'s ChaCha proofs.
C-DISC1    Blind run ``memdiver.discover.Discover`` (differential -> memory-only oracle ->  capture
           proven keys -> plugin) on v2b and v2c under both trees, ONE run per capture,
           group and tree whose only input is ``--comm`` (``sshd``; ``dropbear --residue``;
           ``gocryptfs``): no ground truth enters it; the sidecar only scores the rows
           afterwards (key_id = sha256 prefix). Target keys proven / expected: v2b OpenSSH
           16/16, Dropbear 16/16, gocryptfs 4/4 master keys; v2c OpenSSH 16/16, gocryptfs
           4/4, Dropbear 16/16 (every ``mac_s2c`` ranks 9th, past packet residue's top 8
           regions; Dropbear's MAC keys are proven only by packet residue, and the residue
           completion -- a member with fewer proven MAC than cipher keys tries the MAC-length
           windows past the cap until the counts balance -- proves it, ``pr:ssh@r9+0/32``).
           False proven = 0, where a proven key is NOT false when its bytes (as
           stored, word-swapped or zero-padded) are a target key or another named live key
           of its own member recomputed from the sidecar (SSH ``keys`` A-F; gocryptfs HKDF
           content / EME keys and PRK, the all-zero HKDF salt, the scrypt KEK from the
           sidecar password and the vault's ``.conf`` salt and its HKDF children), or when
           the member's process view holds at its VA the key and its full AES-256 schedule
           re-expanded by the gate's own FIPS-197 code (OpenSSH: 3 live AES keys of unknown
           role per session, label ``ks:aes``). Every other proven key is false. Rows of
           2.27.0 equal those of 2.28.2. Synthesis from the blind keys (Dropbear, OpenSSH,
           gocryptfs; the stock v2b run with ``--synthesize-dir``): the plugin is ``written``,
           learned on 3 sessions, and proves the held-out 4th in the full image (the
           synthesis's own oracle proof); the same file under each tree proves all 16 sidecar
           keys of the 4 v2c sessions (gocryptfs: the 4 master keys; content / EME keys by
           value-rooted pointer paths, the master key by a labelled anchor), memory-only,
           0 false. Checked against:
           guest ground truth (sidecar, scoring only) and an independent AES expansion.
C-DISC2    Optional, ``MEMDIVER_SSH_CORPUS``. MemDiver-side (vol column ``memdiver``):   slices
           ``memdiver vol3 discover S_libssh_r{1..5}/*.small.msl --residue --synthesize
           <name> --hold-out 4`` (five libssh 0.10.6 client sessions, aes256-ctr +
           hmac-sha2-256), given no key: verdict ``recovered``, every member proves the
           ground-truth keys C, D, E, F (key_id = sha256 prefix of ``gt.json``; other proven
           keys are not scored); the synthesis is ``done``, learned on r1..r4, and proves the
           held-out r5 (``held_out_proven``). The synthesized plugin under each tree's vol on
           the r5 slice proves C, D, E, F by ``derived-state`` / ``packet-residue``. Checked
           against: ``gt.json`` (the Paramiko peer's KDF hook; scoring only).
C-WGGO1    ``memdiver.wireguard_go.WireGuardGo``. In-repo wireguard-go slice: static       sample
           key ``oracle:x25519-pubkey``, peer ``oracle:x25519-dh-consistency``, ephemeral
           ``oracle:noise-chaining-key``, send AND receive ``oracle:packet-residue``
           (O_pkt: a data message in the slice whose Poly1305 tag the key reproduces;
           Detail ``O_pkt(recv+send)``), all equal to ``samples.json`` at its VAs; the
           keylog export's static key is the ground truth; the transport JSON holds key
           bytes exactly for the ``proven`` directions, equal to ``samples.json``.
           ``--no-packet-residue`` turns both transport rows ``unverified`` and leaves
           every other row unchanged. Checked against: build-time keylog (keys) and the
           build-time verdicts/VAs of ``samples.json``. With ``MEMDIVER_WG_GO_CORPUS``:
           on EVERY wireguard-go archive run (both roles, the ``post_active`` dump          dumps
           converted to ``.msl``) the static key is proven and equals the in-process
           keylog, the peer key likewise (trusted ``device_backpointer``), no row is
           ``rejected``, and the send/receive rows are exactly the keylog's
           ``WG_SEND_KEY_EPOCH0``/``WG_RECV_KEY_EPOCH0``, each ``oracle:packet-residue``
           (no transport row unverified, rejected or conflict). A run without keylogs (the
           published, redacted archive) is checked against its residency report instead:
           SHA-256 of each found key, first 16 hex digits, equals the report's
           ``sha256_prefix`` of the same secret (``tests/_wg_go_corpus.py``).
C-WGGO2    ``memdiver.wireguard_go.WireGuardGo`` preshared key on REAL data: the        sample
           in-repo PSK slice (responder caught in ``responseCreated``, rig run with
           ``WG_PRESHARED_KEY``) gives the static key ``oracle:x25519-pubkey``, the peer
           ``oracle:x25519-dh-consistency``, the ephemeral AND the ``preshared`` row
           ``oracle:noise-chaining-key``, each equal to ``samples.json`` (the in-process
           keylog) at its VA; ``--export keylog`` has ``PRESHARED_KEY`` = the ground-truth
           PSK right after the ephemeral line. Checked against: build-time keylog.
C-WGGO3    Optional, ``MEMDIVER_TRAFFIC_CORPUS``. ``memdiver.wireguard_go --export keylog``   corpus
           on the full v2g image (two wireguard-go daemons, kernel module not loaded): per
           daemon the static key is ``oracle:x25519-pubkey`` and the peer key
           ``oracle:x25519-dh-consistency``, both equal to the sidecar (sha256 prefix), the
           PSK ``bound:peer-handshake`` and equal to the sidecar's, and the 4 transport rows
           (send/receive x current/previous) ``oracle:packet-residue``: 8 in all, one
           daemon's send key = the other's receive key per slot. The exported transport keys
           open 490 of the 1661 type-4 packets of ``wggo_gtgvA.pcap`` (as C-WG5);
           ``linux.wireguard`` (negative control) gives 0 rows. Checked against: guest
           ground truth (``wg show``) and the wire capture.
C-WGGO4    Optional, ``MEMDIVER_WG_GO_CORPUS``. MemDiver-side (vol column ``memdiver``):  dumps
           per role, the ``post_active`` dumps of the five archive runs as ``.msl`` (as
           C-WGGO1), ``memdiver vol3 discover <5 .msl> --oracle-kind packet-residue
           --oracle-param protocol=wireguard --length 32 --top 100000 --synthesize <name>
           --hold-out 3``, given no key: verdict ``recovered``, every member proves exactly
           its epoch-0 send and receive keys (key_id = sha256 prefix of the keylog, or of
           the residency report when the archive has no keylogs), by packet residue; the
           synthesis is ``done`` and proves the held-out run (``held_out_proven``). The
           synthesized plugin under each tree's vol on the held-out ``.msl`` gives exactly
           those 2 keys proven (``oracle:packet-residue``). Checked against: in-process
           keylog / residency report (scoring only).
C-SIB1     ``memdiver.page_sharing.PageSharing`` on captures v2b, v2c (groups of the       capture
           sidecar's ``siblings[]``): ``--pid <the 17 members> --group`` gives exactly the
           three groups (dropbear ``forked``, gocryptfs ``independent``, OpenSSH ``mixed``:
           re-exec'd monitors, each with its forked session), build-ids = the sidecar's;
           per member ``PrivateDirtyKB`` == the guest's ``smaps_rollup`` Private_Dirty and
           ``RssKB`` == Rss + 4 (the PFNMAP ``[vvar]`` page smaps skips); every ground-truth
           secret page (38) lies in a ``private_*`` run of ``--dump``'s
           ``pagesharing.json``. ``--comm dropbear sshd gocryptfs --group`` puts every sidecar
           member in exactly one group, each sidecar group's members together in a group
           of the sidecar's shape and build-id (single-member groups and the capture's
           earlier lineage trees of each binary are further groups). Every check runs on the
           4-level capture v2b AND on the LA57 capture v2c (5-level paging; the same 17
           members and 38 ground-truth pages, other pids and keys): per-member numbers
           and the three groups agree with that capture's own sidecar (our stacker from
           ``-p vol3plugins`` stacks LA57, see C-LA57); the label is ``C-SIB1/v2c``. The
           in-process walk (``memdiver.core.image.page_sharing``) also gets each ground-
           truth page at the kernel's own PFN, class ``private_dirty``, on both captures
           (``tests/test_vol3plugins_sibling_frames_gate.py``).
C-SIB2     ``memdiver.page_sharing --comm lineage_idle --pairs`` on capture v2c (LA57):  capture
           the nine members of the sidecar's four ``lineage_cases[]`` (L1 ASLR-off
           unrelated, L2 ASLR-off forked, L3 reparented forked, L4 reparented unrelated;
           one binary, ppid and layout point the wrong way) give all 36 pairs, each with
           the relation of the sidecar's ``expected_relation`` (forked -> ``same_exec``,
           independent -> ``different_exec``) and a deciding evidence (``DecidedBy`` not
           ``none``). Checked against: guest ground truth ``lineage_cases[]``.
C-PATCH1   ``memdiver.page_sharing --patched-code`` on capture v2d (3 processes of one   capture
           gcc-built binary, sidecar ``patched_code[]``): over EVERY process of the image
           the hook (5-byte ``jmp rel32`` via ``mprotect``) and the int3 (ptrace ``0xCC``)
           process each give exactly one ``patched`` row, at the sidecar's page and file
           offset, whose ``PatchedRanges`` / ``Bytes`` / ``Hexdump`` are the sidecar's
           ``differing_offsets`` and original -> memory bytes; the untouched control and
           every other process give no ``patched`` row; captures v2b and v2c (no planted
           patch) give no ``patched`` row at all. ``PssKB`` of the 3 processes is within
           8 kB of the guest's ``smaps_rollup`` Pss (``PrivateDirtyKB`` exact): Pss
           depends on page-cache mapcounts that move between the guest's read and the
           dump. Checked against: guest ground truth ``patched_code[]``.
C-SIB3     MemDiver-side (no vol; vol column ``memdiver``): ``analysis.sibling_diff``      capture
           with its defaults (module_relative + propagation for every shape, private
           frames) over each sidecar group's members (sessions / daemons) on captures v2b
           and v2c ranks a candidate overlapping EVERY member's ground-truth key; ground
           truth is read only to score. The rank table is the claim, each pin +/- 1 (best
           rank, worst member): v2b dropbear mac_s2c 4 / mac_c2s 5, OpenSSH enc_s2c 2 /
           enc_c2s 6 / mac_s2c 7 / mac_c2s 8, gocryptfs 5; v2c dropbear mac_c2s 6 /
           mac_s2c 9, OpenSSH mac_s2c 2 / enc_c2s 3 / mac_c2s 5 / enc_s2c 7, gocryptfs 11
           (the one key outside the top 10). The reversed member order gives identical
           ranks. Checked against: guest ground truth ``siblings[].frames`` (scoring
           only).
C-SIB4     Learn inside one image, prove on an unseen sibling (``synthesize_vol3_plugin``  capture
           on ``.mdview`` views; the held-out proof is ``_synth_verify_full_image``, the
           real vol of the row's tree, ``--pid``). v2b gocryptfs: 3 rotations (learn on 2
           daemons' keys + vaults, prove the third with ITS vault from the image's own
           page cache; ``held_out`` true, ``oracle:gocryptfs-gcm``: artefact proof). v2b
           dropbear / OpenSSH: one multi-key plugin (``keys_kind="ssh"``) learned on 3
           sessions proves all 4 labels of the 4th, memory-only (``derived-state`` /
           ``packet-residue``). Cross-image (a vol run of the same plugins on v2c): the
           gocryptfs plugin proves a v2c daemon's key with that daemon's page-cache vault
           (artefact); the dropbear and OpenSSH plugins prove all 4 labels of all 4 v2c
           sessions, memory-only, each = the v2c sidecar key. Checked against: guest
           ground truth (sidecar keys; learning keys and the held-out row filter). Every
           row runs on every tree: the plugin is synthesized and proven under that tree's
           vol (``vol_bin``), once per tree, group and session, and reused across rows.
C-SIB5     The vol plugin ``memdiver.sibling_diff.SiblingDiff`` under the real ``vol`` of   capture
           each tree (``--comm dropbear`` / ``sshd`` / ``gocryptfs``, symbols by ``-s``)
           on captures v2b and v2c gives the C-SIB3 ranks: the best rank of a ranked row
           overlapping each ground-truth key, worst member of the group, each within +/- 1
           of the C-SIB3 pin (v2b dropbear 4 / 5, OpenSSH 2 / 6 / 7 / 8, gocryptfs 5; v2c
           dropbear 6 / 9, OpenSSH 2 / 3 / 5 / 7, gocryptfs 11); no ``refused`` row; the
           ranked rows (rank, pid, VA, length) of 2.27.0 equal those of 2.28.2. Checked
           against: guest ground truth ``siblings[].frames`` (scoring only).
C-EXT1     The vol plugin ``memdiver.extract.Extract`` under the real ``vol`` of each      capture
           tree (stock 2.27.0 and 2.28.2, symbols by ``-s``) writes a per-process ``.msl``
           from the full v2b image (``--pid`` of the OpenSSH post-auth sshd and of the
           Dropbear session, both taken from the sidecar and the image's own ``memdiver.ssh``
           rows): row ``written``, ``msl.verify`` valid; the slice's regions (base, size,
           page-state runs, captured bytes) digest the same under both trees (files differ
           by uuid and timestamps, so no file hash), and every captured run's bytes equal the
           image's process view at those VAs; ``memdiver.ssh`` on the slice (no ISF) gives
           the same set of (key, cipher, tier) as ``memdiver.ssh --pid`` on the image.
           Checked against: the image's own process view and ``memdiver.ssh --pid``.
C-MSL5     ``.msl`` share-class block (a spec-conformant extension segment) on v2b         capture
           (OpenSSH 11794 and dropbear 11642, each with its sibling group): the block
           round-trips ``core.image.page_sharing`` (frames.py) losslessly page for page
           (class, PFN, smear, possibly-shared), and the private frames read back from the
           ``.msl`` equal the view's. The slim reader and stock scanners still read the
           file (``msl.info`` / ``msl.verify`` valid, ``msl.pagemap`` gains the three
           share columns, ``regexscan`` finds ``SSH-2.0-``); ``msl.verify`` integrity
           holds (segment verified, EoC FileHash ok); one flipped byte in the extension
           segment is detected (``tampered``, the capture chain still ok, columns never
           presented). Under a BARE vol (``MEMDIVER_VOL3_BARE_VOL``; skipped when unset)
           the slim reader stacks both files, verifies a SHA-256 segment with hashlib and
           skips a BLAKE3 one. Checked against: ``core.image.page_sharing`` classification.
C-REF1     The referee scores plugins honestly (``app.tools_vol3_referee.referee_result``  capture
           and ``engine.vol3_referee.claim_check``, every vol tree present):
           ``linux.dmcrypt`` on the 4level capture gives recall 1.0 and 0 false rows
           against the sidecar's volume keys; the gocryptfs sample plugin on v2b (positive
           control) recall 1.0; a copy with its key offset shifted by 8 bytes recall 0.0,
           ``exit ok``, no exception. Checked against: guest ground truth (sidecar).
C-ROB1     Robustness matrix, public subset (``scripts/vol3_matrix.py``): every MemDiver   capture
           plugin on the six public captures (v1 4-level, v1 LA57, v2b, v2c, v2d, v2e) under
           the tree: every cell is a pass or a NAMED refusal (no traceback, unexplained
           exit, timeout or silent empty result), and no ``proven`` row on a capture whose
           sidecar lacks the plugin's target feature (negative controls). The ~20-image
           corpus is not in the gate (see COMPATIBILITY.md).
C-GOI1     ``memdiver.gocryptfs.GocryptfsKeys`` (Go itab locator: moduledata ->             capture
           itablinks -> interface words, no symbols for the Go binary) on captures v2b and
           v2c, one run without ``--pid`` (comm ``gocryptfs``) given all four daemons'
           vaults (the gt daemon's ``gocryptfs_cipher/`` from ``<stem>.containers.tar``,
           each sibling's from the image's own page cache: content file,
           ``gocryptfs.conf``, root ``gocryptfs.diriv``): per daemon exactly its two keys
           are proven, the EME filename key (``aes``, ``oracle:gocryptfs-eme-names``) and
           the content key (cipher per the sidecar, ``oracle:gocryptfs-content``), each by
           its OWN vault, Scope ``process:<pid>``, both byte-equal to the gate's own
           HKDF-SHA256 of the sidecar master key; no other row is proven; the proven rows
           of 2.27.0 equal those of 2.28.2. Checked against: guest ground truth (sidecar
           master keys) and the vaults.
C-XOS1     Optional, ``MEMDIVER_WINDOWS_CORPUS`` (private, not published; unset it skips).   corpus
           Six Windows 11 ARM64 ``ssh.exe`` minidumps (segment heap; 3 chacha20-poly1305,
           3 aes256-ctr + hmac-sha2-256), each ``memdiver import``-ed to a ``.msl``: under
           both trees ``memdiver.ssh`` proves exactly the pinned keys of both directions
           from memory alone (``oracle:packet-residue`` / ``oracle:derived-state``); each
           proven key re-verifies without MemDiver oracle code (a Poly1305-valid packet with
           ``cryptography``; a resident AES-256 key schedule; resident HMAC midstates), a
           one-bit-off key matches nothing, and a plugin learned on the other dumps of its
           cipher set proves the held-out dump (nothing on the other set). No keylog ground
           truth: self-consistency plus that independent re-check.
C-XOS2     Optional, same corpus; image rows also need ``MEMDIVER_WINDOWS_IMAGE``.          corpus
           Four Windows 10 x64 22H2 ``ssh.exe`` minidumps (NT heap with LFH,
           chacha20-poly1305): the C-XOS1 rows per dump; blind ``memdiver vol3 discover``
           over the four slices recovers all 8 keys (by ``key_id``); a plugin learned on
           three proves the fourth. Image rows (raw x64 image of the same machine, taken
           while the four sessions were live): stock ``windows.pslist`` lists the four PIDs,
           ``memdiver.ssh --pid P`` proves 2/2 per PID (scope ``process:P``), and the
           held-out plugin proves its keys via ``--pid`` on the image. AES set
           (``win10_x64_aes/``, aes256-ctr + hmac-sha2-256, own image in
           ``MEMDIVER_WINDOWS_IMAGE_AES``): 4/4 keys per dump and per PID by
           ``oracle:derived-state``; held-out plugins prove the 2 enc keys (0 on a ChaCha
           slice); discover recovers the 8 enc keys plus the 2 measured HMAC keys.
C-XOS3     Optional, ``MEMDIVER_WINDOWS_IMAGE`` only (no minidump). MemDiver-side (vol      corpus
           column ``memdiver``): ``memdiver vol3 discover --image <raw> -s <symbols> --isf
           <ntkrnlmp ISF> --comm ssh.exe --synthesize <name> --hold-out 5996``, given no key:
           verdict ``recovered``, each of the four ``ssh.exe`` processes proves exactly its
           two C-XOS2 pinned ChaCha keys (key_id = sha256 prefix, packet residue); the
           synthesis is ``done``, learned on the other three pids, and proves both labels of
           held-out pid 5996 (``held_out_proven``). Checked against: the C-XOS2 pins
           (self-consistency; no keylog exists).
=======================================================================================  ======

Environment
-----------
* ``MEMDIVER_VOL3_VOL`` (or ``MEMDIVER_VOL3_BIN``): the stock ``vol`` (a ``vol`` executable or a
  ``vol.py``); default: the ``vol`` beside this interpreter, else ``vol`` on PATH.
* ``MEMDIVER_VOL3_ALT_VOL_PY``: a second volatility3 tree's ``vol.py`` (e.g. 2.28.2), run with
  this interpreter. Every claim runs once per tree that is present.
* ``MEMDIVER_VOL3_BARE_VOL``: a ``vol`` whose interpreter has neither MemDiver nor a crypto
  library (C-SYN2 and C-MSL4's bare part).
* ``MEMDIVER_SECRETS_CORPUS``: absolute directory of the x86_64 acquired-secrets captures
  (``<stem>.{lime,isf.json,secrets.json,secrets.tar.gz}``).
* ``MEMDIVER_SSH_CORPUS``: directory of SSH ``.msl`` capture sessions, each ``<session>/gt.json``
  (C-SSH1 Tier A part).
* ``MEMDIVER_WG_GO_CORPUS``: the WireGuard rig's ``archive`` directory (``run_*/<role>/{dumps,
  keylogs}``, see ``tests/_wg_go_corpus.py``; C-WGGO1 corpus part). The published archive has no
  keylogs: a run's residency report (``residency_*.json``) is the ground truth then.
* ``MEMDIVER_WINDOWS_CORPUS``: private Windows ``ssh.exe`` minidumps (``win11_arm64/{chacha,aes}/``,
  ``win10_x64/``, ``win10_x64_aes/``; C-XOS1, C-XOS2). ``MEMDIVER_WINDOWS_IMAGE``: the Win10 x64 raw
  image, its ISF in ``symbols/`` beside it (C-XOS2 image rows); ``MEMDIVER_WINDOWS_IMAGE_AES``: the same
  for the AES set's own image. All optional; unset, those rows skip.
* ``MEMDIVER_TRAFFIC_CORPUS``: the traffic-demo captures v2f and v2g (``<stem>.{lime,isf.json,secrets.json,
  traffic.tar}``; C-SSH8, C-WG5, C-WGGO3). Optional; C-SSH8 also needs TShark >= 4.6 (or Docker with
  ``memdiver-wsdemo:audit46``), else it skips.

Every vol run gets a fresh, pre-created ``--cache-path`` (one per tree and image per session).
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import NamedTuple

import pytest

from tests import _ssh_chacha_fixtures as F

REPO = Path(__file__).resolve().parents[1]
PLUGINS = REPO / "vol3plugins"
SAMPLES = REPO / "samples"
SAMPLE_PLUGINS = SAMPLES / "plugins"
SAMPLE_PLUGIN = "memdiver_gocryptfs.MemDiverSynthGocryptfs"
ORACLE_KIND = "gocryptfs-gcm"
PROVEN = "oracle:" + ORACLE_KIND
CORPUS = Path(os.environ.get("MEMDIVER_SECRETS_CORPUS", "") or "/nonexistent")
STEM_4LEVEL = "ubuntu-24.04-secrets-x86-4level_6.8.0-136-generic"
STEM_LA57 = "ubuntu-24.04-secrets-x86-la57_6.8.0-136-generic"
# Capture v2b (a superset of v2; v2 itself stays local-only and is not published). Every claim
# that needs the v2-era sidecar items (keyring_vk, fscrypt v1 logon key, ssh_tier_a,
# containers.tar) uses this ONE stem; per-capture values (PIDs, keys) come from its sidecar.
STEM_V2B = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
# Capture v2c: v2b's secret set on 5-level paging (LA57) plus the four process-lineage edge cases
# of ``lineage_cases[]`` (C-SIB2).
STEM_V2C = "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic"
# Capture v2d: v2b's kernel and ISF plus the three code-patch cases of ``patched_code[]`` (C-PATCH1).
STEM_V2D = "ubuntu-24.04-secrets-x86-4level-v2d_6.8.0-136-generic"
# Capture v2e: v2b's kernel and ISF plus Serpent/Twofish volumes and a VeraCrypt
# AES-Twofish-Serpent cascade (``secrets_stage.sh --dm-ciphers``, C-DM6).
STEM_V2E = "ubuntu-24.04-secrets-x86-4level-v2e_6.8.0-136-generic"
# Traffic-demo captures (``MEMDIVER_TRAFFIC_CORPUS``, C-SSH8 / C-WG5 / C-WGGO3): v2f SSH + kernel WireGuard,
# v2g wireguard-go only; each with the wire pcaps recorded while the image was taken.
STEM_V2F = "ubuntu-24.04-secrets-x86-4level-v2f-traffic_6.8.0-136-generic"
STEM_V2G = "ubuntu-24.04-secrets-x86-4level-v2g-wggo-traffic_6.8.0-136-generic"
HIDE_TABLE_ENV = "MEMDIVER_TEST_HIDE_OFFSET_TABLE"
KEY_FILE_ENV = "MEMDIVER_MSL_KEY_FILE"
SCRUBBED_ENV = ("PYTHONPATH", KEY_FILE_ENV, "MEMDIVER_MSL_KEM_KEY_FILE", "MEMDIVER_MSL_PASSPHRASE",
                HIDE_TABLE_ENV)
VOL_TIMEOUT_S = 1800
BANNER = re.compile(r"Volatility 3 Framework (\S+)")


# --------------------------------------------------------------------------- vol trees


def _launcher(path: str) -> list:
    return [sys.executable, path] if path.endswith(".py") else [path]


def _stock_vol():
    configured = os.environ.get("MEMDIVER_VOL3_VOL") or os.environ.get("MEMDIVER_VOL3_BIN")
    beside = Path(sys.executable).with_name("vol")
    found = configured or (str(beside) if beside.is_file() else shutil.which("vol"))
    return _launcher(found) if found and Path(found).is_file() else None


def _alt_vol():
    alt = os.environ.get("MEMDIVER_VOL3_ALT_VOL_PY", "")
    return _launcher(alt) if alt and Path(alt).is_file() else None


def _bare_vol():
    bare = os.environ.get("MEMDIVER_VOL3_BARE_VOL", "")
    return [bare] if bare and Path(bare).is_file() else None


TREES = {"stock": _stock_vol, "alt": _alt_vol}
TREE_ENV = {"stock": "MEMDIVER_VOL3_VOL / vol", "alt": "MEMDIVER_VOL3_ALT_VOL_PY",
            "bare": "MEMDIVER_VOL3_BARE_VOL"}


# --------------------------------------------------------------------------- claim table


#: ``test_C_<ID>_...`` that requests the ``claim`` fixture is claim ``C-<ID>``.
CLAIM_TEST = re.compile(r"^test_C_([A-Z0-9]+)_")
#: The claim label's sub-id: the non-tree parameters (``C-LA57/dmcrypt``, ``C-EC2/la57``), else this table.
CLAIM_CASE = {"test_C_LA57_five_level_paging": "pslist", "test_C_LA57_stock_pagecache_through_our_stacker": "pagecache",
              "test_C_SCAN1_random_buffer_has_no_proven_row_and_a_planted_schedule_is_found": "random",
              "test_C_SSH6_synthetic_shielded_keys_prove_and_one_bit_flips_do_not": "synthetic"}
CLAIM_CASE_PARAMS = ("plugin", "stem", "impl", "session")
#: Set by ``make validate CORPUS_FETCH=1``: a missing capture file FAILS its claim instead of skipping.
CORPUS_REQUIRED_ENV = "MEMDIVER_CORPUS_REQUIRED"
#: Claim-table results that fail a strict session (``skipped``, ``passed`` and ``xfail`` do not).
STRICT_FAILING_RESULTS = ("FAILED", "ERROR", "not run")


def claim_of(item):
    """``{"claim", "tree"}`` of a collected test item, or None: from collection data only, so a
    claim whose fixtures error or skip before its body runs still gets its row."""
    name = getattr(item, "originalname", None) or item.name
    match = CLAIM_TEST.match(name)
    if not match or "claim" not in getattr(item, "fixturenames", ()):
        return None
    params = getattr(getattr(item, "callspec", None), "params", {})
    case = "-".join(_case_id(params[p]) for p in CLAIM_CASE_PARAMS if p in params) or CLAIM_CASE.get(name)
    tree = params.get("tree") or ("bare" if "_bare_" in name else "stock")
    return {"claim": "C-" + match.group(1) + ("/" + case if case else ""), "tree": tree}


def _case_id(value) -> str:
    """A short id of a claim parameter: capture stems by their variant, corpus runs by name."""
    short = {STEM_4LEVEL: "4level", STEM_LA57: "la57", STEM_V2B: "v2b", STEM_V2C: "v2c",
             STEM_V2D: "v2d", STEM_V2E: "v2e", STEM_V2F: "v2f", STEM_V2G: "v2g"}
    if isinstance(value, (tuple, list)):
        return "-".join(_case_id(v) for v in value)
    if value is None:
        return "no-corpus"
    return short.get(value) or (value.name if isinstance(value, Path) else str(value))


def _report_reason(report) -> str:
    """Return the skip reason or failure message on one line."""
    longrepr = report.longrepr
    if isinstance(longrepr, tuple):  # a skip: (path, line, "Skipped: <reason>")
        text = str(longrepr[2])
        text = text[len("Skipped: "):] if text.startswith("Skipped: ") else text
    else:
        crash = getattr(longrepr, "reprcrash", None)
        text = crash.message if crash is not None else str(longrepr or "")
    text = " ".join(text.split())
    return text[:117] + "..." if len(text) > 120 else text


class ClaimTable:
    """Collect and report one row per claim.

    Record the framework version, result, elapsed time, and reason.
    A successful call marks the claim passed. A setup failure or
    skip retains its result and reason.
    """

    def __init__(self, items=()) -> None:
        self.rows = {}
        for item in items:
            row = claim_of(item)
            if row is not None:
                self.rows[item.nodeid] = dict(row, vol=row["tree"], result="not run", reason="", seconds=0.0)

    def pytest_runtest_logreport(self, report) -> None:
        row = self.rows.get(report.nodeid)
        if row is None:
            return
        row["vol"] = dict(report.user_properties).get("vol", row["vol"])
        row["seconds"] += report.duration
        if report.when == "call" and report.passed:
            row["result"] = "xfail" if hasattr(report, "wasxfail") else "passed"
        elif report.failed:
            row["result"] = "FAILED" if report.when == "call" else "ERROR"
            row["reason"] = _report_reason(report)
        elif report.skipped and row["result"] == "not run":
            row["result"], row["reason"] = "skipped", _report_reason(report)

    def lines(self) -> list:
        """Return one line per header, claim result, and total."""
        rows = sorted(self.rows.values(), key=lambda r: (r["claim"], r["vol"], r["result"]))
        width = max([len(r["claim"]) for r in rows] + [len("claim")])
        form = "%%-%ds %%-16s %%-8s %%8s  %%s" % width
        out = [form % ("claim", "vol", "result", "seconds", "reason")]
        out += [form % (r["claim"], r["vol"], r["result"], "%.1f" % r["seconds"], r["reason"]) for r in rows]
        counts = {}
        for row in rows:
            counts[row["result"]] = counts.get(row["result"], 0) + 1
        out.append("claim rows: %d; " % len(rows) + ", ".join("%s %d" % kv for kv in sorted(counts.items())))
        if len(rows) != counts.get("passed", 0):
            skipped = counts.get("skipped", 0)
            out.append("NOT A FULL VALIDATION: %d claim row(s) did not pass (see result and reason%s)"
                       % (len(rows) - counts.get("passed", 0), "; %d skipped: optional vol tree, corpus or "
                          "Docker not configured" % skipped if skipped else ""))
        if self.strict() and self.failed():
            out.append("STRICT VALIDATION FAILED: %s=1 and %d claim row(s) failed or errored; exit status 1"
                       % (CORPUS_REQUIRED_ENV, self.failed()))
        return out

    @staticmethod
    def strict() -> bool:
        """Return whether ``MEMDIVER_CORPUS_REQUIRED`` equals ``1``."""
        return os.environ.get(CORPUS_REQUIRED_ENV) == "1"

    def not_passed(self) -> int:
        return sum(1 for row in self.rows.values() if row["result"] != "passed")

    def failed(self) -> int:
        """Return claims with failures, errors, or no report.

        An optional skip remains separate from a strict-mode failure.
        """
        return sum(1 for row in self.rows.values() if row["result"] in STRICT_FAILING_RESULTS)

    def pytest_sessionfinish(self, session) -> None:
        """Fail a strict session on a failed, errored, or unreported claim."""
        if self.strict() and self.failed() and session.exitstatus == pytest.ExitCode.OK:
            session.exitstatus = pytest.ExitCode.TESTS_FAILED

    def pytest_terminal_summary(self, terminalreporter) -> None:
        if not self.rows:
            return
        terminalreporter.write_sep("=", "MemDiver vol3 claim table")
        for line in self.lines():
            terminalreporter.write_line(line)


@pytest.fixture(scope="session", autouse=True)
def _claim_table(request):
    plugin = ClaimTable(request.session.items)
    request.config.pluginmanager.register(plugin, "memdiver-claim-table")
    yield plugin


def _corpus_missing(what: str) -> None:
    """Skip a claim with missing data. Fail it when the corpus is required."""
    if os.environ.get(CORPUS_REQUIRED_ENV) == "1":
        pytest.fail("%s=1 (the fetched corpus must hold every published capture): %s"
                    % (CORPUS_REQUIRED_ENV, what), pytrace=False)
    pytest.skip(what)


def _optional_corpus_missing(env: str, what: str) -> None:
    """An optional local corpus (SSH, wireguard-go): unset, the claim skips like an absent vol tree;
    set but holding nothing usable, it is a corpus gap (``_corpus_missing``)."""
    if os.environ.get(env, ""):
        _corpus_missing("%s=%s holds no %s" % (env, os.environ[env], what))
    pytest.skip("%s not set" % env)


@pytest.fixture
def claim(request):
    """``claim("C-X", tree)``: tag this test for the claim table (the row itself comes from
    ``claim_of`` at collection; this asserts the body names the same claim and tree)."""

    def tag(claim_id: str, tree: str) -> None:
        collected = claim_of(request.node)
        assert collected is not None and collected["claim"].split("/")[0] == claim_id, (claim_id, collected)
        assert collected["tree"] == tree, (tree, collected)
        request.node.user_properties.append(("claim", claim_id))
        request.node.user_properties.append(("vol", tree))

    def version(text: str) -> None:
        """Record the vol version: a banner text or a bare ``X.Y.Z``."""
        match = BANNER.search(text) or re.fullmatch(r"(\d+\.\d+\S*)", text.strip())
        if match:
            request.node.user_properties.append(("vol", match.group(1)))

    tag.version = version
    return tag


# --------------------------------------------------------------------------- vol runner


class Vol:
    """One vol tree with a fresh cache per image; runs are memoised for the session."""

    def __init__(self, name: str, argv: list, work: Path) -> None:
        self.name, self.argv, self.work = name, argv, work
        self.version = name
        self._done = {}
        self._started = 0  # runs started (fresh re-runs replace a memo entry, so len(_done) is no counter)

    def cache(self, image: Path) -> Path:
        cache = self.work / ("cache-" + hashlib.sha256(str(image).encode()).hexdigest()[:12])
        cache.mkdir(parents=True, exist_ok=True)
        return cache

    def run(self, image: Path, plugin_args: list, plugin_dirs=(PLUGINS,), symbols: Path = None,
            env: dict = None, renderer: str = "json", check: bool = True, fresh: bool = False):
        """``(rows or text, output dir, completed process)`` of one vol run (memoised; ``fresh`` runs it
        again, e.g. to see what a second run into the same output paths does, and replaces the memo)."""
        key = (str(image), tuple(plugin_args), tuple(map(str, plugin_dirs)), str(symbols),
               tuple(sorted((env or {}).items())), renderer)
        if key in self._done and not fresh:
            return self._done[key]
        out = self.work / ("out-%d" % self._started)
        self._started += 1
        out.mkdir()
        argv = list(self.argv) + ["-q", "-r", renderer, "--offline", "--cache-path", str(self.cache(image)),
                                  "-p", ";".join(map(str, plugin_dirs)), "-f", str(image), "-o", str(out)]
        if symbols is not None:
            argv[len(self.argv):len(self.argv)] = ["-s", str(symbols)]
        full_env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        full_env.update(env or {})
        result = subprocess.run(argv + list(plugin_args), capture_output=True, text=True, cwd=str(out),
                                env=full_env, timeout=VOL_TIMEOUT_S)
        match = BANNER.search(result.stdout + result.stderr)
        if match:
            self.version = match.group(1) + ("-bare" if self.name == "bare" else "")
        if check:
            assert result.returncode == 0, (argv + list(plugin_args), result.stderr[-3000:])
        parsed = result.stdout
        if renderer == "json" and result.returncode == 0:
            parsed = json.loads(result.stdout[result.stdout.index("["):])
        self._done[key] = (parsed, out, result)
        return self._done[key]


@pytest.fixture(scope="session")
def vols(tmp_path_factory):
    trees = {}
    for name, find in list(TREES.items()) + [("bare", _bare_vol)]:
        argv = find()
        if argv is not None:
            trees[name] = Vol(name, argv, tmp_path_factory.mktemp("vol-" + name))
    return trees


def _tree(vols, name: str, claim) -> Vol:
    if name not in vols:
        if name == "stock" and ClaimTable.strict():  # the one tree that is not optional
            pytest.fail("%s=1 needs the stock vol tree (%s)" % (CORPUS_REQUIRED_ENV, TREE_ENV[name]), pytrace=False)
        pytest.skip("vol tree %r not present (%s)" % (name, TREE_ENV[name]))
    return vols[name]


def _proven(rows: list) -> list:
    return sorted((r["KeyOffset"], r["KeyHex"], r["Scope"]) for r in rows if r["Proven"] == PROVEN)


# --------------------------------------------------------------------------- in-repo samples


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


@pytest.fixture(scope="session")
def samples(tmp_path_factory):
    """``samples.json`` + the ``.msl`` files unpacked into a session dir, checksums verified."""
    sums = (SAMPLES / "SHA256SUMS").read_text().split("\n")
    for line in filter(None, sums):
        digest, name = line.split("  ", 1)
        assert _sha256(SAMPLES / name) == digest, "SHA256SUMS mismatch: " + name
    manifest = json.loads((SAMPLES / "samples.json").read_text())
    work = tmp_path_factory.mktemp("samples")
    paths = {}
    for entry in list(manifest["slices"].values()) + [manifest["tampered"]]:
        target = work / entry["msl"]
        with gzip.open(SAMPLES / entry["file"], "rb") as packed, open(target, "wb") as out:
            shutil.copyfileobj(packed, out, 1 << 20)
        assert _sha256(target) == entry["msl_sha256"], entry["file"]
        paths[entry["msl"]] = target
    return {"manifest": manifest, "paths": paths, "work": work}


def _slice(samples, cipher: str):
    entry = samples["manifest"]["slices"][cipher]
    return entry, samples["paths"][entry["msl"]]


def _expected_rows(entry) -> list:
    scope = "msl:%d" % entry["pid"]
    return sorted((int(va, 16), entry["master_key_hex"], scope) for va in entry["key_vas"])


def _plugin_rows(vol: Vol, image: Path, oracle: Path, plugin_dirs=(PLUGINS, SAMPLE_PLUGINS), env=None,
                 extra=()) -> list:
    rows, _out, _res = vol.run(image, [SAMPLE_PLUGIN, "--oracle-sample", str(oracle), *extra],
                               plugin_dirs=plugin_dirs, env=env)
    return rows


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL1_layer_parity(tree, vols, samples, claim):
    claim("C-MSL1", tree)
    vol = _tree(vols, tree, claim)
    from memdiver.core.dump_source import MslDumpSource

    for cipher in ("aes", "xchacha"):
        entry, msl = _slice(samples, cipher)
        key = bytes.fromhex(entry["master_key_hex"])
        mine = []
        with MslDumpSource(msl) as source:
            for va, length, vas_offset in source.captured_runs():
                data = source.read_range(vas_offset, length, view="vas")
                mine += [va + m.start() for m in re.finditer(re.escape(key), data)]
        pattern = "".join("\\x%02x" % b for b in key)
        rows, _out, _res = vol.run(msl, ["regexscan.RegExScan", "--pattern", pattern])
        assert sorted(r["Offset"] for r in rows) == mine == [int(va, 16) for va in entry["key_vas"]]
        info, _out, result = vol.run(msl, ["msl.info"], renderer="quick")
        assert re.search(r"^PID\s+%d$" % entry["pid"], info, re.M), info
        assert re.search(r"^Regions\s+1$", info, re.M) and re.search(r"^Integrity\s+valid$", info, re.M), info
    claim.version(vol.version)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL2_encrypted_slice(tree, vols, samples, claim):
    claim("C-MSL2", tree)
    vol = _tree(vols, tree, claim)
    entry, msl = _slice(samples, "aes")
    oracle = SAMPLES / entry["oracle_sample"]
    encrypted = SAMPLES / samples["manifest"]["encrypted"]["file"]
    key_file = SAMPLES / samples["manifest"]["encrypted"]["key_file"]
    plain = _plugin_rows(vol, msl, oracle)
    assert _proven(plain) == _expected_rows(entry)
    unlocked = _plugin_rows(vol, encrypted, oracle, env={KEY_FILE_ENV: str(key_file)})
    project = lambda rows: sorted((r["KeyOffset"], r["KeyHex"], r["Proven"], r["Scope"]) for r in rows)
    assert project(unlocked) == project(plain)
    locked, _out, result = vol.run(encrypted, [SAMPLE_PLUGIN, "--oracle-sample", str(oracle)],
                                   plugin_dirs=(PLUGINS, SAMPLE_PLUGINS), check=False)
    assert result.returncode != 0 or not [r for r in locked if r["Proven"] == PROVEN]
    claim.version(vol.version)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL3_tamper_evidence(tree, vols, samples, claim):
    claim("C-MSL3", tree)
    vol = _tree(vols, tree, claim)
    entry, tampered = samples["manifest"]["tampered"], samples["paths"]["gocryptfs_aes_tampered.msl"]
    info, _out, _res = vol.run(tampered, ["msl.info"], renderer="quick")
    assert re.search(r"^Integrity\s+BROKEN", info, re.M), info
    rows = _plugin_rows(vol, tampered, SAMPLES / "gocryptfs_aes.oracle", extra=("--show-unverified",))
    verdicts = {r["KeyOffset"]: r["Proven"] for r in rows}
    assert verdicts[int(entry["flipped_va"], 16)] == "rejected"
    assert verdicts[int(entry["intact_key_va"], 16)] == PROVEN
    claim.version(vol.version)


# --------------------------------------------------------------------------- C-MSL4: msl.* plugins

MSL4_TABLE_PLUGINS = ("msl.pagemap", "msl.modules", "msl.threads", "msl.keyhints")


@pytest.fixture(scope="session")
def all_samples(samples):
    """Every ``samples/*.msl.gz`` unpacked (checksums were verified by ``samples``)."""
    paths = {}
    for packed in sorted(SAMPLES.glob("*.msl.gz")):
        target = samples["work"] / packed.name[:-3]
        if not target.exists():
            with gzip.open(packed, "rb") as src, open(target, "wb") as out:
                shutil.copyfileobj(src, out, 1 << 20)
        paths[target.name] = target
    return paths


def _memdiver_truth(path: Path) -> dict:
    """What MemDiver's reader says about ``path`` (the ground truth of C-MSL4)."""
    from memdiver.msl.enums import PageState
    from memdiver.msl.reader import MslReader

    reader = MslReader(path)
    reader.open()
    try:
        runs = []
        for region in reader.collect_regions():
            size = int(region.page_size)
            runs += [(int(region.base_addr) + iv.start_page * size, PageState(iv.state).name,
                      iv.count) for iv in region.page_intervals]
        return {"runs": runs,
                "modules": sorted({(m.base_addr, m.module_size, m.path)
                                   for m in reader.collect_modules()}),
                "threads": sorted(t.thread_id for t in reader.collect_thread_contexts()),
                "hints": len(reader.collect_key_hints()),
                "blocks": len(list(reader._iter_raw_block_headers()))}
    finally:
        reader.close()


STATE_NAMES = {"CAPTURED": "Captured", "FAILED": "Failed", "UNMAPPED": "Unmapped",
               "NOT_RESIDENT": "NotResident"}


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL4_msl_plugins_equal_memdiver_reader(tree, vols, all_samples, claim):
    claim("C-MSL4", tree)
    vol = _tree(vols, tree, claim)
    checked = 0
    for name, msl in all_samples.items():
        truth = _memdiver_truth(msl)
        pagemap, _o, _r = vol.run(msl, ["msl.pagemap"])
        assert [(r["Start(V)"], r["State"], r["Pages"]) for r in pagemap] == [
            (va, STATE_NAMES[state], pages) for va, state, pages in truth["runs"]], name
        modules, _o, _r = vol.run(msl, ["msl.modules"])
        assert sorted({(r["Base"], r["Size"], r["Path"]) for r in modules}) == truth["modules"], name
        threads, _o, _r = vol.run(msl, ["msl.threads"])
        assert sorted(r["TID"] for r in threads) == truth["threads"], name
        hints, _o, _r = vol.run(msl, ["msl.keyhints"])
        assert len(hints) == truth["hints"], name
        verify, _o, _r = vol.run(msl, ["msl.verify"])
        verdict = [r for r in verify if r["Type"] == "verdict"]
        assert [r["Result"] for r in verdict] == (
            ["tampered"] if "tampered" in name else ["valid"]), (name, verdict)
        assert len([r for r in verify if r["Scope"] == "block"]) == truth["blocks"], name
        checked += 1
    assert checked == len(sorted(SAMPLES.glob("*.msl.gz"))) >= 6  # every in-repo samples/*.msl.gz
    claim.version(vol.version)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL4_verify_names_the_block_after_the_tampered_region(tree, vols, all_samples, claim):
    claim("C-MSL4", tree)
    vol = _tree(vols, tree, claim)
    rows, _o, _r = vol.run(all_samples["gocryptfs_aes_tampered.msl"], ["msl.verify"])
    broken = [r for r in rows if r["Result"] == "link broken"]
    assert [(r["Type"], r["Index"]) for r in broken] == [("VAS_MAP", 14)]
    assert "block 13 (MEMORY_REGION" in broken[0]["Detail"]
    summary = {r["Type"]: r["Result"] for r in rows if r["Scope"] == "summary"}
    assert summary["hash chain"] == summary["EoC FileHash"] == "tampered"
    claim.version(vol.version)


def test_C_MSL4_encrypted_sample_verifies_with_the_key(vols, samples, claim):
    claim("C-MSL4", "stock")
    vol = _tree(vols, "stock", claim)
    encrypted = SAMPLES / samples["manifest"]["encrypted"]["file"]
    key_file = SAMPLES / samples["manifest"]["encrypted"]["key_file"]
    rows, _o, _r = vol.run(encrypted, ["msl.verify"], env={KEY_FILE_ENV: str(key_file)})
    assert [r["Result"] for r in rows if r["Type"] == "verdict"] == ["valid"]
    claim.version(vol.version)


def test_C_MSL4_bare_vol_equals_stock_vol(vols, all_samples, claim):
    claim("C-MSL4", "bare")
    bare, stock = _tree(vols, "bare", claim), _tree(vols, "stock", claim)
    python = _bare_python(bare.argv[0])
    if python:
        probe = subprocess.run([python, "-I", "-c", "import importlib.util as u; print(sorted(m for m "
                                "in ('memdiver', 'cryptography', 'blake3') if u.find_spec(m)))"],
                               capture_output=True, text=True, timeout=60)
        assert probe.stdout.strip() == "[]", "MEMDIVER_VOL3_BARE_VOL is not bare: " + probe.stdout
    for name, msl in all_samples.items():
        if "encrypted" in name:
            continue
        for plugin in MSL4_TABLE_PLUGINS:
            assert bare.run(msl, [plugin])[0] == stock.run(msl, [plugin])[0], (name, plugin)
        bare_info = {r["Variable"]: r["Value"] for r in bare.run(msl, ["msl.info"])[0]}
        stock_info = {r["Variable"]: r["Value"] for r in stock.run(msl, ["msl.info"])[0]}
        assert bare_info == stock_info, name  # Integrity included: SHA-256 needs no blake3
        assert bare_info["Integrity"].startswith("BROKEN" if "tampered" in name else "valid"), name
        verify = bare.run(msl, ["msl.verify"])[0]
        assert [r["Result"] for r in verify if r["Type"] == "verdict"] == [
            "tampered" if "tampered" in name else "valid"], (name, verify)
    claim.version(bare.version)


def test_C_MSL4_bare_vol_refuses_the_encrypted_sample_with_the_install_hint(vols, samples, claim):
    claim("C-MSL4", "bare")
    bare = _tree(vols, "bare", claim)
    encrypted = SAMPLES / samples["manifest"]["encrypted"]["file"]
    rows, _o, result = bare.run(encrypted, ["msl.info"], check=False)
    assert "pip install memdiver" in result.stdout + result.stderr
    assert result.returncode != 0 or not rows
    claim.version(bare.version)


@pytest.fixture(scope="session")
def fresh_plugin(samples):
    """The plugin synthesized NOW from the two in-repo slices (MemDiver library call)."""
    pytest.importorskip("volatility3")
    from memdiver.services import synthesize_vol3_plugin

    slices = [samples["manifest"]["slices"][c] for c in ("aes", "xchacha")]
    case = samples["work"] / "case"
    case.mkdir()
    result = synthesize_vol3_plugin(
        dump_paths=[str(samples["paths"][s["msl"]]) for s in slices], name="memdiver_gocryptfs",
        key_hex=[s["master_key_hex"] for s in slices], oracle_kind=ORACLE_KIND,
        oracle_sample_path=[str(SAMPLES / s["oracle_sample"]) for s in slices], case_dir=str(case))
    assert result["proven"] is True, result["verdicts"]
    assert all(s["master_key_hex"] not in json.dumps(result, default=str) for s in slices)
    return Path(result["stored"]["path"]).parent


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SYN1_synthesize_and_prove(tree, vols, samples, fresh_plugin, claim):
    claim("C-SYN1", tree)
    vol = _tree(vols, tree, claim)
    for cipher in ("aes", "xchacha"):
        entry, msl = _slice(samples, cipher)
        rows = _plugin_rows(vol, msl, SAMPLES / entry["oracle_sample"], plugin_dirs=(PLUGINS, fresh_plugin))
        assert _proven(rows) == _expected_rows(entry), cipher
    claim.version(vol.version)


def _bare_python(vol_path: str):
    """Return the console script's shebang interpreter path if the file exists."""
    first = Path(vol_path).read_bytes()[:256].split(b"\n", 1)[0]
    if first.startswith(b"#!"):
        python = first[2:].decode().strip().split()[0]
        return python if Path(python).is_file() else None
    return None


def test_C_SYN2_committed_plugin_on_bare_stock_vol(vols, samples, claim):
    claim("C-SYN2", "bare")
    vol = _tree(vols, "bare", claim)
    python = _bare_python(vol.argv[0])
    if python:
        probe = subprocess.run([python, "-I", "-c", "import importlib.util as u; print(sorted(m for m in "
                                "('memdiver', 'cryptography', 'Crypto') if u.find_spec(m)))"],
                               capture_output=True, text=True, timeout=60)
        assert probe.stdout.strip() == "[]", "MEMDIVER_VOL3_BARE_VOL is not bare: " + probe.stdout
    for cipher in ("aes", "xchacha"):
        entry, msl = _slice(samples, cipher)
        rows = _plugin_rows(vol, msl, SAMPLES / entry["oracle_sample"])
        # Scope msl:<pid> needs the slim pure-Python .msl reader in vol3plugins/ (no MemDiver).
        assert _proven(rows) == _expected_rows(entry), (cipher, rows)
    claim.version(vol.version)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_IMP1_import_hygiene(tree, vols, claim):
    claim("C-IMP1", tree)
    vol = _tree(vols, tree, claim)
    from tests.test_vol3plugins_import_rules import _DRIVER, _plugin_files, import_violations

    files = _plugin_files() + [SAMPLE_PLUGINS / "memdiver_gocryptfs.py"]
    problems = {str(p.relative_to(REPO)): import_violations(p.read_text(encoding="utf-8"),
                                                            p if PLUGINS in p.parents else None)
                for p in files}
    assert {k: v for k, v in problems.items() if v} == {}
    times = []
    for _ in range(3):
        start = time.perf_counter()
        proc = subprocess.run(vol.argv + ["-p", str(PLUGINS), "-h"], capture_output=True, text=True, timeout=120)
        times.append(time.perf_counter() - start)
        assert proc.returncode == 0, proc.stderr[-2000:]
    assert min(times) < 1.5, "vol -p vol3plugins -h best-of-3 %.2fs" % min(times)
    for plugin in ("linux.dmcrypt", "linux.wireguard", "linux.keyring", "linux.fscrypt", "linux.ecryptfs",
                   "msl.info"):
        assert plugin in proc.stdout, plugin
    match = BANNER.search(proc.stdout + proc.stderr)
    vol.version = match.group(1) if match else vol.version
    claim.version(vol.version)
    driver = subprocess.run([sys.executable, "-I", "-c", _DRIVER, str(PLUGINS)], capture_output=True,
                            text=True, timeout=300, cwd="/")
    assert driver.returncode == 0 and driver.stdout.strip().splitlines()[-1] == "[]", driver.stdout[-2000:]


# --------------------------------------------------------------------------- acquired captures (gated)


def _capture(stem: str):
    files = {ext: CORPUS / (stem + ext) for ext in (".lime", ".isf.json", ".secrets.json")}
    if not all(p.is_file() for p in files.values()):
        _corpus_missing("MEMDIVER_SECRETS_CORPUS capture %s not present (needs %s)" % (
            stem, ", ".join(p.name for p in files.values() if not p.is_file())))
    return files, json.loads(files[".secrets.json"].read_text())


@pytest.fixture(scope="session")
def symbol_dirs(tmp_path_factory):
    made = {}

    def get(stem: str) -> Path:
        if stem not in made:
            root = tmp_path_factory.mktemp("sym")
            (root / "linux").mkdir()
            (root / "linux" / (stem + ".json")).symlink_to(CORPUS / (stem + ".isf.json"))
            made[stem] = root
        return made[stem]

    return get


def _on_capture(vols, tree, claim, stem, symbol_dirs, args, env=None):
    vol = _tree(vols, tree, claim)
    files, truth = _capture(stem)
    rows, out, result = vol.run(files[".lime"], args, symbols=symbol_dirs(stem), env=env)
    claim.version(vol.version)
    return rows, out, result, truth


def _dmcrypt(vols, tree, claim, symbol_dirs, stem=STEM_4LEVEL, env=None):
    return _on_capture(vols, tree, claim, stem, symbol_dirs,
                       ["linux.dmcrypt", "--export", "dmsetup", "--verbose"], env)


def _assert_dmsetup(out: Path, devices: dict) -> None:
    lines = (out / "dmcrypt.dmsetup.txt").read_text().splitlines()
    assert sorted(lines) == sorted("%s: %s" % (n, d["dm_table_showkeys"]) for n, d in devices.items())


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DM1_dmcrypt_keys_byte_exact(tree, vols, symbol_dirs, claim):
    claim("C-DM1", tree)
    rows, out, _res, truth = _dmcrypt(vols, tree, claim, symbol_dirs)
    devices = {d["name"]: d for d in truth["dmcrypt"]}
    by_name = {r["Name"]: r for r in rows}
    assert set(by_name) == set(devices) and len(devices) >= 3
    assert all(by_name[n]["Key"] == d["volume_key_hex"] for n, d in devices.items())
    _assert_dmsetup(out, devices)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DM2_dmcrypt_oracles(tree, vols, symbol_dirs, claim):
    claim("C-DM2", tree)
    rows, _out, _res, truth = _dmcrypt(vols, tree, claim, symbol_dirs)
    by_name = {r["Name"]: r for r in rows}
    for device in truth["dmcrypt"]:
        row = by_name[device["name"]]
        expected = (r"O1\+O2(\+O3)?:luks-digest(\+[a-z0-9-]+)?" if device["type"].startswith("luks")
                    else r"O1\+O3:(pagecache-pair|vfat|ext4|xfs|ntfs|btrfs)")
        assert row["Status"] == "proven" and re.fullmatch(expected, row["Oracle"]), (device["name"], row["Oracle"])


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DM3_offsets_from_in_memory_btf(tree, vols, symbol_dirs, claim):
    claim("C-DM3", tree)
    rows, out, result, truth = _dmcrypt(vols, tree, claim, symbol_dirs, env={HIDE_TABLE_ENV: "1"})
    assert "TEST ONLY" in result.stderr  # the table really was hidden
    devices = {d["name"]: d for d in truth["dmcrypt"]}
    assert {r["Name"]: r["Key"] for r in rows} == {n: d["volume_key_hex"] for n, d in devices.items()}
    _assert_dmsetup(out, devices)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DM4_dmcrypt_nosymbols(tree, vols, symbol_dirs, claim):
    claim("C-DM4", tree)
    rows, _out, _res, truth = _on_capture(vols, tree, claim, STEM_4LEVEL, symbol_dirs,
                                          ["linux.dmcrypt", "--nosymbols", "--verbose"])
    assert rows[0]["Name"] == "mode: nosymbols"
    proven = {r["Key"]: r for r in rows if r["Status"] == "proven"}
    luks = {d["volume_key_hex"] for d in truth["dmcrypt"] if d["type"].startswith("luks")}
    assert luks and set(proven) == luks  # no other key is proven without symbols
    for key in luks:
        assert re.fullmatch(r"O1(:key_enc)?\+O2:luks-digest", proven[key]["Oracle"]), proven[key]["Oracle"]
    for device in truth["dmcrypt"]:
        if not device["type"].startswith("luks"):  # VeraCrypt: found, never proven without the page cache
            assert any(r["Key"] == device["volume_key_hex"] and r["Status"].startswith("unverified")
                       for r in rows), device["name"]


AES192_DEVICES = {"gt_luks2_x192": r"O1\+O2\+O3:luks-digest(\+[a-z0-9-]+)?", "gt_plain_x192": r"O1\+O3:pagecache-pair"}


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DM5_dmcrypt_aes192_xts(tree, vols, symbol_dirs, claim):
    claim("C-DM5", tree)
    rows, _out, _res, truth = _dmcrypt(vols, tree, claim, symbol_dirs, stem=STEM_V2D)
    devices = {d["name"]: d for d in truth["dmcrypt"]}
    by_name = {r["Name"]: r for r in rows}
    assert set(AES192_DEVICES) <= set(devices) and set(by_name) == set(devices)
    for name, device in devices.items():  # no regression next to the AES-192 volumes
        assert by_name[name]["Status"] == "proven" and by_name[name]["Key"] == device["volume_key_hex"], name
    for name, oracle in AES192_DEVICES.items():
        row = by_name[name]
        assert int(row["KeySize"]) == 48 == devices[name]["key_bytes"], (name, row["KeySize"])
        assert re.fullmatch(oracle, row["Oracle"]), (name, row["Oracle"])
    nosym, _out, _res, _truth = _on_capture(vols, tree, claim, STEM_V2D, symbol_dirs,
                                            ["linux.dmcrypt", "--nosymbols", "--verbose"])
    luks192 = devices["gt_luks2_x192"]["volume_key_hex"]
    proven = [r for r in nosym if r["Status"] == "proven" and r["Key"] == luks192]
    assert len(proven) == 1 and re.fullmatch(r"O1(:key_enc)?\+O2:luks-digest", proven[0]["Oracle"]), proven

CIPHER_DEVICES = {
    "gt_luks2_serpent": r"O1\+O2\+O3:luks-digest\+[a-z0-9-]+",
    "gt_luks2_twofish": r"O1\+O2\+O3:luks-digest\+[a-z0-9-]+",
    "gt_plain_serpent_cbc": r"O1\+O3:[a-z0-9-]+",
    "gt_vc_cascade": r"O1\+O3:[a-z0-9-]+:cascade\(3\)",
    "gt_vc_cascade_1": r"O1\+O3:[a-z0-9-]+:cascade\(3\)",
    "gt_vc_cascade_2": r"O1\+O3:[a-z0-9-]+:cascade\(3\)",
}


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DM6_dmcrypt_serpent_twofish_cascade(tree, vols, symbol_dirs, claim):
    claim("C-DM6", tree)
    rows, _out, _res, truth = _dmcrypt(vols, tree, claim, symbol_dirs, stem=STEM_V2E)
    devices = {d["name"]: d for d in truth["dmcrypt"]}
    by_name = {r["Name"]: r for r in rows}
    assert set(CIPHER_DEVICES) <= set(devices) and set(by_name) == set(devices)
    for name, device in devices.items():  # no regression next to the new ciphers
        assert by_name[name]["Status"] == "proven" and by_name[name]["Key"] == device["volume_key_hex"], name
    for name, oracle in CIPHER_DEVICES.items():
        assert re.fullmatch(oracle, by_name[name]["Oracle"]), (name, by_name[name]["Oracle"])
    assert [devices["gt_vc_cascade" + s]["cipher"].split("-")[0] for s in ("", "_1", "_2")] == [
        "serpent", "twofish", "aes"]
    nosym, _out, _res, _truth = _on_capture(vols, tree, claim, STEM_V2E, symbol_dirs,
                                            ["linux.dmcrypt", "--nosymbols", "--verbose"])
    proven = {r["Key"] for r in nosym if r["Status"] == "proven"}
    assert {devices[n]["volume_key_hex"] for n in ("gt_luks2_serpent", "gt_luks2_twofish")} <= proven
    assert proven <= {d["volume_key_hex"] for d in devices.values()}, "a proven key that is not a volume key"


def _wireguard(vols, tree, claim, symbol_dirs, mode: str):
    return _on_capture(vols, tree, claim, STEM_4LEVEL, symbol_dirs, ["linux.wireguard", "--export", mode])


WG_TRANSPORT_SLOTS = ("current", "previous", "next")


def _assert_wg_transport_row(row: dict) -> None:
    """A transport row is ``proven`` only via O_pkt (packet residue) or ``unverified``; never ``conflict``."""
    assert row["Status"] in ("proven", "unverified"), (row["Slot"], row["Status"], row["Verified"])
    if row["Status"] == "proven":
        assert "O_pkt(" in row["Verified"], (row["Slot"], row["Verified"])


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WG1_wireguard_identities_and_peers(tree, vols, symbol_dirs, claim):
    claim("C-WG1", tree)
    _rows, out, result, truth = _wireguard(vols, tree, claim, symbol_dirs, "json")
    assert "guessed WireGuard offsets" not in result.stderr
    report = json.loads((out / "wireguard.json").read_text())
    assert len(report) == len(truth["wireguard"]) >= 2
    for interface in truth["wireguard"]:
        [got] = [r for r in report if r["public_key"] == interface["public_key_b64"]]
        assert got["private_key"] == interface["private_key_b64"] and got["status"] == "proven"
        assert got["listen_port"] == interface["listen_port"]
        for expected in interface["peers"]:
            [peer] = [p for p in got["peers"] if p["public_key"] == expected["public_key_b64"]]
            assert peer["status"] == "proven" and peer["checks"]["O_dh"] == "pass"
            assert (peer["preshared_key"], peer["endpoint"], ",".join(peer["allowed_ips"])) == (
                expected["preshared_key_b64"], expected["endpoint"], expected["allowed_ips"])


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WG2_wireguard_handshake_state(tree, vols, symbol_dirs, claim):
    claim("C-WG2", tree)
    rows, out, _res, truth = _wireguard(vols, tree, claim, symbol_dirs, "json")
    report = json.loads((out / "wireguard.json").read_text())
    in_flight = [(i, p) for i in truth["wireguard"] for p in i["peers"] if p["latest_handshake_unix"] == 0]
    assert in_flight
    for interface, expected in in_flight:
        [got] = [r for r in report if r["public_key"] == interface["public_key_b64"]]
        [peer] = [p for p in got["peers"] if p["public_key"] == expected["public_key_b64"]]
        assert peer["handshake_state"] == "created_initiation" and peer["checks"]["O_ck"] == "pass"
    psk_rows = [r for r in rows if r["Slot"] == "handshake" and r["PSK"] != "(none)"]
    assert psk_rows and all("PSK:bound-to-proven-peer" in r["Verified"] for r in psk_rows)
    transport = [r for r in rows if r["Slot"] in WG_TRANSPORT_SLOTS]
    assert transport
    for row in transport:
        _assert_wg_transport_row(row)


KEYLOG_LINE = re.compile(r"^(LOCAL_STATIC_PRIVATE_KEY|REMOTE_STATIC_PUBLIC_KEY|LOCAL_EPHEMERAL_PRIVATE_KEY"
                         r"|PRESHARED_KEY) = ([A-Za-z0-9+/]{43}=)$")


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WG3_wireguard_keylog_export(tree, vols, symbol_dirs, claim):
    claim("C-WG3", tree)
    _rows, out, _res, truth = _wireguard(vols, tree, claim, symbol_dirs, "keylog")
    lines = [line for line in (out / "wireguard.keylog").read_text().splitlines()
             if line and not line.startswith("#")]
    parsed = [KEYLOG_LINE.match(line) for line in lines]
    assert lines and all(parsed), [line for line, m in zip(lines, parsed) if not m]
    kinds = [m.group(1) for m in parsed]
    for index, kind in enumerate(kinds):
        if kind == "PRESHARED_KEY":
            assert index and kinds[index - 1] == "LOCAL_EPHEMERAL_PRIVATE_KEY"
    statics = {m.group(2) for m in parsed if m.group(1) == "LOCAL_STATIC_PRIVATE_KEY"}
    assert statics == {i["private_key_b64"] for i in truth["wireguard"]}
    peers = {p["public_key_b64"] for i in truth["wireguard"] for p in i["peers"]}
    assert {m.group(2) for m in parsed if m.group(1) == "REMOTE_STATIC_PUBLIC_KEY"} <= peers
    entries = json.loads((out / "wireguard.wg-transport.json").read_text())["keypairs"]
    _assert_wg_transport_keys(entries)


def _assert_wg_transport_keys(entries: list) -> None:
    """``wg-transport.json``: a key only where its direction is ``proven``; each key held equals the
    mirror keypair's (local/remote index swapped, both ends in one image) opposite-direction key."""
    by_indices = {(e["local_index"], e["remote_index"]): e for e in entries}
    held = 0
    for entry in entries:
        for direction, opposite in (("send", "recv"), ("recv", "send")):
            key = entry[direction + "_key"]
            assert (key is not None) == (entry[direction + "_status"] == "proven"), (entry["slot"], direction)
            if key is not None:
                mirror = by_indices[(entry["remote_index"], entry["local_index"])]
                assert mirror[opposite + "_key"] == key, (entry["slot"], direction)
                held += 1
    assert held, "no transport key proven: the current slot carries packet residue on every capture"


def _fake_transport_entries(a_send: str, b_recv: str) -> list:
    """Two mirror keypairs (A 1->2, B 2->1); A's send and B's recv are the same key."""
    def entry(local, remote, send, recv):
        return {"slot": "current", "local_index": local, "remote_index": remote,
                "send_key": send, "recv_key": recv, "send_status": "proven" if send else "unverified",
                "recv_status": "proven" if recv else "unverified"}
    return [entry(1, 2, a_send, "K2"), entry(2, 1, "K2", b_recv)]


def test_C_WG3_transport_key_checker():
    """Corpus-free: keys only for proven directions, each equal to the mirror's opposite direction."""
    _assert_wg_transport_keys(_fake_transport_entries("K1", "K1"))
    with pytest.raises(AssertionError):  # a held key that the mirror end does not confirm
        _assert_wg_transport_keys(_fake_transport_entries("K1", "K9"))
    with pytest.raises(AssertionError):  # a key written for an unverified direction
        _assert_wg_transport_keys([dict(e, send_status="unverified") for e in _fake_transport_entries("K1", "K1")])
    with pytest.raises(AssertionError):  # no key at all
        _assert_wg_transport_keys([dict(e, send_key=None, recv_key=None, send_status="unverified",
                                        recv_status="unverified") for e in _fake_transport_entries("K1", "K1")])


# --------------------------------------------------------------------------- C-WG4: O_pkt (packet residue)
WG4_STEMS = (STEM_4LEVEL, STEM_LA57, STEM_V2B, STEM_V2C, STEM_V2D, STEM_V2E)
_P, _U = "proven", "unverified"
#: ``previous``-slot (send_status, recv_status) per sidecar netns, measured 2026-11-13 under vol
#: 2.27.0 and 2.28.2 and equal to an independent ``cryptography`` census of every needle hit.
#: Both tunnel ends are in one image, so one packet proves gtwgA's send AND gtwgB's recv (v2b).
WG4_PREVIOUS = {
    STEM_4LEVEL: {"gtwgA": (_U, _U), "gtwgB": (_U, _U)},
    STEM_LA57: {"gtwgA": (_U, _U), "gtwgB": (_U, _U)},
    STEM_V2B: {"gtwgA": (_P, _U), "gtwgB": (_U, _P)},
    STEM_V2C: {"gtwgA": (_P, _P), "gtwgB": (_P, _P)},
    STEM_V2D: {"gtwgA": (_U, _U), "gtwgB": (_U, _U)},
    STEM_V2E: {"gtwgA": (_P, _P), "gtwgB": (_P, _P)},
}
WG_JSON_ARGS = ["linux.wireguard", "--export", "json"]
LIME_MAGIC, LIME_HEADER_BYTES = 0x4C694D45, 32
WG_DATA_HEADER_BYTES, WG_TAG_BYTES = 16, 16


def _lime_segments(path: Path) -> list:
    """``[(phys_start, phys_end_inclusive, file_offset_of_data)]`` from a LiME file's segment headers
    (magic u32, version u32, s_addr u64, e_addr u64 inclusive, 8 reserved bytes; then the data)."""
    segments, offset, size = [], 0, path.stat().st_size
    with open(path, "rb") as handle:
        while offset < size:
            handle.seek(offset)
            header = handle.read(LIME_HEADER_BYTES)
            magic, version = int.from_bytes(header[0:4], "little"), int.from_bytes(header[4:8], "little")
            start, end = int.from_bytes(header[8:16], "little"), int.from_bytes(header[16:24], "little")
            assert magic == LIME_MAGIC and version == 1 and end >= start, (path.name, offset)
            segments.append((start, end, offset + LIME_HEADER_BYTES))
            offset += LIME_HEADER_BYTES + end - start + 1
    assert offset == size, (path.name, offset, size)
    return segments


def _lime_read(path: Path, segments: list, address: int, length: int) -> bytes:
    """Read the requested physical bytes within one LiME segment."""
    for start, end, data in segments:
        if start <= address and address + length - 1 <= end:
            with open(path, "rb") as handle:
                handle.seek(data + address - start)
                return handle.read(length)
    raise AssertionError("physical %#x+%d is not inside one LiME segment" % (address, length))


def _wg_packet_verifies(key: bytes, window: bytes, evidence: dict, receiver_index: int) -> bool:
    """A WireGuard data message at ``window`` (header || body || tag) sealed with ``key``, checked with
    ``cryptography`` alone: the header names ``receiver_index`` and the evidence's counter; a
    ``plaintext`` body (decrypted in place) re-encrypts to the tag, any other form decrypts."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    length, counter = evidence["encrypted_length"], evidence["counter"]
    header = b"\x04\x00\x00\x00" + receiver_index.to_bytes(4, "little") + counter.to_bytes(8, "little")
    body_end = WG_DATA_HEADER_BYTES + length
    body, tag = window[WG_DATA_HEADER_BYTES:body_end], window[body_end:body_end + WG_TAG_BYTES]
    if window[:WG_DATA_HEADER_BYTES] != header or len(tag) != WG_TAG_BYTES:
        return False
    aead, nonce = ChaCha20Poly1305(key), bytes(4) + counter.to_bytes(8, "little")
    if evidence["form"] == "plaintext":
        return aead.encrypt(nonce, body, None)[-WG_TAG_BYTES:] == tag
    try:
        aead.decrypt(nonce, body + tag, None)
    except InvalidTag:
        return False
    return True


def _wg_keypairs_by_netns(report: list, truth: dict) -> list:
    """``[(sidecar netns name, keypair)]`` of ``wireguard.json``; interfaces matched by public key."""
    names = {i["public_key_b64"]: i["netns"] for i in truth["wireguard"]}
    return [(names[i["public_key"]], k) for i in report for p in i["peers"] for k in p["keypairs"]]


def _assert_packet_evidence(lime: Path, keypairs: list, keys: dict) -> int:
    """Re-verify every proven direction's O_pkt evidence from the raw ``.lime``; the count checked."""
    segments, checked = _lime_segments(lime), 0
    for _name, kp in keypairs:
        send_key, recv_key = keys[kp["local_index"]]
        for direction, key, index in (("send", send_key, kp["remote_index"]), ("recv", recv_key, kp["local_index"])):
            if kp[direction + "_status"] != "proven":
                continue
            evidence = kp[direction + "_evidence"]
            assert evidence["receiver_index"] == index, (kp["slot"], direction)
            window = _lime_read(lime, segments, evidence["physical_address"],
                                WG_DATA_HEADER_BYTES + evidence["encrypted_length"] + WG_TAG_BYTES)
            assert _wg_packet_verifies(base64.b64decode(key), window, evidence, index), (kp["slot"], direction)
            checked += 1
    return checked


@pytest.mark.parametrize("stem", WG4_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WG4_transport_keys_proven_by_packet_residue(tree, stem, vols, symbol_dirs, claim):
    claim("C-WG4", tree)
    rows, out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs, WG_JSON_ARGS)
    assert not [r for r in rows if r["Status"] == "conflict"]  # (e)
    keypairs = _wg_keypairs_by_netns(json.loads((out / "wireguard.json").read_text()), truth)
    previous = {}
    for name, kp in keypairs:
        statuses = (kp["send_status"], kp["recv_status"])
        if kp["slot"] == "current":  # (a)
            assert statuses == (_P, _P), (name, kp["slot"], statuses)
        elif kp["slot"] == "previous":
            assert name not in previous
            previous[name] = statuses
    assert previous == WG4_PREVIOUS[stem]  # (b)
    keys = {r["LocalIndex"]: (r["SendKey"], r["RecvKey"]) for r in rows if r["Slot"] in WG_TRANSPORT_SLOTS}
    assert _assert_packet_evidence(_capture(stem)[0][".lime"], keypairs, keys) >= 4  # (c)
    off, _out, _res, _truth = _on_capture(vols, tree, claim, stem, symbol_dirs, WG_JSON_ARGS + ["--no-packet-residue"])
    assert [r["Status"] for r in off if r["Slot"] in WG_TRANSPORT_SLOTS] == [_U] * len(keys)  # (d)
    assert [r for r in off if r["Slot"] not in WG_TRANSPORT_SLOTS] == [
        r for r in rows if r["Slot"] not in WG_TRANSPORT_SLOTS]
    assert not [r for r in off if r["Status"] == "conflict"]


def _fake_lime(path: Path, segments: list) -> None:
    """A LiME file of ``[(phys_start, data)]`` segments."""
    with open(path, "wb") as handle:
        for start, data in segments:
            handle.write(LIME_MAGIC.to_bytes(4, "little") + (1).to_bytes(4, "little")
                         + start.to_bytes(8, "little") + (start + len(data) - 1).to_bytes(8, "little") + bytes(8))
            handle.write(data)


def _fake_wg_message(key: bytes, index: int, counter: int, payload: bytes, form: str) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    sealed = ChaCha20Poly1305(key).encrypt(bytes(4) + counter.to_bytes(8, "little"), payload, None)
    body = payload if form == "plaintext" else sealed[:-WG_TAG_BYTES]
    return b"\x04\x00\x00\x00" + index.to_bytes(4, "little") + counter.to_bytes(8, "little") + body + sealed[-WG_TAG_BYTES:]


def test_C_WG4_lime_reader_and_independent_tag_check(tmp_path):
    """Corpus-free: physical -> file offset through the segment headers, and the tag check accepts a
    sealed message in each form and rejects a wrong key, index, counter or a flipped tag byte."""
    key, index, payload = bytes(range(32)), 0x24AB206B, bytes(range(96))
    plain = _fake_wg_message(key, index, 87, payload, "plaintext")
    cipher = _fake_wg_message(key, index, 3, payload, "ciphertext")
    keepalive = _fake_wg_message(key, index, 9, b"", "keepalive")
    lime = tmp_path / "fake.lime"
    second = bytes(0x80) + plain + cipher + keepalive + bytes(0x40)
    _fake_lime(lime, [(0x1000, bytes(0x1000)), (0x10000, second)])
    segments = _lime_segments(lime)
    assert segments == [(0x1000, 0x1FFF, 32), (0x10000, 0x10000 + len(second) - 1, 0x1000 + 64)]
    cases = ((0x10080, plain, "plaintext", 87, 96), (0x10080 + len(plain), cipher, "ciphertext", 3, 96),
             (0x10080 + len(plain) + len(cipher), keepalive, "keepalive", 9, 0))
    for address, message, form, counter, length in cases:
        window = _lime_read(lime, segments, address, len(message))
        assert window == message
        evidence = {"form": form, "counter": counter, "encrypted_length": length}
        assert _wg_packet_verifies(key, window, evidence, index)
        assert not _wg_packet_verifies(bytes(32), window, evidence, index)
        assert not _wg_packet_verifies(key, window, evidence, index + 1)
        assert not _wg_packet_verifies(key, window, dict(evidence, counter=counter + 1), index)
        assert not _wg_packet_verifies(key, window[:-1] + bytes([window[-1] ^ 1]), evidence, index)
    with pytest.raises(AssertionError):  # a window across the hole between the segments
        _lime_read(lime, segments, 0x1FF0, 0x20)
    (tmp_path / "bad.lime").write_bytes(b"\x00" * 64)
    with pytest.raises(AssertionError):
        _lime_segments(tmp_path / "bad.lime")


def _proc_keys(text: str) -> dict:
    """Parse the type and full description of each key serial.

    Drop the final ``: `` suffix that carries the snapshot-specific
    count, length, or algorithm.
    """
    rows = {}
    for line in text.splitlines():
        fields = line.split(None, 8)
        rows[fields[0]] = (fields[7], fields[8].rsplit(": ", 1)[0])
    return rows


#: Keyrings the kernel creates per login session / per uid; keys of logins after the guest's
#: ``/proc/keys`` snapshot (the ssh sessions of the capture) appear only in the dump.
LATE_SESSION_KEYRING = re.compile(r"^_(ses|uid\.\d+|uid_ses\.\d+)$")


def _assert_proc_keys_match(expected: dict, mine: dict) -> None:
    """The dump's keys equal the guest's ``/proc/keys``: same type and FULL description for every
    serial both have; at most 2 of the guest's keys gone (garbage-collected before the dump); every
    extra row of the plugin is a session/uid keyring of a later login, listed in the message."""
    missing = sorted((s, expected[s]) for s in expected if s not in mine)
    extra = sorted((s, mine[s]) for s in mine if s not in expected)
    differ = sorted((s, expected[s], mine[s]) for s in expected if s in mine and mine[s] != expected[s])
    print("C-KR1 /proc/keys: %d guest keys, %d plugin rows; missing %s; extra %s" % (
        len(expected), len(mine), missing, extra))
    assert not differ, differ
    assert len(missing) <= 2, missing
    assert all(kind == "keyring" and LATE_SESSION_KEYRING.match(desc) for _s, (kind, desc) in extra), extra


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_KR1_keyring(tree, vols, symbol_dirs, claim):
    claim("C-KR1", tree)
    _tree(vols, tree, claim)
    tarball = CORPUS / (STEM_4LEVEL + ".secrets.tar.gz")
    if not tarball.is_file():
        _corpus_missing("MEMDIVER_SECRETS_CORPUS ground-truth tarball %s not present" % tarball.name)
    rows, out, _res, truth = _on_capture(vols, tree, claim, STEM_4LEVEL, symbol_dirs,
                                         ["linux.keyring", "--export", "keyctl"])
    with tarfile.open(tarball) as archive:
        expected = _proc_keys(archive.extractfile("artefacts/proc_keys.txt").read().decode())
    _assert_proc_keys_match(expected, _proc_keys((out / "keyring.proc_keys.txt").read_text()))
    ecryptfs = truth["ecryptfs"][0]
    tok = [r for r in rows if r["Description"] == ecryptfs["fekek_signature"]]
    assert len(tok) == 1 and tok[0]["Status"] == "proven" and tok[0]["Payload"].startswith(ecryptfs["fekek_hex"][:64])


def _fscrypt_v1_descriptor(raw_hex: str) -> str:
    """``SHA-512(SHA-512(raw))[:8]`` with hashlib (independent of the plugins)."""
    return hashlib.sha512(hashlib.sha512(bytes.fromhex(raw_hex)).digest()).digest()[:8].hex()


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_KR2_keyring_cryptsetup_and_fscrypt_logon_keys(tree, vols, symbol_dirs, claim):
    claim("C-KR2", tree)
    rows, _out, _res, truth = _on_capture(vols, tree, claim, STEM_V2B, symbol_dirs,
                                          ["linux.keyring", "--verbose"])
    [luks2] = [d for d in truth["dmcrypt"] if d.get("keyring_vk")]
    vk = luks2["keyring_vk"]
    assert vk["payload_matches_volume_key"] is True
    [row] = [r for r in rows if r["Description"] == vk["description"]]
    uuid = vk["description"][len("cryptsetup:"):-len("-d0")]
    assert (row["Type"], row["Status"]) == (vk["type"], "proven")
    assert row["Semantics"] == "dmcrypt-volume-key uuid=%s seg=0 512bit [dmcrypt-cross]" % uuid
    assert row["Payload"] == luks2["volume_key_hex"]
    dm_rows, _o, _r, _t = _dmcrypt(vols, tree, claim, symbol_dirs, stem=STEM_V2B)
    [dm_row] = [r for r in dm_rows if r["Name"] == luks2["name"]]
    assert (dm_row["Status"], dm_row["Key"]) == ("proven", row["Payload"])
    v1 = _fscrypt_entry(truth["fscrypt"], "v1")
    logon = v1["legacy_logon_key"]
    [frow] = [r for r in rows if r["Description"] == logon["description"]]
    assert logon["description"] == "fscrypt:" + v1["key_ref_hex"] == "fscrypt:" + _fscrypt_v1_descriptor(
        v1["master_key_hex"])
    assert (frow["Type"], frow["Status"], frow["Payload"]) == ("logon", "proven", v1["master_key_hex"])
    assert frow["Semantics"] == "fscrypt-v1-master desc=%s mode=1 size=64 [fscrypt-desc]" % v1["key_ref_hex"]


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_FS4_fscrypt_v1_descriptor_cross_check(tree, vols, symbol_dirs, claim):
    claim("C-FS4", tree)
    rows, _out, _res, truth = _on_capture(vols, tree, claim, STEM_V2B, symbol_dirs,
                                          ["linux.fscrypt", "--export", "json"])
    entry = _fscrypt_entry(truth["fscrypt"], "v1")
    assert entry["descriptor_derived"] is True
    assert entry["key_ref_hex"] == _fscrypt_v1_descriptor(entry["master_key_hex"])
    row = {r["KeyRef"]: r for r in rows}[entry["key_ref_hex"]]
    assert (row["KeyHex"], row["Proven"]) == (entry["master_key_hex"], "oracle:descriptor+per-file-schedule")


#: ``write_sample_files`` of tools/vol3_capture/secrets_stage.sh: the files the guest planted in every
#: target (fscrypt v1/v2, eCryptfs, LUKS, ...). v2b's ``samples.sha256`` lists the same four per target.
PLANTED_FILES = ("gt_{label}_1.txt", "gt_{label}_2.txt", "gt_{label}_3.txt", "gt_{label}_blob.bin")


def _planted(label: str) -> set:
    return {name.format(label=label) for name in PLANTED_FILES}


def _capture_tool(name: str):
    """A module of tools/vol3_capture (the capture rig: own SHA-512, no plugin code)."""
    import importlib.util

    module_name = "_gate_" + name
    if module_name not in sys.modules:
        spec = importlib.util.spec_from_file_location(module_name, REPO / "tools" / "vol3_capture" / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = module  # dataclasses resolve annotations through sys.modules
        spec.loader.exec_module(module)
    return sys.modules[module_name]


def _assert_v2_midstates(midstates: dict, entry: dict) -> None:
    """The exported HMAC-SHA512 midstates are those of PRK = HKDF-Extract(0^64, ground-truth key):
    HMAC from them (the capture rig's own SHA-512, not the plugins') equals stdlib ``hmac`` keyed
    with that PRK, and HKDF-Expand from them gives the guest's v2 key identifier."""
    import hmac as std_hmac

    rig = _capture_tool("mount_proof_userspace")
    ipad, opad = (rig.parse_midstate(midstates[k]) for k in ("ipad_sha512_state_hex", "opad_sha512_state_hex"))
    prk = std_hmac.new(bytes(64), bytes.fromhex(entry["master_key_hex"]), "sha512").digest()
    info = b"fscrypt\0\x01"  # HKDF_CONTEXT_KEY_IDENTIFIER
    assert rig.hmac_sha512_midstates(ipad, opad, b"probe") == std_hmac.new(prk, b"probe", "sha512").digest()
    assert rig.hmac_sha512_midstates(ipad, opad, info + b"\x01")[:16].hex() == entry["key_ref_hex"]


def _assert_inodes_cover_the_planted_files(row: dict) -> tuple:
    """``Inodes`` m/n: every checked inode matched, and at least the planted files were checked."""
    matched, checked = map(int, row["Inodes"].split("/"))
    assert checked >= len(PLANTED_FILES) and matched == checked, row["Inodes"]
    return matched, checked


def _fscrypt(vols, tree, claim, symbol_dirs):
    rows, out, _res, truth = _on_capture(vols, tree, claim, STEM_4LEVEL, symbol_dirs,
                                         ["linux.fscrypt", "--export", "json"])
    report = {e["key_ref_hex"]: e for e in json.loads((out / "fscrypt.json").read_text())}
    return {r["KeyRef"]: r for r in rows}, report, truth["fscrypt"]


def _fscrypt_entry(truth: list, version: str) -> dict:
    [entry] = [e for e in truth if e["policy_version"] == version]
    return entry


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_FS1_fscrypt_v1_master_key(tree, vols, symbol_dirs, claim):
    claim("C-FS1", tree)
    rows, _report, truth = _fscrypt(vols, tree, claim, symbol_dirs)
    entry = _fscrypt_entry(truth, "v1")
    row = rows[entry["key_ref_hex"]]
    assert (row["KeyHex"], row["Proven"]) == (entry["master_key_hex"], "oracle:per-file-schedule")


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_FS2_fscrypt_v2_identifier(tree, vols, symbol_dirs, claim):
    claim("C-FS2", tree)
    rows, report, truth = _fscrypt(vols, tree, claim, symbol_dirs)
    entry = _fscrypt_entry(truth, "v2")
    _assert_v2_midstates(report[entry["key_ref_hex"]]["hkdf_prk_midstates"], entry)
    assert rows[entry["key_ref_hex"]]["Proven"] == "oracle:identifier+per-file-schedule"


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_FS3_fscrypt_per_file_proof_complete(tree, vols, symbol_dirs, claim):
    claim("C-FS3", tree)
    rows, _report, truth = _fscrypt(vols, tree, claim, symbol_dirs)
    assert {e["policy_version"] for e in truth} == {"v1", "v2"}
    for entry in truth:
        row = rows[entry["key_ref_hex"]]
        assert (row["Policy"], row["Device"], row["FsType"], row["Offsets"]) == (
            entry["policy_version"], Path(entry["loop_device"]).name, "ext4", "isf")
        assert row["Modes"] == "%s/%s %s" % (entry["contents_mode"], entry["filenames_mode"], entry["flags"])
        _assert_inodes_cover_the_planted_files(row)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_EC1_ecryptfs(tree, vols, symbol_dirs, claim):
    claim("C-EC1", tree)
    rows, out, _res, truth = _on_capture(vols, tree, claim, STEM_4LEVEL, symbol_dirs,
                                         ["linux.ecryptfs", "--export", "json"])
    expected = truth["ecryptfs"][0]
    assert rows and all(r["Proven"].startswith("oracle:ecryptfs-root-iv+tfm-schedule") for r in rows)
    assert all((r["Mount"], r["Source"], r["Offsets"]) == (expected["mountpoint"], expected["lower_dir"], "isf")
               for r in rows)
    assert all(r["KeySigs"] == expected["fekek_signature"] and "keyring proven" in r["MountAuthTok"]
               and r["MountAuthTok"].startswith(expected["fekek_signature"] + " fekek") for r in rows)
    assert len(json.loads((out / "ecryptfs.json").read_text())["files"]) == len(rows)
    _assert_every_planted_ecryptfs_file(rows, expected)


def _assert_every_planted_ecryptfs_file(rows: list, expected: dict) -> None:
    """One row per file the guest planted (upper path and lower path), no more."""
    names = sorted(r["Path"].rsplit("/", 1)[-1] for r in rows)
    assert names == sorted(_planted("ecryptfs")), names
    assert all(r["Path"].startswith(expected["mountpoint"] + "/") for r in rows)
    assert sorted(r["LowerPath"] for r in rows) == sorted(expected["lower_dir"] + "/" + n for n in names)


def aes_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    """AES-ECB from ``cryptography`` (independent of the plugins' own AES)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    decryptor = Cipher(algorithms.AES(key), modes.ECB()).decryptor()  # nosec B305 - the eCryptfs key wrap is ECB
    return decryptor.update(data) + decryptor.finalize()


def _ecryptfs_wrapped_fek(header: bytes) -> bytes:
    """The encrypted FEK of the first tag-3 packet of an eCryptfs lower-file header (keystore.c)."""
    assert int.from_bytes(header[8:12], "big") ^ int.from_bytes(header[12:16], "big") == 0x3C81B7F5
    pos = 26  # size(8) + marker(8) + flags(4) + header extent size(4) + extents at front(2)
    assert header[pos] == 0x8C, "no tag-3 packet"
    length, pos = header[pos + 1], pos + 2
    if length >= 192:
        length, pos = (length - 192) * 256 + header[pos] + 192, pos + 1
    return header[pos + 13:pos + length]  # version, cipher, s2k, hash, salt[8], count


def _stock_lower_header(vols, tree, claim, stem, symbol_dirs, inode_address: int) -> bytes:
    """Page 0 of a lower inode as STOCK ``InodePages --dump`` writes it (memoised per vol tree)."""
    files, _truth = _capture(stem)
    vol = vols.get("stock") or _tree(vols, tree, claim)
    _rows, out, _res = vol.run(files[".lime"], ["linux.pagecache.InodePages", "--inode", str(inode_address),
                                                "--dump"], symbols=symbol_dirs(stem))
    (dumped,) = [p for p in out.glob("inode_*.dmp")
                 if (int(p.stem[6:], 16) ^ inode_address) & ((1 << 47) - 1) == 0]
    return dumped.read_bytes()[:4096]


@pytest.mark.parametrize("stem", [STEM_4LEVEL, STEM_LA57], ids=["4level", "la57"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_EC2_ecryptfs_tag3_and_exports(tree, stem, vols, symbol_dirs, claim):
    claim("C-EC2", tree)
    rows, out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs, ["linux.ecryptfs", "--export", "fek"])
    expected = truth["ecryptfs"][0]
    assert rows and all(r["Proven"] == "oracle:ecryptfs-root-iv+tfm-schedule+ecryptfs-tag3" for r in rows)
    _assert_every_planted_ecryptfs_file(rows, expected)
    _rows, fekek_out, _res, _truth = _on_capture(vols, tree, claim, stem, symbol_dirs,
                                                 ["linux.ecryptfs", "--export", "fekek"])
    assert (fekek_out / "ecryptfs_fekek.txt").read_text() == "%s %s\n" % (
        expected["fekek_signature"], expected["fekek_hex"])
    lines = (out / "ecryptfs_fek.csv").read_text().splitlines()
    assert lines[0] == "lower_path,inode,cipher,fek_hex" and len(lines) == len(rows) + 1
    exported = {line.rsplit(",", 3)[0]: line.rsplit(",", 3)[1:] for line in lines[1:]}
    fekek = bytes.fromhex(expected["fekek_hex"])
    for row in rows:
        assert exported[row["LowerPath"]] == [str(row["LowerInode"]), expected["cipher"], row["KeyHex"]]
        assert row["LowerPath"].startswith(expected["lower_dir"] + "/")
        header = _stock_lower_header(vols, tree, claim, stem, symbol_dirs, row["LowerInodeAddr"])
        size = expected["key_bytes"]
        assert aes_ecb_decrypt(fekek[:size], _ecryptfs_wrapped_fek(header))[:size].hex() == row["KeyHex"]


def _assert_five_level_paging(truth: dict, pslist_rows: list) -> None:
    """Check five-level paging against sidecar and image evidence."""
    paging = truth["kernel"]["paging"]
    assert (paging["page_table_levels"], paging["mmap_above_47bit"]) == (5, True), paging
    assert min(r["OFFSET (V)"] for r in pslist_rows) >= 1 << 48


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_LA57_five_level_paging(tree, vols, symbol_dirs, claim):
    claim("C-LA57", tree)
    rows, _out, _res, truth = _on_capture(vols, tree, claim, STEM_LA57, symbol_dirs, ["linux.pslist"])
    _assert_five_level_paging(truth, rows)
    assert len(rows) >= 100
    daemon_pids = {int(pid) for pid in str(truth["gocryptfs"][0]["daemon_pids"]).replace(",", " ").split()}
    assert daemon_pids and daemon_pids <= {r["PID"] for r in rows}
    dm_rows, out, _res, _truth = _dmcrypt(vols, tree, claim, symbol_dirs, stem=STEM_LA57)
    devices = {d["name"]: d for d in truth["dmcrypt"]}
    assert {r["Name"]: (r["Key"], r["Status"]) for r in dm_rows} == {
        n: (d["volume_key_hex"], "proven") for n, d in devices.items()}
    _assert_dmsetup(out, devices)


def test_C_LA57_five_level_check_rejects_a_four_level_capture():
    """Corpus-free: the sidecar levels and the image's own task VAs (values from the real runs)."""
    la57 = {"kernel": {"paging": {"page_table_levels": 5, "mmap_above_47bit": True}}}
    four = {"kernel": {"paging": {"page_table_levels": 4, "mmap_above_47bit": False}}}
    _assert_five_level_paging(la57, [{"OFFSET (V)": 0x130CE6D80390000}])
    for truth, task_va in ((four, 0x130CE6D80390000), (la57, 0x8D35489C8000)):
        with pytest.raises(AssertionError):
            _assert_five_level_paging(truth, [{"OFFSET (V)": task_va}])


def _planted_paths(truth: dict) -> set:
    """Every file ``write_sample_files`` planted, as the guest path: dm-crypt and gocryptfs under
    their mount points, fscrypt in each policy directory, eCryptfs in the upper (decrypted) mount."""
    targets = [(d["mountpoint"], d["name"][len("gt_"):]) for d in truth["dmcrypt"]]
    targets += [(f["directory"], "fscrypt_" + f["policy_version"]) for f in truth["fscrypt"]]
    targets += [(e["mountpoint"], "ecryptfs") for e in truth["ecryptfs"]]
    targets += [(g["mountpoint"], "gocryptfs") for g in truth["gocryptfs"]]
    return {"%s/%s" % (directory, name) for directory, label in targets for name in _planted(label)}


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_LA57_stock_pagecache_through_our_stacker(tree, vols, symbol_dirs, claim, tmp_path):
    """Our LA57 stacker makes STOCK plugins work on 5 levels, not only ours: stock
    ``linux.pagecache.Files`` lists every planted file; stock vol alone fails silently (exit 0, 0 rows)."""
    claim("C-LA57", tree)
    rows, _out, _res, truth = _on_capture(vols, tree, claim, STEM_LA57, symbol_dirs, ["linux.pagecache.Files"])
    planted = _planted_paths(truth)
    assert len(planted) == 7 * len(PLANTED_FILES), planted  # LUKS2, LUKS1, VeraCrypt, fscrypt v1+v2, eCryptfs, gocryptfs
    assert planted <= {r["FilePath"] for r in rows}, sorted(planted - {r["FilePath"] for r in rows})
    vol, files = _tree(vols, tree, claim), _capture(STEM_LA57)[0]
    alone, _out, result = vol.run(files[".lime"], ["linux.pagecache.Files"], plugin_dirs=(tmp_path,),
                                  symbols=symbol_dirs(STEM_LA57))
    assert (result.returncode, alone) == (0, [])


def test_C_LA57_planted_paths_follow_the_sidecar():
    """Corpus-free: the sidecar fields each target's planted files are read from."""
    truth = {"dmcrypt": [{"name": "gt_luks2", "mountpoint": "/mnt/gt_luks2"}],
             "fscrypt": [{"directory": "/mnt/gt_fscrypt/v1", "policy_version": "v1"}],
             "ecryptfs": [{"mountpoint": "/mnt/gt_ecryptfs"}], "gocryptfs": [{"mountpoint": "/mnt/gt_gocryptfs"}]}
    paths = _planted_paths(truth)
    assert len(paths) == 4 * len(PLANTED_FILES)
    assert {"/mnt/gt_luks2/gt_luks2_blob.bin", "/mnt/gt_fscrypt/v1/gt_fscrypt_v1_1.txt",
            "/mnt/gt_ecryptfs/gt_ecryptfs_3.txt", "/mnt/gt_gocryptfs/gt_gocryptfs_2.txt"} <= paths


# --------------------------------------------------------------------------- C-LA57: every kernel plugin
# One check per kernel plugin. It runs the plugin with the 4-level claims' arguments (so a full gate
# run reuses the 4-level runs) on ONE capture, asserts that capture's output against ITS OWN sidecar
# (each capture has its own keys) and returns the capture-independent verdicts: no keys, PIDs,
# addresses or list order. C-LA57 holds when the LA57 twin's verdicts equal the 4-level capture's.
# eCryptfs FEKs and exports are checked on both captures by C-EC2, SSH ``--pid`` by C-SSH1.

DMCRYPT_ARGS = ["linux.dmcrypt", "--export", "dmsetup", "--verbose"]


def _la57_dmcrypt(run, truth, stem, env=None):
    rows, out, _res = run(DMCRYPT_ARGS, env)
    devices = {d["name"]: d for d in truth["dmcrypt"]}
    assert {r["Name"]: r["Key"] for r in rows} == {n: d["volume_key_hex"] for n, d in devices.items()}
    _assert_dmsetup(out, devices)
    return sorted((r["Name"], r["Status"], r["Oracle"], r["Cipher"], r["KeySize"]) for r in rows)


def _la57_dmcrypt_in_memory_btf(run, truth, stem):
    hidden = {HIDE_TABLE_ENV: "1"}
    assert "TEST ONLY" in run(DMCRYPT_ARGS, hidden)[2].stderr
    return _la57_dmcrypt(run, truth, stem, hidden)


def _la57_wg_interface(report: list, interface: dict) -> tuple:
    """The ``wireguard.json`` entry of one sidecar interface, checked; its keyless verdicts."""
    [got] = [r for r in report if r["public_key"] == interface["public_key_b64"]]
    assert (got["private_key"], got["listen_port"]) == (interface["private_key_b64"], interface["listen_port"])
    peers = []
    for expected in interface["peers"]:
        [peer] = [p for p in got["peers"] if p["public_key"] == expected["public_key_b64"]]
        assert (peer["preshared_key"], peer["endpoint"], ",".join(peer["allowed_ips"])) == (
            expected["preshared_key_b64"], expected["endpoint"], expected["allowed_ips"])
        peers.append((peer["status"], peer["handshake_state"], sorted(peer["checks"].items())))
    return interface["netns"], got["status"], peers


def _la57_wireguard(run, truth, stem):
    from collections import Counter

    rows, out, result = run(["linux.wireguard", "--export", "json"])
    assert "guessed WireGuard offsets" not in result.stderr
    report = json.loads((out / "wireguard.json").read_text())
    assert len(report) == len(truth["wireguard"])
    interfaces = [_la57_wg_interface(report, i) for i in sorted(truth["wireguard"], key=lambda i: i["netns"])]
    _rows, keylog, _res = run(["linux.wireguard", "--export", "keylog"])
    lines = [KEYLOG_LINE.match(line) for line in (keylog / "wireguard.keylog").read_text().splitlines()
             if line and not line.startswith("#")]
    assert lines and all(lines)
    assert {m.group(2) for m in lines if m.group(1) == "LOCAL_STATIC_PRIVATE_KEY"} == {
        i["private_key_b64"] for i in truth["wireguard"]}
    # interfaces come in wg_device address order (allocation-dependent): compare as multisets
    return (interfaces, sorted(Counter(m.group(1) for m in lines).items()),
            sorted(Counter((r["Slot"], r["Status"], r["Verified"]) for r in rows
                           if r["Slot"] not in WG_TRANSPORT_SLOTS).items()),
            _la57_wg_transport(rows, report))


def _la57_wg_transport(rows: list, report: list) -> tuple:
    """The capture-independent verdicts of the transport rows. Packet residue (O_pkt) depends on what
    the capture caught, so only this is compared: every ``current`` row proven by O_pkt in both
    directions, and per slot the keypair count with its non-O_pkt checks. Every transport row is
    asserted proven-via-O_pkt or unverified (never ``conflict``) on each capture."""
    from collections import Counter

    transport = [r for r in rows if r["Slot"] in WG_TRANSPORT_SLOTS]
    for row in transport:
        _assert_wg_transport_row(row)
    current = [(r["Slot"], r["Status"], r["Verified"]) for r in transport if r["Slot"] == "current"]
    assert current and all(v[1:] == ("proven", "O_pkt(recv+send)+backptr+mirror") for v in current), current
    keypairs = [k for i in report for p in i["peers"] for k in p["keypairs"]]
    assert len(keypairs) == len(transport)
    checks = Counter((k["slot"], tuple(sorted((n, v) for n, v in k["checks"].items() if not n.startswith("O_pkt:"))))
                     for k in keypairs)
    return sorted(Counter(current).items()), sorted(checks.items())


def _la57_keyring(run, truth, stem):
    from collections import Counter

    tarball = CORPUS / (stem + ".secrets.tar.gz")
    if not tarball.is_file():
        _corpus_missing("MEMDIVER_SECRETS_CORPUS ground-truth tarball %s not present" % tarball.name)
    rows, out, _res = run(["linux.keyring", "--export", "keyctl"])
    with tarfile.open(tarball) as archive:
        expected = _proc_keys(archive.extractfile("artefacts/proc_keys.txt").read().decode())
    _assert_proc_keys_match(expected, _proc_keys((out / "keyring.proc_keys.txt").read_text()))
    ecryptfs = truth["ecryptfs"][0]
    [token] = [r for r in rows if r["Description"] == ecryptfs["fekek_signature"]]
    assert token["Status"] == "proven" and token["Payload"].startswith(ecryptfs["fekek_hex"][:64])
    return sorted(Counter((r["Type"], r["Status"]) for r in rows).items())


def _la57_fscrypt_row(row: dict, entry: dict) -> tuple:
    """C-FS3's checks on one policy's row; its capture-independent verdicts."""
    assert (row["Policy"], row["Device"], row["FsType"]) == (
        entry["policy_version"], Path(entry["loop_device"]).name, "ext4")
    assert row["Modes"] == "%s/%s %s" % (entry["contents_mode"], entry["filenames_mode"], entry["flags"])
    _assert_inodes_cover_the_planted_files(row)
    return row["Policy"], row["Modes"], row["KeySize"], row["Proven"], row["Offsets"], row["Inodes"]


def _la57_fscrypt(run, truth, stem):
    rows, out, _res = run(["linux.fscrypt", "--export", "json"])
    by_ref = {r["KeyRef"]: r for r in rows}
    v1, v2 = _fscrypt_entry(truth["fscrypt"], "v1"), _fscrypt_entry(truth["fscrypt"], "v2")
    assert by_ref[v1["key_ref_hex"]]["KeyHex"] == v1["master_key_hex"]
    report = {e["key_ref_hex"]: e for e in json.loads((out / "fscrypt.json").read_text())}
    _assert_v2_midstates(report[v2["key_ref_hex"]]["hkdf_prk_midstates"], v2)
    return [_la57_fscrypt_row(by_ref[e["key_ref_hex"]], e) for e in (v1, v2)]


def _la57_ecryptfs(run, truth, stem):
    rows, out, _res = run(["linux.ecryptfs", "--export", "json"])
    expected = truth["ecryptfs"][0]
    assert rows and len(json.loads((out / "ecryptfs.json").read_text())["files"]) == len(rows)
    _assert_every_planted_ecryptfs_file(rows, expected)
    for row in rows:
        assert (row["Mount"], row["Source"], row["KeySigs"]) == (
            expected["mountpoint"], expected["lower_dir"], expected["fekek_signature"])
        assert row["MountAuthTok"].startswith(expected["fekek_signature"] + " fekek")
        assert "keyring proven" in row["MountAuthTok"]
    return sorted((r["Path"], r["Cipher"], r["KeySize"], r["Proven"], r["Offsets"]) for r in rows)


def _la57_ssh(run, truth, stem):
    """C-SSH1's cross-process key equality; rows keyed by the process's role, not by its PID."""
    from collections import Counter

    rows, _out, _res = run([SSH_PLUGIN])
    sessions = {s["server"]: s for s in truth["ssh"]}
    client, dropbear = sessions["openssh"]["client_pid"], sessions["dropbear"]
    server = int(dropbear["server_pids"])
    keys = _ssh_keys(rows, client, "B")
    assert sorted(keys) == ["c2s", "s2c"] and _ssh_keys(rows, server, "C") == _ssh_keys(
        rows, dropbear["client_pid"], "B")
    role = {r["PID"]: "sshd-holder" for r in rows
            if r["Process"] == "sshd" and _ssh_keys(rows, r["PID"], "B") == keys}
    assert role
    role.update({client: "openssh-client", dropbear["client_pid"]: "dropbear-client", server: "dropbear-server"})
    return sorted(Counter((role.get(r["PID"], r["Process"]), r["Tier"], r["Direction"], r["Kind"],
                           r["Cipher"], r["Length"], r["Proven"]) for r in rows).items())


def _la57_page_sharing(run, truth, stem):
    """Sibling groups by comm (shape, layout, build-id); the sidecar's daemon/server PIDs are members."""
    rows, _out, _res = run([PAGESHARING_PLUGIN, "--comm", "dropbear", "sshd", "gocryptfs", "--group"])
    members = {r["PID"]: r["COMM"] for r in rows}
    sessions = {s["server"]: s for s in truth["ssh"]}
    for comm, pids in (("gocryptfs", truth["gocryptfs"][0]["daemon_pids"]),
                       ("sshd", sessions["openssh"]["server_pids"]),
                       ("dropbear", sessions["dropbear"]["server_pids"])):
        assert all(members.get(int(pid)) == comm for pid in str(pids).replace(",", " ").split())
    assert all(r["RssKB"] > 0 for r in rows)
    return sorted((r["Shape"], r["Layout"], r["COMM"], r["BuildId"]) for r in rows)


def _la57_wireguard_go(run, truth, stem):
    """Capture v1 runs no wireguard-go: nothing may be proven (and the rows must match)."""
    rows, _out, _res = run([WG_GO_PLUGIN])
    assert not [r for r in rows if r["Proven"].startswith("oracle:")]
    return sorted((r["Kind"], r["Proven"]) for r in rows)


def _la57_btf_layouts(run, truth, stem):
    """Module layouts from the image's own BTF; every struct the sidecar's pahole lists agrees."""
    shape, compared = [], 0
    for module in ("wireguard", "dm_crypt"):
        rows, _out, _res = run(["linux.btf_layouts", "--module", module])
        layouts = {}
        for row in rows:
            layouts.setdefault(row["Struct"], {})[row["Member"]] = row["Offset"]
        for name in set(layouts) & set(truth["btf_offsets"]):
            pahole = truth["btf_offsets"][name]
            assert layouts[name]["(sizeof)"] == pahole["size"], name
            assert all(layouts[name][m] == info["offset"] for m, info in pahole["members"].items()
                       if m in layouts[name]), name
            compared += 1
        shape += sorted((r["Module"], r["Struct"], r["Member"], r["Offset"], r["Size"], r["Type"], r["Method"])
                        for r in rows)
    assert compared
    return shape


#: Every kernel-image plugin we ship: ``linux.*`` and the ``memdiver.*`` process plugins.
LA57_CHECKS = {"dmcrypt": _la57_dmcrypt, "dmcrypt-in-memory-btf": _la57_dmcrypt_in_memory_btf,
               "wireguard": _la57_wireguard, "keyring": _la57_keyring, "fscrypt": _la57_fscrypt,
               "ecryptfs": _la57_ecryptfs, "ssh": _la57_ssh, "page_sharing": _la57_page_sharing,
               "wireguard_go": _la57_wireguard_go, "btf_layouts": _la57_btf_layouts}


def _verdicts_on_both_captures(vols, tree, claim, symbol_dirs, check) -> list:
    """``check``'s verdicts on the 4-level capture, then on its LA57 twin (each vs its own sidecar)."""
    vol = _tree(vols, tree, claim)
    captures = [(stem,) + _capture(stem) for stem in (STEM_4LEVEL, STEM_LA57)]  # skip before any run
    verdicts = []
    for stem, files, truth in captures:
        def run(args, env=None, stem=stem, image=files[".lime"]):
            return vol.run(image, args, symbols=symbol_dirs(stem), env=env)

        verdicts.append(check(run, truth, stem))
    claim.version(vol.version)
    return verdicts


@pytest.mark.parametrize("plugin", sorted(LA57_CHECKS))
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_LA57_every_kernel_plugin_gives_the_4level_verdicts(tree, plugin, vols, symbol_dirs, claim):
    claim("C-LA57", tree)
    four_level, la57 = _verdicts_on_both_captures(vols, tree, claim, symbol_dirs, LA57_CHECKS[plugin])
    assert la57 == four_level


def _fake_dmcrypt_capture(tmp_path: Path, name: str, key: str, status: str = "proven"):
    out = tmp_path / name
    out.mkdir()
    table = "0 2048 crypt aes-xts-plain64 %s 0 7:0 0" % key
    (out / "dmcrypt.dmsetup.txt").write_text("gt_luks2: %s\n" % table)
    rows = [{"Name": "gt_luks2", "Key": key, "Status": status, "Oracle": "O1+O2:luks-digest",
             "Cipher": "aes-xts-plain64", "KeySize": 64}]
    truth = {"dmcrypt": [{"name": "gt_luks2", "volume_key_hex": key, "dm_table_showkeys": table}]}
    return (lambda args, env=None: (rows, out, None)), truth


def test_C_LA57_verdicts_ignore_the_capture_keys_but_not_the_verdicts(tmp_path):
    """Compare paging-mode results independently of the particular captured keys.

    Changes to verdicts and mismatched sidecars still fail.
    """
    run_a, truth_a = _fake_dmcrypt_capture(tmp_path, "a", "11" * 64)
    run_b, truth_b = _fake_dmcrypt_capture(tmp_path, "b", "22" * 64)
    run_c, truth_c = _fake_dmcrypt_capture(tmp_path, "c", "33" * 64, status="unverified")
    reference = _la57_dmcrypt(run_a, truth_a, STEM_4LEVEL)
    assert _la57_dmcrypt(run_b, truth_b, STEM_LA57) == reference
    assert _la57_dmcrypt(run_c, truth_c, STEM_LA57) != reference
    with pytest.raises(AssertionError):
        _la57_dmcrypt(run_b, truth_a, STEM_LA57)


def _fake_wg_transport(previous_status: str, current_status: str = "proven", mirror: str = "pass") -> tuple:
    """Rows + ``wireguard.json`` of one fake capture: a current and a previous keypair."""
    labels = {"proven": "O_pkt(recv+send)+backptr+mirror",
              "unverified": "unverified: no packet residue found; backptr+mirror"}
    rows = [{"Slot": "identity", "Status": "proven", "Verified": "O_id"},
            {"Slot": "current", "Status": current_status, "Verified": labels[current_status]},
            {"Slot": "previous", "Status": previous_status, "Verified": labels[previous_status]}]
    packets = {"O_pkt:recv": "pass", "O_pkt:send": "pass"}
    report = [{"peers": [{"keypairs": [
        {"slot": "current", "checks": dict({"backptr": "pass", "mirror": mirror}, **packets)},
        {"slot": "previous", "checks": dict({"backptr": "pass", "mirror": mirror},
                                            **(packets if previous_status == "proven" else {}))}]}]}]
    return rows, report


def test_C_LA57_wireguard_transport_verdicts_ignore_residue_but_not_the_current_slot():
    """Corpus-free: previous-slot residue may differ between the captures; the current slot, the
    non-O_pkt checks and the never-conflict / proven-only-by-O_pkt rule may not."""
    reference = _la57_wg_transport(*_fake_wg_transport("unverified"))
    assert _la57_wg_transport(*_fake_wg_transport("proven")) == reference
    assert _la57_wg_transport(*_fake_wg_transport("unverified", mirror="fail")) != reference
    with pytest.raises(AssertionError):  # the current slot must be proven on every capture
        _la57_wg_transport(*_fake_wg_transport("unverified", current_status="unverified"))
    for status, verified in (("conflict", "conflict: mirror"), ("proven", "backptr+mirror")):
        rows, report = _fake_wg_transport("unverified")
        rows[2] = dict(rows[2], Status=status, Verified=verified)
        with pytest.raises(AssertionError):
            _la57_wg_transport(rows, report)


SSH_CORPUS = Path(os.environ.get("MEMDIVER_SSH_CORPUS", "") or "/nonexistent")
SSH_PLUGIN = "memdiver.ssh.SSHKeys"
#: Implementations that drop K after NEWKEYS (Paramiko ``_parse_newkeys``: ``self.K = None``).
K_DROPPED = ("paramiko",)
#: (implementation, role) of the ``MEMDIVER_SSH_CORPUS`` slices whose ENCODED K is gone too (no proof);
#: the Paramiko server slice keeps it in its exchange-hash input's tail and proves A-F.
ENCODED_K_GONE = (("paramiko", "client"),)


def _ssh_keys(rows, pid, tier):
    return {r["Direction"]: r["KeyHex"] for r in rows
            if r["PID"] == pid and r["Tier"] == tier and r["Kind"].startswith("key")}


@pytest.mark.parametrize("stem", [STEM_4LEVEL, STEM_LA57], ids=["4level", "la57"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH1_openssh_and_dropbear_structural(tree, stem, vols, symbol_dirs, claim):
    claim("C-SSH1", tree)
    rows, _out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs, [SSH_PLUGIN])
    sessions = {s["server"]: s for s in truth["ssh"]}
    openssh, dropbear = sessions["openssh"], sessions["dropbear"]
    client = _ssh_keys(rows, openssh["client_pid"], "B")
    assert sorted(client) == ["c2s", "s2c"] and all(len(k) == 128 for k in client.values())
    servers = {r["PID"] for r in rows if r["Process"] == "sshd" and _ssh_keys(rows, r["PID"], "B") == client}
    assert servers, "no sshd process holds the client's keys"
    cipher = openssh["cipher_c2s"].split()[0]
    assert {r["Cipher"] for r in rows if r["PID"] == openssh["client_pid"]} == {cipher}
    db_client = _ssh_keys(rows, dropbear["client_pid"], "B")
    db_server = _ssh_keys(rows, int(dropbear["server_pids"]), "C")
    assert sorted(db_client) == ["c2s", "s2c"] and db_server == db_client
    ssh_pids = {openssh["client_pid"], dropbear["client_pid"], int(dropbear["server_pids"])} | servers
    mine = [r for r in rows if r["PID"] in ssh_pids]
    chacha = _ssh3_chacha_rows(mine)
    assert chacha and all(r["Proven"] in SSH3_ORACLES for r in chacha), [
        (r["PID"], r["Proven"]) for r in chacha if r["Proven"] not in SSH3_ORACLES]
    assert all(r["Proven"] == "unverified" for r in mine if r not in chacha)
    by_pid, _o, _r = _tree(vols, tree, claim).run(
        _capture(stem)[0][".lime"], [SSH_PLUGIN, "--pid", str(openssh["client_pid"])],
        symbols=symbol_dirs(stem))
    assert _ssh_keys(by_pid, openssh["client_pid"], "B") == client


def _proven_ssh_letters(rows, keys):
    """``{letter}`` of proven rows; asserts each proven key equals ``keys[letter]``."""
    letters = set()
    for row in rows:
        if row["Proven"] != "oracle:ssh-kdf-consistency":
            continue
        assert row["Tier"] == "A"
        letter = row["Kind"].split("/")[-1]
        # exact: same bytes and the length the implementation used (not a prefix)
        assert row["KeyHex"] == keys[letter].lower() and row["Length"] * 2 == len(keys[letter]), letter
        letters.add(letter)
    return letters


@pytest.mark.parametrize("impl", ["libssh", "wolfssh"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH1_tier_a_on_in_repo_samples(tree, impl, vols, samples, claim):
    claim("C-SSH1", tree)
    vol = _tree(vols, tree, claim)
    entry = samples["manifest"]["ssh"][impl]
    target = samples["work"] / entry["msl"]
    if not target.exists():
        with gzip.open(SAMPLES / entry["file"], "rb") as packed, open(target, "wb") as out:
            shutil.copyfileobj(packed, out, 1 << 20)
    assert _sha256(target) == entry["msl_sha256"]
    rows, _out, _res = vol.run(target, [SSH_PLUGIN])
    claim.version(vol.version)
    assert "".join(sorted(_proven_ssh_letters(rows, entry["keys"]))) == entry["expected_letters"]
    assert {r["Scope"] for r in rows} == {"msl:%d" % entry["pid"]}


def _ssh_sessions():
    return sorted(p.parent for p in SSH_CORPUS.glob("*/gt.json")) if SSH_CORPUS.is_dir() else []


@pytest.mark.parametrize("session", _ssh_sessions() or [None], ids=lambda p: p.name if p else "no-corpus")
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH1_tier_a_on_msl_slices(tree, session, vols, claim):
    claim("C-SSH1", tree)
    vol = _tree(vols, tree, claim)
    if session is None:
        _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "<session>/gt.json")
    truth = json.loads((session / "gt.json").read_text())
    for proc in truth if isinstance(truth, list) else [truth]:
        rows, _out, _res = vol.run(session / proc.get("msl_small", proc["msl"]), [SSH_PLUGIN])
        claim.version(vol.version)
        # was `in K_DROPPED` (every Paramiko slice: no proof); the encoded-K locator proves the server slice now
        if (proc["implementation"], proc["role"]) in ENCODED_K_GONE:   # no K at all: a proof would be false
            assert not [r for r in rows if r["Proven"] == "oracle:ssh-kdf-consistency"]
            continue
        assert len(_proven_ssh_letters(rows, proc["keys"])) >= 2, (session.name, proc["role"])


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH2_x86_full_image_libssh_tier_a_by_pid(tree, vols, symbol_dirs, claim):
    claim("C-SSH2", tree)
    vol = _tree(vols, tree, claim)
    files, truth = _capture(STEM_V2B)
    session = truth["ssh_tier_a"][0]
    assert session["implementation"] == "libssh"
    pid = session["pid"]
    rows, _out, _res = vol.run(files[".lime"], [SSH_PLUGIN, "--pid", str(pid)],
                               symbols=symbol_dirs(STEM_V2B))
    claim.version(vol.version)
    assert "".join(sorted(_proven_ssh_letters(rows, session["keys"]))) == "ABCDEF"
    proven = [r for r in rows if r["Proven"] == "oracle:ssh-kdf-consistency"]
    assert {r["PID"] for r in proven} == {pid} and {r["Scope"] for r in proven} == {"process:%d" % pid}
    named = {r["Kind"].split("/")[-1]: r["Cipher"] for r in proven}
    assert named == {"A": session["cipher_c2s"], "B": session["cipher_s2c"],
                     "C": session["cipher_c2s"], "D": session["cipher_s2c"],
                     "E": session["mac_c2s"], "F": session["mac_s2c"]}
    assert all(r["Detail"].endswith("lengths: negotiated(libssh)") for r in proven)
    peer, _out, _res = vol.run(files[".lime"], [SSH_PLUGIN, "--pid", str(session["server_pid"])],
                               symbols=symbol_dirs(STEM_V2B))
    assert session["server_implementation"] in K_DROPPED
    # still true alone (v2b's Paramiko server holds no encoded K either); with its client in the run: C-SSH7
    assert not [r for r in peer if r["Proven"] == "oracle:ssh-kdf-consistency"]



#: ``memdiver.ssh --export wireshark``: Wireshark's ``ssh.keylog_file`` format (packet-ssh.c).
SSH_WIRESHARK_LOG = "ssh_keys.wireshark.log"
SSH_WIRESHARK_LINE = re.compile(r"^([0-9a-f]{32}) SHARED_SECRET ((?:[0-9a-f]{2})+)$")
SSH_WIRESHARK_COOKIE = re.compile(r"\b(?:server|client|peer) ([0-9a-f]{32}) at 0x([0-9a-f]+)")


def _ssh_wireshark_lines(out: Path) -> list:
    """``[(cookie, K)]`` of the key log's data lines (``#`` comments skipped, every other line must parse)."""
    lines = [line for line in (out / SSH_WIRESHARK_LOG).read_text().splitlines()
             if line and not line.startswith("#")]
    parsed = [SSH_WIRESHARK_LINE.match(line) for line in lines]
    assert all(parsed), "%d of %d key-log line(s) do not parse" % (parsed.count(None), len(lines))
    return [(bytes.fromhex(m.group(1)), bytes.fromhex(m.group(2))) for m in parsed]


def _wireshark_hashed_k(secret: bytes) -> bytes:
    """The K packet-ssh.c hashes for a ``SHARED_SECRET`` line of a non-hybrid kex
    (``ssh_keylog_hash_write_secret``): one 0x00 prepended when the top bit is set, then the length."""
    data = b"\x00" + secret if secret[0] & 0x80 else secret
    return struct.pack(">I", len(data)) + data


def _rfc4253_key(k_encoded: bytes, h: bytes, letter: str, session_id: bytes, length: int,
                 hash_name: str) -> bytes:
    """RFC 4253 7.2 with hashlib alone: HASH(K || H || X || session_id), extended by HASH(K || H || so far)."""
    out = hashlib.new(hash_name, k_encoded + h + letter.encode() + session_id).digest()
    while len(out) < length:
        out += hashlib.new(hash_name, k_encoded + h + out).digest()
    return out[:length]


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH2_wireshark_shared_secret_export_by_pid(tree, vols, symbol_dirs, claim):
    claim("C-SSH2", tree)
    vol = _tree(vols, tree, claim)
    files, truth = _capture(STEM_V2B)
    symbols = symbol_dirs(STEM_V2B)
    session = truth["ssh_tier_a"][0]
    pid = session["pid"]
    rows, out, _res = vol.run(files[".lime"], [SSH_PLUGIN, "--pid", str(pid), "--export", "wireshark"],
                              symbols=symbols)
    claim.version(vol.version)
    lines = _ssh_wireshark_lines(out)
    assert (out / SSH_WIRESHARK_LOG).stat().st_mode & 0o777 == 0o600
    assert len(lines) == 2 and len({k for _c, k in lines}) == 1 and len({c for c, _k in lines}) == 2
    secret = lines[0][1]
    hashed = _wireshark_hashed_k(secret)
    if session.get("K_hex"):   # the sidecar's K (mpint with its length), from the peer's key hook
        assert hashed == bytes.fromhex(session["K_hex"]), "the exported K is not the sidecar's K"
    h, sid = bytes.fromhex(session["H_hex"]), bytes.fromhex(session["session_id_hex"])
    for letter, key in sorted(session["keys"].items()):
        want = bytes.fromhex(key)
        assert _rfc4253_key(hashed, h, letter, sid, len(want), session["hash"]) == want, letter
    (row,) = [r for r in rows if r["Kind"] == "wireshark-secret"]
    assert (row["PID"], row["Implementation"], row["Proven"], row["Copies"], row["KeyHex"]) == (
        pid, "libssh", "exported", 2, "-")
    assert "sha256:" + hashlib.sha256(secret).hexdigest()[:16] in row["Detail"]
    located = [(bytes.fromhex(c), int(va, 16)) for c, va in SSH_WIRESHARK_COOKIE.findall(row["Detail"])]
    assert [c for c, _va in located] == [c for c, _k in lines] and row["Address"] == located[0][1]
    (summary,) = [r for r in rows if r["Kind"] == "wireshark-export"]
    assert (summary["Length"], summary["Proven"], summary["Scope"]) == (2, "written", SSH_WIRESHARK_LOG)
    assert secret.hex() not in json.dumps(rows), "K reached a row"
    from tests.test_vol3plugins_memdiver_ssh import memory_from_msl
    target = vol.work / ("ssh2-wireshark.%d.msl" % pid)
    _extract_slice(vol, files, symbols, [pid], out=target)
    memory = memory_from_msl(target, writable_only=False)
    for cookie, va in located:   # each cookie: 16 bytes of this process's own memory, at its address
        assert len(cookie) == 16 and memory.read(va, 16) == cookie, hex(va)
    assert session["server_implementation"] in K_DROPPED
    peer, peer_out, _res = vol.run(files[".lime"], [SSH_PLUGIN, "--pid", str(session["server_pid"]),
                                                    "--export", "wireshark"], symbols=symbols)
    assert _ssh_wireshark_lines(peer_out) == []
    assert [(r["Length"], r["Proven"]) for r in peer if r["Kind"] == "wireshark-export"] == [(0, "written")]
    print("C-SSH2 %s wireshark: pid %d, %d line(s), K %d bytes = sidecar K, cookies at %s read back from the slice"
          % (tree, pid, len(lines), len(secret), ", ".join("0x%x" % va for _c, va in located)))


WG_GO_PLUGIN = "memdiver.wireguard_go.WireGuardGo"
WG_GO_KEY_OF = {"static-private": "static_private", "peer-public": "peer_public",
                "ephemeral-private": "ephemeral_private", "send": "send", "receive": "receive"}


def _wg_go_by_kind(rows) -> dict:
    """``{kind: [(key hex, Proven, Address)]}`` of a WireGuardGo table."""
    found = {}
    for row in rows:
        found.setdefault(row["Kind"], []).append(
            (base64.b64decode(row["Key"]).hex(), row["Proven"], row["Address"]))
    return found


WG_GO_TRANSPORT_KINDS = ("send", "receive")
WG_GO_PROVEN_PKT = "oracle:packet-residue"
WG_GO_KEYLOG_DIRECTION = {"send": "WG_SEND_KEY_EPOCH%d", "receive": "WG_RECV_KEY_EPOCH%d"}


def _wg_go_epoch_transport(keylog_text: str, epoch: int = 0) -> dict:
    """``{"send": hex, "receive": hex}`` of one epoch of a rig keylog (``<date> <time> NAME: hex``)."""
    named = {}
    for line in keylog_text.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2].endswith(":"):
            named[parts[2][:-1]] = parts[3].lower()
    return {kind: named[name % epoch] for kind, name in WG_GO_KEYLOG_DIRECTION.items()
            if name % epoch in named}


def _wg_go_split_transport(rows) -> tuple:
    """``(transport rows, the other rows)`` of a WireGuardGo table, in table order."""
    transport = [r for r in rows if r["Kind"] in WG_GO_TRANSPORT_KINDS]
    return transport, [r for r in rows if r["Kind"] not in WG_GO_TRANSPORT_KINDS]


def _wg_go_keylog(out: Path) -> list:
    lines = [line for line in (out / "wireguard_go.keylog").read_text().splitlines()
             if line and not line.startswith("#")]
    parsed = [KEYLOG_LINE.match(line) for line in lines]
    assert lines and all(parsed), [line for line, m in zip(lines, parsed) if not m]
    return [(m.group(1), base64.b64decode(m.group(2)).hex()) for m in parsed]


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WGGO1_in_repo_sample(tree, vols, samples, claim):
    claim("C-WGGO1", tree)
    vol = _tree(vols, tree, claim)
    entry = samples["manifest"]["wireguard_go"]
    target = samples["work"] / entry["msl"]
    if not target.exists():
        with gzip.open(SAMPLES / entry["file"], "rb") as packed, open(target, "wb") as out:
            shutil.copyfileobj(packed, out, 1 << 20)
    assert _sha256(target) == entry["msl_sha256"]
    rows, _out, _res = vol.run(target, [WG_GO_PLUGIN])
    claim.version(vol.version)
    found = _wg_go_by_kind(rows)
    assert sorted(found) == sorted(entry["expected"])
    for kind, expected in entry["expected"].items():
        assert found[kind] == [(entry["keys"][WG_GO_KEY_OF[kind]], expected["proven"],
                                int(expected["addresses"][0], 16))], kind
    assert {r["Scope"] for r in rows} == {"msl:%d" % entry["pid"]}
    _rows, out, _res = vol.run(target, [WG_GO_PLUGIN, "--export", "keylog"])
    keylog = _wg_go_keylog(out)
    assert ("LOCAL_STATIC_PRIVATE_KEY", entry["keys"]["static_private"]) in keylog
    assert ("REMOTE_STATIC_PUBLIC_KEY", entry["keys"]["peer_public"]) in keylog
    assert ("LOCAL_EPHEMERAL_PRIVATE_KEY", entry["keys"]["ephemeral_private"]) in keylog
    transport = json.loads((out / "wireguard_go.wg-transport.json").read_text())["keypairs"]
    assert entry["expected"]["send"]["proven"] == entry["expected"]["receive"]["proven"] == WG_GO_PROVEN_PKT
    want = {"send": entry["keys"]["send"], "recv": entry["keys"]["receive"]}
    for e in transport:
        for d in ("send", "recv"):
            shown = e[d + "_key"] is not None
            assert shown == (e[d + "_status"] == "proven"), e
            if shown:
                assert base64.b64decode(e[d + "_key"]).hex() == want[d], e
    assert [e for e in transport if e["status"] == "proven" and e["send_key"] and e["recv_key"]]
    assert {r["Detail"].split(";")[0] for r in rows if r["Kind"] in WG_GO_TRANSPORT_KINDS} == {
        "O_pkt(recv+send)"}
    # --no-packet-residue: the transport rows fall back to unverified, every other row unchanged.
    off, _out, _res = vol.run(target, [WG_GO_PLUGIN, "--no-packet-residue"])
    on_transport, on_rest = _wg_go_split_transport(rows)
    off_transport, off_rest = _wg_go_split_transport(off)
    assert off_rest == on_rest
    assert [(r["Kind"], r["Key"], r["Address"]) for r in off_transport] == [
        (r["Kind"], r["Key"], r["Address"]) for r in on_transport]
    assert off_transport and all(r["Proven"] == "unverified" for r in off_transport)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WGGO2_preshared_key_proven_on_real_data(tree, vols, samples, claim):
    claim("C-WGGO2", tree)
    vol = _tree(vols, tree, claim)
    entry = samples["manifest"]["wireguard_go_psk"]
    target = samples["work"] / entry["msl"]
    if not target.exists():
        with gzip.open(SAMPLES / entry["file"], "rb") as packed, open(target, "wb") as out:
            shutil.copyfileobj(packed, out, 1 << 20)
    assert _sha256(target) == entry["msl_sha256"]
    rows, _out, _res = vol.run(target, [WG_GO_PLUGIN])
    claim.version(vol.version)
    found = _wg_go_by_kind(rows)
    key_of = dict(WG_GO_KEY_OF, preshared="preshared")
    assert sorted(found) == sorted(entry["expected"]) == sorted(
        ["static-private", "peer-public", "ephemeral-private", "preshared"])
    for kind, expected in entry["expected"].items():
        assert found[kind] == [(entry["keys"][key_of[kind]], expected["proven"],
                                int(expected["addresses"][0], 16))], kind
    assert found["preshared"][0][1] == found["ephemeral-private"][0][1] == "oracle:noise-chaining-key"
    _rows, out, _res = vol.run(target, [WG_GO_PLUGIN, "--export", "keylog"])
    keylog = _wg_go_keylog(out)
    psk_line = keylog.index(("PRESHARED_KEY", entry["keys"]["preshared"]))
    assert keylog[psk_line - 1] == ("LOCAL_EPHEMERAL_PRIVATE_KEY", entry["keys"]["ephemeral_private"])


def _wg_go_sessions():
    from tests import _wg_go_corpus

    return _wg_go_corpus.sessions(keylog_required=False)


@pytest.fixture(scope="session")
def wg_go_slices(tmp_path_factory):
    """``(run, role) -> .msl`` of the run's ``post_active`` dump, converted once per session."""
    from tests import _wg_go_corpus

    work, made = tmp_path_factory.mktemp("wg-go"), {}

    def get(run: Path, role: str) -> Path:
        if (run, role) not in made:
            (dump,) = [d for d in _wg_go_corpus.dumps(run, role)
                       if _wg_go_corpus.phase(d) == "post_active"]
            out = work / ("%s_%s.msl" % (run.name, role))
            _wg_go_corpus.import_dump(dump, out, _wg_go_corpus.pid(run, role))
            made[(run, role)] = out
        return made[(run, role)]

    return get


@pytest.mark.parametrize("session", _wg_go_sessions() or [None],
                         ids=lambda s: "%s-%s" % (s[0].name, s[1]) if s else "no-corpus")
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WGGO1_static_key_proven_on_every_archive_run(tree, session, vols, wg_go_slices, claim):
    claim("C-WGGO1", tree)
    vol = _tree(vols, tree, claim)
    if session is None:
        _optional_corpus_missing("MEMDIVER_WG_GO_CORPUS", "wireguard-go run")
    from tests import _wg_go_corpus

    run, role = session
    rows, _out, _res = vol.run(wg_go_slices(run, role), [WG_GO_PLUGIN])
    claim.version(vol.version)
    found = _wg_go_by_kind(rows)
    if _wg_go_corpus.keylog_path(run, role).is_file():
        _wg_go_check_against_keylog(found, run, role)
    else:  # published archive: no keylog, the residency report's sha256 prefixes are the truth
        _wg_go_check_against_residency(found, run, role)
    assert {r["Locator"] for r in rows if r["Kind"] == "peer-public"} == {"device_backpointer"}
    assert not [r for r in rows if r["Proven"] == "rejected"]
    assert not [r for r in rows if r["Kind"] in WG_GO_TRANSPORT_KINDS
                and r["Proven"] in ("rejected", "conflict", "unverified")]


def _wg_go_check_against_keylog(found: dict, run: Path, role: str) -> None:
    """C-WGGO1 corpus row, keylog present: static, peer and epoch-0 transport keys byte-exact."""
    from tests import _wg_go_corpus

    truth = _wg_go_corpus.ground_truth(run, role)
    assert [k for k, p, _a in found["static-private"] if p == "oracle:x25519-pubkey"] == [
        truth["static_private"].hex()]
    assert [k for k, p, _a in found["peer-public"] if p == "oracle:x25519-dh-consistency"] == [
        truth["peer_public"].hex()]
    epoch0 = _wg_go_epoch_transport(_wg_go_corpus.keylog_path(run, role).read_text())
    assert sorted(epoch0) == sorted(WG_GO_TRANSPORT_KINDS)
    for kind in WG_GO_TRANSPORT_KINDS:
        assert [(k, p) for k, p, _a in found.get(kind, [])] == [(epoch0[kind], WG_GO_PROVEN_PKT)], kind
        assert bytes.fromhex(epoch0[kind]) in truth["transport"]


def _wg_go_check_against_residency(found: dict, run: Path, role: str) -> None:
    """C-WGGO1 corpus row, no keylog: the same keys matched by the residency report's
    ``sha256_prefix`` (SHA-256 of the found key bytes, first 16 hex digits)."""
    from tests import _wg_go_corpus

    digests = _wg_go_corpus.truth_digests(run, role)

    def proven_digests(kind: str, label: str) -> list:
        return [_wg_go_corpus.sha256_prefix(bytes.fromhex(k)) for k, p, _a in found.get(kind, [])
                if p == label]

    assert proven_digests("static-private", "oracle:x25519-pubkey") == [digests["static_private"]]
    assert proven_digests("peer-public", "oracle:x25519-dh-consistency") == [digests["peer_public"]]
    for kind in WG_GO_TRANSPORT_KINDS:
        assert [p for _k, p, _a in found.get(kind, [])] == [WG_GO_PROVEN_PKT], kind
        assert proven_digests(kind, WG_GO_PROVEN_PKT) == [digests[kind]], kind


def test_wg_go_transport_checkers_self_test():
    """Self-test of the C-WGGO1 transport helpers (no vol, no corpus)."""
    send, recv, later = "aa" * 32, "BB" * 32, "cc" * 32
    text = "\n".join(["2026-08-08 12:57:54 WG_SEND_KEY_EPOCH0: " + send,
                      "2026-08-08 12:57:54 WG_RECV_KEY_EPOCH0: " + recv,
                      "2026-08-08 12:58:54 WG_SEND_KEY_EPOCH1: " + later,
                      "garbage line", ""])
    assert _wg_go_epoch_transport(text) == {"send": send, "receive": recv.lower()}
    assert _wg_go_epoch_transport(text, 1) == {"send": later}
    assert _wg_go_epoch_transport("") == {}
    rows = [{"Kind": "static-private"}, {"Kind": "send"}, {"Kind": "peer-public"}, {"Kind": "receive"}]
    transport, rest = _wg_go_split_transport(rows)
    assert [r["Kind"] for r in transport] == ["send", "receive"]
    assert [r["Kind"] for r in rest] == ["static-private", "peer-public"]


def test_keylog_grammar_checker_rejects_bad_lines():
    """Self-test of the C-WG3 checker (no vol needed)."""
    good = "LOCAL_STATIC_PRIVATE_KEY = " + base64.b64encode(bytes(32)).decode()
    assert KEYLOG_LINE.match(good)
    assert not KEYLOG_LINE.match(good.replace(" = ", "="))
    assert not KEYLOG_LINE.match("TRANSPORT_KEY = " + base64.b64encode(bytes(32)).decode())
    assert not KEYLOG_LINE.match("PRESHARED_KEY = " + base64.b64encode(bytes(31)).decode())


# --------------------------------------------------------------------------- C-MOUNT1 (Docker)

MOUNT_PROOF = REPO / "tools" / "vol3_capture" / "mount_proof.sh"
MOUNT_PROOF_TIMEOUT_S = 3600
MOUNT_REQUIRED = {(t, "dmsetup") for t in ("luks1", "luks2", "veracrypt")} | {
    (t, "cryptsetup-script") for t in ("luks1", "luks2")}
MOUNT_ALL_TARGETS = {"luks1", "luks2", "veracrypt", "fscrypt_v1", "fscrypt_v2", "ecryptfs", "gocryptfs"}
#: Every (target, method) of the mount proof: 12 methods across the 7 targets (VALIDATION.md).
MOUNT_METHODS = MOUNT_REQUIRED | {
    ("veracrypt", "cryptsetup-script"), ("luks2", "userspace-dm"), ("veracrypt", "userspace-dm"),
    ("fscrypt_v1", "kernel-fscrypt"), ("fscrypt_v2", "userspace-hkdf"), ("ecryptfs", "userspace-fek"),
    ("gocryptfs", "gocryptfs-masterkey")}


def _docker_works() -> bool:
    if shutil.which("docker") is None:
        return False
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _single_executable_vol(argv: list, where: Path) -> str:
    """``mount_proof.sh`` takes ONE vol executable: ``argv[0]`` itself, else a ``/bin/sh`` wrapper
    in ``where`` that execs the whole argv (e.g. ``python vol.py`` of the alt tree)."""
    if len(argv) == 1:
        return argv[0]
    import shlex

    wrapper = where / "vol"
    wrapper.write_text("#!/bin/sh\nexec %s \"$@\"\n" % " ".join(shlex.quote(str(a)) for a in argv))
    wrapper.chmod(0o755)
    return str(wrapper)


#: mount_proof.sh's step 2 (``run_plugins``): ``(--plugins subdir, plugin dirs, vol args)``. The
#: gate runs them through its memoised ``Vol`` so a run another claim already made on the v2b
#: capture is reused: the dmsetup run is C-KR2's (``--verbose`` only adds table columns, the
#: ``dmcrypt.dmsetup.txt`` export is the same) and the fscrypt run is C-FS4's.
MOUNT_PROOF_RUNS = (
    ("dm_dmsetup", (PLUGINS,), DMCRYPT_ARGS),
    ("dm_cryptsetup", (PLUGINS,), ["linux.dmcrypt", "--export", "cryptsetup"]),
    ("dm_masterkey", (PLUGINS,), ["linux.dmcrypt", "--export", "masterkey"]),
    ("fscrypt", (PLUGINS,), ["linux.fscrypt", "--export", "json"]),
    ("ec_fek", (PLUGINS,), ["linux.ecryptfs", "--export", "fek"]),
)
MOUNT_GOCRYPTFS_COMMAND = "/usr/bin/gocryptfs"
MOUNT_GOCRYPTFS_VAULT = "gocryptfs_cipher"


def _mount_proof_runs(work: Path, ps_text: str) -> list:
    """Every step-2 run of mount_proof.sh, the gocryptfs one with the daemon's pid from
    ``ps_at_dump`` and the vault extracted into ``work/containers`` (where the script puts it)."""
    pid = _capture_tool("mount_proof_userspace").daemon_pid(ps_text, MOUNT_GOCRYPTFS_COMMAND)
    gocryptfs = ["memdiver_gocryptfs", "--pid", str(pid), "--oracle-sample",
                 str(work / "containers" / MOUNT_GOCRYPTFS_VAULT), "--export"]
    return list(MOUNT_PROOF_RUNS) + [("gocryptfs", (SAMPLE_PLUGINS,), gocryptfs)]


def _extract_vault(containers_tar: Path, dest: Path) -> None:
    """Only the gocryptfs vault of ``containers.tar`` (the gocryptfs run's oracle sample)."""
    with tarfile.open(containers_tar) as archive:
        members = [m for m in archive.getmembers()
                   if m.name == MOUNT_GOCRYPTFS_VAULT or m.name.startswith(MOUNT_GOCRYPTFS_VAULT + "/")]
        archive.extractall(dest, members=members, filter="data")


def _prerun_mount_plugins(vol: Vol, stem: str, symbols: Path, work: Path) -> Path:
    """Run mount_proof.sh's plugins through ``vol`` and lay their outputs out as its ``--plugins``
    directory (``<name>/`` with the export files, ``stdout.json`` and ``stderr.txt``)."""
    _extract_vault(CORPUS / (stem + ".containers.tar"), work / "containers")
    plugins = work / "plugins"
    lime = CORPUS / (stem + ".lime")
    for name, plugin_dirs, args in _mount_proof_runs(work, (CORPUS / (stem + ".ps_at_dump.txt")).read_text()):
        _rows, out, result = vol.run(lime, args, plugin_dirs=plugin_dirs, symbols=symbols)
        shutil.copytree(out, plugins / name, dirs_exist_ok=True)
        (plugins / name / "stdout.json").write_text(result.stdout)
        (plugins / name / "stderr.txt").write_text(result.stderr)
    return plugins


def _assert_mount_results(rows: list) -> None:
    """Exactly the 12 (target, method) rows, each matching every planted file of its target."""
    assert len(rows) == len(MOUNT_METHODS) == 12, rows
    assert {(r["target"], r["method"]) for r in rows} == MOUNT_METHODS, rows
    assert {r["target"] for r in rows} == MOUNT_ALL_TARGETS
    assert all(r["expected"] == len(PLANTED_FILES) and r["matched"] == r["expected"] for r in rows), rows


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MOUNT1_recovered_keys_open_the_real_containers(tree, vols, symbol_dirs, claim, tmp_path):
    claim("C-MOUNT1", tree)
    vol = _tree(vols, tree, claim)
    stem = CORPUS / STEM_V2B
    missing = [STEM_V2B + ext for ext in (".lime", ".isf.json", ".ps_at_dump.txt", ".containers.tar")
               if not (CORPUS / (STEM_V2B + ext)).is_file()]
    if missing:
        _corpus_missing("MEMDIVER_SECRETS_CORPUS capture v2b: %s not present" % ", ".join(missing))
    if not _docker_works():
        pytest.skip("docker info failed (no Docker daemon)")
    work = tmp_path / "work"
    plugins = _prerun_mount_plugins(vol, STEM_V2B, symbol_dirs(STEM_V2B), work)
    env = dict(os.environ, MEMDIVER_VOL3_VOL=_single_executable_vol(vol.argv, tmp_path), PATH=os.pathsep.join(
        [str(Path(sys.executable).parent), os.environ.get("PATH", "")]))
    for name in SCRUBBED_ENV:
        env.pop(name, None)
    try:
        proc = subprocess.run(["bash", str(MOUNT_PROOF), "--stem", str(stem), "--work", str(work),
                               "--plugins", str(plugins)],
                              capture_output=True, text=True, timeout=MOUNT_PROOF_TIMEOUT_S, env=env)
    finally:   # ~180 MB of extracted containers; keep the plugin outputs and results
        shutil.rmtree(work / "containers", ignore_errors=True)
        shutil.rmtree(work / "cache", ignore_errors=True)
    banner = BANNER.search((work / "plugins" / "dm_dmsetup" / "stderr.txt").read_text()
                           if (work / "plugins" / "dm_dmsetup" / "stderr.txt").is_file() else "")
    claim.version(banner.group(1) if banner else vol.version)
    assert proc.returncode == 0 and "MOUNT_PROOF_EXIT=0" in proc.stdout, (proc.stdout + proc.stderr)[-4000:]
    assert "reusing %s" % plugins in proc.stdout       # the script ran no plugin of its own
    _assert_mount_results([json.loads(line) for line in (work / "results.jsonl").read_text().splitlines()])
    assert "left in the Docker VM: 0 loops of ours" in proc.stdout


# --------------------------------------------------------------------------- C-SIB1 (page sharing)

PAGESHARING_PLUGIN = "memdiver.page_sharing.PageSharing"
SIB_SHAPES = {"dropbear": "forked", "gocryptfs": "independent", "openssh": "mixed"}
VVAR_KB = 4  # the PFNMAP [vvar] page: walked and counted in RssKB, skipped by smaps


def _sib_groups(truth) -> dict:
    groups = {}
    for record in truth["siblings"]:
        groups.setdefault(record["group"], []).append(record)
    return groups


def _smaps_kb(record) -> dict:
    lines = record["smaps_rollup_text"].splitlines()[1:]
    return {k: int(v.split()[0]) for k, v in (line.split(":", 1) for line in lines)}


def _assert_private_dirty_equals_smaps(rows, records) -> None:
    by_pid = {r["PID"]: r for r in rows}
    for record in records:
        row, kernel = by_pid[record["pid"]], _smaps_kb(record)
        print("C-SIB1 pid %5d %-9s %-8s private_dirty %5d/%5d kB rss %6d/%6d kB private %.2f%%" % (
            record["pid"], record["group"], record["role"], row["PrivateDirtyKB"],
            kernel["Private_Dirty"], row["RssKB"], kernel["Rss"], row["PrivatePct"]))
        assert row["PrivateDirtyKB"] == kernel["Private_Dirty"], record["pid"]
        assert row["RssKB"] == kernel["Rss"] + VVAR_KB, record["pid"]


def _private_at(document, pid: int, va: int):
    member = next(m for m in document if m["pid"] == pid)
    for start, length, share_class, *_rest in member["classes"]:
        if int(start, 16) <= va < int(start, 16) + length:
            return share_class
    return None


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB1_pagesharing_groups_smaps_and_recall(tree, vols, symbol_dirs, claim):
    claim("C-SIB1", tree)
    _tree(vols, tree, claim)
    files, truth = _capture(STEM_V2B)
    groups = _sib_groups(truth)
    pids = [str(r["pid"]) for r in truth["siblings"]]
    rows, out, _res, _truth = _on_capture(vols, tree, claim, STEM_V2B, symbol_dirs,
                                          [PAGESHARING_PLUGIN, "--pid", *pids, "--group", "--dump"])
    found = {}
    for row in rows:
        found.setdefault(row["Group"], []).append(row)
    assert len(found) == 3
    for name, records in groups.items():
        (group,) = [g for g in found.values() if {r["PID"] for r in g} == {r["pid"] for r in records}]
        assert {r["Shape"] for r in group} == {SIB_SHAPES[name]}, name
        assert {r["BuildId"] for r in group} == {records[0]["build_id"][:16]}, name
        _assert_private_dirty_equals_smaps(group, records)
    assert all(r["PatchedCode"] == 0 and r["Smear"] == 0 for r in rows)
    document = json.loads((out / "pagesharing.json").read_text())
    checked = []
    for record in truth["siblings"]:
        for frame in record["frames"]:
            checked.append((record["pid"], frame["secret"],
                            _private_at(document, record["pid"], int(frame["va"], 16))))
    assert len(checked) == 38
    assert all(share_class in ("private_dirty", "private_clean", "private_file_cow")
               for _pid, _secret, share_class in checked), checked
    for member in document:  # the dump holds exactly the private pages, page for page
        size = (out / member["private_file"]).stat().st_size
        assert size == sum(length for _va, length, _off in member["private_runs"])


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB1_pagesharing_comm_selection_finds_the_three_identities(tree, vols, symbol_dirs, claim):
    claim("C-SIB1", tree)
    _tree(vols, tree, claim)
    _files, truth = _capture(STEM_V2B)
    rows, _out, _res, _truth = _on_capture(vols, tree, claim, STEM_V2B, symbol_dirs,
                                           [PAGESHARING_PLUGIN, "--comm", "dropbear", "sshd",
                                            "gocryptfs", "--group"])
    found = {}
    for row in rows:
        found.setdefault(row["Group"], []).append(row)
    print("C-SIB1 --comm: %d groups (single-member groups and older lineage trees included)" % len(found))
    for name, records in _sib_groups(truth).items():
        members = {r["pid"] for r in records}
        for pid in members:  # every sidecar member is in exactly one group
            assert len([g for g in found.values() if pid in {r["PID"] for r in g}]) == 1, (name, pid)
        (group,) = [g for g in found.values() if members & {r["PID"] for r in g}]
        assert members <= {r["PID"] for r in group}, name
        assert {r["Shape"] for r in group} == {SIB_SHAPES[name]}, name
        assert {r["BuildId"] for r in group} == {records[0]["build_id"][:16]}, name
        print("C-SIB1 --comm group %-9s %d members, shape %s" % (name, len(group), group[0]["Shape"]))
        _assert_private_dirty_equals_smaps(group, records)


# C-SIB1 on the LA57 capture v2c: the same 17 sibling records and 38 ground-truth frames as v2b on
# 5-level paging. ``Vol.run`` adds ``-p vol3plugins``, so our stacker (stock 2.27 / 2.28.2 cannot
# stack LA57 alone, see C-LA57) is in place for every run. Appended to the v2b tests above, which
# stay as they are; the claim label carries the stem (``C-SIB1/v2c``).
SIB1_LA57_STEMS = (STEM_V2C,)
SIB1_PRIVATE_CLASSES = ("private_dirty", "private_clean", "private_file_cow")


def _sib1_found_groups(rows) -> dict:
    found = {}
    for row in rows:
        found.setdefault(row["Group"], []).append(row)
    return found


@pytest.mark.parametrize("stem", SIB1_LA57_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB1_pagesharing_groups_smaps_and_recall_on_la57(tree, stem, vols, symbol_dirs, claim):
    claim("C-SIB1", tree)
    _tree(vols, tree, claim)
    _files, truth = _capture(stem)
    groups = _sib_groups(truth)
    pids = [str(r["pid"]) for r in truth["siblings"]]
    started = time.monotonic()
    rows, out, _res, _truth = _on_capture(vols, tree, claim, stem, symbol_dirs,
                                          [PAGESHARING_PLUGIN, "--pid", *pids, "--group", "--dump"])
    print("C-SIB1 %s %s: --pid x%d --group --dump %.1fs" % (stem, tree, len(pids), time.monotonic() - started))
    found = _sib1_found_groups(rows)
    assert len(found) == 3
    for name, records in groups.items():
        (group,) = [g for g in found.values() if {r["PID"] for r in g} == {r["pid"] for r in records}]
        assert {r["Shape"] for r in group} == {SIB_SHAPES[name]}, name
        assert {r["BuildId"] for r in group} == {records[0]["build_id"][:16]}, name
        _assert_private_dirty_equals_smaps(group, records)
    assert all(r["PatchedCode"] == 0 and r["Smear"] == 0 for r in rows)
    document = json.loads((out / "pagesharing.json").read_text())
    checked = [(record["pid"], frame["secret"], _private_at(document, record["pid"], int(frame["va"], 16)))
               for record in truth["siblings"] for frame in record["frames"]]
    print("C-SIB1 %s %s: %d ground-truth secret pages, classes %s" % (
        stem, tree, len(checked), sorted({c for _p, _s, c in checked}, key=str)))
    assert len(checked) == sum(len(r["frames"]) for r in truth["siblings"]) == 38
    assert all(share_class in SIB1_PRIVATE_CLASSES for _pid, _secret, share_class in checked), checked
    for member in document:  # the dump holds exactly the private pages, page for page
        size = (out / member["private_file"]).stat().st_size
        assert size == sum(length for _va, length, _off in member["private_runs"])


@pytest.mark.parametrize("stem", SIB1_LA57_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB1_pagesharing_comm_selection_finds_the_three_identities_on_la57(
        tree, stem, vols, symbol_dirs, claim):
    claim("C-SIB1", tree)
    _tree(vols, tree, claim)
    _files, truth = _capture(stem)
    rows, _out, _res, _truth = _on_capture(vols, tree, claim, stem, symbol_dirs,
                                           [PAGESHARING_PLUGIN, "--comm", "dropbear", "sshd",
                                            "gocryptfs", "--group"])
    found = _sib1_found_groups(rows)
    print("C-SIB1 %s %s --comm: %d groups (single-member groups and older lineage trees included)" % (
        stem, tree, len(found)))
    for name, records in _sib_groups(truth).items():
        members = {r["pid"] for r in records}
        for pid in members:  # every sidecar member is in exactly one group
            assert len([g for g in found.values() if pid in {r["PID"] for r in g}]) == 1, (name, pid)
        (group,) = [g for g in found.values() if members & {r["PID"] for r in g}]
        assert members <= {r["PID"] for r in group}, name
        assert {r["Shape"] for r in group} == {SIB_SHAPES[name]}, name
        assert {r["BuildId"] for r in group} == {records[0]["build_id"][:16]}, name
        print("C-SIB1 %s --comm group %-9s %d members, shape %s" % (stem, name, len(group), group[0]["Shape"]))
        _assert_private_dirty_equals_smaps(group, records)


# --------------------------------------------------------------------------- C-SIB2 (process lineage)

LINEAGE_COMM = "lineage_idle"


def _lineage_pairs(rows) -> dict:
    """``{(pid, peer pid): (relation, decided by)}`` of ``--pairs`` rows, lower pid first."""
    return {tuple(sorted((r["PID"], r["PeerPID"]))): (r["Relation"], r["DecidedBy"]) for r in rows}


def _assert_lineage_pairs(found: dict, expected: dict, relation: dict) -> None:
    """Check the expected process pairs, their relations, and their evidence."""
    assert set(found) == set(expected), sorted(set(found) ^ set(expected))
    for key, (want, _same_random) in sorted(expected.items()):
        got, decided_by = found[key]
        print("C-SIB2 pair %5d-%-5d %-11s %-14s decided by %s" % (key + (want, got, decided_by)))
        assert got == relation[want], (key, want, got)
        assert decided_by != "none", key


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB2_lineage_pairs_match_the_guest_ground_truth(tree, vols, symbol_dirs, claim):
    claim("C-SIB2", tree)
    _tree(vols, tree, claim)
    _files, truth = _capture(STEM_V2C)
    from tests.test_sibling_lineage_real import PAIRS, RELATION, lineage_truth
    expected = lineage_truth(truth["lineage_cases"])["pairs"]
    assert len(expected) == PAIRS
    rows, _out, _res, _truth = _on_capture(vols, tree, claim, STEM_V2C, symbol_dirs,
                                           [PAGESHARING_PLUGIN, "--comm", LINEAGE_COMM, "--pairs"])
    _assert_lineage_pairs(_lineage_pairs(rows), expected, RELATION)


def test_lineage_pair_check_rejects_a_wrong_relation_and_an_undecided_pair():
    from tests.test_sibling_lineage_real import RELATION
    expected = {(1, 2): ("forked", False), (1, 3): ("independent", True)}
    rows = [{"PID": 2, "PeerPID": 1, "Relation": "same_exec", "DecidedBy": "E5+E2"},
            {"PID": 1, "PeerPID": 3, "Relation": "different_exec", "DecidedBy": "E5+E2"}]
    _assert_lineage_pairs(_lineage_pairs(rows), expected, RELATION)
    with pytest.raises(AssertionError):
        _assert_lineage_pairs(_lineage_pairs(rows[:1]), expected, RELATION)
    with pytest.raises(AssertionError):
        _assert_lineage_pairs(_lineage_pairs([rows[0], dict(rows[1], Relation="same_exec")]), expected,
                              RELATION)
    with pytest.raises(AssertionError):
        _assert_lineage_pairs(_lineage_pairs([rows[0], dict(rows[1], DecidedBy="none")]), expected,
                              RELATION)


# --------------------------------------------------------------------------- the gate's own checks (no vol)

_CLAIM_TABLE_PROBE = '''
import pytest
from tests.test_vol3plugins_corpus_gate import _claim_table, claim, _capture, STEM_V2B  # noqa: F401


@pytest.fixture
def broken():
    raise RuntimeError("fixture boom")


@pytest.mark.parametrize("tree", ["alt", "stock"])
def test_C_ZZ1_fixture_error(tree, broken, claim):
    claim("C-ZZ1", tree)


@pytest.mark.parametrize("plugin", ["dmcrypt", "keyring"])
@pytest.mark.parametrize("tree", ["stock"])
def test_C_LA57_probe(tree, plugin, claim):
    claim("C-LA57", tree)


def test_C_ZZ2_corpus_capture(claim):
    _capture(STEM_V2B)


def test_C_ZZ3_failing(claim):
    claim("C-ZZ3", "stock")
    assert 1 == 2, "body failed"


def test_not_a_claim():
    pass
'''


def _run_probe(tmp_path: Path, source: str, **env) -> subprocess.CompletedProcess:
    """Run ``source`` as a pytest module in a clean subprocess (no corpus env unless given)."""
    probe = tmp_path / "test_claim_table_probe.py"
    probe.write_text(source)
    run_env = {k: v for k, v in os.environ.items() if k not in ("MEMDIVER_SECRETS_CORPUS", CORPUS_REQUIRED_ENV)}
    run_env.update(env, PYTHONPATH=str(REPO))
    proc = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir",
                           str(tmp_path), "-c", os.devnull, str(probe)],
                          capture_output=True, text=True, cwd=str(tmp_path), env=run_env, timeout=300)
    assert "MemDiver vol3 claim table" in proc.stdout, proc.stdout + proc.stderr
    return proc


def _run_claim_table_probe(tmp_path: Path, **env) -> str:
    stdout = _run_probe(tmp_path, _CLAIM_TABLE_PROBE, **env).stdout
    return stdout[stdout.index("MemDiver vol3 claim table"):]


_STRICT_PROBE = '''
import pytest
from tests.test_vol3plugins_corpus_gate import _claim_table, claim  # noqa: F401


@pytest.mark.parametrize("tree", ["stock"])
def test_C_ZZ4_passes(tree, claim):
    claim("C-ZZ4", tree)


@pytest.mark.parametrize("tree", ["alt"])
def test_C_ZZ5_vol_tree_absent(tree, claim):
    claim("C-ZZ5", tree)
    pytest.skip("vol tree 'alt' not present")
'''


def test_strict_mode_keeps_exit_0_when_only_optional_tree_skips_remain(tmp_path):
    """Keep an optional launcher skip nonfatal in strict mode.

    The claim table still records that validation is incomplete.
    """
    relaxed = _run_probe(tmp_path, _STRICT_PROBE)
    assert relaxed.returncode == 0, relaxed.stdout
    assert "NOT A FULL VALIDATION: 1 claim row(s)" in relaxed.stdout and "STRICT" not in relaxed.stdout
    strict = _run_probe(tmp_path, _STRICT_PROBE, **{CORPUS_REQUIRED_ENV: "1"})
    assert strict.returncode == 0, strict.stdout
    assert "NOT A FULL VALIDATION: 1 claim row(s)" in strict.stdout and "1 skipped" in strict.stdout
    assert "STRICT" not in strict.stdout
    assert "skipped" in _table_row(strict.stdout[strict.stdout.index("MemDiver vol3 claim table"):], "C-ZZ5", "alt")


_STRICT_CORPUS_GAP_PROBE = _STRICT_PROBE.replace("_claim_table, claim", "_claim_table, claim, _capture, STEM_V2B") + \
    '''

def test_C_ZZ6_corpus_capture(claim):
    claim("C-ZZ6", "stock")
    _capture(STEM_V2B)
'''


def test_strict_mode_fails_the_session_on_a_corpus_gap(tmp_path):
    """Fail strict-mode validation when a required capture is missing."""
    (tmp_path / "partial").mkdir()
    proc = _run_probe(tmp_path, _STRICT_CORPUS_GAP_PROBE, **{CORPUS_REQUIRED_ENV: "1",
                                                            "MEMDIVER_SECRETS_CORPUS": str(tmp_path / "partial")})
    assert proc.returncode == 1, proc.stdout
    table = proc.stdout[proc.stdout.index("MemDiver vol3 claim table"):]
    assert "FAILED" in _table_row(table, "C-ZZ6", "stock") and "skipped" in _table_row(table, "C-ZZ5", "alt")
    assert "STRICT VALIDATION FAILED: %s=1 and 1 claim row(s) failed or errored" % CORPUS_REQUIRED_ENV in table
    relaxed = _run_probe(tmp_path, _STRICT_CORPUS_GAP_PROBE, MEMDIVER_SECRETS_CORPUS=str(tmp_path / "partial"))
    assert relaxed.returncode == 0 and "STRICT" not in relaxed.stdout, relaxed.stdout


def test_optional_corpus_skips_when_unset_and_is_a_gap_when_set_but_empty(monkeypatch, tmp_path):
    """SSH / wireguard-go corpora are optional: unset is a skip; set but empty is ``_corpus_missing``."""
    monkeypatch.delenv("MEMDIVER_SSH_CORPUS", raising=False)
    monkeypatch.delenv(CORPUS_REQUIRED_ENV, raising=False)
    with pytest.raises(pytest.skip.Exception, match="MEMDIVER_SSH_CORPUS not set"):
        _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "<session>/gt.json")
    monkeypatch.setenv(CORPUS_REQUIRED_ENV, "1")
    with pytest.raises(pytest.skip.Exception):  # unset stays a skip in strict mode
        _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "<session>/gt.json")
    monkeypatch.setenv("MEMDIVER_SSH_CORPUS", str(tmp_path))
    with pytest.raises(pytest.fail.Exception, match="holds no <session>/gt.json"):
        _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "<session>/gt.json")
    monkeypatch.delenv(CORPUS_REQUIRED_ENV)
    with pytest.raises(pytest.skip.Exception, match="holds no"):
        _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "<session>/gt.json")


def test_strict_mode_fails_an_absent_stock_tree_but_skips_an_absent_optional_tree(monkeypatch):
    """The stock vol is the one tree strict mode cannot do without (else every claim would skip)."""
    monkeypatch.setenv(CORPUS_REQUIRED_ENV, "1")
    with pytest.raises(pytest.fail.Exception, match="stock vol tree"):
        _tree({}, "stock", None)
    with pytest.raises(pytest.skip.Exception, match="'alt' not present"):
        _tree({}, "alt", None)
    monkeypatch.delenv(CORPUS_REQUIRED_ENV)
    with pytest.raises(pytest.skip.Exception, match="'stock' not present"):
        _tree({}, "stock", None)


def test_strict_mode_passes_a_session_whose_claim_rows_all_passed(tmp_path):
    source = _STRICT_PROBE[:_STRICT_PROBE.index("@pytest.mark.parametrize(\"tree\", [\"alt\"])")]
    proc = _run_probe(tmp_path, source, **{CORPUS_REQUIRED_ENV: "1"})
    assert proc.returncode == 0, proc.stdout
    assert "STRICT" not in proc.stdout and "NOT A FULL VALIDATION" not in proc.stdout


def _table_row(table: str, claim_label: str, vol: str) -> str:
    [line] = [line for line in table.splitlines() if line.split()[:2] == [claim_label, vol]]
    return line


def test_claim_table_has_a_row_for_every_claim_even_a_fixture_error(tmp_path):
    """Record each claim even when its fixture fails or skips."""
    table = _run_claim_table_probe(tmp_path)
    for tree in ("alt", "stock"):
        assert "ERROR" in _table_row(table, "C-ZZ1", tree) and "fixture boom" in _table_row(table, "C-ZZ1", tree)
    assert "passed" in _table_row(table, "C-LA57/dmcrypt", "stock")
    assert "passed" in _table_row(table, "C-LA57/keyring", "stock")
    skipped = _table_row(table, "C-ZZ2", "stock")
    assert "skipped" in skipped and STEM_V2B in skipped
    assert "FAILED" in _table_row(table, "C-ZZ3", "stock")
    assert "not_a_claim" not in table
    assert "claim rows: 6;" in table and "NOT A FULL VALIDATION: 4 claim row(s)" in table


def test_claim_table_fails_a_missing_capture_when_the_corpus_is_required(tmp_path):
    """``make validate CORPUS_FETCH=1`` sets MEMDIVER_CORPUS_REQUIRED=1: a missing capture FAILS."""
    table = _run_claim_table_probe(tmp_path, **{CORPUS_REQUIRED_ENV: "1",
                                                "MEMDIVER_SECRETS_CORPUS": str(tmp_path / "partial")})
    row = _table_row(table, "C-ZZ2", "stock")
    assert "FAILED" in row and CORPUS_REQUIRED_ENV in row
    assert "STRICT VALIDATION FAILED" in table


def test_claim_of_labels_every_gate_claim(request):
    """Every claim test of this module has a label C-<ID>[/plugin] and a tree; C-LA57 has 12 cases
    (pslist, pagecache and the 10 kernel plugins), C-WG4 one per public capture."""
    items = [i for i in request.session.items if i.module is request.module] or [request.node]
    labels = [claim_of(i) for i in items if "claim" in getattr(i, "fixturenames", ())]
    assert all(label is not None for label in labels)
    la57 = {label["claim"] for label in labels if label["claim"].startswith("C-LA57")}
    if len(labels) > 20:  # the whole module was collected
        assert la57 == {"C-LA57/pslist", "C-LA57/pagecache"} | {"C-LA57/" + p for p in LA57_CHECKS} and len(la57) == 12
        assert {label["claim"].split("/")[0] for label in labels} >= {
            "C-MSL1", "C-SIB1", "C-SIB2", "C-MOUNT1", "C-SYN2", "C-KR1", "C-FS3", "C-EC1", "C-EC2", "C-WGGO2",
            "C-WG4", "C-SIB5", "C-EXT1", "C-SSH3", "C-SSH4", "C-SSH5", "C-PKT1", "C-SCAN1", "C-DISC1", "C-SSH6",
            "C-SSH7", "C-XOS1", "C-XOS2", "C-GOI1"}
        wg4 = {label["claim"] for label in labels if label["claim"].startswith("C-WG4")}
        assert wg4 == {"C-WG4/" + _case_id(stem) for stem in WG4_STEMS} and len(wg4) == 6


def test_proc_keys_compares_full_descriptions_and_reports_extra_rows():
    """Real /proc/keys lines: a description with ':' is kept whole; a different suffix after the
    first ':' fails (the old parser compared only the part before it); an extra non-session key fails."""
    guest = _proc_keys(
        "0a0274ae I--Q---     2 perm 3f010000     0     0 user      cryptsetup:aaaa-d0: 64\n"
        "00b419f2 I------     1 perm 1f030000     0     0 asymmetri Build key: eea4: X509.rsa a94b []\n"
        "08e233c6 I--Q---     2 perm 3f030000     0     0 keyring   _ses: 1\n")
    assert guest == {"0a0274ae": ("user", "cryptsetup:aaaa-d0"), "00b419f2": ("asymmetri", "Build key: eea4"),
                     "08e233c6": ("keyring", "_ses")}
    _assert_proc_keys_match(guest, dict(guest, **{"08e233c6": ("keyring", "_ses"), "1": ("keyring", "_uid.1001")}))
    with pytest.raises(AssertionError):
        _assert_proc_keys_match(guest, dict(guest, **{"0a0274ae": ("user", "cryptsetup:bbbb-d0")}))
    with pytest.raises(AssertionError):
        _assert_proc_keys_match(guest, dict(guest, **{"2": ("user", "planted-secret")}))


def test_planted_files_are_what_the_capture_rig_writes():
    """PLANTED_FILES mirrors ``write_sample_files`` of the capture rig (3 text files + 1 blob)."""
    stage = (REPO / "tools" / "vol3_capture" / "secrets_stage.sh").read_text()
    body = stage[stage.index("write_sample_files() {"):]
    body = body[:body.index("\n}\n")]
    assert "for i in 1 2 3; do" in body and 'gt_${2}_${i}.txt' in body and 'gt_${2}_blob.bin' in body
    assert _planted("ecryptfs") == {"gt_ecryptfs_1.txt", "gt_ecryptfs_2.txt", "gt_ecryptfs_3.txt",
                                    "gt_ecryptfs_blob.bin"}
    _assert_inodes_cover_the_planted_files({"Inodes": "5/5"})
    for partial in ("1/1", "3/4", "0/0"):
        with pytest.raises(AssertionError):
            _assert_inodes_cover_the_planted_files({"Inodes": partial})


def test_ecryptfs_check_needs_every_planted_file():
    truth = {"mountpoint": "/mnt/gt_ecryptfs", "lower_dir": "/lower"}
    rows = [{"Path": "/mnt/gt_ecryptfs/" + n, "LowerPath": "/lower/" + n} for n in sorted(_planted("ecryptfs"))]
    _assert_every_planted_ecryptfs_file(rows, truth)
    with pytest.raises(AssertionError):
        _assert_every_planted_ecryptfs_file(rows[:1], truth)


def test_v2_midstates_check_is_independent_of_the_plugin_code():
    """Midstates made here with hashlib-free arithmetic from the rig's SHA-512 pass; a wrong key fails."""
    import hmac as std_hmac
    import struct

    rig = _capture_tool("mount_proof_userspace")
    key = bytes(range(64))
    prk = std_hmac.new(bytes(64), key, "sha512").digest()
    pads = [bytes(b ^ pad for b in prk.ljust(128, b"\0")) for pad in (0x36, 0x5C)]
    ipad, opad = (struct.pack(">8Q", *rig.sha512_compress(list(rig.SHA512_IV), block)).hex() for block in pads)
    ident = std_hmac.new(prk, b"fscrypt\0\x01\x01", "sha512").digest()[:16].hex()
    midstates = {"ipad_sha512_state_hex": ipad, "opad_sha512_state_hex": opad}
    _assert_v2_midstates(midstates, {"master_key_hex": key.hex(), "key_ref_hex": ident})
    with pytest.raises(AssertionError):
        _assert_v2_midstates(midstates, {"master_key_hex": bytes(64).hex(), "key_ref_hex": ident})


def test_mount_proof_needs_exactly_the_twelve_methods(tmp_path):
    rows = [{"target": t, "method": m, "matched": 4, "expected": 4} for t, m in sorted(MOUNT_METHODS)]
    _assert_mount_results(rows)
    for broken in (rows[:-1], rows + rows[:1], [dict(rows[0], matched=1, expected=1)] + rows[1:],
                   [dict(rows[0], matched=3)] + rows[1:]):
        with pytest.raises(AssertionError):
            _assert_mount_results(broken)
    assert _single_executable_vol(["/x/vol"], tmp_path) == "/x/vol"
    wrapper = _single_executable_vol([sys.executable, "-c", "import sys; print(sys.argv[1:])"], tmp_path)
    out = subprocess.run([wrapper, "a b", "-q"], capture_output=True, text=True, timeout=60).stdout
    assert out.strip() == "['a b', '-q']"


def _script_runs() -> dict:
    """``{name: (plugin dir, args)}`` of mount_proof.sh's ``run_vol`` calls (continuation lines joined)."""
    text = MOUNT_PROOF.read_text().replace("\\\n", " ")
    body = text[text.index("run_plugins() {"):]
    body = body[:body.index("\n}\n")]
    runs = {}
    for line in body.splitlines():
        words = line.split("&", 1)[0].split()
        if words[:1] == ["run_vol"]:
            runs[words[1]] = (words[2].strip('"'), words[3:])
    return runs


def test_mount_proof_prerun_mirrors_the_scripts_plugin_runs(tmp_path, monkeypatch):
    """The gate's pre-runs are mount_proof.sh's step 2 (same subdirs, plugin dirs and args; the
    dmsetup run adds only ``--verbose``), so ``--plugins`` makes the script reuse them."""
    monkeypatch.setattr(_capture_tool("mount_proof_userspace"), "daemon_pid", lambda ps, command: 4242)
    gate = {name: (dirs, args) for name, dirs, args in _mount_proof_runs(tmp_path, "")}
    script = _script_runs()
    assert set(gate) == set(script) == {"dm_dmsetup", "dm_cryptsetup", "dm_masterkey", "fscrypt", "ec_fek",
                                        "gocryptfs"}
    where = {'$REPO/vol3plugins': (PLUGINS,), '$REPO/samples/plugins': (SAMPLE_PLUGINS,)}
    for name, (pdir, args) in script.items():
        dirs, mine = gate[name]
        assert where[pdir] == dirs, name
        expected = [a.replace('"$pid"', "4242").replace('"$WORK/containers/gocryptfs_cipher"',
                                                        str(tmp_path / "containers" / "gocryptfs_cipher"))
                    for a in args]
        assert [a for a in mine if not (name == "dm_dmsetup" and a == "--verbose")] == expected, name
    assert gate["dm_dmsetup"][1] == DMCRYPT_ARGS
    assert '"reusing $PLUGINS"' in MOUNT_PROOF.read_text() and "dm_dmsetup/dmcrypt.dmsetup.txt" in MOUNT_PROOF.read_text()


def test_extract_vault_takes_only_the_gocryptfs_cipher_directory(tmp_path):
    src = tmp_path / "src"
    (src / "gocryptfs_cipher").mkdir(parents=True)
    (src / "gocryptfs_cipher" / "gocryptfs.conf").write_text("{}")
    (src / "gocryptfs_cipher_other").write_text("x")
    (src / "luks2.img").write_bytes(b"\0" * 16)
    with tarfile.open(tmp_path / "c.tar", "w") as archive:
        for name in ("luks2.img", "gocryptfs_cipher", "gocryptfs_cipher_other"):
            archive.add(src / name, arcname=name)
    _extract_vault(tmp_path / "c.tar", tmp_path / "out")
    assert sorted(p.relative_to(tmp_path / "out").as_posix() for p in (tmp_path / "out").rglob("*")) == [
        "gocryptfs_cipher", "gocryptfs_cipher/gocryptfs.conf"]


def test_prerun_lays_out_the_scripts_plugins_directory_and_reuses_memoised_runs(tmp_path, monkeypatch):
    stem = "cap"
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / (stem + ".ps_at_dump.txt")).write_text("ps")
    (tmp_path / "gocryptfs_cipher").mkdir()
    with tarfile.open(corpus / (stem + ".containers.tar"), "w") as archive:
        archive.add(tmp_path / "gocryptfs_cipher", arcname="gocryptfs_cipher")
    monkeypatch.setattr(sys.modules[__name__], "CORPUS", corpus)
    monkeypatch.setattr(_capture_tool("mount_proof_userspace"), "daemon_pid", lambda ps, command: 7)

    class FakeVol:
        def __init__(self):
            self.calls = []

        def run(self, image, args, plugin_dirs=(PLUGINS,), symbols=None):
            self.calls.append((image, tuple(args), plugin_dirs, symbols))
            out = tmp_path / ("out-%d" % len(self.calls))
            out.mkdir()
            (out / "export.txt").write_text(" ".join(args))
            return [], out, subprocess.CompletedProcess(args, 0, stdout="[%d]" % len(self.calls), stderr="banner")

    vol = FakeVol()
    plugins = _prerun_mount_plugins(vol, stem, tmp_path / "sym", tmp_path / "work")
    assert plugins == tmp_path / "work" / "plugins"
    assert [c[0] for c in vol.calls] == [corpus / (stem + ".lime")] * 6
    assert {c[3] for c in vol.calls} == {tmp_path / "sym"}
    assert (plugins / "dm_dmsetup" / "export.txt").read_text() == " ".join(DMCRYPT_ARGS)
    assert (plugins / "gocryptfs" / "stdout.json").read_text() == "[6]"
    assert (plugins / "fscrypt" / "stderr.txt").read_text() == "banner"
    assert (tmp_path / "work" / "containers" / "gocryptfs_cipher").is_dir()


# --------------------------------------------------------------------------- C-PATCH1 (capture v2d)


PATCH_ROLES = ("hook", "int3", "control")
PATCHED_VERDICT = "patched"
#: |PssKB - smaps_rollup Pss| allowed: Pss of shared page-cache pages is 4096 / mapcount, and
#: mapcounts move between the guest's smaps_rollup read and the dump (measured: -6 kB on all 3).
PSS_TOLERANCE_KB = 8


def _patch_records(truth) -> dict:
    records = {r["role"]: r for r in truth.get("patched_code") or []}
    assert sorted(records) == sorted(PATCH_ROLES), sorted(records)
    return records


def _expected_patch(record) -> tuple:
    """``(PageVA, FileOffset, PatchedRanges, Bytes, Hexdump)`` of a patched sidecar record:
    ``differing_offsets`` are relative to ``patch_va`` and must be one contiguous run."""
    offsets = record["differing_offsets"]
    first, count = offsets[0], len(offsets)
    assert offsets == list(range(first, first + count)), offsets
    patch_va, page_va = int(record["patch_va"], 16), int(record["page_va"], 16)
    start = patch_va + first
    original = record["original_bytes_hex"][2 * first:2 * (first + count)]
    memory = record["memory_bytes_hex"][2 * first:2 * (first + count)]
    return (page_va, record["file_page_offset"], "%#x-%#x" % (start, start + count), count,
            "+%#x: %s -> %s" % (start - page_va, original, memory))


def _patched_code_rows(vols, tree, claim, symbol_dirs, stem):
    rows, _out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs,
                                          [PAGESHARING_PLUGIN, "--patched-code"])
    verdicts = {}
    for row in rows:
        verdicts[row["Verdict"]] = verdicts.get(row["Verdict"], 0) + 1
    print("C-PATCH1 %s %s: %d rows over every process, verdicts %s" % (
        _case_id(stem), tree, len(rows), sorted(verdicts.items())))
    return rows, truth


@pytest.mark.parametrize("stem", [STEM_V2D])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_PATCH1_hook_and_int3_give_the_exact_patched_bytes(tree, stem, vols, symbol_dirs, claim):
    claim("C-PATCH1", tree)
    rows, truth = _patched_code_rows(vols, tree, claim, symbol_dirs, stem)
    records = _patch_records(truth)
    patched = [r for r in rows if r["Verdict"] == PATCHED_VERDICT]
    for role in ("hook", "int3"):
        record = records[role]
        mine = [r for r in patched if r["PID"] == record["pid"]]
        got = [(r["PageVA"], r["FileOffset"], r["PatchedRanges"], r["Bytes"], r["Hexdump"]) for r in mine]
        print("C-PATCH1 %s %s pid %d: %s" % (role, tree, record["pid"], got))
        assert got == [_expected_patch(record)], role
        assert mine[0]["Path"] == record["binary"], role
    control = records["control"]
    assert control["differing_offsets"] == [] and control["pfn"] == control["page_cache_pfn"]
    assert [r for r in rows if r["PID"] == control["pid"]] == []
    others = sorted({r["PID"] for r in patched} - {records["hook"]["pid"], records["int3"]["pid"]})
    assert others == [], "patched rows outside the planted processes: %s" % others


@pytest.mark.parametrize("stem", [STEM_V2B, STEM_V2C])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_PATCH1_no_patched_page_without_a_planted_patch(tree, stem, vols, symbol_dirs, claim):
    claim("C-PATCH1", tree)
    rows, truth = _patched_code_rows(vols, tree, claim, symbol_dirs, stem)
    assert not truth.get("patched_code")
    patched = [(r["PID"], r["COMM"], r["Path"], r["PatchedRanges"]) for r in rows
               if r["Verdict"] == PATCHED_VERDICT]
    assert patched == []


@pytest.mark.parametrize("stem", [STEM_V2D])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_PATCH1_pss_matches_smaps_rollup(tree, stem, vols, symbol_dirs, claim):
    claim("C-PATCH1", tree)
    _tree(vols, tree, claim)
    _files, truth = _capture(stem)
    records = _patch_records(truth)
    pids = [str(records[role]["pid"]) for role in PATCH_ROLES]
    rows, _out, _res, _truth = _on_capture(vols, tree, claim, stem, symbol_dirs,
                                           [PAGESHARING_PLUGIN, "--pid", *pids])
    by_pid = {r["PID"]: r for r in rows}
    for role in PATCH_ROLES:
        record = records[role]
        row, kernel = by_pid[record["pid"]], record["smaps_rollup"]
        delta = row["PssKB"] - kernel["Pss"]
        print("C-PATCH1 %s %-7s pid %d: PssKB %d vs smaps_rollup Pss %d (delta %+d kB), "
              "PrivateDirtyKB %d vs %d" % (tree, role, record["pid"], row["PssKB"], kernel["Pss"],
                                           delta, row["PrivateDirtyKB"], kernel["Private_Dirty"]))
        assert abs(delta) <= PSS_TOLERANCE_KB, (role, delta)
        assert row["PrivateDirtyKB"] == kernel["Private_Dirty"], role
        assert row["PatchedCode"] == (0 if role == "control" else 1), role


# --------------------------------------------------------------------------- C-SIB3 (differential ranks)

#: The vol column of a MemDiver-side claim row (no vol runs; the claim is ``analysis.sibling_diff``).
NO_VOL_LABEL = "memdiver"
#: Members of a sibling group: the sidecar records of these roles (the dropbear / OpenSSH listener
#: and OpenSSH's monitors hold no ground-truth key; ``sibling_diff`` defaults to the same members).
SIB_MEMBER_ROLES = ("session", "daemon")
#: Measured 2026-11-13 (``sibling_diff_result`` defaults: module_relative + propagation for every
#: shape, frames=private, entropy over all members): the best rank of a candidate overlapping each
#: ground-truth key, the same in every member and in every member order. The published claim is
#: this table; v2c gocryptfs (11) is the one key outside the top 10.
SIB3_RANKS = {
    STEM_V2B: {"dropbear": {"mac_c2s": 5, "mac_s2c": 4},
               "gocryptfs": {"master_key": 5},
               "openssh": {"enc_c2s": 6, "enc_s2c": 2, "mac_c2s": 8, "mac_s2c": 7}},
    STEM_V2C: {"dropbear": {"mac_c2s": 6, "mac_s2c": 9},
               "gocryptfs": {"master_key": 11},
               "openssh": {"enc_c2s": 3, "enc_s2c": 7, "mac_c2s": 5, "mac_s2c": 2}},
}
#: How far a measured rank may move from its pin (either way) before the claim fails.
SIB3_RANK_SLACK = 1


def _sib_members(truth) -> dict:
    """``{group: [member pid, ...]}`` (ascending pid) of the sidecar's ``siblings[]``."""
    return {name: sorted(r["pid"] for r in records if r["role"] in SIB_MEMBER_ROLES)
            for name, records in _sib_groups(truth).items()}


def _sib3_member_ranks(payload, truth, members) -> dict:
    """``{secret: [best rank of each member, ascending pid]}``, None where no candidate overlaps the
    key. Ground truth only SCORES: it is read after the differential has ranked its candidates."""
    from tests.test_sibling_diff_corpus import _best_ranks
    by_pid = {r["pid"]: r for r in truth["siblings"]}
    best = _best_ranks(payload, by_pid)
    secrets = sorted({frame["secret"] for pid in members for frame in by_pid[pid]["frames"]})
    return {secret: [best.get((pid, secret)) for pid in sorted(members)] for secret in secrets}


def _sib3_group_rank(member_ranks: dict) -> dict:
    """``{secret: worst member's best rank}`` (None when a member's key is not covered at all)."""
    return {secret: None if None in ranks else max(ranks) for secret, ranks in member_ranks.items()}


def _sib3_rank_drift(measured: dict, pinned: dict, slack: int = SIB3_RANK_SLACK) -> list:
    """Report measured ranks outside the allowed distance from their references."""
    drift = []
    for group, secrets in sorted(pinned.items()):
        for secret, pin in sorted(secrets.items()):
            got = measured.get(group, {}).get(secret)
            if got is None or abs(got - pin) > slack:
                drift.append((group, secret, got, pin))
    return drift


def _sib3_ranks_of_order(files, truth, members, order, case_dir: Path) -> dict:
    """One ``sibling_diff_result`` (defaults) over *order* -> per-member ranks of each secret."""
    from memdiver.app.tools_sibling_diff import sibling_diff_result
    started = time.monotonic()
    payload = sibling_diff_result(str(files[".lime"]), str(files[".isf.json"]), pids=list(order),
                                  case_dir=str(case_dir)).payload
    assert [m["pid"] for m in payload["members"]] == list(order)
    assert payload["regime"]["regime"] == "module_relative" and payload["propagate"] is True
    ranks = _sib3_member_ranks(payload, truth, members)
    print("C-SIB3 %s order %s (%s) %.1fs: %s" % (payload["group"]["shape"], list(order),
                                                 payload["regime"]["reason"], time.monotonic() - started,
                                                 ranks))
    return ranks


@pytest.mark.parametrize("stem", [STEM_V2B, STEM_V2C])
def test_C_SIB3_differential_ranks_the_ground_truth_keys_without_ground_truth(stem, claim, request,
                                                                                tmp_path):
    claim("C-SIB3", "stock")
    request.node.user_properties.append(("vol", NO_VOL_LABEL))  # MemDiver-side: no vol tree
    files, truth = _capture(stem)
    measured = {}
    for group, members in sorted(_sib_members(truth).items()):
        in_order = _sib3_ranks_of_order(files, truth, members, members, tmp_path / group)
        permuted = _sib3_ranks_of_order(files, truth, members, members[::-1], tmp_path / (group + "-r"))
        assert permuted == in_order, (group, in_order, permuted)  # member order changes no rank
        measured[group] = _sib3_group_rank(in_order)
        print("C-SIB3 %s %-9s ranks %s (pinned %s)" % (_case_id(stem), group, measured[group],
                                                      SIB3_RANKS[stem][group]))
    assert _sib3_rank_drift(measured, SIB3_RANKS[stem]) == []


def test_sib3_rank_pins_allow_the_slack_and_nothing_more():
    pinned = {"g": {"a": 5, "b": 11}}
    assert _sib3_rank_drift({"g": {"a": 6, "b": 10}}, pinned) == []
    assert _sib3_rank_drift({"g": {"a": 7, "b": 11}}, pinned) == [("g", "a", 7, 5)]
    assert _sib3_rank_drift({"g": {"a": 3, "b": 11}}, pinned) == [("g", "a", 3, 5)]
    assert _sib3_rank_drift({"g": {"a": 5}}, pinned) == [("g", "b", None, 11)]
    assert _sib3_group_rank({"a": [4, 5], "b": [2, None]}) == {"a": 5, "b": None}


# --------------------------------------------------------------------------- C-SIB4 (held-out synthesis)

SIB4_GROUPS = ("gocryptfs", "dropbear", "openssh")
#: How each group's key is proven: the vault file from the image's page cache, or memory alone.
SIB4_PROOF_CLASS = {"gocryptfs": "artefact (gocryptfs-gcm on the page-cache vault)",
                    "dropbear": "memory-only", "openssh": "memory-only"}
MEMORY_ONLY_ORACLES = ("oracle:derived-state", "oracle:packet-residue")
SIB4_ORACLE_BUDGET = "600"


@pytest.fixture(scope="session")
def sib4(tmp_path_factory, symbol_dirs):
    """Session memo of C-SIB4: page-cache vault samples, ``.mdview`` views and the synthesized
    plugins (per tree), so every plugin is synthesized once and proven on as many rows as use it."""
    return {"work": tmp_path_factory.mktemp("sib4"), "symbols": symbol_dirs, "memo": {}}


def _sib4_memo(sib4, key, make):
    if key not in sib4["memo"]:
        sib4["memo"][key] = make()
    return sib4["memo"][key]


def _launch_args(vol: Vol) -> dict:
    """``synthesize_vol3_plugin``'s launcher parameters naming one gate tree."""
    if len(vol.argv) == 2:  # [interpreter, vol.py]
        return {"vol_bin": vol.argv[1], "vol_python": vol.argv[0]}
    return {"vol_bin": vol.argv[0]}


def _sib4_tree(vols, tree, claim, stems) -> Vol:
    """The tree (skip / strict fail as ``_tree``), the captures present, and the vol version recorded."""
    vol = _tree(vols, tree, claim)
    for stem in stems:
        _capture(stem)
        if not (CORPUS / (stem + ".meta.json")).is_file():
            _corpus_missing("MEMDIVER_SECRETS_CORPUS capture %s not present (needs %s.meta.json)" % (stem, stem))
    vol.run(_capture(stems[0])[0][".lime"], ["frameworkinfo.FrameworkInfo"])
    claim.version(vol.version)
    return vol


def _sib4_vault(sib4, vols, stem: str, pid: int) -> Path:
    """The gocryptfs daemon's vault, recovered from the image's OWN page cache (product helper,
    stock vol, private cache): an oracle input, the same for every tree."""
    from memdiver.app.image_vault_sample import make_vol_runner, vault_sample_from_image
    from tests.test_image_vault_sample_corpus import _listing_cached
    work = sib4["work"] / "vaults" / _case_id(stem)
    files, _truth = _capture(stem)
    run = _sib4_memo(sib4, ("runner", stem), lambda: _listing_cached(make_vol_runner(
        files[".lime"], files[".isf.json"], work, work / "cache", vol_bin=_launch_args(vols["stock"])["vol_bin"])))
    sample, meta = _sib4_memo(sib4, ("vault", stem, pid), lambda: vault_sample_from_image(
        files[".lime"], files[".isf.json"], pid, "gocryptfs", out_dir=work, cache_path=work / "cache",
        runner=run))
    assert sample is not None, meta
    return sample


def _sib4_views(sib4, pids) -> list:
    from tests.test_vol3_synth_pointer_path_corpus import _views
    work = sib4["work"] / "views"
    work.mkdir(exist_ok=True)
    return _views(work, pids)


def _sib4_gocryptfs_plugin(sib4, vols, vol: Vol, held: int) -> dict:
    """Learn on the two other v2b daemons (their keys + vaults), prove ``--pid held`` in the full
    image with ITS page-cache vault (``_synth_verify_full_image`` under this tree)."""
    from memdiver.services import synthesize_vol3_plugin
    from tests.test_image_vault_sample_corpus import DAEMONS
    truth = {r["pid"]: r["gocryptfs"] for r in _capture(STEM_V2B)[1]["siblings"] if r["group"] == "gocryptfs"}
    learned = [pid for pid in DAEMONS["v2b"] if pid != held]
    case = sib4["work"] / vol.name / ("gocryptfs-%d" % held)
    case.mkdir(parents=True, exist_ok=True)
    return synthesize_vol3_plugin(
        dump_paths=_sib4_views(sib4, learned), name="memdiver_sib4_gocryptfs_%s_%d" % (vol.name, held),
        key_hex=[truth[pid]["master_key_hex"] for pid in learned], oracle_kind=ORACLE_KIND,
        oracle_sample_path=[str(_sib4_vault(sib4, vols, STEM_V2B, pid)) for pid in learned],
        case_dir=str(case), prove_pids=[held], full_image_sample=str(_sib4_vault(sib4, vols, STEM_V2B, held)),
        **_launch_args(vol))


def _sib4_ssh_plugin(sib4, vol: Vol, group: str) -> dict:
    """ONE multi-key plugin (``keys_kind="ssh"``, 4 labels) learned on 3 v2b sessions, proven on
    the 4th in the full image (``_synth_verify_full_image`` under this tree)."""
    from memdiver.services import synthesize_vol3_plugin
    from tests.test_vol3_synth_multikey_corpus import HELD, LEARN, SSH_KINDS, _in_memory
    held = HELD[group]
    keys = [{"label": kind, "key_hex": [_in_memory(STEM_V2B, group, p, kind) for p in LEARN[group]],
             "full_image_key_hex": _in_memory(STEM_V2B, group, held, kind)} for kind in SSH_KINDS]
    case = sib4["work"] / vol.name / group
    case.mkdir(parents=True, exist_ok=True)
    return synthesize_vol3_plugin(
        dump_paths=_sib4_views(sib4, LEARN[group]), name="memdiver_sib4_%s_%s" % (group, vol.name),
        keys=keys, keys_kind="ssh", case_dir=str(case), verify_on=(), prove_pids=[held],
        symbol_dirs=[str(sib4["symbols"](STEM_V2B))], **_launch_args(vol))


def _sib4_plugin(sib4, vols, vol: Vol, group: str, held=None) -> dict:
    """Synthesize once per (tree, group[, held-out daemon]) and session."""
    started = time.monotonic()
    make = ((lambda: _sib4_gocryptfs_plugin(sib4, vols, vol, held)) if group == "gocryptfs"
            else (lambda: _sib4_ssh_plugin(sib4, vol, group)))
    result = _sib4_memo(sib4, ("plugin", vol.name, group, held), make)
    print("C-SIB4 %s %s%s: plugin ready in %.1fs (memoised after the first row)" % (
        vol.name, group, "" if held is None else " held-out %d" % held, time.monotonic() - started))
    return result


def _sib4_run_plugin(vol: Vol, sib4, stem: str, result: dict, args: list) -> list:
    """The synthesized plugin under this tree's real vol on a full image (private cache)."""
    target = "%s.%s" % (result["recipe"]["name"], result["recipe"]["class_name"])
    rows, _out, _res = vol.run(_capture(stem)[0][".lime"], [target, *args],
                               plugin_dirs=(PLUGINS, Path(result["plugin_dir"])), symbols=sib4["symbols"](stem),
                               env={"PYTHONDONTWRITEBYTECODE": "1"})
    return rows


def _assert_sib4_gocryptfs_held_out(result: dict, held: int) -> None:
    from tests.test_image_vault_sample_corpus import _assert_held_out_proven
    truth = {r["pid"]: r["gocryptfs"] for r in _capture(STEM_V2B)[1]["siblings"] if r["group"] == "gocryptfs"}
    _assert_held_out_proven(result, held, {"v2b": truth})  # held_out, pid_scope process, page-cache sample
    verdict = result["verdicts"][-1]
    assert {hit["proven"] for hit in verdict["proven_hits"]} == {PROVEN}, verdict["proven_hits"]
    print("C-SIB4 gocryptfs v2b held-out %d: proven, held_out %s, %s" % (
        held, verdict["held_out"], SIB4_PROOF_CLASS["gocryptfs"]))


def _assert_sib4_ssh_held_out(result: dict, group: str) -> None:
    from tests.test_vol3_synth_multikey_corpus import EXPECTED, HELD, SSH_KINDS
    assert result["keys"]["labels"] == list(SSH_KINDS) and result["keys"]["refused"] == {}
    (verdict,) = [v for v in result["verdicts"] if v.get("pid") == HELD[group]]
    assert verdict["proven"] and verdict["held_out"] and verdict["pid_scope"] == "process", verdict
    for kind in SSH_KINDS:
        label = verdict["labels"][kind]
        expected = "oracle:" + EXPECTED[group][kind].split(":")[0]
        print("C-SIB4 %s v2b held-out %d %s: %s (%s)" % (group, HELD[group], kind, label["oracles"],
                                                       SIB4_PROOF_CLASS[group]))
        assert label["proven"] and label["oracles"] == [expected], (kind, label)
        assert expected in MEMORY_ONLY_ORACLES


@pytest.mark.parametrize("impl", SIB4_GROUPS)
@pytest.mark.parametrize("stem", [STEM_V2B])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB4_learned_on_siblings_proves_the_unseen_sibling(tree, stem, impl, vols, sib4, claim):
    claim("C-SIB4", tree)
    vol = _sib4_tree(vols, tree, claim, [stem])
    if impl != "gocryptfs":
        _assert_sib4_ssh_held_out(_sib4_plugin(sib4, vols, vol, impl), impl)
        return
    from tests.test_image_vault_sample_corpus import DAEMONS
    for held in DAEMONS["v2b"]:  # 3 rotations: learn on 2 daemons, prove the third
        _assert_sib4_gocryptfs_held_out(_sib4_plugin(sib4, vols, vol, impl, held), held)


def _assert_sib4_cross_gocryptfs(vol: Vol, sib4, vols, result: dict) -> None:
    from tests.test_image_vault_sample_corpus import DAEMONS
    pid = DAEMONS["v2c"][0]
    key = next(r["gocryptfs"]["master_key_hex"] for r in _capture(STEM_V2C)[1]["siblings"] if r["pid"] == pid)
    rows = _sib4_run_plugin(vol, sib4, STEM_V2C, result, [
        "--pid", str(pid), "--oracle-sample", str(_sib4_vault(sib4, vols, STEM_V2C, pid))])
    proven = [r for r in rows if r["Proven"] == PROVEN]
    print("C-SIB4 gocryptfs v2b -> v2c %d: %d proven row(s), %s" % (pid, len(proven), SIB4_PROOF_CLASS["gocryptfs"]))
    assert proven and all(r["KeyHex"] == key and r["Scope"] == "process:%d" % pid for r in proven), proven


def _assert_sib4_cross_ssh(vol: Vol, sib4, result: dict, group: str) -> None:
    from tests.test_vol3_synth_multikey_corpus import V2C_PIDS, _check
    pids = V2C_PIDS[group]
    rows = _sib4_run_plugin(vol, sib4, STEM_V2C, result,
                            ["--pid", *map(str, pids), "--oracle-budget", SIB4_ORACLE_BUDGET])
    for pid in pids:  # every label proven, memory-only, under its own label, = the v2c sidecar key
        _check(rows, STEM_V2C, group, pid)
    oracles = sorted({r["Proven"] for r in rows if r["Proven"].startswith("oracle:")})
    print("C-SIB4 %s v2b -> v2c %s: 4/4 labels proven each, oracles %s (%s)" % (
        group, list(pids), oracles, SIB4_PROOF_CLASS[group]))
    assert oracles and all(o in MEMORY_ONLY_ORACLES for o in oracles), oracles


@pytest.mark.parametrize("impl", SIB4_GROUPS)
@pytest.mark.parametrize("stem", [(STEM_V2B, STEM_V2C)])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB4_plugin_learned_in_one_image_proves_another(tree, stem, impl, vols, sib4, claim):
    claim("C-SIB4", tree)
    vol = _sib4_tree(vols, tree, claim, list(stem))
    if impl == "gocryptfs":  # the rotation that learned on v2b's first two daemons
        from tests.test_image_vault_sample_corpus import DAEMONS
        _assert_sib4_cross_gocryptfs(vol, sib4, vols, _sib4_plugin(sib4, vols, vol, impl, DAEMONS["v2b"][-1]))
    else:
        _assert_sib4_cross_ssh(vol, sib4, _sib4_plugin(sib4, vols, vol, impl), impl)




# --------------------------------------------------------------------------- C-MSL5 (R14)

#: (name, subject pid, the sibling group its share classes are relative to) on capture v2b.
MSL5_SUBJECTS = (("openssh", 11794, (11794, 11892, 11848, 11948)),
                 ("dropbear", 11642, (11642, 11653, 11664, 11675)))
MSL5_SHARE_COLUMNS = ["ShareClass", "FirstPFN", "ShareFlags"]


@pytest.fixture(scope="session")
def msl5_extracts(tmp_path_factory):
    """``(views, {(name, algo): .msl})``: each subject extracted twice (BLAKE3, SHA-256)."""
    from memdiver.app.tools_image import image_extract_process_result
    from memdiver.core.image.context import file_sha256
    from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
    from memdiver.msl.enums import HashAlgo
    from memdiver.msl.writer import default_hash_algo

    files, _truth = _capture(STEM_V2B)
    sha = file_sha256(files[".lime"])
    profile = ProfileRef(str(files[".isf.json"]), sha256=file_sha256(files[".isf.json"]),
                         origin="explicit")
    out = tmp_path_factory.mktemp("msl5")
    views = {pid: ViewDescriptor(str(files[".lime"]), sha, ViewKind.PROCESS, pid=pid,
                                 profile=profile).write(out / ("%d.mdview" % pid))
             for _n, _p, group in MSL5_SUBJECTS for pid in group}
    made = {}
    for name, pid, group in MSL5_SUBJECTS:
        for algo in ("blake3", "sha256"):
            target = out / ("%s.%d.%s.msl" % (name, pid, algo))
            with default_hash_algo(HashAlgo.SHA256 if algo == "sha256" else HashAlgo.BLAKE3):
                payload = image_extract_process_result(str(views[pid]), str(target),
                                                       share_pids=list(group)).payload
            assert payload["share_classes"]["member_pids"] == list(group), payload
            made[(name, algo)] = target
    return views, made


def _msl5_per_page(pages):
    """``{va: (class, pfn, smear, possibly_shared)}`` per 4 KiB page of frames.py records."""
    found = {}
    for page in pages:
        for i in range(max(page.length // 4096, 1)):
            found[page.va + i * 4096] = (page.share_class, None if page.pfn is None else page.pfn + i,
                                         bool(page.smear_conflict), bool(page.possibly_shared))
    return found


def _msl5_intervals(runs):
    merged = []
    for va, length in sorted((r[0], r[1]) for r in runs):
        if merged and merged[-1][1] == va:
            merged[-1][1] = va + length
        else:
            merged.append([va, va + length])
    return merged


def test_C_MSL5_share_class_block_round_trips_frames_py_losslessly(msl5_extracts, claim):
    """Library half: block == frames.py page for page; private frames from the .msl == view."""
    claim("C-MSL5", "stock")
    from memdiver.core.dump_source import open_dump
    from memdiver.core.image.context import image_context_for
    from memdiver.core.image.msl_private_frames import private_frame_source_from_msl
    from memdiver.core.image.page_sharing import classify_processes
    from memdiver.core.image.private_frames import restrict_to_private_frames
    from memdiver.core.image.sources import Vol3LayerSource
    from memdiver.msl.integrity import verify_chain
    from memdiver.msl.reader import MslReader
    from memdiver.msl.share_classes import expand_pages

    views, made = msl5_extracts
    for name, pid, group in MSL5_SUBJECTS:
        sources = [Vol3LayerSource(views[p]) for p in group]
        for src in sources:
            src.open()
        try:
            image_ctx = image_context_for(sources[0].descriptor, Path(sources[0].path))
            truth = classify_processes(image_ctx, list(group))
            expected = _msl5_per_page(p for p in truth.classification.pages if p.member == pid)
            with MslReader(made[(name, "blake3")]) as reader:
                share_map = reader.share_classes()
                report = verify_chain(reader)
            assert report.valid and [s.verified for s in report.segments] == [True], name
            got = {p.va: (p.share_class, p.pfn, "smear_conflict" in p.flags,
                          "possibly_shared" in p.flags) for p in expand_pages(share_map)}
            assert share_map.subject_pid == pid and share_map.member_pids == group, name
            assert got == expected, (name, len(got), len(expected))
            wrapped, _report = restrict_to_private_frames(sources)
            view_private = _msl5_intervals(wrapped[group.index(pid)].captured_runs())
            with open_dump(made[(name, "blake3")]) as msl:
                msl_private = _msl5_intervals(private_frame_source_from_msl(msl).captured_runs())
            assert msl_private == view_private and msl_private, name
        finally:
            for src in sources:
                src.close()


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL5_stock_vol_reads_the_block_and_verifies(tree, vols, msl5_extracts, claim):
    """msl.info / msl.verify valid (EoC FileHash over the capture, segment verified on its
    own); msl.pagemap gains the 3 share columns and its pages match the block; a stock
    scanner (regexscan) reads the file."""
    claim("C-MSL5", tree)
    vol = _tree(vols, tree, claim)
    from memdiver.msl.reader import MslReader
    from memdiver.msl.share_classes import expand_pages

    _views, made = msl5_extracts
    for (name, algo), msl in sorted(made.items()):
        info = {r["Variable"]: r["Value"] for r in vol.run(msl, ["msl.info"])[0]}
        assert info["Integrity"].startswith("valid"), (name, algo, info["Integrity"])
        verify = vol.run(msl, ["msl.verify"])[0]
        assert [r["Result"] for r in verify if r["Type"] == "verdict"] == ["valid"], (name, algo)
        assert [r["Result"] for r in verify if r["Type"] == "extension segment"] == ["verified"]
        summary = {r["Type"]: r["Result"] for r in verify if r["Scope"] == "summary"}
        assert summary["EoC FileHash"] == "ok" and summary["extension segments"] == "1/1 verified"
        pagemap = vol.run(msl, ["msl.pagemap"])[0]
        assert all(c in pagemap[0] for c in MSL5_SHARE_COLUMNS), (name, algo)
        with MslReader(msl) as reader:
            share_map = reader.share_classes()
        by_class, rows = {}, {}
        for page in expand_pages(share_map):
            by_class[page.share_class] = by_class.get(page.share_class, 0) + 1
        for row in pagemap:
            rows[row["ShareClass"]] = rows.get(row["ShareClass"], 0) + row["Pages"]
        assert rows == by_class, (name, algo)
        hits = vol.run(msl, ["regexscan.RegExScan", "--pattern", "SSH-2\\.0-"])[0]
        assert hits, (name, algo)
    claim.version(vol.version)


def test_C_MSL5_bare_vol_skips_or_verifies_the_segment(vols, msl5_extracts, claim):
    """No MemDiver, no blake3: the slim reader stacks both files and skips the block; with a
    SHA-256 chain it verifies the segment with hashlib and shows the same pagemap as stock."""
    claim("C-MSL5", "bare")
    bare, stock = _tree(vols, "bare", claim), _tree(vols, "stock", claim)
    _views, made = msl5_extracts
    for (name, algo), msl in sorted(made.items()):
        bare_map = bare.run(msl, ["msl.pagemap"])[0]
        stock_map = stock.run(msl, ["msl.pagemap"])[0]
        if algo == "sha256":
            assert bare_map == stock_map, name
            verify = bare.run(msl, ["msl.verify"])[0]
            assert [r["Result"] for r in verify if r["Type"] == "verdict"] == ["valid"], name
        else:  # BLAKE3 segment unverifiable here: never presented, base columns only
            assert not any(c in bare_map[0] for c in MSL5_SHARE_COLUMNS), name
            assert sum(r["Pages"] for r in bare_map) == sum(r["Pages"] for r in stock_map)
        assert bare.run(msl, ["regexscan.RegExScan", "--pattern", "SSH-2\\.0-"])[0] == \
            stock.run(msl, ["regexscan.RegExScan", "--pattern", "SSH-2\\.0-"])[0], (name, algo)
    claim.version(bare.version)


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_MSL5_tampered_segment_is_detected_and_never_presented(tree, vols, msl5_extracts,
                                                                 claim, tmp_path):
    """One flipped byte in the share-class payload: msl.verify says tampered (the segment
    FAILED, the capture chain and EoC FileHash still ok) and msl.pagemap drops the columns."""
    claim("C-MSL5", tree)
    vol = _tree(vols, tree, claim)
    from memdiver.msl.reader import MslReader

    _views, made = msl5_extracts
    source = made[("dropbear", "blake3")]
    with MslReader(source) as reader:
        eoc = [h for h, _ in reader.iter_blocks() if h.block_type == 0x0FFF][0]
    raw = bytearray(source.read_bytes())
    raw[eoc.file_offset + eoc.block_length + 0x50 + 0x200] ^= 0x01  # inside the payload
    tampered = tmp_path / "dropbear.segtampered.msl"
    tampered.write_bytes(bytes(raw))
    verify = vol.run(tampered, ["msl.verify"])[0]
    summary = {r["Type"]: r["Result"] for r in verify if r["Scope"] == "summary"}
    assert summary["verdict"] == "tampered" and summary["extension segments"] == "0/1 verified"
    assert summary["hash chain"] == "ok" and summary["EoC FileHash"] == "ok"
    assert [r["Result"] for r in verify if r["Type"] == "extension segment"] == ["FAILED"]
    pagemap = vol.run(tampered, ["msl.pagemap"])[0]
    assert not any(c in pagemap[0] for c in MSL5_SHARE_COLUMNS)
    claim.version(vol.version)


# --------------------------------------------------------------------------- C-REF1 (the referee scores honestly)

REF1_SHIFTED_KEY_OFFSET = ("\"key_offset\": 64", "\"key_offset\": 72")
REF1_VAULT = "gocryptfs_cipher"


def _ref1_referee(vols, claim, *args, **kwargs) -> dict:
    """``referee_result(...).payload``; a missing stock launcher fails strict runs (as ``_tree``)."""
    from memdiver.app.tools_vol3_referee import referee_result
    from memdiver.core.service_errors import CapabilityError
    _tree(vols, "stock", claim)
    try:
        return referee_result(*args, **kwargs).payload
    except CapabilityError as exc:
        if exc.code == "vol3.referee.no_launcher":
            pytest.skip("no stock vol launcher (%s)" % TREE_ENV["stock"])
        raise


def _ref1_trees(payload: dict, vols) -> None:
    """Every record is one (capture, tree); the trees are exactly the gate's present ones."""
    assert {r["tree"] for r in payload["captures"]} == {n for n in TREES if n in vols}, payload["summary"]


@pytest.fixture(scope="session")
def ref1_vault(tmp_path_factory):
    """Only the gocryptfs vault of the v2b ``containers.tar``: the sample plugin's oracle sample."""
    _capture(STEM_V2B)
    tar_path = CORPUS / (STEM_V2B + ".containers.tar")
    if not tar_path.is_file():
        _corpus_missing("%s not present" % tar_path.name)
    dest = tmp_path_factory.mktemp("ref1-vault")
    with tarfile.open(tar_path) as archive:
        members = [m for m in archive.getmembers()
                   if m.name == REF1_VAULT or m.name.startswith(REF1_VAULT + "/")]
        archive.extractall(dest, members=members, filter="data")
    return dest / REF1_VAULT


def _ref1_gocryptfs_spec(vault_dir: Path, truth) -> dict:
    from memdiver.engine.vol3_referee_specs import BUILTIN_SPECS
    """The spec of the daemon that holds the vault's key: the capture's ``ps_at_dump`` mount daemon."""
    pid = None
    for line in (CORPUS / (STEM_V2B + ".ps_at_dump.txt")).read_text().splitlines():
        parts = line.split(None, 7)
        if len(parts) == 8 and parts[1].isdigit() and parts[7].startswith("/usr/bin/gocryptfs"):
            pid = int(parts[1])
            break
    assert pid is not None, "no gocryptfs daemon in ps_at_dump"
    spec = dict(BUILTIN_SPECS[SAMPLE_PLUGIN])
    spec["plugin_args"] = ["--pid", str(pid), "--oracle-sample", str(vault_dir)]
    return spec


@pytest.mark.parametrize("plugin", ["dmcrypt", "gocryptfs-right", "gocryptfs-shifted"])
def test_C_REF1_referee_scores_right_plugins_one_and_a_wrong_one_zero(plugin, vols, ref1_vault,
                                                                       claim, tmp_path):
    """The referee agrees with the gate (dmcrypt on the 4level capture: recall 1.0, 0 false rows),
    gives the sample plugin on v2b recall 1.0 (positive control), and a copy with its key offset
    shifted by 8 bytes recall 0.0 with ``exit ok`` and no exception (it runs, it finds nothing)."""
    claim("C-REF1", "stock")
    from memdiver.engine.vol3_referee import claim_check
    if plugin == "dmcrypt":
        _files, truth = _capture(STEM_4LEVEL)
        payload = _ref1_referee(vols, claim, "linux.dmcrypt", str(CORPUS), capture_filter=[STEM_4LEVEL])
        expected = len(truth["dmcrypt"])
        assert expected >= 3 and claim_check(payload) == []
        for record in payload["captures"]:
            assert (record["expected"], record["true_positives"], record["false_rows"]) == (
                expected, expected, 0), record["tree"]
            assert record["recall"] == 1.0 and record["exit_status"] == "ok", record["tree"]
    else:
        _files, truth = _capture(STEM_V2B)
        spec = _ref1_gocryptfs_spec(ref1_vault, truth)
        target = SAMPLE_PLUGIN
        if plugin == "gocryptfs-shifted":
            source = (SAMPLE_PLUGINS / "memdiver_gocryptfs.py").read_text()
            assert source.count(REF1_SHIFTED_KEY_OFFSET[0]) == 1
            target = tmp_path / "wrong_gocryptfs.py"
            target.write_text(source.replace(*REF1_SHIFTED_KEY_OFFSET))
        payload = _ref1_referee(vols, claim, str(target), str(CORPUS), spec, capture_filter=[STEM_V2B],
                                allow_plugin_files=True)
        problems = claim_check(payload)
        for record in payload["captures"]:
            assert record["exit_status"] == "ok", (record["tree"], record["stderr_tail"])
            assert record["expected"] == 1
            if plugin == "gocryptfs-right":
                assert record["recall"] == 1.0 and record["false_rows"] == 0, record["tree"]
            else:
                assert record["recall"] == 0.0, record["tree"]
        assert (problems == []) if plugin == "gocryptfs-right" else (
            problems and all("recall 0.0" in p for p in problems)), problems
    _ref1_trees(payload, vols)
    print("C-REF1 %s\n%s" % (plugin, payload["table"]))
    claim.version(vols["stock"].version)


# --------------------------------------------------------------------------- C-ROB1 (robustness matrix, public subset)

#: The public reference captures (v1 4-level, v1 LA57, v2b, v2c, v2d, v2e): the matrix's negative controls
#: come from their sidecars' feature lists. The ~20-image corpus is not public; see COMPATIBILITY.md.
ROB1_STEMS = {"v1": STEM_4LEVEL, "v1-la57": STEM_LA57, "v2b": STEM_V2B, "v2c": STEM_V2C, "v2d": STEM_V2D, "v2e": STEM_V2E}
ROB1_TIMEOUT_S = 900


def _rob1_module():
    import importlib.util
    spec = importlib.util.spec_from_file_location("vol3_matrix", REPO / "scripts" / "vol3_matrix.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["vol3_matrix"] = module
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_ROB1_every_cell_passes_or_names_its_refusal(tree, vols, tmp_path, claim):
    """Require a pass or a named refusal in every plugin matrix cell.

    A negative-control capture must not yield a proof for an absent feature.
    """
    claim("C-ROB1", tree)
    vol = _tree(vols, tree, claim)
    for stem in ROB1_STEMS.values():
        _capture(stem)
    matrix = _rob1_module()
    images = matrix.discover_references(CORPUS, ROB1_STEMS)
    assert len(images) == len(ROB1_STEMS), [i.stem for i in images]
    launcher = matrix.sub.resolve_launcher(**_launch_args(vol))
    store = matrix.ResultStore(tmp_path / "results.json")
    runner = matrix.make_runner({tree: launcher}, tmp_path / "work", ROB1_TIMEOUT_S)
    matrix.run_matrix([tree], images, matrix.DEFAULT_PLUGINS, runner, store, workers=2)
    cells = list(store.cells.values())
    matrix.apply_row_floor(cells, matrix.DEFAULT_PLUGINS)
    print("C-ROB1 %s\n%s" % (tree, matrix.render_markdown(cells, matrix.DEFAULT_PLUGINS)))
    assert len(cells) == len(images) * len(matrix.DEFAULT_PLUGINS)
    bad = [(c["label"], c["plugin"], c["status"], c["note"]) for c in cells
           if c["status"] not in (matrix.PASS, matrix.REFUSAL)]
    assert bad == []
    assert all(c["note"] for c in cells if c["status"] == matrix.REFUSAL)  # a refusal is named
    by_feature = {p.name: p.feature for p in matrix.DEFAULT_PLUGINS}
    features = {i.stem: i.features for i in images}
    leaked = [(c["label"], c["plugin"], c["proven"]) for c in cells
              if c["proven"] and by_feature[c["plugin"]] not in features[c["image"]]]
    assert leaked == []
    claim.version(vol.version)


# --------------------------------------------------------------------------- C-SIB5 (the vol plugin)

SIBLING_DIFF_PLUGIN = "memdiver.sibling_diff.SiblingDiff"
#: sidecar group -> the ``--comm`` that selects it (OpenSSH's daemon is ``sshd``).
SIB5_COMMS = {"dropbear": "dropbear", "openssh": "sshd", "gocryptfs": "gocryptfs"}
#: Measured 2026-11-14: on v2c, ``--comm gocryptfs`` selects four members (the three daemons the sidecar
#: records plus PID 9930, a fourth gocryptfs process), and the master key ranks 8; the library gives the
#: same 8 for that selection. C-SIB3 passes ``pids=`` the three recorded daemons and ranks it 11. So this
#: is a member-selection difference, not plugin-vs-library: this cell is pinned to 8, not to the C-SIB3 11.
SIB5_RANK_OVERRIDES = {(STEM_V2C, "gocryptfs"): {"master_key": 8}}
#: ``{(claim, case): {tree: value}}`` of this session: the second tree compares with the first.
_ACROSS_TREES: dict = {}


def _assert_same_across_trees(claim_id: str, case, tree: str, value) -> None:
    """Record the result from *tree*. Compare the results once both trees run."""
    seen = _ACROSS_TREES.setdefault((claim_id, case), {})
    seen[tree] = value
    if len(seen) == 2:
        assert seen["stock"] == seen["alt"], (claim_id, case)


def _sib5_ranked_rows(rows, members) -> list:
    """``[(rank, pid, va, length)]`` of the plugin's ranked (not ``L<n>`` long-term) member rows."""
    return sorted((int(r["Rank"]), r["PID"], r["VA"], r["Length"]) for r in rows
                  if r["PID"] in members and str(r["Rank"]).isdigit())


def _sib5_group_rank(ranked, truth, members) -> dict:
    """``{secret: worst member's best rank}``: the best rank of a row overlapping each ground-truth
    key (32 bytes) in each member, scored as the C-SIB3 table is (ground truth only scores)."""
    by_pid = {r["pid"]: r for r in truth["siblings"]}
    best = {}
    for rank, pid, va, length in ranked:
        for frame in by_pid[pid]["frames"]:
            key_va = int(frame["va"], 16)
            if va < key_va + 32 and key_va < va + length:
                best[(pid, frame["secret"])] = min(best.get((pid, frame["secret"]), rank), rank)
    secrets = sorted({f["secret"] for pid in members for f in by_pid[pid]["frames"]})
    return _sib3_group_rank({s: [best.get((pid, s)) for pid in sorted(members)] for s in secrets})


@pytest.mark.parametrize("stem", [STEM_V2B, STEM_V2C])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB5_vol_plugin_sibling_diff_reproduces_the_sib3_ranks(tree, stem, vols, symbol_dirs, claim):
    claim("C-SIB5", tree)
    _tree(vols, tree, claim)
    _files, truth = _capture(stem)
    for group, members in sorted(_sib_members(truth).items()):
        started = time.monotonic()
        rows, _out, _res, _truth = _on_capture(vols, tree, claim, stem, symbol_dirs,
                                               [SIBLING_DIFF_PLUGIN, "--comm", SIB5_COMMS[group]])
        assert not any("refused" in r for r in rows), rows[:1]
        ranked = _sib5_ranked_rows(rows, members)
        measured = _sib5_group_rank(ranked, truth, members)
        pinned = SIB5_RANK_OVERRIDES.get((stem, group), SIB3_RANKS[stem][group])
        print("C-SIB5 %s %s %-9s %d rows %.1fs ranks %s (pinned %s)" % (
            _case_id(stem), tree, group, len(ranked), time.monotonic() - started, measured, pinned))
        assert _sib3_rank_drift({group: measured}, {group: pinned}) == []
        _assert_same_across_trees("C-SIB5", (stem, group), tree, ranked)  # both trees: the same rows


def test_sib5_group_rank_scores_the_worst_member():
    truth = {"siblings": [{"pid": 1, "frames": [{"secret": "k", "va": "0x1000"}]},
                          {"pid": 2, "frames": [{"secret": "k", "va": "0x2000"}]}]}
    ranked = [(3, 1, 0x1000, 16), (7, 2, 0x1F00, 0x200), (2, 2, 0x5000, 16)]
    assert _sib5_group_rank(ranked, truth, [1, 2]) == {"k": 7}
    assert _sib5_group_rank(ranked[:1], truth, [1, 2]) == {"k": None}
    assert _sib5_ranked_rows([{"PID": 1, "Rank": "L1", "VA": 1, "Length": 1},
                              {"PID": 9, "Rank": "1", "VA": 1, "Length": 1},
                              {"PID": 1, "Rank": "2", "VA": 5, "Length": 6}], {1}) == [(2, 1, 5, 6)]


# --------------------------------------------------------------------------- C-SIB4 gocryptfs, memory-only

#: gocryptfs proven from memory alone: the HKDF-SHA256 chain gocryptfs derives from its master key
#: (PRK midstates, content and EME keys, their AES schedules) found in the held-out process itself.
#: No vault, no page cache: the gocryptfs row's memory-only twin of the artefact proof above.
SIB4_GOCRYPTFS_MEMORY = "gocryptfs-memory"
SIB4_GOCRYPTFS_MEMORY_ORACLE = ("derived-state", {"chain": "hkdf-sha256"})
SIB4_GOCRYPTFS_MEMORY_PROVEN = "oracle:" + SIB4_GOCRYPTFS_MEMORY_ORACLE[0]
SIB4_PROOF_CLASS_MEMORY = "memory-only (derived-state hkdf-sha256, no vault sample)"


def _sib4_gocryptfs_truth(stem: str) -> dict:
    """``{pid: master_key_hex}`` of a capture's gocryptfs daemons (the sidecar's ground truth)."""
    return {r["pid"]: r["gocryptfs"]["master_key_hex"] for r in _capture(stem)[1]["siblings"]
            if r["group"] == "gocryptfs"}


def _sib4_gocryptfs_memory_plugin(sib4, vol: Vol, held: int) -> dict:
    """Learn on the two other v2b daemons' keys (no vault), prove ``--pid held`` in the full image
    with the derived-state oracle only; the held-out key is the row filter, never an oracle input."""
    from memdiver.services import synthesize_vol3_plugin
    from tests.test_image_vault_sample_corpus import DAEMONS
    truth = _sib4_gocryptfs_truth(STEM_V2B)
    learned = [pid for pid in DAEMONS["v2b"] if pid != held]
    case = sib4["work"] / vol.name / ("%s-%d" % (SIB4_GOCRYPTFS_MEMORY, held))
    case.mkdir(parents=True, exist_ok=True)
    kind, params = SIB4_GOCRYPTFS_MEMORY_ORACLE
    return synthesize_vol3_plugin(
        dump_paths=_sib4_views(sib4, learned), name="memdiver_sib4_gocryptfs_mem_%s_%d" % (vol.name, held),
        key_hex=[truth[pid] for pid in learned], oracle_kind=kind, oracle_params=dict(params),
        case_dir=str(case), prove_pids=[held], full_image_key_hex=truth[held], **_launch_args(vol))


def _sib4_memory_plugin(sib4, vol: Vol, held: int) -> dict:
    """Synthesize once per (tree, held-out daemon) and session."""
    started = time.monotonic()
    result = _sib4_memo(sib4, ("plugin", vol.name, SIB4_GOCRYPTFS_MEMORY, held),
                        lambda: _sib4_gocryptfs_memory_plugin(sib4, vol, held))
    print("C-SIB4 %s %s held-out %d: plugin ready in %.1fs (memoised after the first row)" % (
        vol.name, SIB4_GOCRYPTFS_MEMORY, held, time.monotonic() - started))
    return result


def _assert_sib4_gocryptfs_memory_held_out(result: dict, held: int) -> None:
    verdict = result["verdicts"][-1]
    assert verdict["proven"] is True, verdict
    assert (verdict["pid"], verdict["held_out"], verdict["pid_scope"]) == (held, True, "process"), verdict
    assert verdict["image_sample"] is False and verdict["proven_by_image_sample"] is False, verdict
    assert result["proven"] is True and result["held_out_proven"] is True
    assert {hit["proven"] for hit in verdict["proven_hits"]} == {SIB4_GOCRYPTFS_MEMORY_PROVEN}, verdict
    text = json.dumps(result, default=str)
    assert not any(key in text for key in _sib4_gocryptfs_truth(STEM_V2B).values())
    print("C-SIB4 gocryptfs v2b held-out %d: proven, held_out %s, %s" % (
        held, verdict["held_out"], SIB4_PROOF_CLASS_MEMORY))


def _assert_sib4_cross_gocryptfs_memory(vol: Vol, sib4, result: dict) -> None:
    """The v2b-learned plugin on v2c, ``--pid`` only: no ``--oracle-sample``, no vault."""
    from tests.test_image_vault_sample_corpus import DAEMONS
    pid = DAEMONS["v2c"][0]
    key = _sib4_gocryptfs_truth(STEM_V2C)[pid]
    rows = _sib4_run_plugin(vol, sib4, STEM_V2C, result, ["--pid", str(pid)])
    proven = [r for r in rows if r["Proven"] == SIB4_GOCRYPTFS_MEMORY_PROVEN]
    print("C-SIB4 gocryptfs v2b -> v2c %d: %d proven row(s), %s" % (pid, len(proven), SIB4_PROOF_CLASS_MEMORY))
    assert proven and all(r["KeyHex"] == key and r["Scope"] == "process:%d" % pid for r in proven), proven


@pytest.mark.parametrize("impl", [SIB4_GOCRYPTFS_MEMORY])
@pytest.mark.parametrize("stem", [STEM_V2B])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB4_gocryptfs_held_out_sibling_proven_from_memory_alone(tree, stem, impl, vols, sib4, claim):
    claim("C-SIB4", tree)
    vol = _sib4_tree(vols, tree, claim, [stem])
    from tests.test_image_vault_sample_corpus import DAEMONS
    for held in DAEMONS["v2b"]:  # 3 rotations: learn on 2 daemons, prove the third from memory
        _assert_sib4_gocryptfs_memory_held_out(_sib4_memory_plugin(sib4, vol, held), held)


@pytest.mark.parametrize("impl", [SIB4_GOCRYPTFS_MEMORY])
@pytest.mark.parametrize("stem", [(STEM_V2B, STEM_V2C)])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SIB4_gocryptfs_plugin_learned_in_one_image_proves_another_from_memory(tree, stem, impl, vols,
                                                                               sib4, claim):
    claim("C-SIB4", tree)
    vol = _sib4_tree(vols, tree, claim, list(stem))
    from tests.test_image_vault_sample_corpus import DAEMONS
    _assert_sib4_cross_gocryptfs_memory(vol, sib4, _sib4_memory_plugin(sib4, vol, DAEMONS["v2b"][-1]))


# --------------------------------------------------------------------------- C-EXT1 (memdiver.extract)

EXTRACT_PLUGIN = "memdiver.extract.Extract"


def _ssh_key_set(rows) -> set:
    """``{(key hex, cipher, tier)}``: what a slice and the image's process view must agree on (the
    direction, role, proof and scope columns may differ on a slice)."""
    return {(r["KeyHex"], r["Cipher"], r["Tier"]) for r in rows if r.get("KeyHex")}


def _ext1_pid(impl: str, truth: dict, full_rows: list) -> int:
    """The sidecar's Dropbear session pid; the OpenSSH post-auth sshd is the lowest sshd pid whose
    Tier B keys equal the OpenSSH client's (the sidecar's ``server_pids`` is the privileged monitor)."""
    sessions = {s["server"]: s for s in truth["ssh"]}
    if impl == "dropbear":
        return int(sessions["dropbear"]["server_pids"])
    client = _ssh_keys(full_rows, sessions["openssh"]["client_pid"], "B")
    servers = sorted({r["PID"] for r in full_rows if r["Process"] == "sshd"
                      and _ssh_keys(full_rows, r["PID"], "B") == client})
    assert client and servers, "no sshd process holds the OpenSSH client's keys"
    return servers[0]


def _msl_runs(path: Path) -> list:
    """Return each captured run with its address, size, available bytes, and data."""
    from memdiver.msl.reader import MslReader
    with MslReader(path) as reader:
        return [(r.va_start, r.length, r.avail, bytes(reader.run_view(r, 0, r.avail)))
                for r in reader.captured_run_index().by_va]


def _msl_region_digest(path: Path, runs: list) -> str:
    """sha256 over MemDiver's reading of every region (base, size, page-state runs) and every captured
    run (VA, length, bytes). Independent of the file's uuid and timestamps."""
    from memdiver.msl.reader import MslReader
    digest = hashlib.sha256()
    with MslReader(path) as reader:
        for region in sorted(reader.collect_regions(), key=lambda r: int(r.base_addr)):
            digest.update(repr((int(region.base_addr), int(region.region_size), int(region.page_size),
                                [(int(i.start_page), int(i.state), int(i.count))
                                 for i in region.page_intervals])).encode())
    for va_start, length, avail, data in runs:
        digest.update(repr((va_start, length, avail)).encode())
        digest.update(data)
    return digest.hexdigest()


def _assert_slice_equals_process_view(msl: Path, runs: list, image: Path, isf: Path, pid: int) -> int:
    """Compare each captured run with the image process view at its address."""
    from memdiver.core.image.context import file_sha256
    from memdiver.core.image.sources import Vol3LayerSource
    from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
    profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
    view = ViewDescriptor(str(image), file_sha256(image), ViewKind.PROCESS, pid=pid, profile=profile)
    source = Vol3LayerSource(view.write(msl.with_suffix(".mdview")))
    source.open()
    try:
        wrong = [hex(va) for va, _length, avail, data in runs
                 if data != source.read_location(va, avail).data]
    finally:
        source.close()
    assert runs and not wrong, (pid, len(runs), wrong[:5])
    return len(runs)


def _extract_slice(vol: Vol, files: dict, symbols: Path, pids: list, out: Path = None,
                   out_dir: Path = None) -> dict:
    """``{pid: slice path}`` of ONE ``memdiver.extract`` run: ``out`` (a file: exactly one pid) or ``out_dir``."""
    target = ["--out", str(out)] if out else ["--out-dir", str(out_dir)]
    rows = vol.run(files[".lime"], [EXTRACT_PLUGIN, "--pid"] + [str(p) for p in pids] + target,
                   symbols=symbols)[0]
    assert sorted((r["Status"], r["PID"]) for r in rows) == [("written", p) for p in sorted(pids)], rows
    return {r["PID"]: Path(r["Path"]) for r in rows}


@pytest.mark.parametrize("impl", ["openssh", "dropbear"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_EXT1_extract_writes_a_slice_equal_to_the_process_view(tree, impl, vols, symbol_dirs, claim):
    claim("C-EXT1", tree)
    vol = _tree(vols, tree, claim)
    files, truth = _capture(STEM_V2B)
    symbols = symbol_dirs(STEM_V2B)
    full, _o, _r = vol.run(files[".lime"], [SSH_PLUGIN], symbols=symbols)
    pid = _ext1_pid(impl, truth, full)
    started = time.monotonic()
    target = vol.work / ("ext1-%s.%d.msl" % (impl, pid))
    _extract_slice(vol, files, symbols, [pid], out=target)
    claim.version(vol.version)
    verify = vol.run(target, ["msl.verify"])[0]
    assert [r["Result"] for r in verify if r["Type"] == "verdict"] == ["valid"], verify
    runs = _msl_runs(target)
    digest = _msl_region_digest(target, runs)
    compared = _assert_slice_equals_process_view(target, runs, files[".lime"], files[".isf.json"], pid)
    on_slice = vol.run(target, [SSH_PLUGIN])[0]          # no -s: the slice needs no ISF
    on_image = vol.run(files[".lime"], [SSH_PLUGIN, "--pid", str(pid)], symbols=symbols)[0]
    assert _ssh_key_set(on_slice) == _ssh_key_set(on_image) and _ssh_key_set(on_slice), (
        sorted(_ssh_key_set(on_slice) ^ _ssh_key_set(on_image)))
    print("C-EXT1 %s %s pid %d %d runs equal the process view, digest %s, %d key rows equal, %.1fs" % (
        _case_id(impl), tree, pid, compared, digest[:16], len(_ssh_key_set(on_slice)),
        time.monotonic() - started))
    _assert_same_across_trees("C-EXT1", impl, tree, (digest, len(runs)))  # both trees: the same memory


def test_ext1_ssh_key_set_ignores_direction_and_proof():
    one = [{"KeyHex": "aa", "Cipher": "c", "Tier": "B", "Direction": "in", "Proven": "unverified"}]
    two = [{"KeyHex": "aa", "Cipher": "c", "Tier": "B", "Direction": "c2s", "Proven": "oracle:x"},
           {"KeyHex": "", "Cipher": "c", "Tier": "B"}]
    assert _ssh_key_set(one) == _ssh_key_set(two) == {("aa", "c", "B")}


# --------------------------------------------------------------------------- C-SSH3 (ChaCha, memory only)

#: A proof the image's own memory gives (no ground truth, no packet capture, no key log).
SSH3_ORACLES = ("oracle:derived-state", "oracle:packet-residue")
SSH3_ROLES = {"ssh": "OpenSSH client", "sshd": "sshd", "dropbear": "Dropbear"}
SSH3_STEMS = (STEM_4LEVEL, STEM_LA57, STEM_V2B, STEM_V2C)


def _ssh3_chacha_rows(rows) -> list:
    return [r for r in rows if r["Cipher"].startswith("chacha20") and r["Kind"].startswith("key")]


def _ssh3_keys_by_pid(rows) -> dict:
    """``{pid: {"c2s": key bytes, "s2c": key bytes}}``; a process holds exactly one key per direction."""
    held = {}
    for row in rows:
        held.setdefault(row["PID"], {}).setdefault(row["Direction"], set()).add(bytes.fromhex(row["KeyHex"]))
    for pid, directions in held.items():
        assert sorted(directions) == ["c2s", "s2c"] and all(len(k) == 1 for k in directions.values()), pid
    return {pid: {d: next(iter(keys)) for d, keys in directions.items()} for pid, directions in held.items()}


def _ssh3_sessions(keys: dict, roles: dict) -> tuple:
    """``({client pid: [peer pids]}, [unpaired pids])``: a client's peers hold its c2s key AND its s2c key."""
    sessions = {pid: sorted(p for p, k in keys.items() if p != pid and roles[p] != "ssh" and k == keys[pid])
                for pid in keys if roles[pid] == "ssh"}
    paired = {p for peers in sessions.values() for p in peers} | set(sessions)
    return sessions, sorted(set(keys) - paired)


def _ssh3_halves_differ(session_keys: dict) -> bool:
    """The two directions use four different 32-byte halves (K_2 || K_1 of each direction)."""
    halves = [k[i:i + 32] for k in session_keys.values() for i in (0, 32)]
    return len(set(halves)) == 4


def _ssh3_control(prover, key: bytes) -> tuple:
    """Prove *key* on the process's own memory (*prover*), then every one-bit flip of it (one per 32-byte
    half) must prove nothing, by either oracle. Returns ``(proof label of the real key, flips tried)``."""
    real = prover.prove_chacha(key)
    assert real is not None, "the real key does not prove on its own process's memory"
    flips = (0, 511)   # one bit in each 32-byte half
    for bit in flips:
        bad = F.flip(key, bit)
        assert prover.chacha_state(bad) is None, (key[:4].hex(), bit)
        assert prover.chacha_residue(bad) is None, (key[:4].hex(), bit)
    return real.detail.split(":")[0], len(flips)


@pytest.mark.parametrize("stem", SSH3_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH3_chacha_keys_proven_from_memory_alone(tree, stem, vols, symbol_dirs, claim):
    claim("C-SSH3", tree)
    started = time.monotonic()
    rows, _out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs, [SSH_PLUGIN])
    chacha = _ssh3_chacha_rows(rows)
    assert chacha and {r["Proven"] for r in chacha} <= set(SSH3_ORACLES), [
        (r["PID"], r["Proven"]) for r in chacha if r["Proven"] not in SSH3_ORACLES]
    roles = {r["PID"]: r["Process"] for r in chacha}
    assert set(roles.values()) == set(SSH3_ROLES), roles
    keys = _ssh3_keys_by_pid(chacha)
    sessions, unpaired = _ssh3_sessions(keys, roles)
    by_server = {s["server"]: s for s in truth["ssh"]}
    openssh, dropbear = by_server["openssh"], by_server["dropbear"]
    assert [roles[p] for p in sessions[openssh["client_pid"]]] == ["sshd"]
    assert sessions[dropbear["client_pid"]] == [int(dropbear["server_pids"])]
    assert roles[int(dropbear["server_pids"])] == "dropbear"
    for client, peers in sessions.items():
        for peer in peers:   # the peer's c2s is the client's c2s, its s2c the client's s2c
            assert keys[peer] == keys[client], (client, peer)
        assert _ssh3_halves_differ(keys[client]), client
    assert all(roles[p] == "sshd" and p not in (openssh["client_pid"], dropbear["client_pid"]) for p in unpaired)
    counts = {SSH3_ROLES[role]: sum(1 for r in chacha if r["Process"] == role) for role in SSH3_ROLES}
    by_oracle = {o: sum(1 for r in chacha if r["Proven"] == o) for o in SSH3_ORACLES}
    print("C-SSH3 %s %s %d chacha rows, by role %s, by oracle %s, %d sessions, unpaired sshd %s, %.1fs" % (
        _case_id(stem), tree, len(chacha), counts, by_oracle, len(sessions), unpaired, time.monotonic() - started))
    assert len(chacha) == 10 and counts == {"OpenSSH client": 4, "sshd": 4, "Dropbear": 2}, counts


@pytest.mark.parametrize("stem", SSH3_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH3_one_flipped_bit_proves_nothing(tree, stem, vols, symbol_dirs, claim):
    """Negative control on each proven process's own memory (its ``memdiver.extract`` slice, which
    C-EXT1 shows equals the process view): the real key proves, the one-bit-off keys do not."""
    claim("C-SSH3", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    files, _truth = _capture(stem)
    symbols = symbol_dirs(stem)
    chacha = _ssh3_chacha_rows(vol.run(files[".lime"], [SSH_PLUGIN], symbols=symbols)[0])
    claim.version(vol.version)
    from memdiver.vol3plugins.memdiver import ssh_memproof
    from tests.test_vol3plugins_memdiver_ssh import memory_from_msl
    held = _ssh3_keys_by_pid(chacha)
    slices = _extract_slice(vol, files, symbols, sorted(held), out_dir=vol.work / ("ssh3-%s" % _case_id(stem)))
    controls = []
    for pid, path in sorted(slices.items()):    # each slice is decoded once
        prover = ssh_memproof.MemoryProver(memory_from_msl(path, writable_only=False))
        for direction in ("c2s", "s2c"):
            controls.append((pid, direction) + _ssh3_control(prover, held[pid][direction]))
    print("C-SSH3 control %s %s: %d keys, real proven and %d one-bit flips each unproven (%s), %.1fs" % (
        _case_id(stem), tree, len(controls), controls[0][3], sorted({c[2] for c in controls}),
        time.monotonic() - started))
    assert len(controls) == 10


def test_ssh3_session_pairing_and_flip_helpers():
    a, b = bytes(range(64)), bytes(range(64, 128))
    keys = {1: {"c2s": a, "s2c": b}, 2: {"c2s": a, "s2c": b}, 3: {"c2s": b, "s2c": a}, 4: {"c2s": a, "s2c": a}}
    roles = {1: "ssh", 2: "sshd", 3: "sshd", 4: "sshd"}
    assert _ssh3_sessions(keys, roles) == ({1: [2]}, [3, 4])     # swapped or one-sided is no peer
    assert _ssh3_halves_differ(keys[1]) and not _ssh3_halves_differ(keys[4])
    flip = F.flip
    assert flip(a, 255) != a and flip(flip(a, 255), 255) == a
    assert sum(x != y for x, y in zip(a, flip(a, 9))) == 1


# --------------------------------------------------------------------------- C-SSH4 (AES/HMAC, memory proofs)


def _ssh4_truth_keys(truth: dict) -> dict:
    """``{(group, name): {key hex}}`` of the sidecar's ``siblings.<group>-<n>.<name>`` keys (enc/mac only)."""
    found = {}
    for entry in truth["keys"]:
        match = re.fullmatch(r"siblings\.(dropbear|openssh)-\d+\.((?:enc|mac)_(?:c2s|s2c))", entry["id"])
        if match:
            found.setdefault(match.groups(), set()).add(entry["hex"].lower())
    return found


def _ssh4_session_rows(rows, members: set) -> list:
    """Tier B/C AES and HMAC-SHA2 key rows of the sibling sessions (IV rows excluded)."""
    return [r for r in rows if r["PID"] in members and r["Tier"] in ("B", "C")
            and r["Kind"] in ("key", "mac") and r["Cipher"].startswith(("aes", "hmac-sha2"))]


def _ssh4_row_matches_truth(row: dict, truth_keys: dict) -> bool:
    group = "dropbear" if row["Process"] == "dropbear" else "openssh"
    kind = "enc" if row["Kind"] == "key" else "mac"
    names = ["%s_%s" % (kind, row["Direction"])] if row["Direction"] in ("c2s", "s2c") else [
        "%s_c2s" % kind, "%s_s2c" % kind]
    return any(row["KeyHex"] in truth_keys.get((group, name), ()) for name in names)


@pytest.mark.parametrize("stem", [STEM_V2B, STEM_V2C])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH4_aes_and_hmac_keys_of_the_sibling_sessions_equal_the_ground_truth(
        tree, stem, vols, symbol_dirs, claim):
    claim("C-SSH4", tree)
    started = time.monotonic()
    rows, _out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs, [SSH_PLUGIN])
    groups = _sib_members(truth)
    members = set(groups["dropbear"]) | set(groups["openssh"])
    wanted = _ssh4_session_rows(rows, members)
    truth_keys = _ssh4_truth_keys(truth)
    wrong = [(r["PID"], r["Kind"], r["Proven"]) for r in wanted
             if r["Proven"] not in _ssh4_oracles(r) or not _ssh4_row_matches_truth(r, truth_keys)]
    # F4: the Dropbear server rows carry their direction from the key_context half (self-proven, not peer-bound)
    assert all(r["Direction"] in ("c2s", "s2c") for r in wanted if r["Process"] == "dropbear"), [
        (r["PID"], r["Kind"], r["Direction"]) for r in wanted if r["Process"] == "dropbear"]
    counts = {(r["Process"], r["Kind"]): 0 for r in wanted}
    for r in wanted:
        counts[(r["Process"], r["Kind"])] += 1
    wrong_ids = {id(r) for r in wanted
                 if r["Proven"] not in _ssh4_oracles(r) or not _ssh4_row_matches_truth(r, truth_keys)}
    by_oracle: dict = {}
    for r in wanted:
        if id(r) not in wrong_ids:
            by_oracle[r["Proven"]] = by_oracle.get(r["Proven"], 0) + 1
    print("C-SSH4 %s %s %d AES/HMAC rows %s, %d proven from memory %s and equal to the ground truth, %.1fs" % (
        _case_id(stem), tree, len(wanted), sorted(counts.items()), len(wanted) - len(wrong),
        sorted(by_oracle.items()), time.monotonic() - started))
    assert not wrong, wrong
    assert counts == {("dropbear", "key"): 8, ("dropbear", "mac"): 8, ("sshd", "key"): 8, ("sshd", "mac"): 8}, counts


#: F4: Dropbear keeps no HMAC midstate, so its MAC keys (``key_context`` ``mackey``) prove by packet residue.
SSH4_DROPBEAR_MAC_ORACLES = ("oracle:derived-state", "oracle:packet-residue")


def _ssh4_oracles(row: dict) -> tuple:
    """The memory-only oracles a C-SSH4 row may carry: derived state, or for a Dropbear MAC key also residue."""
    if row["Process"] == "dropbear" and row["Kind"] == "mac":
        return SSH4_DROPBEAR_MAC_ORACLES
    return ("oracle:derived-state",)


def test_ssh4_row_matches_truth_by_direction():
    truth_keys = {("openssh", "enc_c2s"): {"aa"}, ("openssh", "enc_s2c"): {"bb"}, ("dropbear", "enc_s2c"): {"cc"}}
    row = {"Process": "sshd", "Kind": "key", "Direction": "c2s", "KeyHex": "aa"}
    assert _ssh4_row_matches_truth(row, truth_keys)
    assert not _ssh4_row_matches_truth(dict(row, KeyHex="bb"), truth_keys)        # the other direction's key
    assert _ssh4_row_matches_truth({"Process": "dropbear", "Kind": "key", "Direction": "?", "KeyHex": "cc"}, truth_keys)
    assert not _ssh4_row_matches_truth({"Process": "dropbear", "Kind": "mac", "Direction": "?", "KeyHex": "cc"}, truth_keys)
    assert not _ssh4_row_matches_truth({"Process": "dropbear", "Kind": "key", "Direction": "c2s", "KeyHex": "cc"},
                                       truth_keys)                                 # F4: the wrong direction
    assert "oracle:packet-residue" in _ssh4_oracles({"Process": "dropbear", "Kind": "mac"})
    assert _ssh4_oracles({"Process": "sshd", "Kind": "mac"}) == ("oracle:derived-state",)


# --------------------------------------------------------------------------- C-SSH7 (both ends)

#: Every SSH end of v2b/v2c by name: OpenSSH/Dropbear servers and clients, and Paramiko (clients and the
#: ``ssh_tier_a`` server) by its interpreter's name; the libssh client joins by ``--pid`` (a union).
SSH7_COMMS = ("sshd", "dropbear", "ssh", "python3")
SSH7_KDF = "oracle:ssh-kdf-consistency"
SSH7_PEER = "peer-bound:"
SSH7_LETTERS = {"iv_c2s": "A", "iv_s2c": "B", "enc_c2s": "C", "enc_s2c": "D", "mac_c2s": "E", "mac_s2c": "F"}
#: How the 23 in-image ends prove (pinned): a Tier A KDF row, memory-only rows only, peer-bound rows only.
#: F4: the 4 Dropbear sibling servers per capture prove their own AES-CTR + MAC keys per direction from memory
#: (``key_context`` halves) and are no longer peer-bound: v2b 9 / 9+4 / 5-4 (the Paramiko server), v2c 10 / 9+4 / 4-4.
SSH7_ENDS = {"v2b": {"kdf": 9, "memory": 13, "peer-bound": 1}, "v2c": {"kdf": 10, "memory": 13}}


def _ssh7_connections(truth: dict) -> list:
    """``[(label, client pid, server pid, {letter: key hex})]`` of every sidecar connection whose two ends are
    in the image: the ``ssh_tier_a`` session and the sibling sessions (Paramiko clients)."""
    keys = {k["id"]: k["hex"].lower() for k in truth["keys"]}
    tier_a = truth["ssh_tier_a"][0]
    found = [("tier-a", tier_a["pid"], tier_a["server_pid"], {k: v.lower() for k, v in tier_a["keys"].items()})]
    for sibling in truth["siblings"]:
        if sibling.get("role") == "session":
            ids = {name: "siblings.%s.%s" % (sibling["conn_id"], name) for name in SSH7_LETTERS}
            found.append((sibling["conn_id"], sibling["ssh"]["client_pid"], sibling["pid"],
                          {SSH7_LETTERS[name]: keys[i] for name, i in ids.items() if i in keys}))
    return found


def _ssh7_proven(row: dict) -> bool:
    return row["Proven"] in (SSH7_KDF,) + SSH3_ORACLES or row["Proven"].startswith(SSH7_PEER)


def _ssh7_session_keys(rows: list, pid: int) -> dict:
    """``{(direction, "key"|"mac"): key hex}`` of a process's proven or peer-bound cipher/MAC rows."""
    held = {}
    for row in rows:
        kind = row["Kind"].split("/")[0]
        if row["PID"] == pid and kind in ("key", "mac") and _ssh7_proven(row):
            held.setdefault((row["Direction"], kind), set()).add(row["KeyHex"])
    assert all(len(keys) == 1 for keys in held.values()), (pid, {k: len(v) for k, v in held.items()})
    return {slot: next(iter(keys)) for slot, keys in held.items()}


def _ssh7_how(rows: list, pid: int) -> str:
    """``kdf`` (a Tier A row), ``memory`` (memory-only proofs), ``peer-bound`` (only bound rows) or ``none``."""
    verdicts = {r["Proven"] for r in rows if r["PID"] == pid and _ssh7_proven(r)}
    if SSH7_KDF in verdicts:
        return "kdf"
    return "memory" if verdicts & set(SSH3_ORACLES) else ("peer-bound" if verdicts else "none")


def _ssh7_ends(rows: list, truth: dict, connections: list) -> dict:
    """``{pid: how}`` of the in-image SSH ends: both ends of every connection, the main OpenSSH/Dropbear
    sessions' clients and Dropbear server (sidecar ``ssh``), and the sshd session processes no sidecar entry
    names (the main session's post-auth child, the acquisition session's): an sshd with Tier B key rows."""
    pids = {pid for _label, client, server, _keys in connections for pid in (client, server)}
    for session in truth["ssh"]:
        pids.add(session["client_pid"])
        if session["server"] == "dropbear":
            pids.add(int(session["server_pids"]))
    pids |= {r["PID"] for r in rows if r["Process"] == "sshd" and r["Tier"] == "B" and r["Kind"] == "key"}
    return {pid: _ssh7_how(rows, pid) for pid in sorted(pids)}


def _ssh7_assert_peer_rows(rows: list) -> int:
    """Every ``peer-bound`` row is Tier C (never a KDF proof) and names only processes that prove exactly its
    key by ``oracle:ssh-kdf-consistency`` in the same run. Returns how many there are."""
    kdf = {(r["PID"], r["KeyHex"]) for r in rows if r["Proven"] == SSH7_KDF}
    bound = [r for r in rows if r["Proven"].startswith(SSH7_PEER)]
    for row in bound:
        peers = [int(pid) for pid in row["Proven"][len(SSH7_PEER):].split(",")]
        assert row["Tier"] == "C" and peers and all((p, row["KeyHex"]) in kdf for p in peers), row["PID"]
    return len(bound)


@pytest.mark.parametrize("stem", [STEM_V2B, STEM_V2C])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH7_both_ends_of_every_in_image_connection_hold_the_same_keys(tree, stem, vols, symbol_dirs, claim):
    claim("C-SSH7", tree)
    started = time.monotonic()
    files, truth = _capture(stem)
    args = [SSH_PLUGIN, "--comm", *SSH7_COMMS, "--pid", str(truth["ssh_tier_a"][0]["pid"])]
    rows, _out, _res, truth = _on_capture(vols, tree, claim, stem, symbol_dirs, args)
    assert not [r["PID"] for r in rows if r["Proven"] == "rejected"]
    bound = _ssh7_assert_peer_rows(rows)
    connections = _ssh7_connections(truth)
    for label, client, server, want in connections:
        client_keys = _ssh7_session_keys(rows, client)
        assert len(client_keys) == 4 and client_keys == _ssh7_session_keys(rows, server), label
        assert {r["Kind"].split("/")[1] for r in rows if r["PID"] == client and r["Proven"] == SSH7_KDF} == set(
            "ABCDEF"), label
        for row in rows:     # every lettered row of either end: the sidecar's key, exact length
            if row["PID"] in (client, server) and _ssh7_proven(row) and "/" in row["Kind"]:
                assert row["KeyHex"] == want[row["Kind"].split("/")[1]], (label, row["PID"], row["Kind"])
    ends = _ssh7_ends(rows, truth, connections)
    hows = {how: sum(1 for h in ends.values() if h == how) for how in sorted(set(ends.values()))}
    print("C-SSH7 %s %s: %d connections, client keys == server keys == sidecar; %d of %d in-image ends give proven "
          "rows %s; %d peer-bound rows; %.1fs" % (_case_id(stem), tree, len(connections),
                                                 len(ends) - hows.get("none", 0), len(ends), hows, bound,
                                                 time.monotonic() - started))
    assert len(connections) == 9 and len(ends) == 23 and hows == SSH7_ENDS[_case_id(stem)], hows


def test_ssh7_peer_rows_must_name_a_process_proving_their_key():
    kdf = {"PID": 1, "Kind": "key/C", "KeyHex": "aa", "Proven": SSH7_KDF, "Tier": "A"}
    good = {"PID": 2, "Kind": "key/C", "KeyHex": "aa", "Proven": "peer-bound:1", "Tier": "C"}
    assert _ssh7_assert_peer_rows([kdf, good]) == 1
    for bad in (dict(good, KeyHex="bb"), dict(good, Proven="peer-bound:3"), dict(good, Tier="A")):
        with pytest.raises(AssertionError):
            _ssh7_assert_peer_rows([kdf, bad])
    assert _ssh7_how([kdf, good], 2) == "peer-bound" and _ssh7_how([kdf, good], 1) == "kdf"
    assert _ssh7_how([dict(good, Proven="oracle:derived-state")], 2) == "memory" and _ssh7_how([], 3) == "none"


# --------------------------------------------------------------------------- C-PKT1 (packet export)

PKT1_WG_PLUGIN = "linux.wireguard"


class Pkt1Case(NamedTuple):
    """One C-PKT1 run: the plugin, its ``--export`` format, and the exact counts of the 2.27.0 and 2.28.2 runs
    (packets; labels per packet = the keys a WireGuard packet names, 0 = not checked)."""
    protocol: str
    stem: str
    plugin: str
    export: str
    packets: int
    labels: int

    @property
    def name(self) -> str:
        return "%s-%s" % ("wg" if self.protocol == "wireguard" else self.protocol, _case_id(self.stem))


PKT1_CASES = (
    Pkt1Case("ssh", STEM_V2B, SSH_PLUGIN, "json", 48, 0),   # 36 + 12 Dropbear sibling-server MAC packets (DBSRV)
    Pkt1Case("ssh", STEM_V2C, SSH_PLUGIN, "json", 49, 0),   # 37 + 12 likewise
    Pkt1Case("wireguard", STEM_V2B, PKT1_WG_PLUGIN, "keylog", 9, 2),
    Pkt1Case("wireguard", STEM_V2C, PKT1_WG_PLUGIN, "keylog", 7, 2),
)
PKT1_BANNER = b"SSH-2.0-MemDiver_synthetic"


def _pkt1_fingerprint(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:8]


def _pkt1_keys(out: Path) -> dict:
    """``{fingerprint: key}`` from the plugin's OWN ``--export`` files of the run (never the ground truth)."""
    keys = {}
    for path in out.glob("ssh_keys.json"):
        for process in json.loads(path.read_text()):
            for row in process["rows"]:
                if row.get("key_hex"):
                    key = bytes.fromhex(row["key_hex"])
                    keys[_pkt1_fingerprint(key)] = key
    for path in out.glob("*.wg-transport.json"):
        for entry in json.loads(path.read_text())["keypairs"]:
            for name in ("send_key", "recv_key"):
                if entry.get(name):
                    key = base64.b64decode(entry[name])
                    keys[_pkt1_fingerprint(key)] = key
    return keys


def _pkt1_xor(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


def _pkt1_ssh_verifies(entry: dict, key: bytes, plain: bytes, wire) -> bool:
    """OpenSSH ChaCha (mode P): the Poly1305 tag of the written wire bytes under the key's tag key,
    and the plaintext equals the decryption; HMAC-SHA256 (mode A/C): the MAC of seq || plaintext."""
    import hmac
    from cryptography.hazmat.primitives.poly1305 import Poly1305
    seq = entry["seq"]
    if entry["mode"] == "P":
        enc_len, body, tag = wire[:4], wire[4:-16], wire[-16:]
        if Poly1305.generate_tag(F.stream(key[:32], 0, seq, 32), enc_len + body) != tag:
            return False
        length = int.from_bytes(_pkt1_xor(enc_len, F.stream(key[32:], 0, seq, 4)), "big")
        text = _pkt1_xor(body, F.stream(key[:32], 1, seq, 64 + len(body))[:len(body)])
        return length == len(body) and plain == length.to_bytes(4, "big") + text
    tag = wire[-32:] if wire is not None else bytes.fromhex(entry["tag"]["hex"])
    return hmac.new(key, seq.to_bytes(4, "big") + plain, "sha256").digest() == tag


def _pkt1_wg_verifies(entry: dict, key: bytes, plain: bytes, wire) -> bool:
    """WireGuard transport data: the header names the counter, the AEAD tag of the written wire bytes
    verifies under the key, and the plaintext is the decrypted inner packet."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    if wire[:4] != b"\x04\x00\x00\x00" or int.from_bytes(wire[8:16], "little") != entry["counter"]:
        return False
    try:
        inner = ChaCha20Poly1305(key).decrypt(bytes(4) + wire[8:16], wire[16:], None)
    except Exception:  # InvalidTag
        return False
    return inner[:len(plain)] == plain


def _pkt1_reverify(index: dict, directory: Path, keys: dict) -> dict:
    """``{"verified", "no_key"}`` over every index entry, from the written files and *keys* alone."""
    verified = no_key = 0
    for entry in index["packets"]:
        key = keys.get(entry["key"]["fingerprint"])
        if key is None:
            no_key += 1
            continue
        plain = (directory / entry["files"]["plaintext"]).read_bytes()
        wire = (directory / entry["files"]["wire"]).read_bytes() if entry["files"]["wire"] else None
        check = _pkt1_ssh_verifies if entry["protocol"] == "ssh" else _pkt1_wg_verifies
        assert check(entry, key, plain, wire), (entry["files"], entry["key"]["fingerprint"])
        verified += 1
    return {"verified": verified, "no_key": no_key}


def _pkt1_tshark(pcap: Path):
    """Return the frame count from tshark or explain why tshark cannot read it."""
    exe = shutil.which("tshark")
    if exe is None:
        return None, "tshark not on PATH"
    done = subprocess.run([exe, "-r", str(pcap)], capture_output=True, text=True, timeout=120)
    frames = [l for l in done.stdout.splitlines() if l.strip()]
    if done.returncode != 0:
        return None, "tshark exit %d" % done.returncode
    return len(frames), ""


def _pkt1_export_rows(rows: list) -> dict:
    """``{kind: (status, detail)}`` of the packet-export / pcap-export rows (SSH and WireGuard columns differ)."""
    found = {}
    for r in rows:
        kind = r.get("Kind") or r.get("Slot")
        if kind in ("packet-export", "pcap-export"):
            found[kind] = (r.get("Proven") or r.get("Status"), r.get("Detail") or r.get("Verified"))
    return found


def _pkt1_pcap_blocks(rows: list) -> tuple:
    """``(blocks, banners)`` from the ``pcap-export`` row's detail: ``N pcapng block(s) incl. B synthetic SSH banner(s)``."""
    detail = _pkt1_export_rows(rows)["pcap-export"][1]
    match = re.search(r"(\d+) pcapng block\(s\) incl\. (\d+) synthetic SSH banner", detail)
    assert match, detail
    return int(match.group(1)), int(match.group(2))


def _pkt1_run(vol, files, symbols, case, fresh: bool = False) -> tuple:
    """Run the case's packet export and return its rows and output paths.

    Set fresh to run the same command again in the same output directory.
    """
    packets, pcap = vol.work / ("pkt1-%s" % case.name), vol.work / ("pkt1-%s.pcapng" % case.name)
    args = [case.plugin, "--export", case.export, "--dump-packets", str(packets), "--dump-pcap", str(pcap)]
    rows, out, _res = vol.run(files[".lime"], args, symbols=symbols, fresh=fresh)
    return rows, out, packets, pcap


def _pkt1_assert(rows, out, packets, pcap, case) -> dict:
    """The C-PKT1 body for one run; returns the numbers the printed line reports."""
    expected, protocol = case.packets, case.protocol
    exported = _pkt1_export_rows(rows)
    assert {k: v[0] for k, v in exported.items()} == {"packet-export": "written", "pcap-export": "written"}, exported
    index = json.loads((packets / "packets.json").read_text())
    assert len(index["packets"]) == expected == index["counts"]["packets"], (len(index["packets"]), expected)
    assert {e["protocol"] for e in index["packets"]} == {protocol}
    if case.labels:   # WireGuard: every packet names the send and the recv key
        assert all(len(e["keys"]) >= case.labels for e in index["packets"])
    keys = _pkt1_keys(out)
    assert keys, "the plugin's own --export wrote no key"
    result = _pkt1_reverify(index, packets, keys)
    assert result == {"verified": expected, "no_key": 0}, result
    blobs = [p.read_bytes() for p in packets.iterdir()] + [pcap.read_bytes()]
    F.assert_no_key_bytes(blobs, keys.values())   # no key bytes in the export
    blocks, banners = _pkt1_pcap_blocks(rows)
    per_packet = 1 if protocol == "ssh" else 2   # WireGuard: the inner IP packet and the wire frame
    assert blocks == expected * per_packet + banners, (blocks, expected, banners)
    assert pcap.read_bytes().count(PKT1_BANNER) == banners
    assert banners == 0 if protocol == "wireguard" else banners > 0
    assert b"synthetic" in pcap.read_bytes()   # the framing and banners are labelled as synthetic
    frames, why = _pkt1_tshark(pcap)
    if frames is not None:
        assert frames == blocks, (frames, blocks)
    return {"packets": expected, "verified": result["verified"], "blocks": blocks, "banners": banners,
            "tshark": frames if frames is not None else "skipped (%s)" % why}


def _pkt1_assert_refused(rows) -> None:
    exported = _pkt1_export_rows(rows)
    assert {k: v[0] for k, v in exported.items()} == {"packet-export": "refused", "pcap-export": "refused"}, exported
    assert all("refusing to overwrite" in v[1] and "0 tag-verified" in v[1] for v in exported.values()), exported


@pytest.mark.parametrize("stem, case", [(c.stem, c) for c in PKT1_CASES], ids=[c.name for c in PKT1_CASES])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_PKT1_packets_reverify_from_the_written_files(tree, stem, case, vols, symbol_dirs, claim):
    claim("C-PKT1", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    files, _truth = _capture(stem)
    symbols = symbol_dirs(stem)
    rows, out, packets, pcap = _pkt1_run(vol, files, symbols, case)
    claim.version(vol.version)
    numbers = _pkt1_assert(rows, out, packets, pcap, case)
    _pkt1_assert_refused(_pkt1_run(vol, files, symbols, case, fresh=True)[0])   # exit 0 (vol.run checks)
    print("C-PKT1 %s %s %s %s, refused on re-run, %.1fs" % (
        case.protocol, _case_id(stem), tree, numbers, time.monotonic() - started))


def test_pkt1_verifiers_reject_a_flipped_byte_and_a_wrong_key():
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    key, plain, counter = bytes(range(32)), b"E" + bytes(19), 7
    nonce = counter.to_bytes(8, "little")
    wire = b"\x04\x00\x00\x00" + bytes(4) + nonce + ChaCha20Poly1305(key).encrypt(bytes(4) + nonce, plain, None)
    entry = {"counter": counter}
    assert _pkt1_wg_verifies(entry, key, plain, wire)
    assert not _pkt1_wg_verifies(entry, bytes(32), plain, wire)
    assert not _pkt1_wg_verifies(entry, key, plain, wire[:-1] + bytes([wire[-1] ^ 1]))
    assert not _pkt1_wg_verifies({"counter": 8}, key, plain, wire)
    F.assert_no_key_bytes([b"nothing here"], [key])
    for leak in (key, key.hex().encode(), key[:8], key[:8].hex().encode()):   # any form of the key is caught
        with pytest.raises(AssertionError):
            F.assert_no_key_bytes([b".." + leak], [key])


# --------------------------------------------------------------------------- C-SSH5 (live acquisition SSH sessions, private image corpus)

SSH5_IMAGE_ENV = "MEMDIVER_IMAGE_CORPUS"
SSH5_COMMS = ("sshd", "sshd-session")
SSH5_SIGMA = b"expand 32-byte k"
SSH5_SEQ_MAX = 1024        # packet sequence numbers tried per ChaCha key
SSH5_GCM_COUNTERS = 256    # invocation counters tried per AES-GCM key
SSH5_MAX_LEN = 0x40000
SSH5_STEMS = (
    "alma-8_4.18.0-553.16.1.el8_10", "alma-9_5.14.0-427.el9", "arch_6.19.10-arch1-1",
    "arista-eos-4.36.1F_5.10.165.Ar-48367454.4361F", "centos-7_3.10.0-1160.el7",
    "cumulus-5.10.0_6.1.0-cl-1-amd64_avml", "debian-10_4.19.0-27-amd64", "debian-11_5.10.0-36-amd64",
    "debian-12_6.1.0-28-amd64", "fedora-40_6.8.5-301.fc40.x86_64", "fedora-41_6.11.4-301.fc41.x86_64",
    "opensuse-leap-15.6_6.4.0-150600.23-default", "opensuse-tumbleweed_6.14.0-1-default",
    "rocky-9_5.14.0-427.el9", "ubuntu-18.04_4.15.0-213-generic", "ubuntu-20.04_5.4.0-216-generic",
    "ubuntu-22.04_5.15.0-131-generic", "ubuntu-22.04_6.1.128-pakunoda-kallsymsall",
    "ubuntu-22.04_6.1.128-pakunoda-kallsymsn", "ubuntu-22.04_6.1.128-pakunoda-nokallsyms",
    "ubuntu-24.04_6.8.0-52-generic")
_SSH5_RESIDUE = {"alma-8_4.18.0-553.16.1.el8_10", "centos-7_3.10.0-1160.el7", "debian-10_4.19.0-27-amd64",
                 "ubuntu-18.04_4.15.0-213-generic", "ubuntu-20.04_5.4.0-216-generic"}
#: Pinned per image (both trees unless ``SSH5_TREE_PINS`` says otherwise): proven rows as measured
#: 2026-11-16 (one per direction of the one live session); ``(rows, oracle, cipher prefix)``.
SSH5_PINS = {
    stem: (2, "oracle:packet-residue" if stem in _SSH5_RESIDUE else "oracle:derived-state", "chacha20")
    for stem in SSH5_STEMS if not stem.startswith(("arista", "cumulus", "arch_", "ubuntu-22.04_5.15"))}
SSH5_PINS["opensuse-tumbleweed_6.14.0-1-default"] = (2, "oracle:derived-state", "aes128-gcm")
SSH5_PINS["arista-eos-4.36.1F_5.10.165.Ar-48367454.4361F"] = (0, None, None)   # no SSH session in the image
SSH5_PINS["cumulus-5.10.0_6.1.0-cl-1-amd64_avml"] = (0, None, None)
#: Known limits: the plugin proves nothing here and the reason is a property of the image, not a pass.
SSH5_LIMITS = {
    "ubuntu-22.04_5.15.0-131-generic": "ARM64 image: no x86 task list, so no session process to prove",
    "arch_6.19.10-arch1-1": "vol lists 0 tasks for this kernel: no process to select, so the claim is vacuous",
}
#: ``{(tree, stem): refusal text}``: a NAMED refusal of that tree (measured 2026-11-16: 2.27.0 cannot build
#: the kernel layer of the image without kallsyms, 2.28.2 can); the pinned text must be in vol's refusal.
SSH5_TREE_REFUSALS = {("stock", "ubuntu-22.04_6.1.128-pakunoda-nokallsyms"):
                      "Unable to validate the plugin requirements"}


def _ssh5_image(stem: str) -> tuple:
    """``(lime, isf)`` of *stem* in ``MEMDIVER_IMAGE_CORPUS``: unset skips (optional corpus); set but without
    the image is a corpus gap."""
    root = os.environ.get(SSH5_IMAGE_ENV, "")
    if not root:
        _optional_corpus_missing(SSH5_IMAGE_ENV, "image")
    lime = Path(root) / (stem + ".lime")
    isf = next((p for p in (Path(root) / (stem + s) for s in (".isf.json", ".gt.isf.json")) if p.is_file()), None)
    if not lime.is_file() or isf is None:
        _optional_corpus_missing(SSH5_IMAGE_ENV, "%s.lime with its ISF" % stem)
    return lime, isf


def _ssh5_symbols(vol: Vol, stem: str, isf: Path) -> Path:
    root = vol.work / ("ssh5-sym-" + stem)
    if not root.exists():
        (root / "linux").mkdir(parents=True)
        (root / "linux" / (stem + ".json")).symlink_to(isf)
    return root


def _ssh5_run(vol: Vol, lime: Path, plugin: str, symbols: Path) -> tuple:
    """``(rows, refusal)``: the rows of one vol run, or ``([], the run's named refusal / exit status)``."""
    parsed, _out, result = vol.run(lime, [plugin], symbols=symbols, check=False)
    if result.returncode == 0:
        return parsed, None
    text = result.stdout + result.stderr
    named = _rob1_module().find_refusal(text)
    return [], named or "exit %d: %s" % (result.returncode, " ".join(text.split())[-120:])


def _ssh5_session_pids(pslist_rows: list) -> frozenset:
    ssh = {r["PID"] for r in pslist_rows if r["COMM"] in SSH5_COMMS}
    return frozenset(r["PID"] for r in pslist_rows if r["COMM"] in SSH5_COMMS and r["PPID"] in ssh)


# -- the independent re-check: ``cryptography`` only, no MemDiver code; at most 8 hex chars of a key surface


def _ssh5_keystream(key: bytes, counter: int, seq_or_nonce, count: int) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
    tail = seq_or_nonce if isinstance(seq_or_nonce, bytes) else seq_or_nonce.to_bytes(8, "big")
    nonce16 = counter.to_bytes(8, "little") + tail
    return Cipher(algorithms.ChaCha20(key, nonce16), mode=None).encryptor().update(bytes(count))


def _ssh5_block_matches(key: bytes, window: bytes) -> bool:
    """The 64-byte block cached in *window* (``sigma | key | 16 state words | block | trailer``) is the ChaCha20
    block of *key*: OpenSSL's provider layout (counter as stored, one less, or 0) or libtomcrypt's."""
    words, block = window[48:64], window[64:128]
    counter = int.from_bytes(words[:8], "little")
    if any(_ssh5_keystream(key, c, words[8:16], 64) == block for c in {counter, (counter - 1) % (1 << 64), 0}):
        return True
    if window[:16] != SSH5_SIGMA:
        return False
    low, high, iv0, iv1 = struct.unpack("<4I", words)
    left, ivlen = struct.unpack("<QQ", window[128:144])
    if not (16 <= left <= 64 and ivlen in (8, 12)):
        return False
    counter = ((low | high << 32) - 1) if ivlen == 8 else ((low - 1) | high << 32)
    return counter >= 0 and _ssh5_keystream(key, counter, struct.pack("<2I", iv0, iv1), 64)[-left:] == block[-left:]


def _ssh5_cached_blocks(segments: list, true_half: bytes, test_half: bytes) -> int:
    """Windows around the occurrences of *true_half* whose cached ChaCha20 block *test_half* reproduces."""
    hits = 0
    for _va, data in segments:
        at = data.find(true_half)
        while at != -1:
            window = data[at - 16:at + 128] if at >= 16 and at + 128 <= len(data) else None
            hits += bool(window) and _ssh5_block_matches(test_half, window)
            at = data.find(true_half, at + 1)
    return hits


def _ssh5_chacha_packets(segments: list, k2: bytes, k1: bytes, first_only: bool = False) -> int:
    """OpenSSH wire-form packets in *segments* whose Poly1305 tag verifies under ``(k2, k1)`` for some
    sequence number 0..1024: length = BE32(first 4 bytes xor ChaCha20(k1, 0, seq)), tag over length + body."""
    import numpy as np
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.poly1305 import Poly1305
    arrays = [(data, np.frombuffer(data, dtype=np.uint8)) for _va, data in segments if len(data) >= 24]
    found = 0
    for seq in range(SSH5_SEQ_MAX + 1):
        head, polykey = _ssh5_keystream(k1, 0, seq, 4), None
        for data, arr in arrays:
            size = len(arr) - 20
            mask = (arr[:size] == head[0]) & ((arr[1:size + 1] ^ head[1]) < (SSH5_MAX_LEN >> 16))
            for at in map(int, np.flatnonzero(mask)):
                length = int.from_bytes(bytes(a ^ b for a, b in zip(data[at:at + 4], head)), "big")
                if length < 5 or at + 4 + length + 16 > len(data):
                    continue
                polykey = polykey or _ssh5_keystream(k2, 0, seq, 32)
                try:
                    Poly1305.verify_tag(polykey, data[at:at + 4 + length], data[at + 4 + length:at + 20 + length])
                except InvalidSignature:
                    continue
                found += 1
                if first_only:
                    return found
    return found


def _ssh5_gcm_packets(segments: list, key: bytes, iv: bytes, first_only: bool = False) -> int:
    """aes*-gcm@openssh.com packets (clear length || ciphertext || tag) that AES-GCM under *key* authenticates,
    nonce = fixed IV part || BE64(invocation counter + n), n 0..256, the clear length as associated data."""
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    gcm, base = AESGCM(key), int.from_bytes(iv[4:], "big")
    nonces = [iv[:4] + ((base + n) % (1 << 64)).to_bytes(8, "big") for n in range(SSH5_GCM_COUNTERS + 1)]
    found = 0
    for _va, data in segments:
        at = data.find(b"\x00\x00")
        while at != -1 and at + 4 <= len(data):
            length = int.from_bytes(data[at:at + 4], "big")
            if 16 <= length <= SSH5_MAX_LEN and length % 16 == 0 and at + 20 + length <= len(data):
                for nonce in nonces:
                    try:
                        gcm.decrypt(nonce, data[at + 4:at + 20 + length], data[at:at + 4])
                    except InvalidTag:
                        continue
                    found += 1
                    break
                if first_only and found:
                    return found
            at = data.find(b"\x00\x00", at + 1)
    return found


def _ssh5_recheck(segments: list, row: dict, ivs: dict) -> dict:
    """Re-verify one proven row on its process's memory: a cached ChaCha20 block beside each key half, or an
    authenticated packet; and every one-bit-off key matches nothing (``controls`` counts what it did match)."""
    key = bytes.fromhex(row["KeyHex"])
    if row["Cipher"].startswith("chacha20"):
        k2, k1 = key[:32], key[32:]
        cached = all(_ssh5_cached_blocks(segments, half, half) for half in (k2, k1))
        packets = _ssh5_chacha_packets(segments, k2, k1, first_only=True)
        controls = sum(_ssh5_cached_blocks(segments, half, F.flip(half, 0)) for half in (k2, k1))
        controls += _ssh5_chacha_packets(segments, F.flip(k2, 0), k1) + _ssh5_chacha_packets(segments, k2, F.flip(k1, 0))
    else:
        iv = ivs[row["Direction"]]
        cached, packets = False, _ssh5_gcm_packets(segments, key, iv, first_only=True)
        controls = _ssh5_gcm_packets(segments, F.flip(key, 0), iv)
    return {"cached_block": cached, "packets": packets, "controls": controls,
            "verified": (cached or packets > 0) and controls == 0}


def _ssh5_rechecks(vol: Vol, lime: Path, symbols: Path, proven: list, rows: list) -> list:
    """``[(row, recheck)]`` for every proven row, on ONE ``memdiver.extract`` run over all its pids."""
    from tests.test_vol3plugins_memdiver_ssh import memory_from_msl
    pids = sorted({r["PID"] for r in proven})
    slices = _extract_slice(vol, {".lime": lime}, symbols, pids, out_dir=vol.work / ("ssh5-" + lime.stem))
    done = []
    for pid in pids:
        segments = memory_from_msl(slices[pid]).segments
        ivs = {r["Direction"]: bytes.fromhex(r["KeyHex"]) for r in rows if r["PID"] == pid and r["Kind"] == "iv"}
        done += [(r, _ssh5_recheck(segments, r, ivs)) for r in proven if r["PID"] == pid]
    return done


@pytest.mark.parametrize("stem", SSH5_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH5_live_session_keys_proven_and_rechecked(tree, stem, vols, claim):
    """Check the independently verified SSH results for each optional capture.

    The rows must belong to the expected server processes and match
    the recorded count and proof type. Recheck each proof in the process
    memory and require the flipped-key controls to fail.
    """
    claim("C-SSH5", tree)
    started = time.monotonic()
    lime, isf = _ssh5_image(stem)
    vol = _tree(vols, tree, claim)
    symbols = _ssh5_symbols(vol, stem, isf)
    if (tree, stem) in SSH5_TREE_REFUSALS:
        _rows, refusal = _ssh5_run(vol, lime, "linux.pslist.PsList", symbols)
        claim.version(vol.version)
        print("C-SSH5 %s %s refused: %s" % (_case_id(stem), tree, refusal))
        assert refusal and SSH5_TREE_REFUSALS[(tree, stem)] in refusal, refusal
        return
    pslist, refusal = _ssh5_run(vol, lime, "linux.pslist.PsList", symbols)
    claim.version(vol.version)
    assert refusal is None, refusal
    sessions = _ssh5_session_pids(pslist)
    ssh, refusal = _ssh5_run(vol, lime, SSH_PLUGIN, symbols)
    assert refusal is None, refusal
    proven = _rob1_module().proven_rows(ssh)
    print("C-SSH5 %s %s: %d tasks, session pids %s, %d proven of %d rows" % (
        _case_id(stem), tree, len(pslist), sorted(sessions), len(proven), len(ssh)))
    if stem in SSH5_LIMITS:
        assert not pslist or not sessions, "the known limit no longer holds: %s" % SSH5_LIMITS[stem]
        assert not proven, "the known limit no longer holds: %s" % SSH5_LIMITS[stem]
        pytest.skip("KNOWN LIMIT (%s): %s" % (_case_id(stem), SSH5_LIMITS[stem]))
    count, oracle, cipher = SSH5_PINS[stem]
    assert len(proven) == count, [(r["PID"], r["Proven"]) for r in proven]
    assert {r["PID"] for r in proven} <= sessions
    assert all(r["Process"] in SSH5_COMMS for r in proven)
    assert all(r["Proven"] == oracle and r["Cipher"].startswith(cipher) for r in proven), [
        (r["Proven"], r["Cipher"]) for r in proven]
    verdicts = _ssh5_rechecks(vol, lime, symbols, proven, ssh) if proven else []
    assert all(v["verified"] for _r, v in verdicts), [(r["PID"], r["Direction"], v) for r, v in verdicts]
    print("C-SSH5 %s %s: %d rows [%s], re-check: cached block %d, tag-valid packets %d, controls %d, %.1fs" % (
        _case_id(stem), tree, len(proven), oracle, sum(v["cached_block"] for _r, v in verdicts),
        sum(v["packets"] for _r, v in verdicts), sum(v["controls"] for _r, v in verdicts),
        time.monotonic() - started))


def test_ssh5_recheck_helpers_accept_a_sealed_packet_and_reject_a_flipped_key():
    """Check the independent verification helpers with synthetic packets.

    The correct keys verify. Flipping a bit in either tested key
    form prevents verification.
    """
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, pad = bytes(range(64)), bytes(40)
    memory = [(0x1000, pad + F.wire(key, seq=7) + pad)]
    assert _ssh5_chacha_packets(memory, key[:32], key[32:]) == 1
    assert _ssh5_chacha_packets(memory, F.flip(key[:32], 0), key[32:]) == 0
    assert _ssh5_chacha_packets(memory, key[:32], F.flip(key[32:], 0)) == 0
    half = key[:32]
    words = (3).to_bytes(8, "little") + bytes(8)
    window = bytes(16) + half + words + _ssh5_keystream(half, 3, bytes(8), 64) + bytes(16)
    assert _ssh5_cached_blocks([(0, window)], half, half) == 1
    assert _ssh5_cached_blocks([(0, window)], half, F.flip(half, 0)) == 0
    aes, iv, plain = bytes(range(16)), bytes(range(12)), bytes(32)
    length = len(plain).to_bytes(4, "big")
    packet = length + AESGCM(aes).encrypt(iv[:4] + (int.from_bytes(iv[4:], "big") + 2).to_bytes(8, "big"), plain, length)
    assert _ssh5_gcm_packets([(0, pad + packet)], aes, iv) == 1
    assert _ssh5_gcm_packets([(0, pad + packet)], F.flip(aes, 0), iv) == 0


# --------------------------------------------------------------------------- C-SCAN1 (memdiver.keyscan)

KEYSCAN_PLUGIN = "memdiver.keyscan.KeyScan"
SCAN1_STEMS = (STEM_V2B, STEM_V2C)
SCAN1_CRYPTO_FREE_COMM = "agetty"
SCAN1_RANDOM_BYTES = 1 << 20
SCAN1_SAMPLE_PINS = {"libssh": (5, 1, "natural"), "wolfssh": (2, 0, "swapped")}  # (proven, test-vector, AES encoding)


def _scan1_run(vol: Vol, image: Path, args: list, symbols: Path, name: str) -> tuple:
    """``(rows, export document)`` of one ``memdiver.keyscan`` run; the export file is private to the run."""
    export = vol.work / ("scan1-%s.json" % name)
    rows = vol.run(image, [KEYSCAN_PLUGIN] + args + ["--export", "json", "--export-file", str(export)],
                   symbols=symbols)[0]
    assert not [r for r in rows if r["Status"] == "refused"], [r["Detail"] for r in rows if r["Status"] == "refused"]
    return rows, json.loads(export.read_text())


def _scan1_proven_by_pid(document: dict) -> dict:
    """``{pid: [exported key entries with status proven]}``: test-vector and unverified keys are never counted."""
    return {p["pid"]: [k for k in p["keys"] if k["status"] == "proven"] for p in document["processes"]}


def _scan1_halves(ssh_rows: list, pid: int) -> set:
    """The 32-byte ChaCha halves of the proven 64-byte keys ``memdiver.ssh`` holds for one pid."""
    keys = [bytes.fromhex(r["KeyHex"]) for r in _ssh3_chacha_rows(ssh_rows)
            if r["PID"] == pid and r["Proven"] in SSH3_ORACLES]
    return {key[at:at + 32] for key in keys for at in (0, 32)}


def _scan1_one_key_per_direction(found: set, c2s: set, s2c: set) -> bool:
    """A session process holds exactly one proven key of each direction's ground truth."""
    return len(found & c2s) == 1 and len(found & s2c) == 1


def _scan1_check_siblings(by_pid: dict, truth_keys: dict, groups: dict) -> dict:
    """Check that each sibling proves its own two direction keys.

    Also check that the combined results cover the group's expected keys.
    """
    encodings = {}
    for group, pids in groups.items():
        c2s, s2c = truth_keys[(group, "enc_c2s")], truth_keys[(group, "enc_s2c")]
        covered = set()
        for pid in pids:
            aes_keys = [k for k in by_pid[pid] if k["algorithm"] == "aes"]
            found = {k["key_hex"] for k in aes_keys}
            assert _scan1_one_key_per_direction(found, c2s, s2c), (group, pid, len(found & c2s), len(found & s2c))
            covered |= found & (c2s | s2c)
            encodings.setdefault(group, set()).update(k["encoding"] for k in aes_keys if k["key_hex"] in c2s | s2c)
        assert covered == c2s | s2c, (group, len(covered), len(c2s | s2c))
    return encodings


@pytest.mark.parametrize("stem", SCAN1_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SCAN1_session_keys_equal_the_ground_truth_and_the_ssh_proofs(tree, stem, vols, symbol_dirs, claim):
    claim("C-SCAN1", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    files, truth = _capture(stem)
    symbols = symbol_dirs(stem)
    full, _o, _r = vol.run(files[".lime"], [SSH_PLUGIN], symbols=symbols)
    claim.version(vol.version)
    sshd, dropbear = _ext1_pid("openssh", truth, full), _ext1_pid("dropbear", truth, full)
    groups = _sib_members(truth)
    pids = [sshd, dropbear] + sorted(set(groups["openssh"]) | set(groups["dropbear"]))
    _rows, document = _scan1_run(vol, files[".lime"], ["--pid"] + [str(p) for p in pids], symbols,
                                 _case_id(stem) + "-sessions")
    by_pid = _scan1_proven_by_pid(document)
    assert sorted(by_pid) == sorted(pids)
    chacha = {}
    for pid in (sshd, dropbear):    # the two ChaCha sessions: keyscan's keys are memdiver.ssh's halves, no more
        chacha[pid] = {bytes.fromhex(k["key_hex"]) for k in by_pid[pid] if k["algorithm"] == "chacha20"}
        assert chacha[pid] == _scan1_halves(full, pid) and len(chacha[pid]) == 4, (pid, len(chacha[pid]))
    ssh_groups = {name: groups[name] for name in ("openssh", "dropbear")}   # the gocryptfs members hold no SSH key
    encodings = _scan1_check_siblings(by_pid, _ssh4_truth_keys(truth), ssh_groups)
    print("C-SCAN1 %s %s sshd %d: %d proven (%d ChaCha halves = memdiver.ssh), dropbear %d: %d proven "
          "(%d ChaCha halves), %d sibling processes prove their AES keys %s, %.1fs" % (
              _case_id(stem), tree, sshd, len(by_pid[sshd]), len(chacha[sshd]), dropbear, len(by_pid[dropbear]),
              len(chacha[dropbear]), len(pids) - 2, {g: sorted(e) for g, e in sorted(encodings.items())},
              time.monotonic() - started))
    assert encodings == {"dropbear": {"swapped"}, "openssh": {"natural"}}, encodings


@pytest.mark.parametrize("stem", SCAN1_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SCAN1_process_without_crypto_has_no_proven_row(tree, stem, vols, symbol_dirs, claim):
    claim("C-SCAN1", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    files, _truth = _capture(stem)
    rows, document = _scan1_run(vol, files[".lime"], ["--comm", SCAN1_CRYPTO_FREE_COMM], symbol_dirs(stem),
                                _case_id(stem) + "-" + SCAN1_CRYPTO_FREE_COMM)
    claim.version(vol.version)
    scanned = [r for r in rows if r["Status"] == "summary"]
    assert scanned and {r["Process"] for r in scanned} == {SCAN1_CRYPTO_FREE_COMM}
    assert not [r for r in rows if r["Status"] in ("proven", "unverified", "test-vector")]
    assert not any(by for by in _scan1_proven_by_pid(document).values())
    print("C-SCAN1 %s %s %s: %d process(es) scanned, 0 key rows, %.1fs" % (
        _case_id(stem), tree, SCAN1_CRYPTO_FREE_COMM, len(scanned), time.monotonic() - started))


def _scan1_write_msl(path: Path, data: bytes) -> Path:
    from memdiver.msl.enums import RegionType
    from memdiver.msl.writer import MslWriter
    writer = MslWriter(path, pid=4242)
    writer.add_memory_region(0x10000000, data, region_type=RegionType.HEAP)
    writer.add_end_of_capture()
    writer.write()
    return path


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SCAN1_random_buffer_has_no_proven_row_and_a_planted_schedule_is_found(tree, vols, claim):
    """Check that random input yields no proof and a planted schedule yields one.

    The second scan must prove exactly the known fixture key.
    """
    import random
    from memdiver.vol3plugins.linux.secrets import aes
    claim("C-SCAN1", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    rng = random.Random(0x5CA1)
    noise = bytearray(rng.randbytes(SCAN1_RANDOM_BYTES))
    key = rng.randbytes(32)
    plain = _scan1_write_msl(vol.work / "scan1-random.msl", bytes(noise))
    noise[0x4000:0x4000 + 240] = aes.expand_key(key)
    planted = _scan1_write_msl(vol.work / "scan1-planted.msl", bytes(noise))
    _rows, empty = _scan1_run(vol, plain, [], None, "random")
    _rows, found = _scan1_run(vol, planted, [], None, "planted")
    claim.version(vol.version)
    assert not _scan1_proven_by_pid(empty)[4242] and not empty["processes"][0]["keys"]
    assert [k["key_hex"] for k in _scan1_proven_by_pid(found)[4242]] == [key.hex()]
    print("C-SCAN1 random %s: %d random bytes 0 proven rows, the planted AES-256 schedule is the one proven row, "
          "%.1fs" % (tree, SCAN1_RANDOM_BYTES, time.monotonic() - started))


@pytest.mark.parametrize("impl", sorted(SCAN1_SAMPLE_PINS))
def test_C_SCAN1_bare_vol_proves_the_in_repo_samples_aes_keys(impl, vols, samples, claim):
    claim("C-SCAN1", "bare")
    started = time.monotonic()
    vol = _tree(vols, "bare", claim)
    entry = samples["manifest"]["ssh"][impl]
    target = samples["work"] / entry["msl"]
    if not target.exists():
        with gzip.open(SAMPLES / entry["file"], "rb") as packed, open(target, "wb") as out:
            shutil.copyfileobj(packed, out, 1 << 20)
    assert _sha256(target) == entry["msl_sha256"]
    _rows, document = _scan1_run(vol, target, [], None, impl)
    claim.version(vol.version)
    proven = _scan1_proven_by_pid(document)[entry["pid"]]
    wanted_proven, wanted_vectors, encoding = SCAN1_SAMPLE_PINS[impl]
    held = {k["key_hex"] for k in proven if k["algorithm"] == "aes"}
    ground_truth = {entry["keys"][letter].lower() for letter in "CD"}     # the cipher keys of both directions
    assert ground_truth <= held, len(ground_truth & held)
    vectors = [k for k in document["processes"][0]["keys"] if k["status"] == "test-vector"]
    assert (len(proven), len(vectors)) == (wanted_proven, wanted_vectors), (len(proven), len(vectors))
    assert {k["encoding"] for k in proven if k["key_hex"] in ground_truth} == {encoding}
    print("C-SCAN1 %s bare: %d proven AES keys incl. both cipher keys (%s), %d test-vector, %.1fs" % (
        impl, len(proven), encoding, len(vectors), time.monotonic() - started))


def test_scan1_key_checks_reject_a_missing_a_doubled_and_a_foreign_key():
    c2s, s2c = {"aa"}, {"bb"}
    assert _scan1_one_key_per_direction({"aa", "bb", "zz"}, c2s, s2c)
    assert not _scan1_one_key_per_direction({"aa", "zz"}, c2s, s2c)           # a direction missing
    assert not _scan1_one_key_per_direction({"aa", "bb"}, {"aa", "bb"}, s2c)  # two keys of one direction
    assert not _scan1_one_key_per_direction({"cc"}, c2s, s2c)                 # a foreign key
    by_pid = {1: [{"algorithm": "aes", "key_hex": "aa", "encoding": "natural"},
                  {"algorithm": "aes", "key_hex": "bb", "encoding": "natural"}]}
    assert _scan1_check_siblings(by_pid, {("g", "enc_c2s"): c2s, ("g", "enc_s2c"): s2c}, {"g": [1]}) == {
        "g": {"natural"}}
    with pytest.raises(AssertionError):      # a group key no member proves
        _scan1_check_siblings(by_pid, {("g", "enc_c2s"): {"aa", "dd"}, ("g", "enc_s2c"): s2c}, {"g": [1]})
    key = bytes(range(64))
    ssh_rows = [{"PID": 7, "Cipher": "chacha20-poly1305@openssh.com", "Kind": "key", "Proven": SSH3_ORACLES[0],
                 "KeyHex": key.hex()}, {"PID": 8, "Cipher": "chacha20-poly1305@openssh.com", "Kind": "key",
                                        "Proven": "unverified", "KeyHex": key.hex()}]
    assert _scan1_halves(ssh_rows, 7) == {key[:32], key[32:]} and _scan1_halves(ssh_rows, 8) == set()


# --------------------------------------------------------------------------- C-SSH6 (memdiver.ssh_hostkeys)

HOSTKEYS_PLUGIN = "memdiver.ssh_hostkeys.SSHHostKeys"
SSH6_STEMS = (STEM_V2B, STEM_V2C)
SSH6_HOST_KEY_TYPES = ("ecdsa-sha2-nistp256", "ssh-ed25519", "ssh-rsa")
#: Key-holding processes per capture: the 2 listening sshd and the 6 privileged ``[priv]`` monitors
#: (the OpenSSH session, the 4 siblings and the acquisition login); post-auth children hold none.
SSH6_HOLDERS = 8
SSH6_OPENSSH = frozenset({"sshd", "sshd-session", "sshd-auth", "ssh-agent", "ssh"})
SSH6_KEY_COLUMNS = ("PID", "Process", "ShieldVA", "KeyType", "Size", "Verdict", "Checks", "Fingerprint")
SSH6_KEY_VERDICTS = ("proven", "rejected", "unverified")
SSH6_CLIENT_LOG = "artefacts/ssh_openssh_client.log"
SSH6_SERVER_HOST_KEY = re.compile(r"Server host key: ssh-ed25519 (SHA256:[A-Za-z0-9+/]{43})")
SSH6_MIN_PROCESSES = 50     # --all really walked the image's processes (v2b lists 67 with an address space)


def _ssh6_client_host_key(stem: str) -> str:
    """Read the Ed25519 fingerprint logged by the capture's OpenSSH client."""
    tarball = CORPUS / (stem + ".secrets.tar.gz")
    if not tarball.is_file():
        _corpus_missing("MEMDIVER_SECRETS_CORPUS capture %s has no %s" % (stem, tarball.name))
    with tarfile.open(tarball) as archive:
        text = archive.extractfile(SSH6_CLIENT_LOG).read().decode("utf-8", "replace")
    found = set(SSH6_SERVER_HOST_KEY.findall(text))
    assert len(found) == 1, found
    return found.pop()


def _ssh6_key_rows(rows: list) -> list:
    """Return key rows with per-run timing text removed."""
    return sorted(tuple(r[c] for c in SSH6_KEY_COLUMNS) for r in rows if r["Verdict"] in SSH6_KEY_VERDICTS)


def _ssh6_check(rows: list) -> dict:
    """``{fingerprint per key type}`` after asserting the capture shape: exactly 3 host keys x 8 holders
    proven, every holder an ``sshd`` with the same three keys, nothing rejected or unverified."""
    proven = [r for r in rows if r["Verdict"] == "proven"]
    holders = {}
    for row in proven:
        holders.setdefault(row["PID"], []).append(row)
    assert len(holders) == SSH6_HOLDERS, sorted(holders)
    assert all(sorted(r["KeyType"] for r in held) == list(SSH6_HOST_KEY_TYPES) for held in holders.values())
    assert {r["Process"] for r in proven} == {"sshd"}
    assert len(proven) == len(SSH6_HOST_KEY_TYPES) * SSH6_HOLDERS
    fingerprints = {}
    for row in proven:
        fingerprints.setdefault(row["KeyType"], set()).add(row["Fingerprint"])
    assert all(len(found) == 1 for found in fingerprints.values()), fingerprints
    assert not [r for r in rows if r["Verdict"] in ("rejected", "unverified", "refused")]
    return {key_type: found.pop() for key_type, found in fingerprints.items()}


def _ssh6_outside_openssh(everyone: list) -> tuple:
    """``(processes scanned, proven rows outside an OpenSSH process)`` of an ``--all`` run."""
    scanned = {r["PID"] for r in everyone if r["Verdict"] == "summary"}
    outside = [(r["PID"], r["Process"]) for r in everyone
               if r["Verdict"] == "proven" and r["Process"] not in SSH6_OPENSSH]
    return len(scanned), outside


@pytest.mark.parametrize("stem", SSH6_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH6_host_keys_proven_in_every_holder_and_nowhere_else(tree, stem, vols, symbol_dirs, claim):
    claim("C-SSH6", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    files, _truth = _capture(stem)
    symbols = symbol_dirs(stem)
    rows = vol.run(files[".lime"], [HOSTKEYS_PLUGIN], symbols=symbols)[0]
    claim.version(vol.version)
    fingerprints = _ssh6_check(rows)
    assert fingerprints["ssh-ed25519"] == _ssh6_client_host_key(stem)     # ground truth only scores
    everyone = vol.run(files[".lime"], [HOSTKEYS_PLUGIN, "--all"], symbols=symbols)[0]
    scanned, outside = _ssh6_outside_openssh(everyone)
    assert scanned >= SSH6_MIN_PROCESSES and outside == [], (scanned, outside)
    assert _ssh6_key_rows(everyone) == _ssh6_key_rows(rows)
    if tree != "stock" and "stock" in vols:     # the rows of the other tree (memoised) are the same rows
        stock_rows = vols["stock"].run(files[".lime"], [HOSTKEYS_PLUGIN], symbols=symbols)[0]
        assert _ssh6_key_rows(stock_rows) == _ssh6_key_rows(rows)
    print("C-SSH6 %s %s: %d proven = %d host keys x %d sshd holders, one fingerprint per type %s, Ed25519 = "
          "the client log's host key; --all: %d processes scanned, 0 proven outside OpenSSH, %.1fs" % (
              _case_id(stem), tree, len([r for r in rows if r["Verdict"] == "proven"]),
              len(SSH6_HOST_KEY_TYPES), SSH6_HOLDERS, sorted(fingerprints.values()), scanned,
              time.monotonic() - started))


@pytest.mark.parametrize("stem", SSH6_STEMS)
def test_C_SSH6_bare_vol_gives_the_stock_rows(stem, vols, symbol_dirs, claim):
    claim("C-SSH6", "bare")
    started = time.monotonic()
    vol = _tree(vols, "bare", claim)
    files, _truth = _capture(stem)
    symbols = symbol_dirs(stem)
    rows = vol.run(files[".lime"], [HOSTKEYS_PLUGIN], symbols=symbols)[0]
    claim.version(vol.version)
    fingerprints = _ssh6_check(rows)
    if "stock" in vols:
        stock_rows = vols["stock"].run(files[".lime"], [HOSTKEYS_PLUGIN], symbols=symbols)[0]
        assert _ssh6_key_rows(stock_rows) == _ssh6_key_rows(rows)
    print("C-SSH6 %s bare: %d proven rows (no MemDiver, no crypto library) = the stock rows, %s, %.1fs" % (
        _case_id(stem), len([r for r in rows if r["Verdict"] == "proven"]), sorted(fingerprints.values()),
        time.monotonic() - started))


@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH6_synthetic_shielded_keys_prove_and_one_bit_flips_do_not(tree, vols, claim):
    """A ``.msl`` heap with three shielded keys built by ``cryptography`` (Ed25519, ECDSA P-256, RSA): each
    is proven with its own fingerprint; one bit flipped in a pre-key leaves no key row and one bit flipped
    in a blob's private field gives ``rejected``, never ``proven``."""
    from tests import _openssh_shield_fixtures as fx
    claim("C-SSH6", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    keys = [fx.ed25519_key(bytes(range(32))), fx.ecdsa_key("nistp256"), fx.rsa_key(2048)]
    heap = fx.heap_with(keys)
    clean = fx.write_msl(vol.work / "ssh6-synthetic.msl", [(heap.base, heap.data)])
    rows = vol.run(clean, [HOSTKEYS_PLUGIN])[0]
    claim.version(vol.version)
    assert [(r["KeyType"], r["Fingerprint"], r["Verdict"]) for r in rows if r["Verdict"] in SSH6_KEY_VERDICTS] == [
        (k.type, k.fingerprint, "proven") for k in keys]
    heap.flip(heap.planted[0].prekey_va + 4321)
    heap.flip(heap.planted[1].shielded_va + heap.planted[1].shielded_len - 24, 5)
    flipped = fx.write_msl(vol.work / "ssh6-flipped.msl", [(heap.base, heap.data)])
    rows = vol.run(flipped, [HOSTKEYS_PLUGIN])[0]
    assert [(r["KeyType"], r["Verdict"]) for r in rows if r["Verdict"] in SSH6_KEY_VERDICTS] == [
        (keys[1].type, "rejected"), (keys[2].type, "proven")]
    print("C-SSH6 synthetic %s: 3 cryptography-made keys proven with their fingerprints; a one-bit pre-key flip "
          "gives no key row, a one-bit blob flip gives rejected, %.1fs" % (tree, time.monotonic() - started))


def test_ssh6_checks_reject_a_missing_holder_a_second_fingerprint_and_a_foreign_process():
    def row(pid, key_type, fp="fp", process="sshd", verdict="proven"):
        return {"PID": pid, "Process": process, "ShieldVA": pid * 16, "KeyType": key_type, "Size": "-",
                "Verdict": verdict, "Checks": "-", "Fingerprint": fp + key_type, "Detail": "-"}
    good = [row(pid, t) for pid in range(SSH6_HOLDERS) for t in SSH6_HOST_KEY_TYPES]
    assert _ssh6_check(good) == {t: "fp" + t for t in SSH6_HOST_KEY_TYPES}
    for bad in (good[3:],                                               # a holder missing
                good[:-1] + [row(SSH6_HOLDERS - 1, SSH6_HOST_KEY_TYPES[-1], fp="other")],
                good[:-1] + [row(SSH6_HOLDERS - 1, SSH6_HOST_KEY_TYPES[-1], process="sshd-x")],
                good + [row(99, "ssh-rsa", verdict="rejected")]):
        with pytest.raises(AssertionError):
            _ssh6_check(bad)
    assert _ssh6_outside_openssh(good + [row(5000, "ssh-rsa", process="cron"),
                                         dict(row(1, "-"), Verdict="summary")]) == (1, [(5000, "cron")])


# --------------------------------------------------------------------------- C-DISC1 (memdiver.discover, the blind run)

DISCOVER_PLUGIN = "memdiver.discover.Discover"
DISC1_STEMS = (STEM_V2B, STEM_V2C)
DISC1_GROUPS = ("dropbear", "gocryptfs", "openssh")
#: The run's ONLY input besides the image and the kernel ISF: the group's process name. No pid, key, VA or
#: oracle sample of the ground truth enters it. ``--residue`` (packet-residue oracle) only for Dropbear, whose
#: MAC keys have no derived state; OpenSSH's are proven by ``derived-state:hmac-sha256`` without it.
DISC1_ARGS = {"dropbear": ["--comm", "dropbear", "--residue"], "openssh": ["--comm", "sshd"],
              "gocryptfs": ["--comm", "gocryptfs"]}
#: Groups whose blind keys are synthesized into a plugin: in the same stock-tree run on v2b
#: (``--synthesize-dir``), every member but the held-out one learning. gocryptfs since 2026-11-20 (GOFIX):
#: its labels (master x2 copies, content, EME) make a multi-key plugin, and no module-rooted pointer path
#: reaches its Go-heap keys; each label now falls back per label (``vol3_recipe_multikey``, fallbacks=True)
#: to a value-rooted path (content / EME: a type-tagged heap object) or a labelled anchor (the master key,
#: in a free Go slot with no live referrer), so the call is no longer refused.
DISC1_SYNTH_GROUPS = ("dropbear", "gocryptfs", "openssh")
DISC1_SYNTH_STEM = STEM_V2B
DISC1_SYNTH_TREE = "stock"
#: Measured 2026-11-20: ``(target keys proven, target keys expected)`` per capture and group, scored with
#: the sidecar after the run. The one miss is pinned, not hidden: on v2c Dropbear proves 12 of 16 --
#: every session's ``mac_s2c`` is missing. Dropbear's MAC keys are proven only by packet residue, which
#: runs on the top 8 ranked regions (``engine.candidate_oracle.DEFAULT_RESIDUE_TOP``), and the differential
#: ranks that key 9th on v2c (C-SIB5's 9). Deterministic: the same 12 under load and alone.
#: Since 2026-11-20 (DROPB) v2c Dropbear is 16/16: the residue completion (``residue_complete``, on by
#: default) sees 2 proven cipher keys and 1 MAC key per session after the top-8 pass, tries the MAC-length
#: windows past the cap in rank order and stops at the first, r9's (mode C with the ``enc_s2c`` key). The
#: 12/16 above is the record of the capped pass alone (``residue_complete=False``).
DISC1_PINS = {
    (STEM_V2B, "dropbear"): (16, 16), (STEM_V2B, "gocryptfs"): (4, 4), (STEM_V2B, "openssh"): (16, 16),
    (STEM_V2C, "dropbear"): (16, 16), (STEM_V2C, "gocryptfs"): (4, 4), (STEM_V2C, "openssh"): (16, 16),
}
#: The cross-image pins: v2b-learned plugin on the 4 v2c sessions, ``(sidecar keys proven, expected)``
#: (SSH: 4 session keys per pid; gocryptfs: the master key per pid).
DISC1_CROSS_PINS = {"dropbear": (16, 16), "gocryptfs": (4, 4), "openssh": (16, 16)}
DISC1_KEY_ID = re.compile(r"key_id=([0-9a-f]{16})\b")
DISC1_GOCRYPTFS_INFOS = {"content": b"AES-GCM file content encryption", "eme": b"EME filename encryption"}
DISC1_MEMBER_ROLES = ("session", "daemon")
#: HMAC zero-pads every key to the 64-byte block: an all-zero window of up to 64 bytes is the zero key.
DISC1_HMAC_BLOCK = 64
DISC1_AES256_SCHEDULE = 240
_DISC1_SBOX: list = []


@pytest.fixture(scope="session")
def disc1(tmp_path_factory):
    """Session memo of C-DISC1: the private synthesis dirs and the live-key re-checks (per capture)."""
    return {"work": tmp_path_factory.mktemp("disc1"), "memo": {}}


def _disc1_args(vol: Vol, stem: str, group: str, disc1) -> list:
    args = [DISCOVER_PLUGIN, *DISC1_ARGS[group]]
    if (vol.name, stem) == (DISC1_SYNTH_TREE, DISC1_SYNTH_STEM) and group in DISC1_SYNTH_GROUPS:
        args += ["--synthesize-dir", str(disc1["work"] / ("synth-" + group)),
                 "--synth-name", "memdiver_disc1_" + group]
    return args


def _disc1_rows(vol: Vol, stem: str, group: str, symbol_dirs, disc1) -> list:
    """One ``memdiver.discover`` run per (capture, group, tree), memoised (the synthesis rows reuse it)."""
    files, _truth = _capture(stem)
    rows, _out, _res = vol.run(files[".lime"], _disc1_args(vol, stem, group, disc1), symbols=symbol_dirs(stem))
    refused = [r["Detail"] for r in rows if r["Row"] == "refused"]
    assert not refused, refused
    return rows


def _disc1_key_id(data: bytes) -> str:
    """The run's ``key_id``, recomputed here: the sha256 prefix of the key bytes."""
    return hashlib.sha256(data).hexdigest()[:16]


def _disc1_swap_words(data: bytes) -> bytes:
    """libtomcrypt's in-memory form of an AES key or schedule: every 32-bit word byte-reversed."""
    return b"".join(data[at:at + 4][::-1] for at in range(0, len(data), 4))


def _disc1_ids(value: bytes, length: int) -> set:
    """The key_ids a proven row of *length* bytes has when its bytes ARE *value*: as stored, word-swapped,
    or zero-padded to the row's length; an all-zero value is the zero HMAC key of any length <= 64."""
    if not any(value):
        return {_disc1_key_id(bytes(length))} if length <= DISC1_HMAC_BLOCK else set()
    ids = set()
    for form in (value, _disc1_swap_words(value)):
        ids.add(_disc1_key_id(form))
        if length > len(form):
            ids.add(_disc1_key_id(form + bytes(length - len(form))))
    return ids


def _disc1_hkdf_sha256(secret: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 with gocryptfs's nil salt (stdlib ``hmac``)."""
    import hmac as std_hmac
    prk = std_hmac.new(bytes(32), secret, "sha256").digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = std_hmac.new(prk, block + info + bytes([counter]), "sha256").digest()
        out, counter = out + block, counter + 1
    return out[:length]


def _disc1_vault_confs(stem: str) -> dict:
    """``{file name: gocryptfs.conf JSON}`` of the capture rig's artefacts (scoring only)."""
    out = {}
    with tarfile.open(CORPUS / (stem + ".secrets.tar.gz")) as archive:
        for member in archive.getmembers():
            if member.name.endswith(".conf") and "gocryptfs" in member.name:
                out[Path(member.name).name] = json.loads(archive.extractfile(member).read())
    return out


def _disc1_scrypt_kek(conf: dict, password: str) -> bytes:
    """gocryptfs's key-encryption key: scrypt of the sidecar password with the vault's own salt."""
    params = conf["ScryptObject"]
    return hashlib.scrypt(password.encode(), salt=base64.b64decode(params["Salt"]), n=params["N"], r=params["R"],
                          p=params["P"], dklen=params["KeyLen"], maxmem=1 << 28)


def _disc1_gocryptfs_live(master: bytes, kek: bytes) -> dict:
    """The live keys a gocryptfs daemon derives from its master key and its password, recomputed here."""
    import hmac as std_hmac
    named = {"hkdf-salt (all zero)": bytes(32), "hkdf-prk": std_hmac.new(bytes(32), master, "sha256").digest(),
             "scrypt-kek": kek, "scrypt-kek-prk": std_hmac.new(bytes(32), kek, "sha256").digest()}
    for name, info in DISC1_GOCRYPTFS_INFOS.items():
        named["hkdf-" + name] = _disc1_hkdf_sha256(master, info)
        named["scrypt-kek-hkdf-" + name] = _disc1_hkdf_sha256(kek, info)
    return named


def _disc1_members(truth: dict, stem: str, group: str) -> dict:
    """Read the expected target and other live keys for each process from the sidecar.

    The values serve only as scoring references.
    """
    members, confs = {}, (_disc1_vault_confs(stem) if group == "gocryptfs" else {})
    for record in truth["siblings"]:
        if record["group"] != group or record["role"] not in DISC1_MEMBER_ROLES:
            continue
        if group == "gocryptfs":
            entry = record["gocryptfs"]
            master = bytes.fromhex(entry["master_key_hex"])
            conf = confs["sib_gocryptfs_%s.conf" % entry["conn_id"].split("-")[-1]]
            members[record["pid"]] = ({"master_key": master},
                                      _disc1_gocryptfs_live(master, _disc1_scrypt_kek(conf, entry["password"])))
            continue
        session = record["ssh"]["session_keys"]
        targets = {"%s_%s" % (kind, way): bytes.fromhex(session[way][kind + "_key_hex"])
                   for kind in ("enc", "mac") for way in ("c2s", "s2c")}
        members[record["pid"]] = (targets, {"ssh_" + k: bytes.fromhex(v) for k, v in record["ssh"]["keys"].items()})
    if group == "gocryptfs":
        for entry in truth["gocryptfs"]:
            master = bytes.fromhex(entry["master_key_hex"])
            live = _disc1_gocryptfs_live(master, _disc1_scrypt_kek(confs["gocryptfs.conf"], entry["password"]))
            members.update({int(pid): ({"master_key": master}, live) for pid in str(entry["daemon_pids"]).split(",")})
    return members


def _disc1_score(rows: list, members: dict) -> dict:
    """Ground truth scores the run: each key row is a target key, another named live key of its own member,
    or unnamed (``(pid, VA, length, key_id, label)``, for the independent live-key check)."""
    proven, live, unnamed = set(), {}, []
    for row in (r for r in rows if r["Row"] == "key"):
        key_id = DISC1_KEY_ID.search(row["Detail"]).group(1)
        targets, others = members.get(row["PID"], ({}, {}))
        hits = [name for name, value in targets.items() if key_id in _disc1_ids(value, row["Length"])]
        proven.update((row["PID"], name) for name in hits)
        named = [name for name, value in others.items() if key_id in _disc1_ids(value, row["Length"])]
        if named and not hits:
            live[named[0]] = live.get(named[0], 0) + 1
        elif not hits:
            unnamed.append((row["PID"], row["VA"], row["Length"], key_id, row["Label"]))
    return {"proven": proven, "expected": sum(len(t) for t, _o in members.values()), "live": live,
            "unnamed": unnamed}


def _disc1_gf_mul(left: int, right: int) -> int:
    product = 0
    while right:
        if right & 1:
            product ^= left
        left = ((left << 1) ^ 0x11B) if left & 0x80 else left << 1
        right >>= 1
    return product


def _disc1_sbox() -> list:
    """The AES S-box from its definition (GF(2^8) inverse + affine map): no AES code of the product."""
    if not _DISC1_SBOX:
        for value in range(256):
            inverse = next((y for y in range(1, 256) if _disc1_gf_mul(value, y) == 1), 0)
            out = inverse
            for shift in range(1, 5):
                out ^= ((inverse << shift) | (inverse >> (8 - shift))) & 0xFF
            _DISC1_SBOX.append(out ^ 0x63)
    return _DISC1_SBOX


def _disc1_aes256_schedule(key: bytes) -> bytes:
    """FIPS-197 AES-256 key expansion (60 words, 240 bytes)."""
    sbox, words, rcon = _disc1_sbox(), [key[at:at + 4] for at in range(0, 32, 4)], 1
    for index in range(8, 60):
        word = words[-1]
        if index % 8 == 0:
            word = bytes(sbox[b] for b in word[1:] + word[:1])
            word, rcon = bytes([word[0] ^ rcon]) + word[1:], _disc1_gf_mul(rcon, 2)
        elif index % 8 == 4:
            word = bytes(sbox[b] for b in word)
        words.append(bytes(a ^ b for a, b in zip(words[index - 8], word)))
    return b"".join(words)


def _disc1_is_live_aes256(data: bytes) -> bool:
    """240 bytes that are the AES-256 schedule of their own first 32 bytes, as stored or word-swapped."""
    swapped = _disc1_swap_words(data)
    return len(data) == DISC1_AES256_SCHEDULE and (_disc1_aes256_schedule(data[:32]) == data
                                                   or _disc1_aes256_schedule(swapped[:32]) == swapped)


def _disc1_live_unnamed(disc1, stem: str, unnamed: list) -> list:
    """Recheck unnamed reported keys in the corresponding process view.

    Require the recorded key ID and the complete expected AES-256
    schedule to agree. Cache the checked rows by capture.
    """
    from memdiver.core.image.context import file_sha256
    from memdiver.core.image.sources import Vol3LayerSource
    from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
    memo = disc1["memo"].setdefault(("live", stem), {})
    files, _truth = _capture(stem)
    profile = ProfileRef(str(files[".isf.json"]), sha256=file_sha256(files[".isf.json"]), origin="explicit")
    for pid in sorted({u[0] for u in unnamed if u not in memo}):
        view = ViewDescriptor(str(files[".lime"]), file_sha256(files[".lime"]), ViewKind.PROCESS, pid=pid,
                              profile=profile)
        source = Vol3LayerSource(view.write(disc1["work"] / ("%s-%d.mdview" % (_case_id(stem), pid))))
        source.open()
        try:
            for entry in (u for u in unnamed if u[0] == pid and u not in memo):
                data = source.read_location(entry[1], DISC1_AES256_SCHEDULE).data
                memo[entry] = (entry[2] == 32 and _disc1_key_id(data[:32]) == entry[3]
                               and _disc1_is_live_aes256(data))
        finally:
            source.close()
    return [u for u in unnamed if memo[u]]


def _disc1_comparable(rows: list) -> list:
    """The key and verdict rows of a run (the synthesis row is only in the stock v2b run)."""
    return sorted(tuple(sorted((k, v) for k, v in r.items() if k != "__children")) for r in rows
                  if r["Row"] in ("key", "verdict"))


@pytest.mark.parametrize("impl", DISC1_GROUPS)
@pytest.mark.parametrize("stem", DISC1_STEMS)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DISC1_blind_run_proves_the_group_keys_and_no_false_key(tree, stem, impl, vols, symbol_dirs, disc1,
                                                                  claim):
    claim("C-DISC1", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    _files, truth = _capture(stem)
    rows = _disc1_rows(vol, stem, impl, symbol_dirs, disc1)
    claim.version(vol.version)
    seconds = time.monotonic() - started
    (verdict,) = [r for r in rows if r["Row"] == "verdict"]
    assert verdict["Status"] == "recovered", verdict
    members = _disc1_members(truth, stem, impl)           # ground truth from here on: scoring only
    assert {r["PID"] for r in rows if r["Row"] == "key"} == set(members)
    score = _disc1_score(rows, members)
    live_unknown = _disc1_live_unnamed(disc1, stem, score["unnamed"]) if score["unnamed"] else []
    false = [u for u in score["unnamed"] if u not in live_unknown]
    print("C-DISC1 %s %s %-9s %d members: %d/%d target keys proven, %d key rows; other live keys %s; "
          "%d live AES key(s) of unknown role (schedule re-expanded); false %d; %.1fs" % (
              _case_id(stem), tree, impl, len(members), len(score["proven"]), score["expected"],
              sum(1 for r in rows if r["Row"] == "key"), dict(sorted(score["live"].items())), len(live_unknown),
              len(false), seconds))
    assert not false, [(pid, hex(va), length, label) for pid, va, length, _k, label in false]
    assert (len(score["proven"]), score["expected"]) == DISC1_PINS[(stem, impl)], sorted(score["proven"])
    _assert_same_across_trees("C-DISC1", (stem, impl), tree, _disc1_comparable(rows))


def _disc1_plugin_row(rows: list) -> tuple:
    """``(plugin file, held-out pid, learner pids)`` of the run's synthesis row."""
    (row,) = [r for r in rows if r["Row"] == "plugin"]
    assert row["Status"] == "written" and row["Proven"] is True, row
    assert "held_out_proven True" in row["Detail"], row["Detail"]
    held = int(re.search(r"held out (\d+)", row["Detail"]).group(1))
    learners = [int(p) for p in re.search(r"learners \[([\d, ]+)\]", row["Detail"]).group(1).split(",")]
    return Path(row["Label"]), held, learners


def _disc1_plugin_target(path: Path) -> str:
    match = re.search(r"^class (\w+)\(interfaces\.plugins\.PluginInterface\)", path.read_text(), re.M)
    return "%s.%s" % (path.stem, match.group(1))


def _disc1_cross_score(rows: list, members: dict) -> tuple:
    """``(sidecar target keys proven, proven rows matching no named key of their own pid)``."""
    proven, false = set(), []
    for row in (r for r in rows if str(r["Proven"]).startswith("oracle:")):
        pid, key = int(row["Scope"].split(":")[1]), bytes.fromhex(row["KeyHex"])
        targets, others = members.get(pid, ({}, {}))
        hits = [n for n, v in targets.items() if key in (v, _disc1_swap_words(v))]
        proven.update((pid, n) for n in hits)
        if not hits and not any(key in (v, _disc1_swap_words(v)) for v in others.values()):
            false.append((pid, row["Detail"][:60]))
    return proven, false


@pytest.mark.parametrize("impl", DISC1_SYNTH_GROUPS)
@pytest.mark.parametrize("stem", [(STEM_V2B, STEM_V2C)])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DISC1_plugin_from_blind_keys_proves_the_held_out_and_another_image(tree, stem, impl, vols, symbol_dirs,
                                                                              disc1, claim):
    claim("C-DISC1", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    learned_on, proven_on = stem
    _files, truth_b = _capture(learned_on)
    files, truth = _capture(proven_on)
    rows = _disc1_rows(_tree(vols, DISC1_SYNTH_TREE, claim), learned_on, impl, symbol_dirs, disc1)  # memoised
    plugin, held, learners = _disc1_plugin_row(rows)
    members_b = _disc1_members(truth_b, learned_on, impl)
    assert held in members_b and held not in learners and set(learners) < set(members_b), (held, learners)
    pids = sorted(_disc1_members(truth, proven_on, impl))   # the v2c sessions: the run's --pid (no keys)
    cross, _out, _res = vol.run(files[".lime"], [_disc1_plugin_target(plugin), "--pid", *map(str, pids)],
                                plugin_dirs=(PLUGINS, plugin.parent), symbols=symbol_dirs(proven_on),
                                env={"PYTHONDONTWRITEBYTECODE": "1"})
    claim.version(vol.version)
    members = _disc1_members(truth, proven_on, impl)
    proven, false = _disc1_cross_score(cross, members)
    expected = sum(len(targets) for targets, _others in members.values())
    oracles = sorted({r["Proven"] for r in cross if str(r["Proven"]).startswith("oracle:")})
    print("C-DISC1 v2b -> v2c %s %s: plugin learned on %s, held-out %d proven by the synthesis; on v2c %d/%d "
          "sidecar keys proven by %s, false %d; %.1fs" % (
              tree, impl, learners, held, len(proven), expected, oracles, len(false), time.monotonic() - started))
    assert not false, false
    assert (len(proven), expected) == DISC1_CROSS_PINS[impl], sorted(proven)
    assert oracles and all(o in MEMORY_ONLY_ORACLES for o in oracles), oracles


def test_disc1_scoring_names_live_keys_and_counts_a_foreign_key_as_false():
    master, kek = bytes(range(32)), bytes(range(32, 64))
    live = _disc1_gocryptfs_live(master, kek)
    members = {7: ({"master_key": master}, live), 8: ({"enc_c2s": bytes(range(64, 96))}, {})}
    foreign = bytes(range(96, 128))

    def row(pid, data, length=32):
        return {"Row": "key", "PID": pid, "VA": 0x1000, "Length": length, "Label": "l",
                "Detail": "key key_id=%s" % _disc1_key_id(data)}
    rows = [row(7, master), row(7, master + bytes(32), 64), row(7, live["hkdf-content"]), row(7, bytes(16), 16),
            row(8, _disc1_swap_words(bytes(range(64, 96)))), row(8, foreign), row(8, master),
            {"Row": "verdict", "PID": 0}]
    score = _disc1_score(rows, members)
    assert score["proven"] == {(7, "master_key"), (8, "enc_c2s")} and score["expected"] == 2
    assert score["live"] == {"hkdf-content": 1, "hkdf-salt (all zero)": 1}
    assert [u[3] for u in score["unnamed"]] == [_disc1_key_id(foreign), _disc1_key_id(master)]  # another pid's key
    assert _disc1_ids(bytes(32), 80) == set()                 # a zero window longer than the HMAC block
    fips = bytes.fromhex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")
    schedule = _disc1_aes256_schedule(fips)
    assert schedule[-4:].hex() == "706c631e" and _disc1_is_live_aes256(schedule)  # FIPS-197 A.3, w[59]
    assert _disc1_is_live_aes256(_disc1_swap_words(schedule))
    assert not _disc1_is_live_aes256(schedule[:-1] + bytes([schedule[-1] ^ 1]))
    from memdiver.vol3plugins.linux.secrets import aes
    assert aes.expand_key(fips) == schedule                    # the product agrees with FIPS-197
    cross = [{"Proven": "oracle:derived-state", "Scope": "process:8", "KeyHex": bytes(range(64, 96)).hex(),
              "Detail": "d"}, {"Proven": "oracle:derived-state", "Scope": "process:8", "KeyHex": foreign.hex(),
                               "Detail": "d"}, {"Proven": "unverified", "Scope": "process:8", "KeyHex": foreign.hex()}]
    assert _disc1_cross_score(cross, members) == ({(8, "enc_c2s")}, [(8, "d")])


# --------------------------------------------------------------------------- C-XOS1 / C-XOS2 (Windows ssh.exe, private corpus)
#
# Optional, like C-SSH5: unset, every row skips; set but missing a file, it is a corpus gap. Layout of
# ``MEMDIVER_WINDOWS_CORPUS`` (Task Manager minidumps of OpenSSH_for_Windows ssh.exe, named as captured):
#     win11_arm64/chacha/ssh_session{1,2,3}_pid{336,7688,4960}.DMP          C-XOS1, chacha20-poly1305
#     win11_arm64/aes/ssh_session{1,2,3}_aes_pid{10568,1440,8800}.DMP       C-XOS1, aes256-ctr + hmac-sha2-256
#     win10_x64/ssh_session{1,2,3,4}_pid{9212,796,6128,5996}.DMP            C-XOS2, chacha20-poly1305
#     win10_x64_aes/ssh_session{1,2,3,4}_aes_pid{1960,8232,432,9592}.DMP    C-XOS2, aes256-ctr + hmac-sha2-256
# ``MEMDIVER_WINDOWS_IMAGE`` (separate, the 33 GB image rows): the Win10 x64 raw image holding those four
# ssh.exe processes, with its Windows ISF in ``symbols/`` beside it
# (``symbols/windows/ntkrnlmp.pdb/<GUID>-1.json.xz``); ``MEMDIVER_WINDOWS_IMAGE_AES`` likewise for the
# AES set's own image (same kernel, same ISF). No guest ground truth (no keylog was captured):
# every key is proven from memory alone and pinned here as its sha256, never as bytes.

WINDOWS_CORPUS_ENV = "MEMDIVER_WINDOWS_CORPUS"
WINDOWS_IMAGE_ENV = "MEMDIVER_WINDOWS_IMAGE"
XOS_PROCESS = "ssh.exe"
XOS_ORACLE = {"chacha": "oracle:packet-residue", "aes": "oracle:derived-state"}
XOS_DIRECTIONS = ("c2s", "s2c")
XOS_DUMP_PID = re.compile(r"_pid(\d+)\.DMP$")
XOS_DISCOVER_TIMEOUT_S = 3600
#: The shipped prover's residue budget for the controls: large enough that no one-bit-off key passes only
#: because the search ran out of time (the controls assert the budget was not spent).
XOS_CONTROL_BUDGET_S = 600.0
#: ``{case: (corpus-relative dump, cipher set, {(direction, kind): sha256 of the proven key})}``, measured
#: 2026-11-29 under 2.27.0 and 2.28.2 (identical rows); AES dumps also prove both HMAC-SHA2-256 keys.
XOS1_DUMPS = {
    "chacha-pid336": ("win11_arm64/chacha/ssh_session1_pid336.DMP", "chacha", {
        ("c2s", "key"): "df5e1e2d59e5072378d94e9db020cec84301d269e9cf1f6189f156425e1683cf",
        ("s2c", "key"): "4a1a900ff3286dccf8b5ab914b7f70c3d4281091caa4ff587043da45704e8dd8"}),
    "chacha-pid7688": ("win11_arm64/chacha/ssh_session2_pid7688.DMP", "chacha", {
        ("c2s", "key"): "b1efa06bcfaa7133313b5efefd22f4581ebc329f1b944dd538826a32315371de",
        ("s2c", "key"): "3945913200ae6cd48fa50188c979d6465f147ae0d7c0688c946f13d4ff36ac32"}),
    "chacha-pid4960": ("win11_arm64/chacha/ssh_session3_pid4960.DMP", "chacha", {
        ("c2s", "key"): "d658cfe2f8572a1683c366226542fd416a167e1334aa1876fb532c02ab5fe25c",
        ("s2c", "key"): "e4937dddf37f0d4bbb6300fab6a84c8639d5876cd8ea797086c4453b8335fe8b"}),
    "aes-pid10568": ("win11_arm64/aes/ssh_session1_aes_pid10568.DMP", "aes", {
        ("c2s", "key"): "2bad34b4d9dd5a17b93edca39c3ef7873ec0876c44dd3b332c0af2d3ff7bf533",
        ("c2s", "mac"): "3fceec653d51c5bd947e8443fb97274bbd02639ca96d63ca20b05c84584a0cdc",
        ("s2c", "key"): "73da81b18015c228af0429fda89621590938ed7e7355ce01ab8d5ab5c8a56212",
        ("s2c", "mac"): "791c72487af11640c4d3d941eee69de63dca1f57f90278022453727b697ef0c0"}),
    "aes-pid1440": ("win11_arm64/aes/ssh_session2_aes_pid1440.DMP", "aes", {
        ("c2s", "key"): "a449dac417a9a4947de2f523e421957d5a74096d356f5a21fd3553ffa2b77776",
        ("c2s", "mac"): "5f4b85d61ea266e4924cccc9ca4e54c889fa92aff143d280fe12463ea64d50be",
        ("s2c", "key"): "92e861a34deea1d111c501a9ff226f404b50fbc2678a25ac1562f42b328d1ef9",
        ("s2c", "mac"): "099af96ba7da36fb3459335108e222f57d49b0fb2084c0562b0f50d4e5698118"}),
    "aes-pid8800": ("win11_arm64/aes/ssh_session3_aes_pid8800.DMP", "aes", {
        ("c2s", "key"): "293b3d908c204b41c32b3d5b1324816b33e58d4cc83282c6b9d8583f79022ddc",
        ("c2s", "mac"): "3af576621eadf2a25e93b4e3cb80871b472a20d1ca369174189493c00c7992db",
        ("s2c", "key"): "b704886ef25ed5c557e2b40a7858c1353a435ea84837ad24f33c81e58b20fcc2",
        ("s2c", "mac"): "319a475c5c5567a44eadfd275de34ba46042e4bac02c301ebbcbb907784ff9cf"}),
}
XOS2_DUMPS = {
    "pid9212": ("win10_x64/ssh_session1_pid9212.DMP", "chacha", {
        ("c2s", "key"): "e076a746c8680b3276a7494e457ca0fcf2b0a25a451c4d095910f56af03c25ac",
        ("s2c", "key"): "fdd44bd93cfdb8d9b0ad1a28f4d75527c8a48e1bef175f555cc88e36024d2667"}),
    "pid796": ("win10_x64/ssh_session2_pid796.DMP", "chacha", {
        ("c2s", "key"): "f8ec9f4cc7f8bafa82ae6e82205994c6b3c0f688eebd1b3621fa49d7d43b03da",
        ("s2c", "key"): "c9cac8e508cc1914c4e448a81b7596626057fb7eed99f033e13d5919112cc60c"}),
    "pid6128": ("win10_x64/ssh_session3_pid6128.DMP", "chacha", {
        ("c2s", "key"): "766da1de1013615fbb777b2c9eeb4527e2c54efc76e54cccd8078c16b93ff43e",
        ("s2c", "key"): "3ae7942418be3ed898df747b1f175fdb3ce25b00d831b2b179c733b5617f3afd"}),
    "pid5996": ("win10_x64/ssh_session4_pid5996.DMP", "chacha", {
        ("c2s", "key"): "d38a73607600dc7e0bdc8fa0a42aa121d822f5ed1e7db8bbabc85550027caec6",
        ("s2c", "key"): "9e5aa05dbebddd402972eb6d0f4620672465806649f1be3de6aaa43a72b3031d"}),
}
XOS_DUMPS = {"C-XOS1": XOS1_DUMPS, "C-XOS2": XOS2_DUMPS}


@pytest.fixture(scope="session")
def xos(tmp_path_factory):
    """Session memo of C-XOS1/C-XOS2: the imported ``.msl`` slices, re-checks and synthesized plugins."""
    return {"work": tmp_path_factory.mktemp("xos"), "memo": {}}


def _xos_memo(xos, key, make):
    if key not in xos["memo"]:
        xos["memo"][key] = make()
    return xos["memo"][key]


def _xos_dump(relative: str) -> Path:
    """The dump in ``MEMDIVER_WINDOWS_CORPUS``: unset skips (optional corpus); set but missing is a gap."""
    root = os.environ.get(WINDOWS_CORPUS_ENV, "")
    if not root:
        _optional_corpus_missing(WINDOWS_CORPUS_ENV, "Windows minidump")
    path = Path(root) / relative
    if not path.is_file():
        _optional_corpus_missing(WINDOWS_CORPUS_ENV, relative)
    return path


def _xos_image(env: str = WINDOWS_IMAGE_ENV) -> tuple:
    """``(raw image, symbols dir)`` of ``MEMDIVER_WINDOWS_IMAGE`` (or *env*; each its own optional variable)."""
    raw = Path(os.environ.get(env, "") or "/nonexistent")
    if not os.environ.get(env, ""):
        _optional_corpus_missing(env, "Windows image")
    if not raw.is_file() or not (raw.parent / "symbols" / "windows").is_dir():
        _optional_corpus_missing(env, "raw image with symbols/windows/ beside it")
    return raw, raw.parent / "symbols"


def _xos_pid(relative: str) -> int:
    return int(XOS_DUMP_PID.search(relative).group(1))


def _xos_msl(xos, relative: str) -> Path:
    """``memdiver import <dump> -o <slice>.msl`` (once per session; MemDiver-side, the same for every tree)."""
    dump = _xos_dump(relative)

    def make():
        out = xos["work"] / "msl" / (dump.stem + ".msl")
        out.parent.mkdir(exist_ok=True)
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        done = subprocess.run([sys.executable, "-m", "memdiver.cli", "import", str(dump), "-o", str(out), "-y"],
                              capture_output=True, text=True, env=env, timeout=VOL_TIMEOUT_S)
        assert done.returncode == 0 and out.is_file(), (dump.name, done.stderr[-2000:])
        return out
    return _xos_memo(xos, ("msl", relative), make)


def _xos_sha(key_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(key_hex)).hexdigest()


def _xos_proven(rows: list) -> list:
    return [r for r in rows if str(r["Proven"]).startswith("oracle:")]


def _xos_digests(rows: list) -> dict:
    """``{(direction, kind): sha256}`` of the proven rows; one key per direction and kind."""
    found = {}
    for row in _xos_proven(rows):
        found.setdefault((row["Direction"], row["Kind"]), set()).add(_xos_sha(row["KeyHex"]))
    assert all(len(v) == 1 for v in found.values()), {k: len(v) for k, v in found.items()}
    return {k: next(iter(v)) for k, v in found.items()}


def _xos_assert_ssh_rows(rows: list, pins: dict, cipher: str, scope: str) -> None:
    """Exactly the pinned keys, proven by the cipher's memory-only oracle, in ``ssh.exe``; the rest is IVs."""
    proven = _xos_proven(rows)
    assert _xos_digests(rows) == pins, sorted("%s/%s %s" % (d, k, s[:8]) for (d, k), s in _xos_digests(rows).items())
    assert len(proven) == len(pins)
    assert all(r["Proven"] == XOS_ORACLE[cipher] and r["Process"] == XOS_PROCESS and r["Scope"] == scope
               for r in proven), [(r["Proven"], r["Process"], r["Scope"]) for r in proven]
    assert all(r["Kind"] == "iv" and r["Proven"] == "unverified" for r in rows if r not in proven), [
        (r["Kind"], r["Proven"]) for r in rows if r not in proven]


# -- the independent re-check: ``cryptography`` (Poly1305/ChaCha20) and stdlib-checked SHA-256 / FIPS-197 code
#    written here, on the slice's own bytes; no MemDiver oracle code


def _xos_icbrt(value: int) -> int:
    low, high = 0, 1 << ((value.bit_length() + 2) // 3 + 1)
    while low < high:
        mid = (low + high + 1) // 2
        low, high = (mid, high) if mid ** 3 <= value else (low, mid - 1)
    return low


def _xos_sha256_constants() -> tuple:
    """FIPS 180-4 initial hash and round constants from their definition (first 32 fraction bits of the
    square / cube roots of the first primes)."""
    import math
    primes = [p for p in range(2, 312) if all(p % d for d in range(2, int(p ** 0.5) + 1))][:64]
    initial = [math.isqrt(p << 64) & 0xFFFFFFFF for p in primes[:8]]
    rounds = [_xos_icbrt(p << 96) & 0xFFFFFFFF for p in primes]
    return initial, rounds


def _xos_sha256_compress(state: list, block: bytes) -> list:
    """One SHA-256 compression of a 64-byte *block* into *state* (the HMAC midstate primitive)."""
    _initial, rounds = _xos_sha256_constants()
    mask = 0xFFFFFFFF

    def rotr(x, n):
        return ((x >> n) | (x << (32 - n))) & mask
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & mask)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + rounds[i] + w[i]) & mask
        t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) & mask
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & mask, c, b, a, (t1 + t2) & mask
    return [(x + y) & mask for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def _xos_hmac_midstates(key: bytes) -> list:
    """The HMAC-SHA256 inner and outer midstates of *key*, each as its little- and big-endian word forms."""
    initial, _rounds = _xos_sha256_constants()
    padded = key.ljust(64, b"\0")
    states = [_xos_sha256_compress(initial, bytes(b ^ pad for b in padded)) for pad in (0x36, 0x5C)]
    return [(struct.pack("<8I", *s), struct.pack(">8I", *s)) for s in states]


def _xos_count(segments: list, needle: bytes) -> int:
    return sum(data.count(needle) for _va, data in segments)


def _xos_aes_hits(segments: list, key: bytes) -> int:
    schedule = _disc1_aes256_schedule(key)
    return _xos_count(segments, schedule) + _xos_count(segments, _disc1_swap_words(schedule))


def _xos_mac_hits(segments: list, key: bytes) -> int:
    """Resident midstates: both (inner AND outer) must be present for a hit count above zero."""
    counts = [sum(_xos_count(segments, form) for form in forms) for forms in _xos_hmac_midstates(key)]
    return min(counts)


def _xos_recheck_row(segments: list, row: dict) -> dict:
    """Re-verify one proven row; a one-bit-off key (one per 32-byte half for ChaCha) must match nothing."""
    key = bytes.fromhex(row["KeyHex"])
    if row["Cipher"].startswith("chacha20"):
        k2, k1 = key[:32], key[32:]
        hits = _ssh5_chacha_packets(segments, k2, k1, first_only=True)
        controls = _ssh5_chacha_packets(segments, F.flip(k2, 0), k1) + _ssh5_chacha_packets(segments, k2, F.flip(k1, 0))
        how = "tag-valid packet"
    elif row["Kind"] == "mac":
        hits, controls, how = _xos_mac_hits(segments, key), _xos_mac_hits(segments, F.flip(key, 0)), "HMAC midstates"
    else:
        hits, controls, how = _xos_aes_hits(segments, key), _xos_aes_hits(segments, F.flip(key, 0)), "AES-256 schedule"
    return {"how": how, "hits": hits, "controls": controls, "verified": hits > 0 and controls == 0}


def _xos_own_va(row: dict):
    address = row.get("Address")
    return int(address, 16) if isinstance(address, str) and address.startswith("0x") else address


def _xos_shipped_control(prover, row: dict) -> str:
    """MemDiver's own memory-only oracle: the real key proves, every one-bit-off key proves nothing."""
    key = bytes.fromhex(row["KeyHex"])
    if row["Cipher"].startswith("chacha20"):
        how = _ssh3_control(prover, key)[0]
        assert not prover.budget_spent(), "the residue budget ran out: the flip controls would be vacuous"
        return how
    own = _xos_own_va(row)
    check = ((lambda k: prover.hmac_state(k, "sha256", own)) if row["Kind"] == "mac"
             else (lambda k: prover.aes_state(k, own)))
    real = check(key)
    assert real is not None, (row["Direction"], row["Kind"])
    for bit in (0, len(key) * 8 - 1):
        assert check(F.flip(key, bit)) is None, (row["Direction"], row["Kind"], bit)
    return real.detail.split(":")[0]


def _xos_rechecks(xos, msl: Path, rows: list) -> list:
    """``[(direction, kind, recheck, shipped oracle)]`` for every proven row of one slice (once per session)."""
    from memdiver.vol3plugins.memdiver import ssh_memproof
    from tests.test_vol3plugins_memdiver_ssh import memory_from_msl

    def make():
        memory = memory_from_msl(msl)   # writable runs, as the plugin's own oracle searches them
        segments = memory.segments
        prover = ssh_memproof.MemoryProver(memory, budget_s=XOS_CONTROL_BUDGET_S)
        return [(r["Direction"], r["Kind"], _xos_recheck_row(segments, r), _xos_shipped_control(prover, r))
                for r in sorted(_xos_proven(rows), key=lambda r: (r["Direction"], r["Kind"]))]
    return _xos_memo(xos, ("recheck", str(msl)), make)


def _xos_comparable(rows: list) -> list:
    return sorted((r["PID"], r["Direction"], r["Kind"], r["Proven"], _xos_sha(r["KeyHex"]) if r["KeyHex"] else "")
                  for r in rows)


def _xos_ssh_row(claim_id: str, tree: str, case: str, vols, xos, claim) -> None:
    """``memdiver.ssh`` on one imported slice under *tree*: pinned keys, re-check, controls."""
    started = time.monotonic()
    relative, cipher, pins = XOS_DUMPS[claim_id][case]
    msl = _xos_msl(xos, relative)
    vol = _tree(vols, tree, claim)
    rows = vol.run(msl, [SSH_PLUGIN])[0]
    claim.version(vol.version)
    pid = _xos_pid(relative)
    _xos_assert_ssh_rows(rows, pins, cipher, "msl:%d" % pid)
    assert {r["PID"] for r in rows} == {pid}
    _assert_same_across_trees(claim_id, case, tree, _xos_comparable(rows))
    checks = _xos_rechecks(xos, msl, rows)
    assert all(c["verified"] for _d, _k, c, _o in checks), [(d, k, c) for d, k, c, _o in checks]
    print("%s %s %s: %d proven [%s] %s; re-check %s; shipped oracle on one-bit flips: none proven (%s), %.1fs" % (
        claim_id, case, tree, len(pins), XOS_ORACLE[cipher],
        " ".join("%s/%s=%s" % (d, k, s[:8]) for (d, k), s in sorted(pins.items())),
        ", ".join("%s/%s %s %d (flip %d)" % (d, k, c["how"], c["hits"], c["controls"]) for d, k, c, _o in checks),
        sorted({o for _d, _k, _c, o in checks}), time.monotonic() - started))


# -- held-out synthesis: learn on the other dumps of the set (their keys from memdiver.ssh, memory-only)


def _xos_learners(claim_id: str, case: str) -> list:
    _relative, cipher, _pins = XOS_DUMPS[claim_id][case]
    return [c for c, (_r, other, _p) in XOS_DUMPS[claim_id].items() if other == cipher and c != case]


def _xos_learned_keys(vol: Vol, xos, claim_id: str, learners: list) -> list:
    """``keys=`` of ``synthesize_vol3_plugin``: each learner's proven enc key per direction under this tree."""
    per_dump = []
    for case in learners:
        rows = vol.run(_xos_msl(xos, XOS_DUMPS[claim_id][case][0]), [SSH_PLUGIN])[0]
        keys = {r["Direction"]: r["KeyHex"] for r in _xos_proven(rows) if r["Kind"] == "key"}
        assert sorted(keys) == list(XOS_DIRECTIONS), (case, sorted(keys))
        per_dump.append(keys)
    return [{"label": "enc_" + d, "key_hex": [keys[d] for keys in per_dump]} for d in XOS_DIRECTIONS]


def _xos_plugin(xos, vol: Vol, claim_id: str, case: str) -> tuple:
    """``(plugin dir, vol target, locator line)`` of the plugin learned without *case* (once per tree)."""
    from memdiver.services import synthesize_vol3_plugin

    def make():
        learners = _xos_learners(claim_id, case)
        name = "memdiver_%s_%s_%s" % (claim_id[2:].lower(), case.replace("-", "_"), vol.name)
        result = synthesize_vol3_plugin(
            dump_paths=[str(_xos_msl(xos, XOS_DUMPS[claim_id][c][0])) for c in learners], name=name,
            keys=_xos_learned_keys(vol, xos, claim_id, learners), keys_kind="ssh", verify_on=())
        assert result["keys"]["refused"] == {}, result["keys"]["refused"]
        source = Path(result["plugin_dir"]) / (result["recipe"]["name"] + ".py")
        plugin_dir = xos["work"] / "plugins" / name
        plugin_dir.mkdir(parents=True)
        shutil.copy(source, plugin_dir / source.name)
        shutil.rmtree(result["plugin_dir"], ignore_errors=True)   # the synthesizer's temporary directory
        header = (plugin_dir / source.name).read_text().splitlines()[:6]
        located = next((line.strip() for line in header if "reached by" in line), "")
        return plugin_dir, "%s.%s" % (result["recipe"]["name"], result["recipe"]["class_name"]), located
    return _xos_memo(xos, ("plugin", vol.name, claim_id, case), make)


def _xos_run_plugin(vol: Vol, image: Path, plugin: tuple, args: list = (), symbols: Path = None) -> list:
    plugin_dir, target, _located = plugin
    return vol.run(image, [target, *args], plugin_dirs=(PLUGINS, plugin_dir), symbols=symbols,
                   env={"PYTHONDONTWRITEBYTECODE": "1"})[0]


def _xos_assert_held_out(rows: list, pins: dict, cipher: str, scope: str) -> None:
    """The plugin proves exactly the held-out dump's two enc keys, by the cipher's memory-only oracle."""
    proven = _xos_proven(rows)
    wanted = {pins[(d, "key")] for d in XOS_DIRECTIONS}
    assert sorted(_xos_sha(r["KeyHex"]) for r in proven) == sorted(wanted), (
        [(_xos_sha(r["KeyHex"])[:8], r["Proven"]) for r in proven], len(rows))
    assert all(r["Proven"] == XOS_ORACLE[cipher] and r["Scope"] == scope for r in proven), [
        (r["Proven"], r["Scope"]) for r in proven]


def _xos_held_out_row(claim_id: str, tree: str, case: str, vols, xos, claim) -> tuple:
    started = time.monotonic()
    relative, cipher, pins = XOS_DUMPS[claim_id][case]
    held = _xos_msl(xos, relative)
    vol = _tree(vols, tree, claim)
    plugin = _xos_plugin(xos, vol, claim_id, case)
    rows = _xos_run_plugin(vol, held, plugin)
    claim.version(vol.version)
    _xos_assert_held_out(rows, pins, cipher, "msl:%d" % _xos_pid(relative))
    print("%s %s %s held-out: learned on %s, proves 2/2 [%s] %s (%s), %.1fs" % (
        claim_id, case, tree, _xos_learners(claim_id, case), XOS_ORACLE[cipher],
        " ".join(pins[(d, "key")][:8] for d in XOS_DIRECTIONS), plugin[2], time.monotonic() - started))
    return vol, plugin


XOS_CASES = {claim_id: sorted(dumps) for claim_id, dumps in XOS_DUMPS.items()}


@pytest.mark.parametrize("impl", ["ssh"])
@pytest.mark.parametrize("stem", XOS_CASES["C-XOS1"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS1_arm64_minidump_keys_proven_from_memory_and_rechecked(tree, stem, impl, vols, xos, claim):
    """Win11 ARM64 ssh.exe minidump -> ``memdiver import`` -> ``.msl``: ``memdiver.ssh`` proves the pinned
    keys of both directions from memory alone; an independent re-check and one-bit-off controls agree."""
    claim("C-XOS1", tree)
    _xos_ssh_row("C-XOS1", tree, stem, vols, xos, claim)


@pytest.mark.parametrize("impl", ["synth"])
@pytest.mark.parametrize("stem", XOS_CASES["C-XOS1"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS1_arm64_plugin_learned_on_two_proves_the_held_out_dump(tree, stem, impl, vols, xos, claim):
    """A plugin synthesized from the other two dumps of the cipher set proves the held-out dump's keys; the
    plugin held out from the set's first dump proves nothing on a dump of the other cipher set."""
    claim("C-XOS1", tree)
    vol, plugin = _xos_held_out_row("C-XOS1", tree, stem, vols, xos, claim)
    cipher = XOS1_DUMPS[stem][1]
    if stem != min(c for c, (_r, other, _p) in XOS1_DUMPS.items() if other == cipher):
        return   # the cross-set control costs 1.5-2.5 min per run: once per cipher set and tree
    foreign = next(c for c, (_r, other, _p) in sorted(XOS1_DUMPS.items()) if other != cipher)
    rows = _xos_run_plugin(vol, _xos_msl(xos, XOS1_DUMPS[foreign][0]), plugin)
    assert not _xos_proven(rows), [(_xos_sha(r["KeyHex"])[:8], r["Proven"]) for r in _xos_proven(rows)]
    print("C-XOS1 %s %s cross-set control on %s: 0 proven of %d rows" % (stem, tree, foreign, len(rows)))


@pytest.mark.parametrize("impl", ["ssh"])
@pytest.mark.parametrize("stem", XOS_CASES["C-XOS2"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_x64_minidump_keys_proven_from_memory_and_rechecked(tree, stem, impl, vols, xos, claim):
    claim("C-XOS2", tree)
    _xos_ssh_row("C-XOS2", tree, stem, vols, xos, claim)


@pytest.mark.parametrize("impl", ["synth"])
@pytest.mark.parametrize("stem", XOS_CASES["C-XOS2"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_x64_plugin_learned_on_three_proves_the_held_out_dump(tree, stem, impl, vols, xos, claim):
    claim("C-XOS2", tree)
    _xos_held_out_row("C-XOS2", tree, stem, vols, xos, claim)


def _xos_discover_members(payload: dict) -> dict:
    """``{dump file stem: [(key_id, length, oracle kind)]}`` of a blind ``discover`` run's proven keys."""
    return {Path(m["path"]).stem: sorted((p["key_id"], p["length"], p["oracle"]["kind"]) for p in m["proven"])
            for m in payload["members"]}


@pytest.mark.parametrize("impl", ["discover"])
def test_C_XOS2_blind_discover_over_the_four_dumps_recovers_all_eight_keys(impl, xos, claim, request):
    """``memdiver vol3 discover`` over the four slices, given no key: each member's proven keys are exactly
    its two pinned keys (key_id = sha256 prefix), each by packet residue; MemDiver-side, no vol tree."""
    claim("C-XOS2", "stock")
    request.node.user_properties.append(("vol", NO_VOL_LABEL))  # MemDiver-side: no vol tree
    started = time.monotonic()
    msls = [_xos_msl(xos, XOS2_DUMPS[c][0]) for c in XOS_CASES["C-XOS2"]]
    out = xos["work"] / "discover-x64.json"
    env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
    done = subprocess.run([sys.executable, "-m", "memdiver.cli", "vol3", "discover", *map(str, msls), "--residue",
                           "--json", "-o", str(out)], capture_output=True, text=True, env=env,
                          timeout=XOS_DISCOVER_TIMEOUT_S, cwd=str(xos["work"]))
    assert done.returncode == 0 and out.is_file(), (done.returncode, done.stderr[-2000:])
    payload = json.loads(out.read_text())
    found = _xos_discover_members(payload)
    expected = {Path(XOS2_DUMPS[c][0]).stem: sorted((XOS2_DUMPS[c][2][(d, "key")][:16], 64, "packet-residue")
                                                    for d in XOS_DIRECTIONS) for c in XOS_CASES["C-XOS2"]}
    assert payload["verdict"] == "recovered", (payload["verdict"], payload.get("verdict_reason"))
    assert found == expected, {k: [i[0][:8] for i in v] for k, v in found.items()}
    print("C-XOS2 discover: verdict %s, %d members, %d keys recovered (%s), %.1fs" % (
        payload["verdict"], len(found), sum(map(len, found.values())),
        " ".join(i[0][:8] for v in found.values() for i in v), time.monotonic() - started))


@pytest.mark.parametrize("impl", ["image-ssh"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_image_pslist_and_ssh_by_pid(tree, impl, vols, claim):
    """On the Win10 x64 image: stock ``windows.pslist`` lists the four ``ssh.exe`` PIDs, and
    ``memdiver.ssh --pid P`` proves each process's two pinned keys (Scope ``process:P``)."""
    claim("C-XOS2", tree)
    started = time.monotonic()
    raw, symbols = _xos_image()
    vol = _tree(vols, tree, claim)
    listed = {r["PID"]: r["ImageFileName"] for r in vol.run(raw, ["windows.pslist.PsList"], symbols=symbols)[0]}
    claim.version(vol.version)
    pids = {_xos_pid(relative): case for case, (relative, _c, _p) in XOS2_DUMPS.items()}
    assert {pid: listed.get(pid) for pid in pids} == {pid: XOS_PROCESS for pid in pids}
    for pid, case in sorted(pids.items()):
        _relative, cipher, pins = XOS2_DUMPS[case]
        rows = vol.run(raw, [SSH_PLUGIN, "--pid", str(pid)], symbols=symbols)[0]
        _xos_assert_ssh_rows(rows, pins, cipher, "process:%d" % pid)
    print("C-XOS2 image %s: pslist %d processes, ssh.exe %s; memdiver.ssh --pid proves 2/2 each, %.1fs" % (
        tree, len(listed), sorted(pids), time.monotonic() - started))


@pytest.mark.parametrize("impl", ["image-synth"])
@pytest.mark.parametrize("stem", XOS_CASES["C-XOS2"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_image_held_out_plugin_proves_the_keys_by_pid(tree, stem, impl, vols, xos, claim):
    """The plugin learned on the other three minidumps, run with ``--pid`` on the full image, proves the
    held-out process's two keys there."""
    claim("C-XOS2", tree)
    started = time.monotonic()
    raw, symbols = _xos_image()
    relative, cipher, pins = XOS2_DUMPS[stem]
    for case in _xos_learners("C-XOS2", stem):
        _xos_msl(xos, XOS2_DUMPS[case][0])
    vol = _tree(vols, tree, claim)
    plugin = _xos_plugin(xos, vol, "C-XOS2", stem)
    pid = _xos_pid(relative)
    rows = _xos_run_plugin(vol, raw, plugin, ["--pid", str(pid)], symbols=symbols)
    claim.version(vol.version)
    _xos_assert_held_out(rows, pins, cipher, "process:%d" % pid)
    print("C-XOS2 image %s %s held-out --pid %d: proves 2/2 (%s), %.1fs" % (
        stem, tree, pid, plugin[2], time.monotonic() - started))


# -- C-XOS2 AES set: a second Win10 x64 capture (aes256-ctr + hmac-sha2-256), its own image. The dump-set key
#    below only indexes ``XOS_DUMPS`` (memo, plugin name, cross-tree compare); every row is claim C-XOS2.

WINDOWS_IMAGE_AES_ENV = "MEMDIVER_WINDOWS_IMAGE_AES"
XOS2_AES_SET = "C-XOS2aes"
#: Measured 2026-11-29 under 2.27.0 and 2.28.2 (identical rows): both enc keys and both HMAC keys per dump.
XOS2_AES_DUMPS = {
    "aes-pid1960": ("win10_x64_aes/ssh_session1_aes_pid1960.DMP", "aes", {
        ("c2s", "key"): "74cb10a1b6ef4b4a131cda26ba77a7b22d44bf9de21f6ba7aef195e07e42f1b7",
        ("c2s", "mac"): "3dac068faeda960ca43f3fc722b6fde3b21f2cda4c1383da2d0423459b3c36e9",
        ("s2c", "key"): "babde973d32c3f6035f4a270c5bacdcd1525eef2e871735cad635e358fa002b4",
        ("s2c", "mac"): "c15436e75fd9d638c9f751423bbce0b794624d0a8b57e06552a3281ce06cd11f"}),
    "aes-pid8232": ("win10_x64_aes/ssh_session2_aes_pid8232.DMP", "aes", {
        ("c2s", "key"): "5c23ccfb2ea4223c2c0e15f55a85ebe97a8516b1b56dbfaa2be5bb6482c92dc4",
        ("c2s", "mac"): "7bbac7110cfd9f0d7eec3b947a933890d83812548e44a538686bc65d5ee3babb",
        ("s2c", "key"): "93c77b6ed44de657ba97be38e02ae0bb8701baf1fc9d87001e76b76179a4e730",
        ("s2c", "mac"): "a6a050f3c113fa3bfcc2a9adf38a1ae328e2ce58a3a8136b90a761b98c170362"}),
    "aes-pid432": ("win10_x64_aes/ssh_session3_aes_pid432.DMP", "aes", {
        ("c2s", "key"): "0638c3d0f0c27a75587d07fe8a0c96a53ac62685159b2545b984dd93d53d42ce",
        ("c2s", "mac"): "e662bb79554516afc2cfb7e38f983742bd4e6b973fbf326ed51f28f6790789e3",
        ("s2c", "key"): "6ccef4f01e29b0da53ee00126b97453ca532cf85c3b35291b01b5f224e2a6193",
        ("s2c", "mac"): "107413dd194c89c57c574002ed4f02f68a3254ec770a9f3014187b1510814a01"}),
    "aes-pid9592": ("win10_x64_aes/ssh_session4_aes_pid9592.DMP", "aes", {
        ("c2s", "key"): "ddd00aa632ef0904f964e4ecfd11ea30c42a6639bb993aa0f5351d900a69dda9",
        ("c2s", "mac"): "c1f1036f320121159106df72efcd8b2c937578f1e5b77052338d9eaf178f1889",
        ("s2c", "key"): "c971883591efbf55a5c478619f38e7176ea95e2e8a3b5d5772ae447cae05eff9",
        ("s2c", "mac"): "1b8d40f26de07d297f1655d77ee8eac291f2f6f101ac36b52764ab2e0881af58"}),
}
XOS_DUMPS[XOS2_AES_SET] = XOS2_AES_DUMPS
XOS2_AES_CASES = sorted(XOS2_AES_DUMPS)
#: Blind discover proves every enc key (keyscan) and, of the HMAC keys, only these (differential; pid8232's
#: two are not proven). Measured 2026-11-30: 6, up from 2 on 2026-11-29, after the discover grid change
#: (windows on absolute 16-byte addresses, hkdf before hmac under a tight budget): the propagated regions
#: holding these keys start one byte before the key, so only the address-aligned grid tries it (offset 1).
XOS2_AES_DISCOVER_MACS = {"aes-pid1960": {"c2s", "s2c"}, "aes-pid432": {"c2s", "s2c"},
                          "aes-pid9592": {"c2s", "s2c"}}


@pytest.mark.parametrize("impl", ["ssh"])
@pytest.mark.parametrize("stem", XOS2_AES_CASES)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_aes_x64_minidump_keys_proven_from_memory_and_rechecked(tree, stem, impl, vols, xos, claim):
    """The AES set: ``memdiver.ssh`` proves both enc and both HMAC keys per dump (``oracle:derived-state``);
    independent re-check (AES-256 schedule, HMAC midstates) and one-bit-off controls agree."""
    claim("C-XOS2", tree)
    _xos_ssh_row(XOS2_AES_SET, tree, stem, vols, xos, claim)


@pytest.mark.parametrize("impl", ["synth"])
@pytest.mark.parametrize("stem", XOS2_AES_CASES)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_aes_x64_plugin_learned_on_three_proves_the_held_out_dump(tree, stem, impl, vols, xos, claim):
    """A plugin learned on the other three AES dumps proves the held-out dump's two enc keys; the plugin
    held out from the set's first dump proves nothing on a ChaCha x64 slice (wrong-cipher control)."""
    claim("C-XOS2", tree)
    vol, plugin = _xos_held_out_row(XOS2_AES_SET, tree, stem, vols, xos, claim)
    if stem != XOS2_AES_CASES[0]:
        return   # the control costs ~30 s per run: once per tree
    foreign = XOS_CASES["C-XOS2"][0]
    rows = _xos_run_plugin(vol, _xos_msl(xos, XOS2_DUMPS[foreign][0]), plugin)
    assert not _xos_proven(rows), [(_xos_sha(r["KeyHex"])[:8], r["Proven"]) for r in _xos_proven(rows)]
    print("C-XOS2 %s %s wrong-cipher control on %s: 0 proven of %d rows" % (stem, tree, foreign, len(rows)))


def _xos2_aes_discover_expected() -> dict:
    """``{dump file stem: [(key_id, 32, "derived-state")]}``: both enc keys plus the measured HMAC keys."""
    expected = {}
    for case, (relative, _cipher, pins) in XOS2_AES_DUMPS.items():
        wanted = [(d, "key") for d in XOS_DIRECTIONS] + [(d, "mac") for d in XOS2_AES_DISCOVER_MACS.get(case, ())]
        expected[Path(relative).stem] = sorted((pins[w][:16], 32, "derived-state") for w in wanted)
    return expected


@pytest.mark.parametrize("impl", ["aes-discover"])
def test_C_XOS2_aes_blind_discover_over_the_four_dumps_recovers_every_enc_key(impl, xos, claim, request):
    """``memdiver vol3 discover`` over the four AES slices, given no key: each member's proven keys are its
    two pinned enc keys plus exactly the measured HMAC keys, all 32-byte ``derived-state``, none foreign."""
    claim("C-XOS2", "stock")
    request.node.user_properties.append(("vol", NO_VOL_LABEL))  # MemDiver-side: no vol tree
    started = time.monotonic()
    msls = [_xos_msl(xos, XOS2_AES_DUMPS[c][0]) for c in XOS2_AES_CASES]
    out = xos["work"] / "discover-x64-aes.json"
    env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
    done = subprocess.run([sys.executable, "-m", "memdiver.cli", "vol3", "discover", *map(str, msls), "--residue",
                           "--json", "-o", str(out)], capture_output=True, text=True, env=env,
                          timeout=XOS_DISCOVER_TIMEOUT_S, cwd=str(xos["work"]))
    assert done.returncode == 0 and out.is_file(), (done.returncode, done.stderr[-2000:])
    payload = json.loads(out.read_text())
    assert payload["verdict"] == "recovered", (payload["verdict"], payload.get("verdict_reason"))
    # One row per (key, address); a key proven at two real addresses (raw copy + the copy beside the AES
    # schedule) is two rows, so the pins are compared per distinct key.
    sites = [(Path(m["path"]).stem, p["key_id"], p["va"]) for m in payload["members"] for p in m["proven"]]
    assert len(sites) == len(set(sites)), sorted(s for s in set(sites) if sites.count(s) > 1)
    found = {stem: sorted(set(rows)) for stem, rows in _xos_discover_members(payload).items()}
    assert found == _xos2_aes_discover_expected(), {k: [i[0][:8] for i in v] for k, v in found.items()}
    print("C-XOS2 aes discover: verdict %s, %d members, %d rows, %d keys recovered (%s), %.1fs" % (
        payload["verdict"], len(found), len(sites), sum(map(len, found.values())),
        " ".join(i[0][:8] for v in found.values() for i in v), time.monotonic() - started))


@pytest.mark.parametrize("impl", ["aes-image-ssh"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_aes_image_pslist_and_ssh_by_pid(tree, impl, vols, claim):
    """On the AES set's own Win10 x64 image: stock ``windows.pslist`` lists the four ``ssh.exe`` PIDs, and
    ``memdiver.ssh --pid P`` proves each process's four pinned keys (Scope ``process:P``)."""
    claim("C-XOS2", tree)
    started = time.monotonic()
    raw, symbols = _xos_image(WINDOWS_IMAGE_AES_ENV)
    vol = _tree(vols, tree, claim)
    listed = {r["PID"]: r["ImageFileName"] for r in vol.run(raw, ["windows.pslist.PsList"], symbols=symbols)[0]}
    claim.version(vol.version)
    pids = {_xos_pid(relative): case for case, (relative, _c, _p) in XOS2_AES_DUMPS.items()}
    assert {pid: listed.get(pid) for pid in pids} == {pid: XOS_PROCESS for pid in pids}
    for pid, case in sorted(pids.items()):
        _relative, cipher, pins = XOS2_AES_DUMPS[case]
        rows = vol.run(raw, [SSH_PLUGIN, "--pid", str(pid)], symbols=symbols)[0]
        _xos_assert_ssh_rows(rows, pins, cipher, "process:%d" % pid)
    print("C-XOS2 aes image %s: pslist %d processes, ssh.exe %s; memdiver.ssh --pid proves 4/4 each, %.1fs" % (
        tree, len(listed), sorted(pids), time.monotonic() - started))


@pytest.mark.parametrize("impl", ["aes-image-synth"])
@pytest.mark.parametrize("stem", XOS2_AES_CASES)
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_XOS2_aes_image_held_out_plugin_proves_the_keys_by_pid(tree, stem, impl, vols, xos, claim):
    """The plugin learned on the other three AES minidumps, run with ``--pid`` on the AES image, proves the
    held-out process's two enc keys there."""
    claim("C-XOS2", tree)
    started = time.monotonic()
    raw, symbols = _xos_image(WINDOWS_IMAGE_AES_ENV)
    relative, cipher, pins = XOS2_AES_DUMPS[stem]
    for case in _xos_learners(XOS2_AES_SET, stem):
        _xos_msl(xos, XOS2_AES_DUMPS[case][0])
    vol = _tree(vols, tree, claim)
    plugin = _xos_plugin(xos, vol, XOS2_AES_SET, stem)
    pid = _xos_pid(relative)
    rows = _xos_run_plugin(vol, raw, plugin, ["--pid", str(pid)], symbols=symbols)
    claim.version(vol.version)
    _xos_assert_held_out(rows, pins, cipher, "process:%d" % pid)
    print("C-XOS2 aes image %s %s held-out --pid %d: proves 2/2 (%s), %.1fs" % (
        stem, tree, pid, plugin[2], time.monotonic() - started))


def test_xos_recheck_helpers_reject_a_flipped_key():
    """The re-check's own SHA-256 equals hashlib; a resident AES schedule / HMAC midstate pair is found for
    its key (either word order) and not for a one-bit-off key; dump names give the PID."""
    initial, _rounds = _xos_sha256_constants()
    message = b"abc"
    block = message + b"\x80" + bytes(55 - len(message)) + struct.pack(">Q", len(message) * 8)
    assert struct.pack(">8I", *_xos_sha256_compress(initial, block)) == hashlib.sha256(message).digest()
    key = bytes(range(32))
    inner, outer = _xos_hmac_midstates(key)
    memory = [(0x1000, bytes(16) + _disc1_swap_words(_disc1_aes256_schedule(key)) + inner[0] + bytes(8) + outer[1])]
    assert _xos_aes_hits(memory, key) == 1 and _xos_aes_hits(memory, F.flip(key, 0)) == 0
    assert _xos_mac_hits(memory, key) == 1 and _xos_mac_hits(memory, F.flip(key, 0)) == 0
    assert _xos_mac_hits([(0, inner[0])], key) == 0                  # the inner midstate alone is no hit
    assert _xos_pid("win10_x64/ssh_session2_pid796.DMP") == 796
    assert all(len(set(pins.values())) == len(pins) for dumps in XOS_DUMPS.values() for _r, _c, pins in dumps.values())


# --------------------------------------------------------------------------- C-GOI1: gocryptfs by Go itabs


GOI1_PLUGIN = "memdiver.gocryptfs.GocryptfsKeys"
#: Role -> (verdict, HKDF-SHA256 info of gocryptfs's ``cryptocore``); the content info is per cipher.
GOI1_PROVEN = {"eme-names": "oracle:gocryptfs-eme-names", "content": "oracle:gocryptfs-content"}
GOI1_EME_INFO = b"EME filename encryption"
GOI1_CONTENT_INFO = {"aes-gcm": b"AES-GCM file content encryption",
                     "xchacha": b"XChaCha20-Poly1305 file content encryption"}
#: Sidecar cipher names (sibling ``cipher``, gt ``contentEncryption``) -> the plugin's Cipher column of the
#: content key; the EME key is always plain AES-256 (``aes``).
GOI1_CIPHER = {"aes-256-gcm": "aes-gcm", "AES-GCM-256": "aes-gcm",
               "xchacha20-poly1305": "xchacha", "XChaCha20-Poly1305": "xchacha"}


def _goi1_hkdf_sha256(master: bytes, info: bytes, length: int = 32) -> bytes:
    """RFC 5869 HKDF-SHA256 with an empty salt (gocryptfs ``hkdfDerive``), written here, not imported."""
    import hmac
    prk = hmac.new(bytes(32), master, hashlib.sha256).digest()
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm, counter = okm + block, counter + 1
    return okm[:length]


def _goi1_fingerprint(key_hex: str) -> str:
    """A key's short SHA-256 fingerprint: assertions and prints never carry key bytes."""
    return hashlib.sha256(bytes.fromhex(key_hex)).hexdigest()[:16]


def _goi1_daemons(truth: dict) -> dict:
    """``{pid: (master key hex, content cipher)}`` of the gt daemon(s) and the gocryptfs siblings."""
    daemons = {}
    for entry in truth["gocryptfs"]:
        encryption = re.search(r"contentEncryption:\s*(\S+)", entry["info"]).group(1)
        for pid in str(entry["daemon_pids"]).split():
            daemons[int(pid)] = (entry["master_key_hex"], GOI1_CIPHER[encryption])
    for record in truth["siblings"]:
        if record["group"] == "gocryptfs":
            daemons[record["pid"]] = (record["gocryptfs"]["master_key_hex"], GOI1_CIPHER[record["gocryptfs"]["cipher"]])
    return daemons


def _goi1_expected(daemons: dict) -> list:
    """Per daemon its two derived keys: ``(pid, role, Cipher, key fingerprint, Proven, Scope)``."""
    expected = []
    for pid, (master_hex, cipher) in daemons.items():
        master = bytes.fromhex(master_hex)
        for role, cipher_column, info in (("eme-names", "aes", GOI1_EME_INFO),
                                          ("content", cipher, GOI1_CONTENT_INFO[cipher])):
            key = _goi1_hkdf_sha256(master, info).hex()
            expected.append((pid, role, cipher_column, _goi1_fingerprint(key), GOI1_PROVEN[role], "process:%d" % pid))
    return sorted(expected)


def _goi1_proven(rows: list) -> list:
    """The plugin's proven rows in the shape of :func:`_goi1_expected` (duplicates kept)."""
    return sorted((r["PID"], r["Role"], r["Cipher"], _goi1_fingerprint(r["Key"]), r["Proven"], r["Scope"])
                  for r in rows if r["Proven"] in GOI1_PROVEN.values())


def _goi1_proving_vaults(report: list) -> dict:
    """``{(pid, role): vault}`` of the proven rows of ``gocryptfs.json`` (resolved paths)."""
    return {(entry["pid"], row["role"]): str(Path(row["vault"]).resolve())
            for entry in report for row in entry["rows"] if row["proven"] in GOI1_PROVEN.values()}


@pytest.fixture(scope="session")
def goi1_vaults(tmp_path_factory, vols):
    """``get(stem) -> {pid: vault dir}``: the gt daemon's vault from ``<stem>.containers.tar`` and each
    sibling's from the image's OWN page cache (content + ``gocryptfs.conf`` by the product helper, plus
    the root ``gocryptfs.diriv``), built once with stock vol and shared by both trees: an oracle input."""
    made, root = {}, tmp_path_factory.mktemp("goi1-vaults")

    def get(stem: str) -> dict:
        if stem not in made:
            made[stem] = _goi1_build_vaults(vols, stem, root / _case_id(stem))
        return made[stem]

    return get


def _goi1_build_vaults(vols, stem: str, work: Path) -> dict:
    from memdiver.app.image_vault_sample import (
        _dump_inode, _place, make_vol_runner, resident_files, vault_sample_from_image)
    from tests.test_image_vault_sample_corpus import _listing_cached
    files, truth = _capture(stem)
    containers = CORPUS / (stem + ".containers.tar")
    if not containers.is_file():
        _corpus_missing("MEMDIVER_SECRETS_CORPUS capture %s not present (needs %s)" % (stem, containers.name))
    vaults = {}
    _extract_vault(containers, work / "gt")
    for entry in truth["gocryptfs"]:
        for pid in str(entry["daemon_pids"]).split():
            vaults[int(pid)] = work / "gt" / MOUNT_GOCRYPTFS_VAULT
    run = _listing_cached(make_vol_runner(files[".lime"], files[".isf.json"], work, work / "cache",
                                          vol_bin=_launch_args(vols["stock"])["vol_bin"]))
    for pid in sorted(r["pid"] for r in truth["siblings"] if r["group"] == "gocryptfs"):
        vault, meta = vault_sample_from_image(files[".lime"], files[".isf.json"], pid, "gocryptfs",
                                              out_dir=work, cache_path=work / "cache", runner=run)
        assert vault is not None, (pid, meta.get("reason"), meta.get("detail"))
        diriv = resident_files(run("linux.pagecache.Files", (), None)[0], meta["cipher_dir"]).get("gocryptfs.diriv")
        assert diriv is not None, (pid, meta["cipher_dir"], "gocryptfs.diriv not cached")
        dumped, _pages = _dump_inode(run, diriv, work / ("diriv_%d_dump" % pid), [])
        assert dumped is not None, (pid, "gocryptfs.diriv page 0 not resident")
        _place(dumped, "gocryptfs.diriv", vault)
        vaults[pid] = vault
    return vaults


@pytest.mark.parametrize("stem", [STEM_V2B, STEM_V2C])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_GOI1_gocryptfs_keys_by_itab_proven_by_every_daemons_vault(tree, stem, vols, symbol_dirs, goi1_vaults,
                                                                        claim):
    """One run, default comm ``gocryptfs``, the 4 daemons' vaults: per daemon exactly its two HKDF keys
    (EME names + content) are proven, each by its OWN vault, Scope ``process:<pid>``; nothing else is."""
    claim("C-GOI1", tree)
    vol = _tree(vols, tree, claim)
    files, truth = _capture(stem)
    started = time.monotonic()
    vaults = goi1_vaults(stem)
    built = time.monotonic() - started
    daemons = _goi1_daemons(truth)
    assert sorted(vaults) == sorted(daemons) and len(daemons) == 4, (sorted(vaults), sorted(daemons))
    args = [GOI1_PLUGIN, "--vault", *[str(vaults[pid]) for pid in sorted(vaults)], "--export", "json"]
    rows, out, _res = vol.run(files[".lime"], args, symbols=symbol_dirs(stem))
    claim.version(vol.version)
    proven = _goi1_proven(rows)
    print("C-GOI1 %s %s: %d rows, %d proven over %d daemons (%s), vaults %.1fs, plugin %.1fs" % (
        _case_id(stem), tree, len(rows), len(proven), len(daemons), sorted(daemons), built,
        time.monotonic() - started - built))
    assert proven == _goi1_expected(daemons)
    by_vault = _goi1_proving_vaults(json.loads((out / "gocryptfs.json").read_text()))
    assert by_vault == {(pid, role): str(Path(vaults[pid]).resolve())
                        for pid in daemons for role in GOI1_PROVEN}
    _assert_same_across_trees("C-GOI1", stem, tree, proven)


def test_goi1_hkdf_and_key_check_reject_a_flipped_key():
    """The gate's HKDF is RFC 5869 (A.3: empty salt and info); a row whose key is one bit off, has the
    wrong role verdict or an extra proven copy does not pass the expected-rows comparison."""
    okm = _goi1_hkdf_sha256(bytes([0x0B]) * 22, b"", 42)
    assert okm.hex() == ("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
                         "9d201395faa4b61a96c8")
    master = bytes(range(32))
    truth = {"gocryptfs": [{"info": "contentEncryption: AES-GCM-256", "daemon_pids": "7",
                            "master_key_hex": master.hex()}],
             "siblings": [{"group": "gocryptfs", "pid": 8, "gocryptfs": {"master_key_hex": master[::-1].hex(),
                                                                         "cipher": "aes-256-gcm"}}]}
    daemons = _goi1_daemons(truth)
    assert daemons == {7: (master.hex(), "aes-gcm"), 8: (master[::-1].hex(), "aes-gcm")}

    def row(pid, role, cipher, key, proven=None):
        return {"PID": pid, "Role": role, "Cipher": cipher, "Key": key.hex(), "Scope": "process:%d" % pid,
                "Proven": proven or GOI1_PROVEN[role]}

    good = [row(pid, role, cipher, _goi1_hkdf_sha256(bytes.fromhex(daemons[pid][0]), info))
            for pid in (7, 8) for role, cipher, info in (("eme-names", "aes", GOI1_EME_INFO),
                                                         ("content", "aes-gcm", GOI1_CONTENT_INFO["aes-gcm"]))]
    assert _goi1_proven(good + [dict(good[0], Proven="rejected")]) == _goi1_expected(daemons)
    flipped = [dict(good[0], Key=F.flip(bytes.fromhex(good[0]["Key"]), 0).hex())] + good[1:]
    assert _goi1_proven(flipped) != _goi1_expected(daemons)
    swapped = [dict(good[0], Proven=GOI1_PROVEN["content"])] + good[1:]
    assert _goi1_proven(swapped) != _goi1_expected(daemons)
    assert _goi1_proven(good + [dict(good[1])]) != _goi1_expected(daemons)
    assert _goi1_proven([dict(good[0], PID=8)] + good[1:]) != _goi1_expected(daemons)


# --------------------------------------------------------------------------- C-SSH8 / C-WG5 / C-WGGO3 (traffic demo)
# ``MEMDIVER_TRAFFIC_CORPUS`` (optional; unset skips): the practical-scenario captures, each a full LiME image
# plus the wire pcaps tcpdump recorded while the image was taken (``<stem>.traffic.tar``) and the guest ground
# truth. v2f: SSH (``ssh_lo.pcap``) + kernel WireGuard (``wg_gtvethA.pcap``); v2g: wireguard-go only
# (``wggo_gtgvA.pcap``). The pcaps are read only here, after the plugin has run: no plugin reads them.

TRAFFIC_CORPUS_ENV = "MEMDIVER_TRAFFIC_CORPUS"
TSHARK_MIN_VERSION = (4, 6)
#: Used only when the host tshark is older than 4.6 and Docker works (C-MOUNT1's Docker convention).
TSHARK_DOCKER_IMAGE = "memdiver-wsdemo:audit46"
#: Wireshark ``ssh.mac.status`` (``proto_checksum_enum_e``): 0 bad, 1 good.
SSH_MAC_GOOD, SSH_MAC_BAD = "1", "0"
#: Measured 2026-11-30 (TShark 4.6.7 host and 4.6.10 Docker): of the 11 TCP connections of ``ssh_lo.pcap`` the
#: stock dissector decrypts 9 (libssh -> Paramiko, Paramiko -> Dropbear/OpenSSH); the two OpenSSH/Dropbear
#: chacha20-poly1305 + sntrup761 sessions need the Lua demo (stock Wireshark has no hybrid-KEX key log).
SSH8_CONNECTIONS, SSH8_DECRYPTED_STREAMS, SSH8_MAC_GOOD_FRAMES = 11, 9, 59
#: ``{message type: count}`` of the WireGuard UDP payloads and the type-4 packets the proven keys open.
WG5_TYPES, WG5_DECRYPTED = {1: 169, 2: 7, 4: 1661}, 482
WGGO3_TYPES, WGGO3_DECRYPTED = {1: 7, 2: 7, 4: 1661}, 490
WGGO3_SLOTS = ("current", "previous")


def _traffic_capture(stem: str, tmp_root: Path) -> dict:
    """``{".lime", ".secrets.json", "symbols", "pcaps"}`` of a traffic-demo capture (pcaps unpacked once)."""
    root = os.environ.get(TRAFFIC_CORPUS_ENV, "")
    if not root:
        _optional_corpus_missing(TRAFFIC_CORPUS_ENV, "traffic-demo capture")
    files = {ext: Path(root) / (stem + ext) for ext in (".lime", ".isf.json", ".secrets.json", ".traffic.tar")}
    missing = [p.name for p in files.values() if not p.is_file()]
    if missing:
        _corpus_missing("%s=%s: %s not present" % (TRAFFIC_CORPUS_ENV, root, ", ".join(missing)))
    work = tmp_root / ("traffic-" + stem)
    if not work.is_dir():
        (work / "symbols" / "linux").mkdir(parents=True)
        (work / "symbols" / "linux" / (stem + ".json")).symlink_to(files[".isf.json"])
        with tarfile.open(files[".traffic.tar"]) as tar:
            for member in tar.getmembers():
                if member.isfile() and member.name.endswith(".pcap"):
                    member.name = Path(member.name).name   # flat, no path from the archive
                    tar.extract(member, work / "pcaps")
    return dict(files, symbols=work / "symbols", pcaps=work / "pcaps", work=work)


@pytest.fixture(scope="session")
def traffic(tmp_path_factory):
    root = tmp_path_factory.mktemp("traffic")
    return lambda stem: _traffic_capture(stem, root)


def _tshark_version(argv: list):
    try:
        done = subprocess.run(argv + ["--version"], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError):
        return None
    match = re.search(r"TShark \(Wireshark\) (\d+)\.(\d+)\.(\d+)", done.stdout)
    return tuple(int(g) for g in match.groups()) if match else None


def _tshark(work: Path) -> tuple:
    """``(argv prefix run in *work*, "tshark X.Y.Z (host|docker)")``: the host tshark when >= 4.6, else the
    ``memdiver-wsdemo:audit46`` image when Docker works; neither skips (an optional tool, like Docker)."""
    host = shutil.which("tshark")
    version = _tshark_version([host]) if host else None
    if version and version[:2] >= TSHARK_MIN_VERSION:
        return [host], "tshark %d.%d.%d (host)" % version
    reason = "host tshark %s" % (".".join(map(str, version)) if version else "absent")
    if _docker_works() and subprocess.run(["docker", "image", "inspect", TSHARK_DOCKER_IMAGE],
                                          capture_output=True, timeout=60).returncode == 0:
        argv = ["docker", "run", "--rm", "-v", "%s:/w" % work, "-w", "/w", "--entrypoint", "tshark",
                TSHARK_DOCKER_IMAGE]
        version = _tshark_version(argv)
        if version and version[:2] >= TSHARK_MIN_VERSION:
            return argv, "tshark %d.%d.%d (docker %s)" % (version + (TSHARK_DOCKER_IMAGE,))
    pytest.skip("needs TShark >= %d.%d (%s; Docker image %s not usable)" % (
        TSHARK_MIN_VERSION + (reason, TSHARK_DOCKER_IMAGE)))


def _tshark_fields(argv: list, work: Path, args: list) -> list:
    """Tab-split ``-T fields`` lines of one tshark run (cwd *work*: every path is a bare file name)."""
    done = subprocess.run(argv + args, capture_output=True, text=True, cwd=str(work), timeout=600)
    assert done.returncode == 0, (args, done.stderr[-2000:])
    return [line.split("\t") for line in done.stdout.splitlines() if line.strip()]


def _ssh8_mac_status(lines: list) -> dict:
    """``{tcp stream: [mac status per SSH message]}`` of ``-e tcp.stream -e ssh.mac.status`` lines."""
    per_stream = {}
    for line in lines:
        stream, statuses = (line + [""])[:2]
        per_stream.setdefault(int(stream), []).extend(s for s in statuses.split(",") if s)
    return per_stream


@pytest.mark.parametrize("stem", [STEM_V2F])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_SSH8_wireshark_key_log_decrypts_the_wire_capture(tree, stem, vols, traffic, claim):
    """``memdiver.ssh --export wireshark`` on the v2f image (no ``--pid``: every process) gives a key log
    with which stock TShark >= 4.6 verifies the MAC of every decrypted SSH packet of ``ssh_lo.pcap``."""
    claim("C-SSH8", tree)
    started = time.monotonic()
    files = traffic(stem)
    vol = _tree(vols, tree, claim)
    _rows, out, _res = vol.run(files[".lime"], [SSH_PLUGIN, "--export", "wireshark"], symbols=files["symbols"])
    claim.version(vol.version)
    assert _ssh_wireshark_lines(out)   # every data line parses; key bytes never leave the 0600 file
    work = files["work"] / ("tshark-" + tree)
    work.mkdir(exist_ok=True)
    shutil.copy(files["pcaps"] / "ssh_lo.pcap", work / "ssh_lo.pcap")
    shutil.copy(out / SSH_WIRESHARK_LOG, work / SSH_WIRESHARK_LOG)
    argv, which = _tshark(work)
    streams = {int(s[0]) for s in _tshark_fields(argv, work, ["-r", "ssh_lo.pcap", "-Y", "tcp", "-T", "fields",
                                                             "-e", "tcp.stream"])}
    mac_args = ["-r", "ssh_lo.pcap", "-Y", "ssh.mac.status", "-T", "fields", "-e", "tcp.stream",
                "-e", "ssh.mac.status"]
    without = _tshark_fields(argv, work, mac_args)
    lines = _tshark_fields(argv, work, ["-o", "ssh.keylog_file:" + SSH_WIRESHARK_LOG] + mac_args)
    per_stream = _ssh8_mac_status(lines)
    statuses = [s for values in per_stream.values() for s in values]
    assert len(streams) == SSH8_CONNECTIONS, sorted(streams)
    assert not without   # no key log: no SSH packet is decrypted, no MAC is checked
    assert len(per_stream) == SSH8_DECRYPTED_STREAMS, sorted(per_stream)
    assert statuses.count(SSH_MAC_BAD) == 0 and set(statuses) == {SSH_MAC_GOOD}, sorted(set(statuses))
    assert len(lines) == SSH8_MAC_GOOD_FRAMES, len(lines)
    print("C-SSH8 %s %s: %s decrypts %d/%d connections (streams %s), %d frames MAC Good (%d messages), "
          "0 MAC bad; without the key log 0; %.1fs" % (
              stem[-30:], tree, which, len(per_stream), len(streams), sorted(per_stream), len(lines),
              len(statuses), time.monotonic() - started))


def _wg_transport_check(pcap: Path, transport: Path, types: dict, decrypted: int) -> dict:
    """Decrypt *pcap*'s type-4 packets with the exported keys; every receiver index with a key opens every
    one of its packets (no partial decrypt), and the totals equal the pinned ones."""
    from tests import _wg_pcap_decrypt

    result = _wg_pcap_decrypt.decrypt_transport(pcap, json.loads(transport.read_text()))
    assert result["types"] == types, result["types"]
    partial = {"0x%08x" % i: t for i, t in result["by_receiver"].items() if 0 < t[1] < t[0]}
    assert not partial, partial
    assert result["decrypted"] == decrypted, (result["decrypted"], result["transport"])
    return result


@pytest.mark.parametrize("stem", [STEM_V2F])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WG5_kernel_transport_keys_decrypt_the_wire_capture(tree, stem, vols, traffic, claim):
    """``linux.wireguard --export keylog`` on the v2f image: the transport keys it exports (proven
    directions only) open 482 of the 1661 type-4 packets of ``wg_gtvethA.pcap`` (ChaCha20-Poly1305 with
    ``cryptography``; the other receiver indices belong to keypairs no longer in memory)."""
    claim("C-WG5", tree)
    started = time.monotonic()
    files = traffic(stem)
    vol = _tree(vols, tree, claim)
    _rows, out, _res = vol.run(files[".lime"], ["linux.wireguard", "--export", "keylog"], symbols=files["symbols"])
    claim.version(vol.version)
    assert (out / "wireguard.keylog").is_file()
    result = _wg_transport_check(files["pcaps"] / "wg_gtvethA.pcap", out / "wireguard.wg-transport.json",
                                 WG5_TYPES, WG5_DECRYPTED)
    opened = sorted(t[1] for t in result["by_receiver"].values() if t[1])
    print("C-WG5 %s %s: %d/%d type-4 packets decrypted, %d receiver indices %s, %.1fs" % (
        stem[-30:], tree, result["decrypted"], result["transport"], len(opened), opened,
        time.monotonic() - started))


def _wggo3_fp(value: str, b64: bool = True) -> str:
    """sha256 prefix (16 hex) of a key given as base64 (plugin rows) or hex (sidecar)."""
    from tests import _wg_pcap_decrypt

    return _wg_pcap_decrypt.fingerprint(base64.b64decode(value) if b64 else bytes.fromhex(value))


@pytest.mark.parametrize("stem", [STEM_V2G])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WGGO3_wireguard_go_image_proven_and_wire_decrypted(tree, stem, vols, traffic, claim):
    """``memdiver.wireguard_go`` on the v2g image (two wireguard-go daemons, kernel module not loaded): both
    identities proven and equal to the sidecar, the PSK bound to the proven peer and equal to the sidecar,
    8 transport rows proven by packet residue (one daemon's send = the other's receive per slot); the
    exported transport keys open 490 of the 1661 type-4 packets of ``wggo_gtgvA.pcap``; ``linux.wireguard``
    (kernel WireGuard) gives 0 rows on this image."""
    claim("C-WGGO3", tree)
    started = time.monotonic()
    files = traffic(stem)
    truth = json.loads(files[".secrets.json"].read_text())
    vol = _tree(vols, tree, claim)
    rows, out, _res = vol.run(files[".lime"], [WG_GO_PLUGIN, "--export", "keylog"], symbols=files["symbols"])
    claim.version(vol.version)
    daemons = {int(w["pid"]): w for w in truth["wireguard"] if w.get("implementation") == "wireguard-go"}
    assert len(daemons) == 2 and not truth["kernel"]["wireguard_module_loaded"], sorted(daemons)
    by_pid = {}
    for row in rows:
        by_pid.setdefault(int(row["PID"]), []).append(row)
    assert sorted(by_pid) == sorted(daemons), sorted(by_pid)
    transport = {}
    for pid, side in daemons.items():
        own = {(r["Kind"], r["Slot"]): r for r in by_pid[pid]}
        assert len(own) == len(by_pid[pid]), "duplicate (kind, slot) rows for pid %d" % pid
        peer = side["peers"][0]
        identity = own[("static-private", "-")]
        assert identity["Proven"] == "oracle:x25519-pubkey"
        assert _wggo3_fp(identity["Key"]) == _wggo3_fp(side["private_key_hex"], b64=False), pid
        remote = own[("peer-public", "-")]
        assert remote["Proven"] == "oracle:x25519-dh-consistency"
        assert _wggo3_fp(remote["Key"]) == _wggo3_fp(peer["public_key_b64"]), pid
        psk = own[("preshared", "-")]
        assert psk["Proven"] == "bound:peer-handshake"
        assert _wggo3_fp(psk["Key"]) == _wggo3_fp(peer["preshared_key_hex"], b64=False), pid
        for kind in WG_GO_TRANSPORT_KINDS:
            for slot in WGGO3_SLOTS:
                row = own[(kind, slot)]
                assert row["Proven"] == WG_GO_PROVEN_PKT, (pid, kind, slot, row["Proven"])
                transport[(pid, kind, slot)] = _wggo3_fp(row["Key"])
        assert {r["Scope"] for r in by_pid[pid]} == {"process:%d" % pid}
    assert len(transport) == 8
    first, second = sorted(daemons)
    for slot in WGGO3_SLOTS:   # one packet seals both ends: send of one daemon == receive of the other
        assert transport[(first, "send", slot)] == transport[(second, "receive", slot)], slot
        assert transport[(first, "receive", slot)] == transport[(second, "send", slot)], slot
    result = _wg_transport_check(files["pcaps"] / "wggo_gtgvA.pcap", out / "wireguard_go.wg-transport.json",
                                 WGGO3_TYPES, WGGO3_DECRYPTED)
    kernel, _out, _res = vol.run(files[".lime"], ["linux.wireguard"], symbols=files["symbols"])
    assert kernel == [], len(kernel)
    print("C-WGGO3 %s %s: pids %s, 2 identities + 2 PSK bound + %d transport rows proven; %d/%d type-4 "
          "packets decrypted; linux.wireguard 0 rows; %.1fs" % (
              stem[-30:], tree, sorted(daemons), len(transport), result["decrypted"], result["transport"],
              time.monotonic() - started))


# --------------------------------------------------------------------------- C-XOS3 (Windows image only)

XOS3_HOLD_OUT = 5996
XOS3_SYNTH_NAME = "memdiver_xos3_image_synth"


def _xos3_isf(symbols: Path) -> Path:
    """The one ntkrnlmp ISF under ``symbols/windows/`` beside the image."""
    found = sorted((symbols / "windows").glob("ntkrnlmp.pdb/*.json*"))
    if len(found) != 1:
        _optional_corpus_missing(WINDOWS_IMAGE_ENV, "single ntkrnlmp ISF in symbols/windows/ntkrnlmp.pdb/")
    return found[0]


@pytest.mark.parametrize("impl", ["image-discover-synth"])
def test_C_XOS3_image_only_discover_synthesizes_and_proves_the_held_out_pid(impl, xos, claim, request, tmp_path):
    """``memdiver vol3 discover --image <win10 x64 raw> --comm ssh.exe --synthesize`` with no minidump and no
    key: every ``ssh.exe`` process of the image proves its two pinned ChaCha keys (key_id = sha256 prefix,
    packet residue), the plugin learned on the other three proves the held-out pid's 2 keys. MemDiver-side."""
    claim("C-XOS3", "stock")
    request.node.user_properties.append(("vol", NO_VOL_LABEL))  # MemDiver-side: no vol tree
    started = time.monotonic()
    raw, symbols = _xos_image()
    out = tmp_path / "discover-image.json"
    env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
    done = subprocess.run([sys.executable, "-m", "memdiver.cli", "vol3", "discover", "--image", str(raw),
                           "-s", str(symbols), "--isf", str(_xos3_isf(symbols)), "--comm", XOS_PROCESS,
                           "--case", str(tmp_path / "case"), "--synthesize", XOS3_SYNTH_NAME,
                           "--hold-out", str(XOS3_HOLD_OUT), "--json", "-o", str(out)],
                          capture_output=True, text=True, env=env, timeout=XOS_DISCOVER_TIMEOUT_S, cwd=str(tmp_path))
    assert done.returncode == 0 and out.is_file(), (done.returncode, done.stderr[-2000:])
    payload = json.loads(out.read_text())
    synthesis = payload["synthesis"]
    if synthesis.get("result", {}).get("plugin_dir"):   # the synthesizer's temporary directory
        shutil.rmtree(synthesis["result"]["plugin_dir"], ignore_errors=True)
    found = {int(m["pid"]): sorted((p["key_id"], p["length"], p["oracle"]["kind"]) for p in m["proven"])
             for m in payload["members"]}
    expected = {_xos_pid(rel): sorted((pins[(d, "key")][:16], 64, "packet-residue") for d in XOS_DIRECTIONS)
                for rel, _cipher, pins in XOS2_DUMPS.values()}
    assert payload["verdict"] == "recovered", (payload["verdict"], payload.get("verdict_reason"))
    assert found == expected, {k: [i[0][:8] for i in v] for k, v in found.items()}
    assert synthesis["status"] == "done" and synthesis["held_out"] == XOS3_HOLD_OUT, (
        synthesis["status"], synthesis.get("reason"))
    assert sorted(synthesis["learners"]) == sorted(set(expected) - {XOS3_HOLD_OUT})
    result = synthesis["result"]
    assert result["keys"]["refused"] == {} and result["held_out_proven"] is True
    # the held-out proof runs on the full image, ``--pid 5996`` (process scope), not on a slice
    (held,) = [v for v in result["verdicts"] if v.get("held_out")]
    assert (held["target"], held.get("pid_scope"), held.get("pid_honoured")) == ("full_image", "process", True)
    labels = sorted(h["label"] for h in held["proven_hits"] if h["proven"] == XOS_ORACLE["chacha"])
    assert held["proven"] and labels == ["enc_1", "enc_2"], (held["status"], labels)
    print("C-XOS3 image-only: verdict %s, %d ssh.exe members, %d keys (%s); synthesis %s on %s, held-out %d "
          "proves %d/2; %.1fs" % (payload["verdict"], len(found), sum(map(len, found.values())),
                                  " ".join(i[0][:8] for v in found.values() for i in v), synthesis["status"],
                                  synthesis["learners"], XOS3_HOLD_OUT, len(labels), time.monotonic() - started))


def test_traffic_demo_checkers_self_test(tmp_path):
    """Self-test of the C-SSH8 / C-WG5 / C-WGGO3 helpers (no vol, no corpus): a one-packet pcap sealed with a
    known key decrypts once, a forged tag does not; tshark field lines group per stream."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    from tests import _wg_pcap_decrypt

    key, receiver = bytes(range(32)), 0x11223344

    def frame(counter: int, forge: bool = False) -> bytes:
        sealed = bytearray(ChaCha20Poly1305(key).encrypt(bytes(4) + struct.pack("<Q", counter), b"ping", None))
        sealed[-1] ^= forge
        wg = struct.pack("<B3xIQ", 4, receiver, counter) + bytes(sealed)
        udp = struct.pack(">HHHH", 51820, 51820, 8 + len(wg), 0) + wg
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, bytes(4), bytes(4)) + udp
        return bytes(12) + b"\x08\x00" + ip

    pcap = tmp_path / "one.pcap"
    records = b"".join(struct.pack("<IIII", 0, 0, len(f), len(f)) + f for f in (frame(7), frame(8, forge=True)))
    pcap.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + records)
    doc = {"keypairs": [{"local_index": receiver, "recv_key": base64.b64encode(key).decode(),
                         "remote_index": 1, "send_key": None}]}
    result = _wg_pcap_decrypt.decrypt_transport(pcap, doc)
    assert (result["types"], result["transport"], result["decrypted"]) == ({4: 2}, 2, 1)
    assert result["by_receiver"] == {receiver: (2, 1)}
    assert _wg_pcap_decrypt.decrypt_transport(pcap, {"keypairs": []})["decrypted"] == 0
    assert _ssh8_mac_status([["2", "1"], ["2", "1,1"], ["7", "0"], ["9"]]) == {2: ["1", "1", "1"], 7: ["0"], 9: []}


def test_wg_go_residency_fallback_self_test(tmp_path, monkeypatch):
    """Self-test of the C-WGGO1 residency fallback (no vol): a keylog-less run is listed only with
    ``keylog_required=False``, and its digests are the report's ``sha256_prefix`` per role tag."""
    from tests import _wg_go_corpus

    run = tmp_path / "run_1"
    (run / "initiator" / "dumps").mkdir(parents=True)
    dump = run / "initiator" / "dumps" / "20260808_125754_100024_post_active.dump"
    dump.write_bytes(b"")
    Path(str(dump) + ".maps.txt").write_text("")
    tags = {"WG_STATIC_PRIV_LOCAL": "a", "WG_STATIC_PUB_INITIATOR": "b", "WG_STATIC_PUB_RESPONDER": "c",
            "WG_SEND_KEY_EPOCH0": "d", "WG_RECV_KEY_EPOCH0": "e"}
    report = {"schema": _wg_go_corpus.RESIDENCY_SCHEMA,
              "secrets": [{"role_tag": t, "sha256_prefix": _wg_go_corpus.sha256_prefix(v.encode())}
                          for t, v in tags.items()]}
    monkeypatch.setenv(_wg_go_corpus.CORPUS_ENV, str(tmp_path))
    assert _wg_go_corpus.sessions() == [] and _wg_go_corpus.sessions(keylog_required=False) == []
    (run / "residency_initiator.json").write_text(json.dumps(report))
    assert _wg_go_corpus.sessions() == []
    assert _wg_go_corpus.sessions(keylog_required=False) == [(run, "initiator")]
    digests = _wg_go_corpus.truth_digests(run, "initiator")
    assert digests == {name: _wg_go_corpus.sha256_prefix(v.encode()) for name, v in
                       (("static_private", "a"), ("static_public", "b"), ("peer_public", "c"),
                        ("send", "d"), ("receive", "e"))}
    (run / "residency_initiator.json").write_text(json.dumps(dict(report, schema="other/1")))
    with pytest.raises(ValueError):
        _wg_go_corpus.truth_digests(run, "initiator")


# --------------------------------------------------------------------------- C-DISC2 (Linux N .msl synthesis)
# Five libssh 0.10.6 client sessions of ``MEMDIVER_SSH_CORPUS`` (``S_libssh_r1..r5``, aes256-ctr +
# hmac-sha2-256), one small ``.msl`` each; ``gt.json`` (the Paramiko peer's KDF hook) scores the rows only.

DISC2_SESSIONS = tuple("S_libssh_r%d" % n for n in range(1, 6))
DISC2_HOLD_OUT = 4   # dump index (0-based) of S_libssh_r5
DISC2_SYNTH_NAME = "memdiver_libssh_synth"
#: The RFC 4253 7.2 letters every member must prove: enc keys C/D and MAC keys E/F (A/B are IVs, no oracle).
DISC2_LETTERS = ("C", "D", "E", "F")


def _disc2_slices() -> list:
    """``[(small .msl, {key_id: letter})]`` of the five sessions, in hold-out index order."""
    root = os.environ.get("MEMDIVER_SSH_CORPUS", "")
    if not root:
        _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "S_libssh_r1..r5")
    slices = []
    for name in DISC2_SESSIONS:
        found = sorted((Path(root) / name).glob("*.small.msl"))
        gt = Path(root) / name / "gt.json"
        if len(found) != 1 or not gt.is_file():
            _optional_corpus_missing("MEMDIVER_SSH_CORPUS", "%s/{*.small.msl,gt.json}" % name)
        keys = json.loads(gt.read_text())[0]["keys"]
        slices.append((found[0], {_xos_sha(v)[:16]: k for k, v in keys.items() if v}))
    return slices


@pytest.fixture(scope="session")
def disc2(tmp_path_factory):
    """Session memo of C-DISC2: the one discover + synthesis run and its plugin (copied out of the temp dir)."""
    return {"work": tmp_path_factory.mktemp("disc2"), "memo": {}}


def _disc2_run(disc2) -> tuple:
    """``(payload, (plugin dir, vol target, ""), slices, seconds)`` of ``memdiver vol3 discover`` over the
    five slices with ``--residue --synthesize --hold-out 4`` (once per session; MemDiver-side)."""
    slices = _disc2_slices()

    def make():
        started = time.monotonic()
        out = disc2["work"] / "discover.json"
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        done = subprocess.run([sys.executable, "-m", "memdiver.cli", "vol3", "discover",
                               *(str(path) for path, _ids in slices), "--residue", "--synthesize", DISC2_SYNTH_NAME,
                               "--hold-out", str(DISC2_HOLD_OUT), "--json", "-o", str(out)],
                              capture_output=True, text=True, env=env, timeout=XOS_DISCOVER_TIMEOUT_S,
                              cwd=str(disc2["work"]))
        assert done.returncode == 0 and out.is_file(), (done.returncode, done.stderr[-2000:])
        payload = json.loads(out.read_text())
        result = payload["synthesis"].get("result") or {}
        plugin = None
        if result.get("plugin_dir"):
            source = Path(result["plugin_dir"]) / (result["recipe"]["name"] + ".py")
            plugin_dir = disc2["work"] / "plugin"
            plugin_dir.mkdir()
            shutil.copy(source, plugin_dir / source.name)
            shutil.rmtree(result["plugin_dir"], ignore_errors=True)   # the synthesizer's temporary directory
            plugin = (plugin_dir, "%s.%s" % (result["recipe"]["name"], result["recipe"]["class_name"]), "")
        return payload, plugin, time.monotonic() - started
    payload, plugin, seconds = _xos_memo(disc2, "run", make)
    return payload, plugin, slices, seconds


def _disc2_letters(key_ids, ids: dict) -> list:
    """The ground-truth letters among *key_ids* (sha256 prefixes); other proven keys are not scored."""
    return sorted({ids[k[:16]] for k in key_ids if k[:16] in ids})


@pytest.mark.parametrize("impl", ["discover"])
def test_C_DISC2_blind_discover_over_five_libssh_slices_synthesizes_a_plugin(impl, disc2, claim, request):
    """``memdiver vol3 discover S_libssh_r{1..5}/*.small.msl --residue --synthesize --hold-out 4``, given no
    key: every member proves ground-truth keys C, D, E, F (key_id = sha256 prefix of ``gt.json``); the
    synthesis is ``done``, learned on r1..r4, and proves the held-out r5. MemDiver-side, no vol tree."""
    claim("C-DISC2", "stock")
    request.node.user_properties.append(("vol", NO_VOL_LABEL))  # MemDiver-side: no vol tree
    payload, plugin, slices, seconds = _disc2_run(disc2)
    assert payload["verdict"] == "recovered", (payload["verdict"], payload.get("verdict_reason"))
    members = {Path(m["path"]).name: m for m in payload["members"]}
    assert sorted(members) == sorted(path.name for path, _ids in slices)
    for path, ids in slices:
        letters = _disc2_letters((p["key_id"] for p in members[path.name]["proven"]), ids)
        assert letters == list(DISC2_LETTERS), (path.name, letters)
    synthesis = payload["synthesis"]
    assert synthesis["status"] == "done" and synthesis["held_out"] == DISC2_HOLD_OUT, (
        synthesis["status"], synthesis.get("reason"))
    assert sorted(synthesis["learners"]) == list(range(DISC2_HOLD_OUT)) and plugin is not None
    result = synthesis["result"]
    assert result["keys"]["refused"] == {} and result["held_out_proven"] is True
    (held,) = [v for v in result["verdicts"] if v["name"] == slices[DISC2_HOLD_OUT][0].name]
    assert held["proven"], held["status"]
    print("C-DISC2 discover: verdict %s, %d members each prove %s; synthesis %s (%d labels) on %s, held-out "
          "r5 proven; %.1fs" % (payload["verdict"], len(members), "".join(DISC2_LETTERS), synthesis["status"],
                                len(result["keys"]["labels"]), synthesis["learners"], seconds))


@pytest.mark.parametrize("impl", ["plugin"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_DISC2_synthesized_plugin_proves_cdef_on_the_held_out_slice(tree, impl, vols, disc2, claim):
    """The plugin from the blind run, under this tree's vol on the held-out r5 slice, proves its
    ground-truth keys C, D, E, F (sha256 prefix of ``gt.json``), each by a memory-only oracle."""
    claim("C-DISC2", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    _payload, plugin, slices, _seconds = _disc2_run(disc2)
    assert plugin is not None, "the discover run wrote no plugin"
    held, ids = slices[DISC2_HOLD_OUT]
    rows = _xos_run_plugin(vol, held, plugin)
    claim.version(vol.version)
    proven = _xos_proven(rows)
    letters = _disc2_letters((_xos_sha(r["KeyHex"]) for r in proven), ids)
    assert letters == list(DISC2_LETTERS), letters
    assert {r["Proven"] for r in proven} <= {"oracle:derived-state", "oracle:packet-residue"}, sorted(
        {r["Proven"] for r in proven})
    print("C-DISC2 plugin %s on %s: proves %s (%d proven rows of %d), %.1fs" % (
        tree, held.name, "".join(letters), len(proven), len(rows), time.monotonic() - started))


# --------------------------------------------------------------------------- C-WGGO4 (wireguard-go N-dump synthesis)
# Per role, the ``post_active`` dump of each of the five wireguard-go archive runs (``MEMDIVER_WG_GO_CORPUS``),
# converted to ``.msl`` as C-WGGO1 does; ground truth (keylog, else the residency report) scores only.

WGGO4_RUNS = 5
WGGO4_HOLD_OUT = 3   # dump index (0-based) in run-name order: run_20260821_141224_copyfate2
WGGO4_DISCOVER_ARGS = ("--oracle-kind", "packet-residue", "--oracle-param", "protocol=wireguard", "--length", "32",
                       "--top", "100000")


def _wggo4_truth(run: Path, role: str) -> list:
    """sha256 prefixes (16 hex) of the run's epoch-0 send and receive keys: keylog, else residency report."""
    from tests import _wg_go_corpus

    keylog = _wg_go_corpus.keylog_path(run, role)
    if keylog.is_file():
        epoch0 = _wg_go_epoch_transport(keylog.read_text())
        return sorted(_wg_go_corpus.sha256_prefix(bytes.fromhex(epoch0[k])) for k in WG_GO_TRANSPORT_KINDS)
    digests = _wg_go_corpus.truth_digests(run, role)
    return sorted(digests[k] for k in WG_GO_TRANSPORT_KINDS)


def _wggo4_run(disc2, wg_go_slices, role: str) -> tuple:
    """``(payload, plugin, [(.msl, truth)], seconds)`` of one discover + synthesis run over the role's five
    slices (once per session and role; MemDiver-side)."""
    runs = sorted(run for run, r in _wg_go_sessions() if r == role)
    if len(runs) != WGGO4_RUNS:
        _optional_corpus_missing("MEMDIVER_WG_GO_CORPUS", "%d wireguard-go %s runs (found %d)" % (
            WGGO4_RUNS, role, len(runs)))
    slices = [(wg_go_slices(run, role), _wggo4_truth(run, role)) for run in runs]

    def make():
        started = time.monotonic()
        work = disc2["work"] / ("wggo4-" + role)
        work.mkdir()
        out = work / "discover.json"
        env = {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}
        done = subprocess.run([sys.executable, "-m", "memdiver.cli", "vol3", "discover",
                               *(str(path) for path, _t in slices), *WGGO4_DISCOVER_ARGS,
                               "--synthesize", "memdiver_wggo_" + role, "--hold-out", str(WGGO4_HOLD_OUT),
                               "--json", "-o", str(out)],
                              capture_output=True, text=True, env=env, timeout=XOS_DISCOVER_TIMEOUT_S, cwd=str(work))
        assert done.returncode == 0 and out.is_file(), (done.returncode, done.stderr[-2000:])
        payload = json.loads(out.read_text())
        result = payload["synthesis"].get("result") or {}
        plugin = None
        if result.get("plugin_dir"):
            source = Path(result["plugin_dir"]) / (result["recipe"]["name"] + ".py")
            (work / "plugin").mkdir()
            shutil.copy(source, work / "plugin" / source.name)
            shutil.rmtree(result["plugin_dir"], ignore_errors=True)   # the synthesizer's temporary directory
            plugin = (work / "plugin", "%s.%s" % (result["recipe"]["name"], result["recipe"]["class_name"]), "")
        return payload, plugin, time.monotonic() - started
    payload, plugin, seconds = _xos_memo(disc2, ("wggo4", role), make)
    return payload, plugin, slices, seconds


@pytest.mark.parametrize("impl", ["discover-initiator", "discover-responder"])
def test_C_WGGO4_blind_discover_over_five_runs_synthesizes_a_plugin(impl, disc2, wg_go_slices, claim, request):
    """``memdiver vol3 discover <5 .msl> --oracle-kind packet-residue --oracle-param protocol=wireguard
    --length 32 --top 100000 --synthesize --hold-out 3`` per role, given no key: every member proves exactly
    its epoch-0 send and receive keys (key_id = sha256 prefix of the keylog / residency report); the synthesis
    is ``done`` and proves the held-out run. MemDiver-side, no vol tree."""
    claim("C-WGGO4", "stock")
    request.node.user_properties.append(("vol", NO_VOL_LABEL))  # MemDiver-side: no vol tree
    role = impl.split("-", 1)[1]
    if os.environ.get("MEMDIVER_WG_GO_CORPUS", "") == "":
        _optional_corpus_missing("MEMDIVER_WG_GO_CORPUS", "wireguard-go run")
    payload, plugin, slices, seconds = _wggo4_run(disc2, wg_go_slices, role)
    assert payload["verdict"] == "recovered", (payload["verdict"], payload.get("verdict_reason"))
    members = {Path(m["path"]).name: m for m in payload["members"]}
    assert sorted(members) == sorted(path.name for path, _t in slices)
    for path, truth in slices:
        proven = members[path.name]["proven"]
        assert sorted(p["key_id"][:16] for p in proven) == truth, (path.name, [p["key_id"][:8] for p in proven])
        assert {(p["length"], p["oracle"]["kind"]) for p in proven} == {(32, "packet-residue")}
    synthesis = payload["synthesis"]
    assert synthesis["status"] == "done" and synthesis["held_out"] == WGGO4_HOLD_OUT, (
        synthesis["status"], synthesis.get("reason"))
    assert sorted(synthesis["learners"]) == sorted(set(range(WGGO4_RUNS)) - {WGGO4_HOLD_OUT}) and plugin
    result = synthesis["result"]
    assert result["keys"]["refused"] == {} and result["held_out_proven"] is True
    (held,) = [v for v in result["verdicts"] if v.get("held_out")]
    assert held["name"] == slices[WGGO4_HOLD_OUT][0].name and held["proven"], (held["name"], held["status"])
    print("C-WGGO4 discover %s: verdict %s, %d members each prove send+recv epoch 0; synthesis %s (%d labels) "
          "on %s, held-out %s proven; %.1fs" % (role, payload["verdict"], len(members), synthesis["status"],
                                                len(result["keys"]["labels"]), synthesis["learners"],
                                                slices[WGGO4_HOLD_OUT][0].name, seconds))


@pytest.mark.parametrize("impl", ["plugin-initiator", "plugin-responder"])
@pytest.mark.parametrize("tree", sorted(TREES))
def test_C_WGGO4_synthesized_plugin_proves_the_held_out_run(tree, impl, vols, disc2, wg_go_slices, claim):
    """The role's synthesized plugin under this tree's vol (``-p "vol3plugins;<plugin dir>"``) on the held-out
    run's ``.msl`` gives exactly 2 proven rows, the run's epoch-0 send and receive keys, by packet residue."""
    claim("C-WGGO4", tree)
    started = time.monotonic()
    vol = _tree(vols, tree, claim)
    role = impl.split("-", 1)[1]
    if os.environ.get("MEMDIVER_WG_GO_CORPUS", "") == "":
        _optional_corpus_missing("MEMDIVER_WG_GO_CORPUS", "wireguard-go run")
    _payload, plugin, slices, _seconds = _wggo4_run(disc2, wg_go_slices, role)
    assert plugin is not None, "the discover run wrote no plugin"
    held, truth = slices[WGGO4_HOLD_OUT]
    rows = _xos_run_plugin(vol, held, plugin)
    claim.version(vol.version)
    proven = _xos_proven(rows)
    assert sorted(_xos_sha(r["KeyHex"])[:16] for r in proven) == truth, [_xos_sha(r["KeyHex"])[:8] for r in proven]
    assert {r["Proven"] for r in proven} == {WG_GO_PROVEN_PKT}
    print("C-WGGO4 plugin %s %s on %s: %d proven rows (send+recv epoch 0) of %d, %.1fs" % (
        role, tree, held.name, len(proven), len(rows), time.monotonic() - started))
