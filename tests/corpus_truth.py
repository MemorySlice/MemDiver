"""Ground-truth checkers for the vol3plugins corpus, free of pytest fixtures and subprocesses.

Two consumers share this module so the expected values live in ONE place: the corpus gate
(``tests/test_vol3plugins_corpus_gate.py``, which runs ``vol`` itself) and the Playwright corpus
suite (through ``tools/check_corpus_rows.py``, which feeds it the rows the web UI showed).
A checker raises ``AssertionError`` on a wrong value; the helpers named with a leading underscore
are the gate's original helpers, moved here unchanged.
"""
from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path

# --------------------------------------------------------------------------- moved from the gate (unchanged)


def _assert_dmsetup(out: Path, devices: dict) -> None:
    lines = (out / "dmcrypt_dmsetup.txt").read_text().splitlines()
    assert sorted(lines) == sorted("%s: %s" % (n, d["dm_table_showkeys"]) for n, d in devices.items())


AES192_DEVICES = {"gt_luks2_x192": r"O1\+O2\+O3:luks-digest(\+[a-z0-9-]+)?", "gt_plain_x192": r"O1\+O3:pagecache-pair"}


CIPHER_DEVICES = {
    "gt_luks2_serpent": r"O1\+O2\+O3:luks-digest\+[a-z0-9-]+",
    "gt_luks2_twofish": r"O1\+O2\+O3:luks-digest\+[a-z0-9-]+",
    "gt_plain_serpent_cbc": r"O1\+O3:[a-z0-9-]+",
    "gt_vc_cascade": r"O1\+O3:[a-z0-9-]+:cascade\(3\)",
    "gt_vc_cascade_1": r"O1\+O3:[a-z0-9-]+:cascade\(3\)",
    "gt_vc_cascade_2": r"O1\+O3:[a-z0-9-]+:cascade\(3\)",
}


WG_TRANSPORT_SLOTS = ("current", "previous", "next")


def _assert_wg_transport_row(row: dict) -> None:
    """A transport row is ``proven`` only via O_pkt (packet residue) or ``unverified``; never ``conflict``."""
    assert row["Status"] in ("proven", "unverified"), (row["Slot"], row["Status"], row["Verified"])
    if row["Status"] == "proven":
        assert "O_pkt(" in row["Verified"], (row["Slot"], row["Verified"])


KEYLOG_LINE = re.compile(r"^(LOCAL_STATIC_PRIVATE_KEY|REMOTE_STATIC_PUBLIC_KEY|LOCAL_EPHEMERAL_PRIVATE_KEY"
                         r"|PRESHARED_KEY) = ([A-Za-z0-9+/]{43}=)$")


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


def _fscrypt_v1_descriptor(raw_hex: str) -> str:
    """``SHA-512(SHA-512(raw))[:8]`` with hashlib (independent of the plugins)."""
    return hashlib.sha512(hashlib.sha512(bytes.fromhex(raw_hex)).digest()).digest()[:8].hex()


#: ``write_sample_files`` of tools/vol3_capture/secrets_stage.sh: the files the guest planted in every
#: target (fscrypt v1/v2, eCryptfs, LUKS, ...). v2b's ``samples.sha256`` lists the same four per target.
PLANTED_FILES = ("gt_{label}_1.txt", "gt_{label}_2.txt", "gt_{label}_3.txt", "gt_{label}_blob.bin")


def _planted(label: str) -> set:
    return {name.format(label=label) for name in PLANTED_FILES}


def _assert_inodes_cover_the_planted_files(row: dict) -> tuple:
    """``Inodes`` m/n: every checked inode matched, and at least the planted files were checked."""
    matched, checked = map(int, row["Inodes"].split("/"))
    assert checked >= len(PLANTED_FILES) and matched == checked, row["Inodes"]
    return matched, checked


def _fscrypt_entry(truth: list, version: str) -> dict:
    [entry] = [e for e in truth if e["policy_version"] == version]
    return entry


def _assert_every_planted_ecryptfs_file(rows: list, expected: dict) -> None:
    """One row per file the guest planted (upper path and lower path), no more."""
    names = sorted(r["Path"].rsplit("/", 1)[-1] for r in rows)
    assert names == sorted(_planted("ecryptfs")), names
    assert all(r["Path"].startswith(expected["mountpoint"] + "/") for r in rows)
    assert sorted(r["LowerPath"] for r in rows) == sorted(expected["lower_dir"] + "/" + n for n in names)


def _assert_five_level_paging(truth: dict, pslist_rows: list) -> None:
    """Check five-level paging against sidecar and image evidence."""
    paging = truth["kernel"]["paging"]
    assert (paging["page_table_levels"], paging["mmap_above_47bit"]) == (5, True), paging
    assert min(r["OFFSET (V)"] for r in pslist_rows) >= 1 << 48


def _planted_paths(truth: dict) -> set:
    """Every file ``write_sample_files`` planted, as the guest path: dm-crypt and gocryptfs under
    their mount points, fscrypt in each policy directory, eCryptfs in the upper (decrypted) mount."""
    targets = [(d["mountpoint"], d["name"][len("gt_"):]) for d in truth["dmcrypt"]]
    targets += [(f["directory"], "fscrypt_" + f["policy_version"]) for f in truth["fscrypt"]]
    targets += [(e["mountpoint"], "ecryptfs") for e in truth["ecryptfs"]]
    targets += [(g["mountpoint"], "gocryptfs") for g in truth["gocryptfs"]]
    return {"%s/%s" % (directory, name) for directory, label in targets for name in _planted(label)}


def _ssh_keys(rows, pid, tier):
    return {r["Direction"]: r["KeyHex"] for r in rows
            if r["PID"] == pid and r["Tier"] == tier and r["Kind"].startswith("key")}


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


#: A proof the image's own memory gives (no ground truth, no packet capture, no key log).
SSH3_ORACLES = ("oracle:derived-state", "oracle:packet-residue")


def _ssh3_chacha_rows(rows) -> list:
    return [r for r in rows if r["Cipher"].startswith("chacha20") and r["Kind"].startswith("key")]


# --------------------------------------------------------------------------- row-level checkers
# ``rows`` are the plugin's table rows (``{column: value}``), ``truth`` the capture's ``.secrets.json``.


def _devices(truth: dict) -> dict:
    return {d["name"]: d for d in truth["dmcrypt"]}


def assert_dmcrypt_keys(rows: list, truth: dict) -> None:
    """C-DM1 rows: one row per sidecar device, each Key equal to the volume key."""
    devices = _devices(truth)
    by_name = {r["Name"]: r for r in rows}
    assert set(by_name) == set(devices) and len(devices) >= 3
    assert all(by_name[n]["Key"] == d["volume_key_hex"] for n, d in devices.items())


def assert_dmcrypt_oracles(rows: list, truth: dict) -> None:
    """C-DM2: every device proven; LUKS by its digest, plain/VeraCrypt by the page-cache pair."""
    by_name = {r["Name"]: r for r in rows}
    for device in truth["dmcrypt"]:
        row = by_name[device["name"]]
        expected = (r"O1\+O2(\+O3)?:luks-digest(\+[a-z0-9-]+)?" if device["type"].startswith("luks")
                    else r"O1\+O3:(pagecache-pair|vfat|ext4|xfs|ntfs|btrfs)")
        assert row["Status"] == "proven" and re.fullmatch(expected, row["Oracle"]), (device["name"], row["Oracle"])


def assert_dmcrypt_nosymbols(rows: list, truth: dict) -> None:
    """C-DM4: ``--nosymbols`` proves exactly the LUKS keys and finds (never proves) the others."""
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


def _assert_every_device_proven(rows: list, truth: dict, oracles: dict) -> None:
    devices, by_name = _devices(truth), {r["Name"]: r for r in rows}
    assert set(oracles) <= set(devices) and set(by_name) == set(devices)
    for name, device in devices.items():  # no regression next to the extra volumes
        assert by_name[name]["Status"] == "proven" and by_name[name]["Key"] == device["volume_key_hex"], name
    for name, oracle in oracles.items():
        assert re.fullmatch(oracle, by_name[name]["Oracle"]), (name, by_name[name]["Oracle"])


def assert_dmcrypt_aes192(rows: list, truth: dict) -> None:
    """C-DM5 rows: the AES-192-XTS volumes carry 48-byte keys and their oracles."""
    _assert_every_device_proven(rows, truth, AES192_DEVICES)
    by_name = {r["Name"]: r for r in rows}
    for name in AES192_DEVICES:
        assert int(by_name[name]["KeySize"]) == 48 == _devices(truth)[name]["key_bytes"], (name, by_name[name]["KeySize"])


def assert_dmcrypt_ciphers(rows: list, truth: dict) -> None:
    """C-DM6 rows: Serpent/Twofish volumes and the VeraCrypt cascade, in cascade order."""
    _assert_every_device_proven(rows, truth, CIPHER_DEVICES)
    devices = _devices(truth)
    assert [devices["gt_vc_cascade" + s]["cipher"].split("-")[0] for s in ("", "_1", "_2")] == [
        "serpent", "twofish", "aes"]


def _as_int(value) -> int:
    return int(value, 0) if isinstance(value, str) else int(value)


def assert_la57_pslist(rows: list, truth: dict) -> None:
    """C-LA57 rows: five-level task VAs, a full process list, the gocryptfs daemons in it."""
    rows = [dict(r, **{"OFFSET (V)": _as_int(r["OFFSET (V)"]), "PID": _as_int(r["PID"])}) for r in rows]
    _assert_five_level_paging(truth, rows)
    assert len(rows) >= 100
    daemon_pids = {int(pid) for pid in str(truth["gocryptfs"][0]["daemon_pids"]).replace(",", " ").split()}
    assert daemon_pids and daemon_pids <= {r["PID"] for r in rows}


def assert_fscrypt_v1_master(rows: list, truth: dict) -> None:
    """C-FS1: the v1 master key, proven through the per-file schedule."""
    entry = _fscrypt_entry(truth["fscrypt"], "v1")
    row = {r["KeyRef"]: r for r in rows}[entry["key_ref_hex"]]
    assert (row["KeyHex"], row["Proven"]) == (entry["master_key_hex"], "oracle:per-file-schedule")


def assert_fscrypt_per_file_proof(rows: list, truth: dict) -> None:
    """C-FS3: both policies listed with device, mode and a complete per-inode proof."""
    by_ref = {r["KeyRef"]: r for r in rows}
    assert {e["policy_version"] for e in truth["fscrypt"]} == {"v1", "v2"}
    for entry in truth["fscrypt"]:
        row = by_ref[entry["key_ref_hex"]]
        assert (row["Policy"], row["Device"], row["FsType"], row["Offsets"]) == (
            entry["policy_version"], Path(entry["loop_device"]).name, "ext4", "isf")
        assert row["Modes"] == "%s/%s %s" % (entry["contents_mode"], entry["filenames_mode"], entry["flags"])
        _assert_inodes_cover_the_planted_files(row)


def assert_fscrypt_v1_descriptor(rows: list, truth: dict) -> None:
    """C-FS4: the v1 descriptor is SHA-512(SHA-512(master))[:8] and the row proves it."""
    entry = _fscrypt_entry(truth["fscrypt"], "v1")
    assert entry["descriptor_derived"] is True
    assert entry["key_ref_hex"] == _fscrypt_v1_descriptor(entry["master_key_hex"])
    row = {r["KeyRef"]: r for r in rows}[entry["key_ref_hex"]]
    assert (row["KeyHex"], row["Proven"]) == (entry["master_key_hex"], "oracle:descriptor+per-file-schedule")


def assert_ecryptfs_rows(rows: list, truth: dict) -> None:
    """C-EC1 rows: every row proven and bound to the sidecar's mount, one row per planted file."""
    expected = truth["ecryptfs"][0]
    assert rows and all(r["Proven"].startswith("oracle:ecryptfs-root-iv+tfm-schedule") for r in rows)
    assert all((r["Mount"], r["Source"], r["Offsets"]) == (expected["mountpoint"], expected["lower_dir"], "isf")
               for r in rows)
    assert all(r["KeySigs"] == expected["fekek_signature"] and "keyring proven" in r["MountAuthTok"]
               and r["MountAuthTok"].startswith(expected["fekek_signature"] + " fekek") for r in rows)
    _assert_every_planted_ecryptfs_file(rows, expected)


def assert_keyring_fekek_token(rows: list, truth: dict) -> None:
    """C-KR1 rows: the eCryptfs FEKEK token is in the keyring, proven, with the sidecar's payload."""
    ecryptfs = truth["ecryptfs"][0]
    tok = [r for r in rows if r["Description"] == ecryptfs["fekek_signature"]]
    assert len(tok) == 1 and tok[0]["Status"] == "proven" and tok[0]["Payload"].startswith(ecryptfs["fekek_hex"][:64])


def assert_keyring_cryptsetup_and_fscrypt(rows: list, truth: dict) -> None:
    """C-KR2 rows: the cryptsetup volume key and the fscrypt v1 ``logon`` key are proven keyring entries."""
    [luks2] = [d for d in truth["dmcrypt"] if d.get("keyring_vk")]
    vk = luks2["keyring_vk"]
    assert vk["payload_matches_volume_key"] is True
    [row] = [r for r in rows if r["Description"] == vk["description"]]
    uuid = vk["description"][len("cryptsetup:"):-len("-d0")]
    assert (row["Type"], row["Status"]) == (vk["type"], "proven")
    assert row["Semantics"] == "dmcrypt-volume-key uuid=%s seg=0 512bit [dmcrypt-cross]" % uuid
    assert row["Payload"] == luks2["volume_key_hex"]
    v1 = _fscrypt_entry(truth["fscrypt"], "v1")
    logon = v1["legacy_logon_key"]
    [frow] = [r for r in rows if r["Description"] == logon["description"]]
    assert logon["description"] == "fscrypt:" + v1["key_ref_hex"] == "fscrypt:" + _fscrypt_v1_descriptor(
        v1["master_key_hex"])
    assert (frow["Type"], frow["Status"], frow["Payload"]) == ("logon", "proven", v1["master_key_hex"])
    assert frow["Semantics"] == "fscrypt-v1-master desc=%s mode=1 size=64 [fscrypt-desc]" % v1["key_ref_hex"]


def assert_wireguard_rows(rows: list, truth: dict) -> None:
    """C-WG2 rows: PSKs bound to a proven peer; transport rows proven only by packet residue."""
    psk_rows = [r for r in rows if r["Slot"] == "handshake" and r["PSK"] != "(none)"]
    assert psk_rows and all("PSK:bound-to-proven-peer" in r["Verified"] for r in psk_rows)
    transport = [r for r in rows if r["Slot"] in WG_TRANSPORT_SLOTS]
    assert transport
    for row in transport:
        _assert_wg_transport_row(row)


def assert_ssh_structural(rows: list, truth: dict) -> dict:
    """C-SSH1 rows: client/server key equality for OpenSSH and Dropbear, ChaCha keys proven.
    Returns the OpenSSH client's keys (the gate compares them with a ``--pid`` run)."""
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
    return client


def assert_ssh_tier_a_by_pid(rows: list, truth: dict) -> None:
    """C-SSH2 rows: the libssh client's six KDF keys (A-F) proven for its own pid, ciphers named."""
    session = truth["ssh_tier_a"][0]
    assert session["implementation"] == "libssh"
    pid = session["pid"]
    assert "".join(sorted(_proven_ssh_letters(rows, session["keys"]))) == "ABCDEF"
    proven = [r for r in rows if r["Proven"] == "oracle:ssh-kdf-consistency"]
    assert {r["PID"] for r in proven} == {pid} and {r["Scope"] for r in proven} == {"process:%d" % pid}
    named = {r["Kind"].split("/")[-1]: r["Cipher"] for r in proven}
    assert named == {"A": session["cipher_c2s"], "B": session["cipher_s2c"],
                     "C": session["cipher_c2s"], "D": session["cipher_s2c"],
                     "E": session["mac_c2s"], "F": session["mac_s2c"]}
    assert all(r["Detail"].endswith("lengths: negotiated(libssh)") for r in proven)


def assert_ssh_msl_slice(rows: list, proc: dict) -> None:
    """C-SSH1 on an ``.msl`` slice: at least two KDF letters proven (none for a K-less Paramiko client)."""
    if (proc["implementation"], proc["role"]) == ("paramiko", "client"):  # no K at all: a proof would be false
        assert not [r for r in rows if r["Proven"] == "oracle:ssh-kdf-consistency"]
        return
    assert len(_proven_ssh_letters(rows, proc["keys"])) >= 2, proc["role"]


def _rows_by_group(rows: list) -> dict:
    found = {}
    for row in rows:
        found.setdefault(row["Group"], []).append(row)
    return found


def assert_sibling_groups(rows: list, truth: dict) -> None:
    """C-SIB1 rows (``--comm ... --group``): each sidecar group is one group with its shape,
    build-id and a ``Private_Dirty`` equal to the guest's ``smaps_rollup``."""
    found = _rows_by_group(rows)
    for name, records in _sib_groups(truth).items():
        members = {r["pid"] for r in records}
        for pid in members:  # every sidecar member is in exactly one group
            assert len([g for g in found.values() if pid in {r["PID"] for r in g}]) == 1, (name, pid)
        (group,) = [g for g in found.values() if members & {r["PID"] for r in g}]
        assert members <= {r["PID"] for r in group}, name
        assert {r["Shape"] for r in group} == {SIB_SHAPES[name]}, name
        assert {r["BuildId"] for r in group} == {records[0]["build_id"][:16]}, name
        _assert_private_dirty_equals_smaps(group, records)


def assert_lineage_rows(rows: list, truth: dict) -> None:
    """C-SIB2 rows (``--pairs``): every pair of the lineage cases has the guest's relation, decided."""
    from tests.test_sibling_lineage_real import PAIRS, RELATION, lineage_truth

    expected = lineage_truth(truth["lineage_cases"])["pairs"]
    assert len(expected) == PAIRS
    _assert_lineage_pairs(_lineage_pairs(rows), expected, RELATION)


def assert_btf_layouts(rows: list, truth: dict) -> int:
    """Module layouts from the image's BTF agree with the sidecar's pahole; returns structs compared."""
    layouts, compared = {}, 0
    for row in rows:
        layouts.setdefault(row["Struct"], {})[row["Member"]] = row["Offset"]
    for name in set(layouts) & set(truth["btf_offsets"]):
        pahole = truth["btf_offsets"][name]
        assert layouts[name]["(sizeof)"] == pahole["size"], name
        assert all(layouts[name][m] == info["offset"] for m, info in pahole["members"].items()
                   if m in layouts[name]), name
        compared += 1
    return compared


def assert_wg_go_archive_rows(rows: list, run: Path, role: str) -> None:
    """C-WGGO1 on an archive run: static/peer/transport keys equal the rig's keylog or residency report."""
    from tests import _wg_go_corpus

    found = _wg_go_by_kind(rows)
    if _wg_go_corpus.keylog_path(run, role).is_file():
        _wg_go_check_against_keylog(found, run, role)
    else:  # published archive: no keylog, the residency report's sha256 prefixes are the truth
        _wg_go_check_against_residency(found, run, role)
    assert {r["Locator"] for r in rows if r["Kind"] == "peer-public"} == {"device_backpointer"}
    assert not [r for r in rows if r["Proven"] == "rejected"]
    assert not [r for r in rows if r["Kind"] in WG_GO_TRANSPORT_KINDS
                and r["Proven"] in ("rejected", "conflict", "unverified")]


# --------------------------------------------------------------------------- traffic captures (VALIDATION 1, 2)
# v2f (SSH + kernel WireGuard) and v2g (wireguard-go) ship the wire pcaps tcpdump recorded during the dump
# (``<stem>.traffic.tar``). The pcaps are read only here, after the plugin ran: no plugin reads them.

TSHARK_MIN_VERSION = (4, 6)
SSH_MAC_GOOD, SSH_MAC_BAD = "1", "0"
#: Measured 2026-11-30: of the 11 TCP connections of ``ssh_lo.pcap`` stock TShark decrypts 9 with the key log
#: (the two chacha20-poly1305 + sntrup761 sessions need the Lua demo), 59 frames, every MAC good.
SSH8_CONNECTIONS, SSH8_DECRYPTED_STREAMS, SSH8_MAC_GOOD_FRAMES = 11, 9, 59
WGGO3_TYPES, WGGO3_DECRYPTED = {1: 7, 2: 7, 4: 1661}, 490
WGGO3_SLOTS = ("current", "previous")
_SIBLING_KEY = re.compile(r"siblings\.(dropbear|openssh)-\d+\.((?:enc|mac)_(?:c2s|s2c))")
_PROVEN_ROW = re.compile(r"oracle:|peer-bound:")


def assert_ssh_traffic_rows(rows: list, truth: dict) -> None:
    """VALIDATION 1 rows on v2f: libssh's six KDF keys proven for its pid, every Dropbear/OpenSSH sibling
    encryption and MAC key of the sidecar present in a proven row, chacha20 keys proven from memory alone."""
    # An all-process scan: the by-pid checker reads only the libssh client's own rows.
    assert_ssh_tier_a_by_pid([r for r in rows if r["PID"] == truth["ssh_tier_a"][0]["pid"]], truth)
    wanted = {entry["hex"].lower() for entry in truth["keys"] if _SIBLING_KEY.fullmatch(entry["id"])}
    held = {r["KeyHex"] for r in rows if _PROVEN_ROW.match(r["Proven"])}
    assert wanted and wanted <= held, "%d of %d sibling session keys not proven" % (len(wanted - held), len(wanted))
    chacha = _ssh3_chacha_rows(rows)
    assert chacha and all(r["Proven"] in SSH3_ORACLES for r in chacha), sorted({r["Proven"] for r in chacha})


def _tshark_argv() -> list:
    import shutil
    import subprocess

    host = shutil.which("tshark")
    assert host, "tshark is not on PATH (needs >= %d.%d)" % TSHARK_MIN_VERSION
    banner = subprocess.run([host, "--version"], capture_output=True, text=True, timeout=120).stdout
    match = re.search(r"TShark \(Wireshark\) (\d+)\.(\d+)", banner)
    assert match and tuple(int(g) for g in match.groups()) >= TSHARK_MIN_VERSION, banner[:80]
    return [host]


def _tshark_fields(argv: list, work: Path, args: list) -> list:
    import subprocess

    done = subprocess.run(argv + args, capture_output=True, text=True, cwd=str(work), timeout=600)
    assert done.returncode == 0, (args, done.stderr[-1500:])
    return [line.split("\t") for line in done.stdout.splitlines() if line.strip()]


def unpack_pcaps(tar_path: Path, dest: Path) -> Path:
    """The ``.pcap`` members of a ``<stem>.traffic.tar`` unpacked flat into *dest* (no archive paths)."""
    import tarfile

    dest.mkdir(parents=True, exist_ok=True)
    with tarfile.open(tar_path) as tar:
        for member in tar.getmembers():
            if member.isfile() and member.name.endswith(".pcap"):
                member.name = Path(member.name).name
                tar.extract(member, dest)
    return dest


def assert_ssh_wire_decrypt(keylog: Path, pcap: Path) -> str:
    """C-SSH8: with *keylog* stock TShark verifies the MAC of every decrypted SSH packet of *pcap*, without
    the key log it decrypts none."""
    import shutil
    import tempfile

    argv = _tshark_argv()
    with tempfile.TemporaryDirectory(prefix="corpus_ssh8_") as scratch:
        work = Path(scratch)
        shutil.copy(pcap, work / "ssh_lo.pcap")
        shutil.copy(keylog, work / "keys.log")
        streams = {int(s[0]) for s in _tshark_fields(argv, work, ["-r", "ssh_lo.pcap", "-Y", "tcp", "-T", "fields",
                                                                  "-e", "tcp.stream"])}
        mac = ["-r", "ssh_lo.pcap", "-Y", "ssh.mac.status", "-T", "fields", "-e", "tcp.stream", "-e", "ssh.mac.status"]
        without = _tshark_fields(argv, work, mac)
        lines = _tshark_fields(argv, work, ["-o", "ssh.keylog_file:keys.log"] + mac)
    per_stream: dict = {}
    for line in lines:
        stream, statuses = (line + [""])[:2]
        per_stream.setdefault(int(stream), []).extend(s for s in statuses.split(",") if s)
    statuses = [s for values in per_stream.values() for s in values]
    assert len(streams) == SSH8_CONNECTIONS, sorted(streams)
    assert not without, "TShark decrypted %d frames without the key log" % len(without)
    assert len(per_stream) == SSH8_DECRYPTED_STREAMS, sorted(per_stream)
    assert statuses.count(SSH_MAC_BAD) == 0 and set(statuses) == {SSH_MAC_GOOD}, sorted(set(statuses))
    assert len(lines) == SSH8_MAC_GOOD_FRAMES, len(lines)
    return "%d/%d connections decrypted, %d frames MAC good, 0 bad" % (len(per_stream), len(streams), len(lines))


def _fingerprint_b64(value: str) -> str:
    from tests import _wg_pcap_decrypt

    return _wg_pcap_decrypt.fingerprint(base64.b64decode(value))


def _fingerprint_hex(value: str) -> str:
    from tests import _wg_pcap_decrypt

    return _wg_pcap_decrypt.fingerprint(bytes.fromhex(value))


def _wg_go_identity_rows(own: dict, side: dict, pid: int) -> None:
    peer = side["peers"][0]
    expected = {("static-private", "oracle:x25519-pubkey"): _fingerprint_hex(side["private_key_hex"]),
                ("peer-public", "oracle:x25519-dh-consistency"): _fingerprint_b64(peer["public_key_b64"]),
                ("preshared", "bound:peer-handshake"): _fingerprint_hex(peer["preshared_key_hex"])}
    for (kind, proven), fingerprint in expected.items():
        row = own[(kind, "-")]
        assert row["Proven"] == proven and _fingerprint_b64(row["Key"]) == fingerprint, (pid, kind)


def assert_wg_go_image_rows(rows: list, truth: dict) -> None:
    """VALIDATION 2 rows (C-WGGO3): both wireguard-go daemons' identities, peers and PSK equal the sidecar,
    eight transport rows proven by packet residue, one daemon's send equal to the other's receive."""
    daemons = {int(w["pid"]): w for w in truth["wireguard"] if w.get("implementation") == "wireguard-go"}
    assert len(daemons) == 2 and not truth["kernel"]["wireguard_module_loaded"], sorted(daemons)
    by_pid: dict = {}
    for row in rows:
        by_pid.setdefault(int(row["PID"]), []).append(row)
    assert sorted(by_pid) == sorted(daemons), sorted(by_pid)
    transport = {}
    for pid, side in daemons.items():
        own = {(r["Kind"], r["Slot"]): r for r in by_pid[pid]}
        assert len(own) == len(by_pid[pid]), "duplicate (kind, slot) rows for pid %d" % pid
        _wg_go_identity_rows(own, side, pid)
        for kind in WG_GO_TRANSPORT_KINDS:
            for slot in WGGO3_SLOTS:
                row = own[(kind, slot)]
                assert row["Proven"] == WG_GO_PROVEN_PKT, (pid, kind, slot, row["Proven"])
                transport[(pid, kind, slot)] = _fingerprint_b64(row["Key"])
        assert {r["Scope"] for r in by_pid[pid]} == {"process:%d" % pid}
    assert len(transport) == 8
    first, second = sorted(daemons)
    for slot in WGGO3_SLOTS:
        assert transport[(first, "send", slot)] == transport[(second, "receive", slot)], slot
        assert transport[(first, "receive", slot)] == transport[(second, "send", slot)], slot


def assert_wg_transport_decrypts(pcap: Path, transport: Path, types: dict, decrypted: int) -> str:
    """The exported ``*.wg-transport.json`` keys open exactly *decrypted* type-4 packets of *pcap*, and no
    receiver index opens only part of its packets."""
    import json

    from tests import _wg_pcap_decrypt

    result = _wg_pcap_decrypt.decrypt_transport(pcap, json.loads(transport.read_text()))
    assert result["types"] == types, result["types"]
    partial = {"0x%08x" % i: t for i, t in result["by_receiver"].items() if 0 < t[1] < t[0]}
    assert not partial, partial
    assert result["decrypted"] == decrypted, (result["decrypted"], result["transport"])
    return "%d/%d type-4 packets decrypted" % (result["decrypted"], result["transport"])
