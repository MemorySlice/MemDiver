"""``tools/check_corpus_rows.py`` on fake rows (no corpus): one pass and one fail per check family."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tests import corpus_truth
from tools import check_corpus_rows as bridge

REPO = Path(__file__).resolve().parents[1]
KEY = "ab" * 32
MASTER = "cd" * 64
DESCRIPTOR = hashlib.sha512(hashlib.sha512(bytes.fromhex(MASTER)).digest()).digest()[:8].hex()
FEKEK = "ef" * 16


def sidecar() -> dict:
    return {
        "dmcrypt": [{"name": n, "type": "luks2", "volume_key_hex": KEY, "key_bytes": 32} for n in ("a", "b", "c")],
        "kernel": {"paging": {"page_table_levels": 5, "mmap_above_47bit": True}},
        "gocryptfs": [{"daemon_pids": "7"}],
        "fscrypt": [{"policy_version": "v1", "key_ref_hex": DESCRIPTOR, "master_key_hex": MASTER,
                     "descriptor_derived": True}],
        "ecryptfs": [{"fekek_signature": "sig", "fekek_hex": FEKEK * 2}],
    }


@pytest.fixture
def corpus(tmp_path):
    (tmp_path / (bridge.full_stem("4level") + ".secrets.json")).write_text(json.dumps(sidecar()))
    session = tmp_path / "ssh-msl-corpus" / "S_x"
    session.mkdir(parents=True)
    keys = {"A": "11" * 16}
    (session / "gt.json").write_text(json.dumps([{"implementation": "libssh", "role": "client", "keys": keys}]))
    return tmp_path


def run_check(check, corpus, stem, rows, tmp_path):
    rows_file = tmp_path / "rows.json"
    rows_file.write_text(json.dumps(rows))
    command = [sys.executable, str(REPO / "tools" / "check_corpus_rows.py"), check, str(corpus), stem, str(rows_file)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.returncode, json.loads(done.stdout)


def dm_rows(key=KEY, status="proven"):
    return [{"Name": n, "Key": key, "Status": status, "Oracle": "O1+O2:luks-digest"} for n in ("a", "b", "c")]


def pslist_rows(va):
    return [{"PID": i, "OFFSET (V)": va} for i in range(120)] + [{"PID": 7, "OFFSET (V)": va}]


def fscrypt_rows(master=MASTER):
    return [{"KeyRef": DESCRIPTOR, "KeyHex": master, "Proven": "oracle:per-file-schedule"}]


def keyring_rows(status="proven"):
    return [{"Description": "sig", "Status": status, "Payload": FEKEK * 2}]


PASS_FAIL = [
    ("dmcrypt_keys", dm_rows(), dm_rows(key="00" * 32)),
    ("dmcrypt_oracles", dm_rows(), dm_rows(status="unverified")),
    ("pslist_five_level", pslist_rows(hex(1 << 49)), pslist_rows(0x8D35489C8000)),
    ("fscrypt_v1_master", fscrypt_rows(), fscrypt_rows(master="00" * 64)),
    ("keyring_fekek_token", keyring_rows(), keyring_rows("unverified")),
]


@pytest.mark.parametrize("check,good,bad", PASS_FAIL, ids=[c for c, _g, _b in PASS_FAIL])
def test_sidecar_checks_pass_on_truth_and_fail_on_a_wrong_row(check, good, bad, corpus, tmp_path):
    code, verdict = run_check(check, corpus, "4level", good, tmp_path)
    assert (code, verdict["ok"], verdict["check"], verdict["stem"]) == (0, True, check, "4level"), verdict
    code, verdict = run_check(check, corpus, "4level", bad, tmp_path)
    assert (code, verdict["ok"]) == (1, False) and verdict["detail"]


def test_exec_payload_with_rows_key_is_accepted(corpus, tmp_path):
    code, verdict = run_check("dmcrypt_keys", corpus, "4level", {"rows": dm_rows(), "truncated": False}, tmp_path)
    assert (code, verdict["ok"]) == (0, True)


def test_task_result_envelope_is_unwrapped(corpus, tmp_path):
    envelope = {"task_id": "t1", "payload": {"rows": dm_rows(), "truncated": False}}
    code, verdict = run_check("dmcrypt_keys", corpus, "4level", envelope, tmp_path)
    assert (code, verdict["ok"]) == (0, True), verdict


def test_in_process_column_table_is_read_by_column_name(corpus, tmp_path):
    rows = pslist_rows(hex(1 << 49))
    table = {"columns": [{"name": "PID"}, {"name": "OFFSET (V)"}],
             "rows": [{"depth": 0, "values": [r["PID"], r["OFFSET (V)"]], "absent": {}} for r in rows]}
    code, verdict = run_check("pslist_five_level", corpus, "4level", {"payload": table}, tmp_path)
    assert (code, verdict["ok"]) == (0, True), verdict
    table["rows"][0]["values"][1] = 0x8D35489C8000
    code, verdict = run_check("pslist_five_level", corpus, "4level", table, tmp_path)
    assert (code, verdict["ok"]) == (1, False)


def test_truncated_payload_is_bad_input_not_a_verdict(corpus, tmp_path):
    payload = {"rows": dm_rows(), "truncated": True, "row_count": 9000}
    code, verdict = run_check("dmcrypt_keys", corpus, "4level", payload, tmp_path)
    assert (code, verdict["ok"]) == (2, False) and "truncated" in verdict["detail"]


def test_wrong_row_shape_fails_instead_of_crashing(corpus, tmp_path):
    code, verdict = run_check("dmcrypt_keys", corpus, "4level", [{"unexpected": 1}], tmp_path)
    assert (code, verdict["ok"]) == (1, False) and "shape" in verdict["detail"]


def test_missing_ground_truth_is_bad_input(corpus, tmp_path):
    code, verdict = run_check("dmcrypt_keys", corpus, "v2b", dm_rows(), tmp_path)
    assert (code, verdict["ok"]) == (2, False) and "not found" in verdict["detail"]


def ssh_rows(letter_key):
    return [{"Proven": "oracle:ssh-kdf-consistency", "Tier": "A", "Kind": "key/A", "KeyHex": letter_key,
             "Length": 16}] * 2


def test_ssh_msl_slice_needs_the_proven_letters_to_equal_the_keys(corpus, tmp_path):
    corpus_dir = corpus / "ssh-msl-corpus"
    assert bridge.verdict("ssh_msl_slice", corpus, "S_x", ssh_rows("11" * 16))["ok"] is False  # one letter < 2
    two = ssh_rows("11" * 16) + [dict(ssh_rows("11" * 16)[0], Kind="key/B")]
    gt = json.loads((corpus_dir / "S_x" / "gt.json").read_text())
    gt[0]["keys"]["B"] = "11" * 16
    (corpus_dir / "S_x" / "gt.json").write_text(json.dumps(gt))
    assert bridge.verdict("ssh_msl_slice", corpus, "S_x", two)["ok"] is True
    assert bridge.verdict("ssh_msl_slice", corpus, "S_x", ssh_rows("22" * 16) + two[2:])["ok"] is False


def test_btf_check_requires_a_struct_in_the_pahole_table(corpus):
    rows = [{"Struct": "s", "Member": "(sizeof)", "Offset": 8}, {"Struct": "s", "Member": "m", "Offset": 0}]
    path = corpus / (bridge.full_stem("4level") + ".secrets.json")
    truth = sidecar() | {"btf_offsets": {"s": {"size": 8, "members": {"m": {"offset": 0}}}}}
    path.write_text(json.dumps(truth))
    assert bridge.verdict("btf_layouts", corpus, "4level", rows)["ok"] is True
    assert bridge.verdict("btf_layouts", corpus, "4level", [dict(rows[1], Offset=4)] + rows[:1])["ok"] is False
    assert bridge.verdict("btf_layouts", corpus, "4level", [dict(r, Struct="other") for r in rows])["ok"] is False


def test_wireguard_rows_accept_residue_proof_only(corpus):
    good = [{"Slot": "handshake", "PSK": "k", "Verified": "PSK:bound-to-proven-peer"},
            {"Slot": "current", "Status": "proven", "Verified": "O_pkt(recv+send)+backptr"}]
    bad = [good[0], {"Slot": "current", "Status": "proven", "Verified": "mirror"}]
    assert bridge.verdict("wireguard_rows", corpus, "4level", good)["ok"] is True
    assert bridge.verdict("wireguard_rows", corpus, "4level", bad)["ok"] is False


def test_list_names_every_check_with_plugin_and_stems():
    done = subprocess.run([sys.executable, str(REPO / "tools" / "check_corpus_rows.py"), "--list"],
                          capture_output=True, text=True, check=True)
    listed = {entry["check"]: entry for entry in json.loads(done.stdout)}
    assert set(listed) == set(bridge.CHECKS) and len(listed) >= 15
    assert listed["dmcrypt_keys"]["plugin"] == "linux.dmcrypt" and "4level" in listed["dmcrypt_keys"]["stems"]
    assert all(entry["plugin"] and entry["stems"] for entry in listed.values())


def test_every_registry_arg_is_one_plugin_argument():
    """Each listed arg goes to vol as one argv entry: no `a|b` alternatives a single run cannot take."""
    for name, check in bridge.CHECKS.items():
        assert not any("|" in arg for arg in check.args), name
    assert {bridge.CHECKS[n].args for n in ("btf_layouts", "btf_layouts_dm_crypt")} == {
        ("--module", "wireguard"), ("--module", "dm_crypt")}


def test_no_sshkeys_check_passes_a_view():
    """``-r json`` always gives SSHKeys' flat columns; ``--view`` is gone from the plugin."""
    ssh = {name: check for name, check in bridge.CHECKS.items() if check.plugin == "memdiver.ssh.SSHKeys"}
    assert set(ssh) == {"ssh_structural", "ssh_traffic", "ssh_tier_a_by_pid", "ssh_msl_slice"}
    for name, check in ssh.items():
        assert not any(str(arg).startswith("--view") for arg in check.args), name
    assert bridge.CHECKS["ssh_structural"].args == ()
    assert bridge.CHECKS["ssh_msl_slice"].args == ()
    assert bridge.CHECKS["ssh_traffic"].args == ("--export", "wireshark")
    assert bridge.CHECKS["ssh_tier_a_by_pid"].args == ("--pid", "<ssh_tier_a[0].pid>")


def test_gate_module_still_exposes_the_moved_names():
    from tests import test_vol3plugins_corpus_gate as gate

    moved = """_assert_dmsetup _assert_wg_transport_row _assert_wg_transport_keys _proc_keys _assert_proc_keys_match
        _fscrypt_v1_descriptor _planted _assert_inodes_cover_the_planted_files _fscrypt_entry
        _assert_every_planted_ecryptfs_file _assert_five_level_paging _planted_paths _ssh_keys _proven_ssh_letters
        _wg_go_by_kind _wg_go_epoch_transport _wg_go_split_transport _wg_go_check_against_keylog
        _wg_go_check_against_residency _sib_groups _smaps_kb _assert_private_dirty_equals_smaps _lineage_pairs
        _assert_lineage_pairs _ssh3_chacha_rows CIPHER_DEVICES AES192_DEVICES WG_TRANSPORT_SLOTS KEYLOG_LINE
        LATE_SESSION_KEYRING PLANTED_FILES WG_GO_KEY_OF WG_GO_TRANSPORT_KINDS WG_GO_PROVEN_PKT
        WG_GO_KEYLOG_DIRECTION SIB_SHAPES VVAR_KB SSH3_ORACLES""".split()
    assert len(moved) == 38
    for name in moved:
        assert getattr(gate, name) is getattr(corpus_truth, name), name



def test_checker_evidence_prints_go_to_stderr_so_stdout_is_one_json_line(corpus, monkeypatch, capsys):
    """The C-SIB checkers print evidence lines; a caller parses stdout as the verdict JSON."""
    def noisy(rows, truth):
        print("C-SIB1 pid 1 evidence")

    monkeypatch.setitem(bridge.CHECKS, "noisy", bridge.Check("x", ("4level",), bridge._sidecar_check(noisy)))
    assert bridge.verdict("noisy", corpus, "4level", [])["ok"] is True
    captured = capsys.readouterr()
    assert captured.out == "" and "C-SIB1 pid 1 evidence" in captured.err


# --------------------------------------------------------------------------- --export file checks

def run_with_export(check, corpus, stem, rows, export, tmp_path):
    rows_file = tmp_path / "rows.json"
    rows_file.write_text(json.dumps(rows))
    command = [sys.executable, str(REPO / "tools" / "check_corpus_rows.py"), check, str(corpus), stem,
               str(rows_file), "--export", str(export)]
    done = subprocess.run(command, capture_output=True, text=True, check=False)
    return done.returncode, json.loads(done.stdout)


def write_sidecar(corpus, **extra):
    path = corpus / (bridge.full_stem("4level") + ".secrets.json")
    path.write_text(json.dumps(sidecar() | extra))


def test_dmsetup_export_must_equal_the_sidecar_table(corpus, tmp_path):
    write_sidecar(corpus, dmcrypt=[dict(d, dm_table_showkeys="0 8 crypt %s" % d["name"]) for d in sidecar()["dmcrypt"]])
    export = tmp_path / "dmcrypt_dmsetup.txt"
    export.write_text("".join("%s: 0 8 crypt %s\n" % (n, n) for n in "abc"))
    code, verdict = run_with_export("dmcrypt_keys", corpus, "4level", dm_rows(), export, tmp_path)
    assert (code, verdict["ok"]) == (0, True) and "dmsetup" in verdict["detail"], verdict
    export.write_text("a: 0 8 crypt WRONG\n")
    code, verdict = run_with_export("dmcrypt_keys", corpus, "4level", dm_rows(), export, tmp_path)
    assert (code, verdict["ok"]) == (1, False)


def test_a_missing_export_file_is_bad_input_not_a_verdict(corpus, tmp_path):
    code, verdict = run_with_export("dmcrypt_keys", corpus, "4level", dm_rows(), tmp_path / "absent.txt", tmp_path)
    assert (code, verdict["ok"]) == (2, False) and "export file not found" in verdict["detail"]


def test_export_flag_is_ignored_by_a_check_without_an_export_checker(corpus, tmp_path):
    code, verdict = run_with_export("dmcrypt_oracles", corpus, "4level", dm_rows(), tmp_path / "absent.txt", tmp_path)
    assert (code, verdict["ok"]) == (0, True), verdict


def test_ecryptfs_json_needs_one_file_entry_per_row(corpus):
    ok = bridge.CHECKS["ecryptfs_rows"].export_check
    rows = [{"Path": str(i)} for i in range(3)]
    export = corpus / "ecryptfs.json"
    export.write_text(json.dumps({"files": [{}] * 3}))
    assert "3 file entries" in ok(export, corpus, "4level", rows)
    export.write_text(json.dumps({"files": [{}] * 2}))
    with pytest.raises(AssertionError):
        ok(export, corpus, "4level", rows)


def test_fscrypt_json_must_list_every_sidecar_policy(corpus):
    check = bridge.CHECKS["fscrypt_v1_master"].export_check
    export = corpus / "fscrypt.json"
    export.write_text(json.dumps([{"key_ref_hex": DESCRIPTOR}]))
    assert "1 policies" in check(export, corpus, "4level", [])
    export.write_text(json.dumps([{"key_ref_hex": "00" * 8}]))
    with pytest.raises(AssertionError):
        check(export, corpus, "4level", [])


def test_wireguard_json_checks_identity_and_peer_proof(corpus):
    interface = {"public_key_b64": "PUB", "private_key_b64": "PRIV", "listen_port": 51820,
                 "peers": [{"public_key_b64": "PEER", "preshared_key_b64": "PSK", "endpoint": "1.2.3.4:5",
                            "allowed_ips": "10.0.0.2/32"}]}
    write_sidecar(corpus, wireguard=[interface, dict(interface, public_key_b64="PUB2")])
    peer = {"public_key": "PEER", "status": "proven", "checks": {"O_dh": "pass"}, "preshared_key": "PSK",
            "endpoint": "1.2.3.4:5", "allowed_ips": ["10.0.0.2/32"]}
    entry = {"public_key": "PUB", "private_key": "PRIV", "status": "proven", "listen_port": 51820, "peers": [peer]}
    export = corpus / "wireguard.json"
    export.write_text(json.dumps([entry, dict(entry, public_key="PUB2")]))
    check = bridge.CHECKS["wireguard_rows"].export_check
    assert "2 interfaces" in check(export, corpus, "4level", [])
    export.write_text(json.dumps([entry, dict(entry, public_key="PUB2", private_key="WRONG")]))
    with pytest.raises(AssertionError):
        check(export, corpus, "4level", [])


def test_proc_keys_export_is_compared_with_the_guest_snapshot(corpus):
    import io
    import tarfile

    line = "%s I--Q---     1 perm 3f010000     0     0 %s %s: %s\n"
    guest = line % ("0a0274ae", "user", "cryptsetup:u-d0", "32") + line % ("1", "keyring", "_ses", "1")
    with tarfile.open(corpus / (bridge.full_stem("4level") + ".secrets.tar.gz"), "w:gz") as archive:
        data = guest.encode()
        info = tarfile.TarInfo("artefacts/proc_keys.txt")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    check = bridge.CHECKS["keyring_fekek_token"].export_check
    export = corpus / "keyring.proc_keys.txt"
    export.write_text(guest)
    assert "2 keyring rows" in check(export, corpus, "4level", [])
    export.write_text(guest.replace("user cryptsetup", "user other"))
    with pytest.raises(AssertionError):
        check(export, corpus, "4level", [])


# --------------------------------------------------------------------------- traffic captures (VALIDATION 1, 2)

def ssh_traffic_truth():
    keys = {k: "%02x" % i * 16 for i, k in enumerate("ABCDEF", 1)}
    session = {"implementation": "libssh", "pid": 7, "keys": keys, "cipher_c2s": "aes256-ctr",
               "cipher_s2c": "aes256-ctr", "mac_c2s": "hmac-sha2-256", "mac_s2c": "hmac-sha2-256"}
    return {"ssh_tier_a": [session],
            "keys": [{"id": "siblings.dropbear-1.enc_c2s", "hex": "AA" * 32},
                     {"id": "siblings.openssh-2.mac_s2c", "hex": "bb" * 32},
                     {"id": "siblings.dropbear-1.K", "hex": "cc" * 32}]}, session


def ssh_traffic_rows(session, sibling_proof="oracle:derived-state"):
    letters = {"A": "iv/A", "B": "iv/B", "C": "key/C", "D": "key/D", "E": "mac/E", "F": "mac/F"}
    cipher = {"A": "aes256-ctr", "B": "aes256-ctr", "C": "aes256-ctr", "D": "aes256-ctr",
              "E": "hmac-sha2-256", "F": "hmac-sha2-256"}
    rows = [{"PID": 7, "Process": "c", "Tier": "A", "Kind": kind, "Cipher": cipher[letter], "Scope": "process:7",
             "Proven": "oracle:ssh-kdf-consistency", "KeyHex": session["keys"][letter],
             "Length": 16, "Detail": "lengths: negotiated(libssh)"} for letter, kind in letters.items()]
    rows += [{"PID": 9, "Process": "dropbear", "Tier": "C", "Kind": "key", "Cipher": "aes256-ctr", "Scope": "x",
              "Proven": sibling_proof, "KeyHex": "aa" * 32, "Length": 32, "Detail": ""},
             {"PID": 10, "Process": "sshd", "Tier": "B", "Kind": "mac", "Cipher": "hmac-sha2-256", "Scope": "x",
              "Proven": "peer-bound:9", "KeyHex": "bb" * 32, "Length": 32, "Detail": ""},
             {"PID": 11, "Process": "ssh", "Tier": "B", "Kind": "key", "Cipher": "chacha20-poly1305@openssh.com",
              "Scope": "x", "Proven": "oracle:packet-residue", "KeyHex": "dd" * 64, "Length": 64, "Detail": ""}]
    return rows


def test_ssh_traffic_rows_need_every_sibling_key_and_proven_chacha(corpus):
    truth, session = ssh_traffic_truth()
    (corpus / (bridge.full_stem("v2f-traffic") + ".secrets.json")).write_text(json.dumps(truth))
    assert bridge.verdict("ssh_traffic", corpus, "v2f-traffic", ssh_traffic_rows(session))["ok"] is True
    missing = ssh_traffic_rows(session)[:-2] + ssh_traffic_rows(session)[-1:]
    failed = bridge.verdict("ssh_traffic", corpus, "v2f-traffic", missing)
    assert failed["ok"] is False and "not proven" in failed["detail"]
    unproven = bridge.verdict("ssh_traffic", corpus, "v2f-traffic", ssh_traffic_rows(session, "unverified"))
    assert unproven["ok"] is False


@pytest.mark.parametrize("check", ["ssh_traffic", "wireguard_go_image"])
def test_wire_export_checks_report_a_missing_export_file_as_bad_input(check, corpus):
    with pytest.raises(bridge.BadInput, match="export file not found"):
        bridge.CHECKS[check].export_check(corpus / "absent", corpus, "v2f-traffic", [])


def test_missing_traffic_tar_is_bad_input(corpus):
    export = corpus / "keys.log"
    export.write_text("")
    with pytest.raises(bridge.BadInput, match="traffic capture not found"):
        bridge.CHECKS["ssh_traffic"].export_check(export, corpus, "v2f-traffic", [])


def wg_go_truth():
    def b64(byte):
        import base64

        return base64.b64encode(bytes([byte]) * 32).decode()

    daemons = [{"pid": pid, "implementation": "wireguard-go", "private_key_hex": "%02x" % pid * 32,
                "peers": [{"public_key_b64": b64(pid + 1), "preshared_key_hex": "99" * 32}]} for pid in (1, 2)]
    return {"wireguard": daemons, "kernel": {"wireguard_module_loaded": False}}, b64


def wg_go_rows(truth, b64, swap_mirror=False):
    import base64

    transport = {("send", "current"): 10, ("receive", "current"): 11, ("send", "previous"): 12,
                 ("receive", "previous"): 13}
    rows = []
    for position, side in enumerate(truth["wireguard"]):
        pid = side["pid"]
        scope = "process:%d" % pid
        rows += [{"PID": pid, "Kind": "static-private", "Slot": "-", "Proven": "oracle:x25519-pubkey",
                  "Key": base64.b64encode(bytes.fromhex(side["private_key_hex"])).decode(), "Scope": scope},
                 {"PID": pid, "Kind": "peer-public", "Slot": "-", "Proven": "oracle:x25519-dh-consistency",
                  "Key": side["peers"][0]["public_key_b64"], "Scope": scope},
                 {"PID": pid, "Kind": "preshared", "Slot": "-", "Proven": "bound:peer-handshake",
                  "Key": base64.b64encode(bytes.fromhex("99" * 32)).decode(), "Scope": scope}]
        for (kind, slot), value in transport.items():
            mirrored = {"send": "receive", "receive": "send"}[kind] if position and not swap_mirror else kind
            rows.append({"PID": pid, "Kind": kind, "Slot": slot, "Proven": "oracle:packet-residue", "Scope": scope,
                         "Key": base64.b64encode(bytes([transport[(mirrored, slot)]]) * 32).decode()})
    return rows


def test_wireguard_go_image_rows_prove_identities_psk_and_mirrored_transport(corpus):
    truth, b64 = wg_go_truth()
    (corpus / (bridge.full_stem("v2g-wggo-traffic") + ".secrets.json")).write_text(json.dumps(truth))
    good = bridge.verdict("wireguard_go_image", corpus, "v2g-wggo-traffic", wg_go_rows(truth, b64))
    assert good["ok"] is True, good
    bad = bridge.verdict("wireguard_go_image", corpus, "v2g-wggo-traffic", wg_go_rows(truth, b64, swap_mirror=True))
    assert bad["ok"] is False


def test_make_msl_rejects_a_run_without_exactly_one_post_active_dump(corpus):
    (corpus / "wireguard-go-lifecycle" / "run_x" / "initiator" / "dumps").mkdir(parents=True)
    with pytest.raises(bridge.BadInput, match="post_active"):
        bridge.make_msl(corpus, "run_x:initiator", corpus / "out.msl")
    done = subprocess.run([sys.executable, str(REPO / "tools" / "check_corpus_rows.py"), "--make-msl",
                           str(corpus / "out.msl"), str(corpus), "run_x:initiator"],
                          capture_output=True, text=True, check=False)
    assert done.returncode == 2 and json.loads(done.stdout)["ok"] is False
