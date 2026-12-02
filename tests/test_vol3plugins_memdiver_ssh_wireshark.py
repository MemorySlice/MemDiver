"""``memdiver.ssh --export wireshark``: Wireshark ``SHARED_SECRET`` key-log lines on synthetic memory.

Pinned: a line exists only for a K that a Tier A proof stands on AND a KEXINIT cookie located from
the implementation's own layout (libssh ``ssh_kex_struct``, Paramiko kex-init bytes objects);
Wireshark's re-encoding of the exported K (packet-ssh.c ``ssh_keylog_hash_write_secret``) is the
exact K the proof hashed, so the keys it re-derives are the proven ones; a proven K without a
cookie (Go, wolfSSH, a resident OpenSSH K) and a process without a resident K get no line but
are counted; rows carry fingerprints, never K; without the option nothing changes.

The real-data check (the v2b libssh client: K equal to the sidecar's, the cookies read back from
the process's own slice) is C-SSH2 in ``test_vol3plugins_corpus_gate.py``. No test reads a pcap.
"""
import re
import struct
from types import SimpleNamespace

import pytest

from memdiver.vol3plugins.linux.secrets import ssh_kdf
from memdiver.vol3plugins.memdiver import ssh_engine as E
from tests.test_vol3plugins_memdiver_ssh import (ELECTED, Heap, _libssh_heap, _openssh_heap,
                                                 _rows, high_bit, low_bit, rand)

#: packet-ssh.c: the hybrid post-quantum KEMs whose K is a string, used as is.
WIRESHARK_STRING_K = ("sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                      "mlkem768x25519-sha256")
LINE = re.compile(r"^([0-9a-f]{32}) SHARED_SECRET ((?:[0-9a-f]{2})+)$")
CRYPTO = 0x1100                         # _libssh_heap's session_id_len
ELECTED_AT = CRYPTO + 0x198             # libssh 0.10 kex_methods[]
SERVER_KEX, CLIENT_KEX = ELECTED_AT - 2 * E.LIBSSH_KEX_STRUCT, ELECTED_AT - E.LIBSSH_KEX_STRUCT
OFFER = ["curve25519-sha256,curve25519-sha256@libssh.org,ext-info-c", "ssh-ed25519,rsa-sha2-256",
         "aes128-ctr,aes256-ctr", "aes256-ctr,aes128-ctr", "hmac-sha2-256", "hmac-sha2-256",
         "none", "none", "", ""]


def wireshark_hashed_k(secret, kex="curve25519-sha256"):
    """What packet-ssh.c hashes for a ``SHARED_SECRET`` line: a string K as is, any other K
    with one 0x00 prepended when its top bit is set; then string-encoded (uint32 length)."""
    data = secret if kex in WIRESHARK_STRING_K or not secret[0] & 0x80 else b"\x00" + secret
    return struct.pack(">I", len(data)) + data


def _methods(heap, at, names, strings_at):
    """A ``char *[10]`` at ``at``; its strings from ``strings_at`` on (0x80 apart)."""
    pointers = [heap.put(strings_at + 0x80 * i, n.encode() + b"\0") for i, n in enumerate(names)]
    return heap.put(at, struct.pack("<10Q", *pointers))


def _libssh_session(server_offer=OFFER, client_offer=OFFER, elected=ELECTED):
    """A libssh client heap (``_libssh_heap``) plus ``server_kex``, ``client_kex``, ``kex_methods``."""
    k_raw, h = high_bit(32), rand(32)
    k_enc = ssh_kdf.encode_mpint(k_raw)
    d = ssh_kdf.derive_all(k_enc, h, h, 64, "sha256")
    heap = _libssh_heap(k_raw, h, d)
    cookies = {"server": rand(16), "client": rand(16)}
    for side, base, offer, strings in (("server", SERVER_KEX, server_offer, 0x3000),
                                       ("client", CLIENT_KEX, client_offer, 0x3800)):
        heap.put(base, cookies[side])
        _methods(heap, base + 16, offer, strings)
    _methods(heap, ELECTED_AT, elected, 0x4000)
    return heap, k_enc, h, d, cookies


def _secrets(memory, process="client"):
    analysis = E.analyze(memory, process)
    return analysis, E.shared_secrets(memory, analysis)


# --------------------------------------------------------------------------- the K Wireshark hashes


@pytest.mark.parametrize("k_raw", [high_bit(32), low_bit(32), b"\x00" + low_bit(31),
                                   b"\x00\x00" + high_bit(30), high_bit(256)],
                         ids=["top-bit", "no-top-bit", "leading-zero", "two-zeros-top-bit", "dh2048"])
def test_wireshark_rehashes_exactly_the_mpint_k(k_raw):
    k_enc = ssh_kdf.encode_mpint(k_raw)
    secret = E.SharedSecret("libssh", "libssh:ssh_crypto_struct", k_enc, {}).secret
    assert secret == k_enc[4:] and wireshark_hashed_k(secret) == k_enc
    if k_raw[0] == 0:   # the fixed-width value would be hashed as a non-canonical mpint
        assert wireshark_hashed_k(k_raw) != k_enc


@pytest.mark.parametrize("kex", WIRESHARK_STRING_K)
def test_wireshark_takes_a_hybrid_string_k_as_is(kex):
    k_enc = ssh_kdf.encode_string(high_bit(64 if "sntrup" in kex else 32))
    secret = E.SharedSecret("openssh", "generic:encoded-K+session_id", k_enc, {}).secret
    assert wireshark_hashed_k(secret, kex) == k_enc


def test_lines_need_a_cookie_and_a_secret_wireshark_can_hold():
    secret = E.SharedSecret("go-x/crypto/ssh", "go:kexResult", ssh_kdf.encode_mpint(high_bit(32)), {})
    assert not secret.exportable() and secret.lines() == []
    cookie = E.KexCookie("server", rand(16), 0x1000, "test")
    secret.add([cookie, E.KexCookie("client", cookie.cookie, 0x2000, "test")])   # one cookie once
    assert len(secret.cookies) == 1 and len(secret.lines()) == 1
    too_long = E.SharedSecret("x", "x", ssh_kdf.encode_mpint(high_bit(E.WIRESHARK_MAX_SECRET)), {})
    too_long.add([cookie])                         # 513 bytes with the 0x00 sign byte
    assert len(too_long.secret) == E.WIRESHARK_MAX_SECRET + 1 and too_long.lines() == []
    assert secret.fingerprint().startswith("sha256:") and len(secret.fingerprint()) == 23


# --------------------------------------------------------------------------- libssh


def test_libssh_line_rederives_the_proven_keys_through_wireshark():
    heap, k_enc, h, d, cookies = _libssh_session()
    analysis, secrets = _secrets(heap.memory())
    (secret,) = secrets
    assert (secret.implementation, secret.locator) == ("libssh", "libssh:ssh_crypto_struct")
    assert [(c.side, c.cookie, c.va, c.source) for c in secret.cookies] == [
        ("server", cookies["server"], heap.base + SERVER_KEX, "libssh:ssh_kex_struct"),
        ("client", cookies["client"], heap.base + CLIENT_KEX, "libssh:ssh_kex_struct")]
    lines = secret.lines()
    parsed = [LINE.match(line) for line in lines]
    assert all(parsed) and [m.group(1) for m in parsed] == [cookies["server"].hex(),
                                                            cookies["client"].hex()]
    hashed = wireshark_hashed_k(bytes.fromhex(parsed[0].group(2)))
    rederived = ssh_kdf.derive_all(hashed, h, h, 64, "sha256")
    proven = _rows(analysis, tier="A", proven=E.PROVEN)
    assert {r.letter for r in proven} == set("ABCDEF")
    assert all(rederived[r.letter][:len(r.key)] == r.key for r in proven)


@pytest.mark.parametrize("broken", ["server-cipher", "client-kex", "low-entropy", "no-elected"])
def test_libssh_cookie_needs_its_own_offer_listing_the_elected_names(broken):
    server, client, elected = list(OFFER), list(OFFER), list(ELECTED)
    if broken == "server-cipher":
        server[3] = "aes128-ctr"                   # the elected s2c cipher was never offered
    elif broken == "client-kex":
        client[0] = "ecdh-sha2-nistp256"
    elif broken == "no-elected":
        elected[2] = "rot13"                       # no elected kex_methods[]: nothing anchors
    heap, _k, _h, _d, cookies = _libssh_session(server, client, elected)
    if broken == "low-entropy":
        heap.put(CLIENT_KEX, b"\x01\x02" * 8)
    (secret,) = _secrets(heap.memory())[1]
    sides = {c.side for c in secret.cookies}
    expected = {"server-cipher": {"client"}, "client-kex": {"server"},
                "low-entropy": {"server"}, "no-elected": set()}[broken]
    assert sides == expected
    assert len(secret.lines()) == len(expected) and secret.exportable() == bool(expected)


def test_libssh_second_elected_array_in_the_window_locates_nothing():
    heap, _k, _h, _d, _c = _libssh_session()
    _methods(heap, ELECTED_AT + 0x100, ELECTED, 0x4800)   # two candidates: not unique
    assert E.find_libssh_cookies(heap.memory(), heap.base + CRYPTO) == []


# --------------------------------------------------------------------------- Paramiko (CPython)


def kexinit(cookie, kex="curve25519-sha256,ext-info-c", follows=0, reserved=0):
    lists = [kex, "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256",
             "none", "none", "", ""]
    return (bytes([20]) + cookie + b"".join(ssh_kdf.encode_string(x.encode()) for x in lists)
            + bytes([follows]) + struct.pack(">I", reserved))


def test_parse_kexinit_takes_exactly_one_whole_payload():
    cookie = rand(16)
    assert E.parse_kexinit(kexinit(cookie))[0] == cookie
    assert E.parse_kexinit(kexinit(cookie, follows=1))[1][0] == "curve25519-sha256,ext-info-c"
    for bad in (kexinit(cookie) + b"\0", kexinit(cookie)[:-1], kexinit(cookie, reserved=1),
                kexinit(cookie, kex=""), b"\x15" + kexinit(cookie)[1:],
                kexinit(cookie, kex="curve25519 sha256"), kexinit(cookie, kex="a,,b")):
        assert E.parse_kexinit(bad) is None
    assert E.kexinit_side(E.parse_kexinit(kexinit(cookie))[1]) == "client"
    assert E.kexinit_side(["curve25519-sha256,kex-strict-s-v00@openssh.com"]) == "server"
    assert E.kexinit_side(["curve25519-sha256"]) == "peer"


def _py_bytes(heap, at, bytes_type, blob):
    heap.put(at, struct.pack("<QQQQ", 1, bytes_type, len(blob), 0xFFFFFFFFFFFFFFFF) + blob + b"\0")
    return heap.base + at


def _paramiko_heap(attribute_gap=0x80):
    """A CPython ``Transport`` mid-KEX: the K int, H bytes, two derived MAC keys, the two kex-init
    bytes objects referenced from the same attribute storage as K, and a third session's kex-init
    referenced only far away."""
    heap = Heap(1 << 15)
    k_int = int.from_bytes(low_bit(32), "big")
    h = rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_int), h, h, 64, "sha256")
    bytes_type, long_type = heap.base + 0x10, heap.base + 0x20
    digits = [(k_int >> (30 * i)) & ((1 << 30) - 1) for i in range(9)]
    k_obj = heap.put(0x1000, struct.pack("<QQQ9I", 1, long_type, 9 << 3, *digits))
    for blob, at in ((h, 0x2000), (h, 0x2100), (d["E"][:32], 0x2300), (d["F"][:32], 0x2400)):
        _py_bytes(heap, at, bytes_type, blob)
    cookies = {"client": rand(16), "server": rand(16), "other": rand(16)}
    local = _py_bytes(heap, 0x3000, bytes_type, kexinit(cookies["client"]))
    remote = _py_bytes(heap, 0x3400, bytes_type,
                       kexinit(cookies["server"], "curve25519-sha256,kex-strict-s-v00@openssh.com"))
    other = _py_bytes(heap, 0x3800, bytes_type, kexinit(cookies["other"]))
    heap.put(0x6000, struct.pack("<Q", local))                           # values[i]
    heap.put(0x6000 + attribute_gap, struct.pack("<QQ", k_obj, remote))  # values[j], values[j+1]
    heap.put(0x7C00, struct.pack("<Q", other))                           # another object's
    return heap, d, cookies, k_int


def test_paramiko_kex_init_bytes_bound_through_the_instance_storage():
    heap, d, cookies, k_int = _paramiko_heap()
    analysis, secrets = _secrets(heap.memory(), "python3")
    assert {r.letter for r in _rows(analysis, tier="A", proven=E.PROVEN)} == {"E", "F"}
    (secret,) = secrets
    assert secret.implementation == "python/paramiko"
    assert {(c.side, c.cookie, c.source) for c in secret.cookies} == {
        ("client", cookies["client"], "cpython:kex_init bytes"),
        ("server", cookies["server"], "cpython:kex_init bytes")}
    assert all(heap.memory().read(c.va, 16) == c.cookie for c in secret.cookies)
    assert wireshark_hashed_k(secret.secret) == ssh_kdf.encode_mpint(k_int)


def test_paramiko_kex_init_beyond_the_attribute_window_is_not_bound():
    heap, _d, _c, _k = _paramiko_heap(attribute_gap=E.PY_ATTRIBUTE_WINDOW + 0x100)
    (secret,) = _secrets(heap.memory(), "python3")[1]
    assert [c.side for c in secret.cookies] == ["server"] and len(secret.lines()) == 1


# --------------------------------------------------------------------------- no cookie / no K


def test_resident_openssh_k_is_proven_but_has_no_cookie_and_no_line():
    heap, _d = _openssh_heap(k_resident=True)
    analysis, secrets = _secrets(heap.memory(), "ssh")
    (secret,) = secrets
    assert secret.locator == "generic:encoded-K+session_id" and secret.cookies == []
    assert secret.lines() == [] and E.keys_without_k(analysis, secrets) == []


def test_openssh_without_k_is_counted_not_exported():
    heap, _d = _openssh_heap(k_resident=False)
    analysis, secrets = _secrets(heap.memory(), "ssh")
    assert secrets == [] and E.keys_without_k(analysis, secrets) == ["openssh"]
    random_process = E.analyze(Heap(1 << 14).memory(), "ssh")
    assert E.keys_without_k(random_process, []) == []


# --------------------------------------------------------------------------- the plugin


@pytest.fixture
def ssh_plugin():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import ssh
    return ssh


def _plugin(ssh, config, tmp_path):
    class Bare(ssh.SSHKeys):
        config = None

        def open(self, name):   # vol's file handler: one file in the output directory
            return open(str(tmp_path / name), "wb")

    plugin = object.__new__(Bare)
    plugin.config = config
    plugin._packet_records, plugin._session_times, plugin._wireshark = [], [], []
    return plugin


def _targets():
    libssh, _k, _h, _d, cookies = _libssh_session()
    openssh, _od = _openssh_heap(k_resident=False)
    found = []
    for pid, name, memory in ((11595, "libssh_client", libssh.memory()), (10000, "ssh", openssh.memory())):
        analysis, secrets = _secrets(memory, name)
        found.append((SimpleNamespace(pid=pid, name=name, scope="process:%d" % pid), analysis, secrets))
    return found, cookies


def test_export_requirement_offers_wireshark(ssh_plugin):
    (export,) = [r for r in ssh_plugin.SSHKeys.get_requirements() if r.name == "export"]
    assert export.choices == ["json", "keylog", "wireshark"] and export.optional
    assert export.default is None


def test_plugin_rows_file_and_no_key_bytes_in_rows(ssh_plugin, tmp_path):
    found, cookies = _targets()
    results = [(target, analysis) for target, analysis, _s in found]
    baseline = list(_plugin(ssh_plugin, {"view": "rows"}, tmp_path)._generator(results))
    plugin = _plugin(ssh_plugin, {"export": "wireshark", "view": "rows"}, tmp_path)
    plugin._wireshark = found
    plugin._export(results)
    rows = list(plugin._generator(results))
    assert rows[:len(baseline)] == baseline                  # the key rows are untouched
    extra = [values for _level, values in rows[len(baseline):]]
    (k_secret,) = found[0][2]
    assert [(v[0], v[2], v[5], v[7], v[8], v[10], v[11]) for v in extra] == [
        (11595, "libssh", "wireshark-secret", "-", len(k_secret.secret), 2, "exported"),
        (-1, "-", "wireshark-export", "-", 2, 0, "written")]
    assert all(len(v) == 14 for v in extra)
    assert k_secret.fingerprint() in extra[0][13] and cookies["server"].hex() in extra[0][13]
    assert "1 process(es) hold session keys without a resident K" in extra[1][13]
    assert "openssh: pid 10000" in extra[1][13] and extra[1][12] == ssh_plugin.WIRESHARK_KEYLOG
    text = (tmp_path / ssh_plugin.WIRESHARK_KEYLOG).read_text()
    data = [line for line in text.splitlines() if not line.startswith("# ")]
    assert [LINE.match(line).group(1) for line in data] == [cookies["server"].hex(), cookies["client"].hex()]
    assert all(LINE.match(line).group(2) == k_secret.secret.hex() for line in data)
    flat = repr([values for _level, values in rows])
    assert k_secret.secret.hex() not in flat and k_secret.secret.hex() not in "\n".join(
        line for line in text.splitlines() if line.startswith("# "))


def test_wireshark_comments_are_lines_wireshark_rejects(ssh_plugin, tmp_path):
    """packet-ssh.c splits on the first two spaces; a ``# `` line has a 1-character (odd) cookie."""
    plugin = _plugin(ssh_plugin, {"export": "wireshark", "view": "rows"}, tmp_path)
    plugin._wireshark = _targets()[0]
    for line in plugin._wireshark_lines():
        assert LINE.match(line) or (line.startswith("# ") and len(line.split(" ", 2)[0]) % 2 == 1)


def test_without_the_option_nothing_is_added(ssh_plugin, tmp_path):
    found, _cookies = _targets()
    results = [(target, analysis) for target, analysis, _s in found]
    plugin = _plugin(ssh_plugin, {"export": "json", "view": "rows"}, tmp_path)
    plugin._wireshark = found          # even with collected secrets: no row without the option
    rows = list(plugin._generator(results))
    assert all(values[5] not in ("wireshark-secret", "wireshark-export") for _level, values in rows)
    assert not (tmp_path / ssh_plugin.WIRESHARK_KEYLOG).exists()
