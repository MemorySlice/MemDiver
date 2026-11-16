"""The ``packet-residue`` format oracle (R9e): SSH keys proven by packets left in memory.

Mode A (a plaintext packet with its tag next to it) and mode C (ciphertext + tag, decrypted
with a paired AES key and a counter block found beside that key's schedule) each have a
positive case, a one-bit-off tag and an absent case. Nothing is ever ``rejected``: no
match is ``error`` + ``undecided`` (a plugin shows ``unverified``). The inlined copy runs
in an isolated ``python -I`` subprocess with ``memdiver`` and the crypto libraries poisoned.
"""

from __future__ import annotations

import hashlib
import hmac
import random
import struct
import subprocess
import sys

import pytest

from memdiver.oracles import get_format
from memdiver.oracles.embed import BUNDLE_SOURCES_NAME, inline_module, render_bundle
from memdiver.oracles.formats import packet_residue as pr
from memdiver.vol3plugins.linux.secrets import aes
from tests import _ssh_chacha_fixtures as F

get_format(pr.KIND)  # binds the primitives into pr (the registry does it on discovery)

MAC_KEY = hashlib.sha256(b"packet-residue mac key").digest()
ENC_KEY = hashlib.sha256(b"packet-residue enc key").digest()
IV = hashlib.sha256(b"packet-residue iv").digest()[:16]
BASE = 0x7F0000000000  # VA of the synthetic run
MEMORY_SIZE = 1 << 16
PACKET_SITE = 0x2008
SCHEDULE_SITE = 0x6000
COUNTER_SITE = SCHEDULE_SITE - 44  # OpenSSL's EVP_CIPHER_CTX iv sits 44 bytes before
CIPHER_SITE = 0xA000


def _filler(size=MEMORY_SIZE, seed=7) -> bytearray:
    """Deterministic heap-like bytes: random words between runs of zeros."""
    rng = random.Random(seed)
    data = bytearray(size)
    for offset in range(0, size, 64):
        if rng.random() < 0.5:
            data[offset:offset + 32] = bytes(rng.getrandbits(8) for _ in range(32))
    return data


def _packet(msg_type=50, body=b"ssh-userauth request body", padding=8) -> bytes:
    payload = bytes([msg_type]) + body
    padding += (-(4 + 1 + len(payload) + padding)) % 16
    length = 1 + len(payload) + padding
    return struct.pack(">IB", length, padding) + payload + bytes(range(1, padding + 1))


def _tag(key, seq, packet) -> bytes:
    return hmac.new(key, struct.pack(">I", seq) + packet, hashlib.sha256).digest()


def _ctr(key, counter: int, data: bytes) -> bytes:
    blocks = len(data) // 16
    pad = pr.keystream(key, counter, blocks)
    return bytes(a ^ b for a, b in zip(data, pad))


def _place(data: bytearray, offset: int, blob: bytes) -> None:
    data[offset:offset + len(blob)] = blob


def _verify(candidate, data, found=(), **params):
    oracle = get_format(pr.KIND).build_oracle(params, b"")
    runs = [(BASE, bytes(data))]
    return oracle.verify(candidate, {"readable": lambda: runs, "found": tuple(found)})


def _assert_unverified(verdict):
    assert verdict["status"] == "error", verdict
    assert verdict["detail"].startswith(pr.NO_RESIDUE), verdict
    assert verdict.get("undecided") is True


def _mode_a_memory(seq=1, tag_flip=0) -> bytearray:
    data, packet = _filler(), _packet()
    tag = bytearray(_tag(MAC_KEY, seq, packet))
    tag[0] ^= tag_flip
    _place(data, PACKET_SITE, packet + bytes(tag))
    return data


def _mode_c_memory(schedule=None, counter=True, backoff=8, seq=4, flip=0) -> bytearray:
    """An AES schedule, the live counter 44 bytes before it, and ciphertext||tag."""
    data, packet = _filler(), _packet(msg_type=4, body=b"debug message from the server")
    _place(data, SCHEDULE_SITE - 512, bytes(1024 + 240))  # nothing random near the schedule
    _place(data, SCHEDULE_SITE, schedule if schedule is not None else aes.expand_key(ENC_KEY))
    live = int.from_bytes(IV, "big") + 20
    if counter:
        _place(data, COUNTER_SITE, live.to_bytes(16, "big"))
    tag = bytearray(_tag(MAC_KEY, seq, packet))
    tag[-1] ^= flip
    _place(data, CIPHER_SITE, _ctr(ENC_KEY, live - backoff, packet) + bytes(tag))
    return data


# -- mode A ---------------------------------------------------------------------------------

def test_mode_a_proves_the_mac_key_from_a_plaintext_packet_and_its_tag():
    verdict = _verify(MAC_KEY, _mode_a_memory(seq=1))
    assert verdict["status"] == "proven", verdict
    assert verdict["detail"].startswith("packet-residue:A:seq=1:va=0x%x;" % (BASE + PACKET_SITE))
    assert verdict["derived"]["mode"] == "A" and verdict["derived"]["msg_type"] == 50


def test_mode_a_one_bit_off_tag_is_unverified_never_rejected():
    _assert_unverified(_verify(MAC_KEY, _mode_a_memory(tag_flip=1)))


def test_mode_a_wrong_key_is_unverified():
    _assert_unverified(_verify(bytes([MAC_KEY[0] ^ 1]) + MAC_KEY[1:], _mode_a_memory()))


def test_mode_a_seq_beyond_seq_max_is_unverified_until_the_range_covers_it():
    data = _mode_a_memory(seq=1500)
    _assert_unverified(_verify(MAC_KEY, data))
    assert _verify(MAC_KEY, data, seq_max=2048)["status"] == "proven"


# -- mode C ---------------------------------------------------------------------------------

def test_mode_c_proves_the_mac_key_paired_with_an_enc_candidate():
    verdict = _verify(MAC_KEY, _mode_c_memory(), found=(MAC_KEY, ENC_KEY))
    assert verdict["status"] == "proven", verdict
    detail = verdict["detail"]
    assert detail.startswith("packet-residue:C:seq=4:va=0x%x;" % (BASE + CIPHER_SITE)), detail
    derived = verdict["derived"]
    assert derived["partner"] == ENC_KEY[:4].hex() and derived["partner_role"] == "enc"
    assert derived["counter_va"] == "0x%x" % (BASE + COUNTER_SITE) and derived["backoff"] == 8


def test_mode_c_proves_the_enc_key_paired_with_a_mac_candidate():
    verdict = _verify(ENC_KEY, _mode_c_memory(), found=(ENC_KEY, MAC_KEY))
    assert verdict["status"] == "proven", verdict
    assert verdict["derived"]["role"] == "enc" and verdict["derived"]["partner"] == MAC_KEY[:4].hex()
    assert verdict["derived"]["encoding"] == "natural"


def test_mode_c_swapped_candidate_finds_a_libtomcrypt_schedule():
    data = _mode_c_memory(schedule=aes.swap_words(aes.expand_key(ENC_KEY)))
    verdict = _verify(aes.swap_words(ENC_KEY), data, found=(MAC_KEY,), role="enc")
    assert verdict["status"] == "proven", verdict
    assert verdict["derived"]["encoding"] == "swapped-candidate"


def test_mode_c_one_bit_off_tag_is_unverified():
    _assert_unverified(_verify(MAC_KEY, _mode_c_memory(flip=1), found=(ENC_KEY,)))


def test_mode_c_without_a_counter_near_the_schedule_is_unverified():
    _assert_unverified(_verify(MAC_KEY, _mode_c_memory(counter=False), found=(ENC_KEY,)))


def test_mode_c_backoff_beyond_max_backoff_is_unverified():
    data = _mode_c_memory(backoff=40)
    _assert_unverified(_verify(MAC_KEY, data, found=(ENC_KEY,), max_backoff=16))
    assert _verify(MAC_KEY, data, found=(ENC_KEY,), max_backoff=64)["status"] == "proven"


def test_mode_c_needs_the_partner_in_found():
    _assert_unverified(_verify(MAC_KEY, _mode_c_memory(), found=()))


def test_mode_c_pairs_only_the_first_max_partners_of_found():
    decoys = tuple(hashlib.sha256(b"decoy %d" % i).digest() for i in range(4))
    data = _mode_c_memory()
    _assert_unverified(_verify(MAC_KEY, data, found=decoys + (ENC_KEY,), max_partners=4))
    assert _verify(MAC_KEY, data, found=decoys + (ENC_KEY,), max_partners=5)["status"] == "proven"


def test_role_mac_never_tries_the_candidate_as_an_enc_key():
    data = _mode_c_memory()
    _assert_unverified(_verify(ENC_KEY, data, found=(MAC_KEY,), role="mac"))


# -- the contract ---------------------------------------------------------------------------

def test_candidate_lengths_follow_the_role():
    fmt = get_format(pr.KIND)
    assert fmt.build_oracle({}, b"").candidate_lengths == (16, 24, 32, 64)  # 64: mode P
    assert fmt.build_oracle({"role": "mac"}, b"").candidate_lengths == (32,)
    assert fmt.build_oracle({"role": "enc"}, b"").candidate_lengths == (16, 24, 32)


@pytest.mark.parametrize("params, message", [
    ({"protocol": "wireguard", "role": "both"}, "use auto"),  # was: wireguard reserved
    ({"protocol": "tls"}, "protocol must be"),
    ({"role": "both"}, "role must be"),
    ({"seq_max": 0}, "seq_max"),
])
def test_bad_params_fail_fast(params, message):
    with pytest.raises(ValueError, match=message):
        get_format(pr.KIND).build_oracle(params, b"")


def test_sample_pins_params_and_carries_no_key():
    blob = pr.make_sample(seq_max=8, role="mac")
    assert pr.parse_sample(blob) == {"role": "mac", "seq_max": 8}
    oracle = get_format(pr.KIND).build_oracle({}, blob)
    assert oracle.role == "mac" and oracle.caps["seq_max"] == 8
    with pytest.raises(ValueError, match="bad magic"):
        pr.parse_sample(b"junk")


@pytest.mark.parametrize("candidate, ctx", [
    (None, {"readable": lambda: []}),
    (b"", {"readable": lambda: []}),
    (MAC_KEY, {}),
])
def test_malformed_input_is_an_error_not_a_rejection(candidate, ctx):
    verdict = get_format(pr.KIND).build_oracle({}, b"").verify(candidate, ctx)
    assert verdict["status"] == "error" and not verdict.get("undecided"), verdict


def test_per_target_cache_follows_the_runs_object():
    oracle = get_format(pr.KIND).build_oracle({}, b"")
    first = [(BASE, bytes(_mode_a_memory()))]
    assert oracle.verify(MAC_KEY, {"readable": lambda: first})["status"] == "proven"
    other = [(BASE, bytes(_filler()))]
    _assert_unverified(oracle.verify(MAC_KEY, {"readable": lambda: other}))


def test_memory_matches_only_inside_one_run():
    memory = pr.Memory([(0x1000, b"xxab"), (0x9000, b"cdyy")])
    assert memory.find_all(b"abcd") == []
    assert memory.find_all(b"cd") == [4] and memory.va(4) == 0x9000
    assert memory.span(1) == (4, 8) and not memory.inside(2, 4)


# -- inlined copy ---------------------------------------------------------------------------

_INLINED_SCRIPT = """\
import hashlib, hmac, struct, sys
for _blocked in ("memdiver", "cryptography", "Crypto"):
    sys.modules[_blocked] = None
exec(open("bundle.py").read())
fmt = load_inlined("packet-residue", {sources})
mac = bytes(range(32))
payload = bytes([50]) + b"user"
packet = struct.pack(">IB", 12, 6) + payload + bytes(6)
tag = hmac.new(mac, struct.pack(">I", 2) + packet, hashlib.sha256).digest()
runs = [(0x5000, bytes(64) + packet + tag + bytes(64))]
oracle = fmt.build_oracle({{}}, b"")
good = oracle.verify(mac, {{"readable": lambda: runs}})
bad = oracle.verify(bytes([1]) + mac[1:], {{"readable": lambda: runs}})
print(good["status"], good["detail"].split(";")[0], bad["status"], bad.get("undecided"))
"""


def test_inlined_bundle_proves_in_an_isolated_subprocess(tmp_path):
    bundle = render_bundle([inline_module(get_format(pr.KIND))])
    (tmp_path / "bundle.py").write_text(bundle, encoding="utf-8")
    script = tmp_path / "run.py"
    script.write_text(_INLINED_SCRIPT.format(sources=BUNDLE_SOURCES_NAME), encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script.name], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["proven", "packet-residue:A:seq=2:va=0x5040", "error",
                                     "True"]


# -- protocol wireguard (mode W) -------------------------------------------------------------
# Data messages sealed by ``cryptography``'s ChaCha20Poly1305 (independent of the stdlib
# ``chacha`` primitive the oracle drives), placed in a synthetic readable run.

WG_KEY = hashlib.sha256(b"packet-residue wireguard key").digest()
WG_INDEX = 0x9C3A51E7  # random-looking: no zero byte
WG_SITE = 0x3010


def _ipv4_packet(payload=b"wireguard residue inner payload!!", protocol=17) -> bytes:
    """An IPv4 packet with a valid header checksum (its length not a multiple of 16)."""
    header = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0x1234, 0,
                                   64, protocol, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])))
    total = sum(struct.unpack(">10H", bytes(header)))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    header[10:12] = struct.pack(">H", ~total & 0xFFFF)
    return bytes(header) + payload


def _wg_message(form, key=WG_KEY, counter=5, index=WG_INDEX) -> bytes:
    """header || body || tag, as left in memory in *form*."""
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    header = b"\x04\x00\x00\x00" + struct.pack("<IQ", index, counter)
    nonce = bytes(4) + struct.pack("<Q", counter)
    plain = b"" if form == "keepalive" else _ipv4_packet()
    plain += bytes(-len(plain) % 16)
    sealed = ChaCha20Poly1305(key).encrypt(nonce, plain, None)
    body, tag = sealed[:-16], sealed[-16:]
    return header + (plain if form == "plaintext" else body) + tag


def _wg_memory(message=b"", site=WG_SITE) -> bytearray:
    data = _filler()
    _place(data, site, message)
    return data


@pytest.mark.parametrize("form", ["ciphertext", "plaintext", "keepalive"])
def test_wireguard_proves_a_transport_key_from_each_residue_form(form):
    verdict = _verify(WG_KEY, _wg_memory(_wg_message(form)), protocol="wireguard")
    assert verdict["status"] == "proven", verdict
    assert verdict["detail"].startswith(
        "packet-residue:W:%s:counter=5:va=0x%x; receiver_index 0x%08x;"
        % (form, BASE + WG_SITE, WG_INDEX)), verdict
    derived = verdict["derived"]
    assert derived["protocol"] == "wireguard" and derived["mode"] == "W"
    assert derived["form"] == form and derived["counter"] == 5
    assert derived["ip_version"] == (None if form == "keepalive" else 4)


@pytest.mark.parametrize("form", ["ciphertext", "plaintext", "keepalive"])
def test_wireguard_wrong_key_is_unverified_never_rejected(form):
    wrong = bytes([WG_KEY[0] ^ 1]) + WG_KEY[1:]
    verdict = _verify(wrong, _wg_memory(_wg_message(form)), protocol="wireguard")
    _assert_unverified(verdict)
    assert "protocol wireguard, 32-byte key, 1 header site(s)" in verdict["detail"]
    assert verdict["derived"] == {"protocol": "wireguard"}


def test_wireguard_without_residue_is_unverified():
    verdict = _verify(WG_KEY, _wg_memory(), protocol="wireguard")
    _assert_unverified(verdict)
    assert "0 header site(s)" in verdict["detail"]


def test_wireguard_ignores_found_and_the_ssh_caps():
    data = _wg_memory(_wg_message("ciphertext"))
    verdict = _verify(WG_KEY, data, found=(MAC_KEY, ENC_KEY), protocol="wireguard", seq_max=1)
    assert verdict["status"] == "proven", verdict
    oracle = get_format(pr.KIND).build_oracle({"protocol": "wireguard", "seq_max": 1}, b"")
    assert oracle.caps == pr.WG_DEFAULTS and oracle.candidate_lengths == (32,)


def test_wireguard_counter_max_filters_header_sites():
    data = _wg_memory(_wg_message("ciphertext", counter=70000))
    _assert_unverified(_verify(WG_KEY, data, protocol="wireguard", counter_max=65536))
    assert _verify(WG_KEY, data, protocol="wireguard")["status"] == "proven"


def test_wireguard_max_sites_caps_the_sites_tried():
    decoy = _wg_message("ciphertext", key=MAC_KEY, index=0x11223344)
    data = _wg_memory(decoy, site=0x1010)
    _place(data, WG_SITE, _wg_message("ciphertext"))
    _assert_unverified(_verify(WG_KEY, data, protocol="wireguard", max_sites=1))
    assert _verify(WG_KEY, data, protocol="wireguard", max_sites=2)["status"] == "proven"


def test_wireguard_key_of_another_length_is_an_error_not_undecided():
    verdict = _verify(WG_KEY[:16], _wg_memory(_wg_message("ciphertext")), protocol="wireguard")
    assert verdict["status"] == "error" and not verdict.get("undecided"), verdict
    assert "32 bytes" in verdict["detail"]


@pytest.mark.parametrize("params, message", [
    ({"protocol": "wireguard", "role": "mac"}, "does not apply to protocol wireguard"),
    ({"protocol": "wireguard", "role": "enc"}, "use auto"),
    ({"protocol": "wireguard", "counter_max": 0}, "counter_max"),
    ({"protocol": "ipsec"}, "protocol must be"),
])
def test_wireguard_bad_params_fail_fast(params, message):
    with pytest.raises(ValueError, match=message):
        get_format(pr.KIND).build_oracle(params, b"")


def test_wireguard_sample_pins_the_protocol():
    oracle = get_format(pr.KIND).build_oracle({}, pr.make_sample(protocol="wireguard"))
    assert oracle.protocol == "wireguard" and oracle.role == "auto"


def test_the_real_loader_binds_every_required_primitive():
    from memdiver.vol3plugins.linux.secrets import chacha, residue_proof

    fmt = get_format(pr.KIND)
    assert fmt.REQUIRES_PRIMITIVES == ("aes", "residue_proof", "chacha")
    assert fmt.chacha is chacha and fmt.residue_proof is residue_proof and fmt.aes is aes
    assert set(pr.PROTOCOLS) == set(pr.PROTOCOL_PRIMITIVES) and pr.RESERVED_PROTOCOLS == ()


def test_each_protocol_needs_only_its_own_primitives(monkeypatch):
    wg_data, ssh_data = _wg_memory(_wg_message("ciphertext")), _mode_a_memory(seq=1)
    monkeypatch.setattr(pr, "aes", None)
    assert _verify(WG_KEY, wg_data, protocol="wireguard")["status"] == "proven"
    assert _verify(MAC_KEY, ssh_data)["detail"] == "primitive aes is not available"
    monkeypatch.undo()
    monkeypatch.setattr(pr, "chacha", None)
    assert _verify(MAC_KEY, ssh_data)["status"] == "proven"
    verdict = _verify(WG_KEY, wg_data, protocol="wireguard")
    assert verdict["status"] == "error" and verdict["detail"] == "primitive chacha is not available"


_INLINED_WG_SCRIPT = """\
import sys
for _blocked in ("memdiver", "cryptography", "Crypto"):
    sys.modules[_blocked] = None
exec(open("bundle.py").read())
fmt = load_inlined("packet-residue", {sources})
key, data = (bytes.fromhex(line) for line in open("wg.hex").read().split())
runs = [(0x5000, data)]
oracle = fmt.build_oracle({{"protocol": "wireguard"}}, b"")
good = oracle.verify(key, {{"readable": lambda: runs}})
bad = oracle.verify(bytes([key[0] ^ 1]) + key[1:], {{"readable": lambda: runs}})
print(good["status"], good["detail"].split(";")[0], bad["status"], bad.get("undecided"))
"""


def test_inlined_bundle_proves_wireguard_in_an_isolated_subprocess(tmp_path):
    bundle = render_bundle([inline_module(get_format(pr.KIND))])
    assert "chacha" in bundle
    (tmp_path / "bundle.py").write_text(bundle, encoding="utf-8")
    data = bytes(64) + _wg_message("plaintext", counter=9) + bytes(64)
    (tmp_path / "wg.hex").write_text(WG_KEY.hex() + "\n" + data.hex(), encoding="utf-8")
    script = tmp_path / "run.py"
    script.write_text(_INLINED_WG_SCRIPT.format(sources=BUNDLE_SOURCES_NAME), encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script.name], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["proven", "packet-residue:W:plaintext:counter=9:va=0x5040",
                                     "error", "True"]


def test_a_rendered_v2_plugin_proves_a_wireguard_key_end_to_end():
    pytest.importorskip("volatility3")
    from memdiver.architect import vol3_recipe as vr
    from memdiver.engine.vol3_verify import run_rows_over_buffer
    from tests import _vol3_recipe_fixtures as fx

    tokens = " ".join([f"{b:02x}" for b in fx.PREFIX] + ["??"] * 32)
    recipe = vr.PluginRecipe(
        name="memdiver_wg_residue_synth", class_name="MemDiverSynthWgResidue",
        description="memory-only wireguard proof (R9f test)",
        locators=(vr.Locator("anchor_regex", {"pattern": tokens, "static_ratio": 0.5,
                                              "max_hits": 64, "alignment": 1}),),
        decoder=vr.Decoder(len(fx.PREFIX), 32),
        oracle=vr.OracleSpec("packet-residue", {"protocol": "wireguard"}, None))
    site = fx.KEY_SITES[0]

    def rows(message):
        data = bytearray(fx.filler(fx.BUFFER_SIZE))
        data[site - len(fx.PREFIX):site] = fx.PREFIX
        data[site:site + 32] = WG_KEY
        data[0xA008:0xA008 + len(message)] = message
        found = run_rows_over_buffer(vr.render(recipe), bytes(data),
                                     extra_config={"show_unverified": True})
        return [r for r in found if r["KeyHex"] == WG_KEY.hex()]

    proven = rows(_wg_message("ciphertext"))
    assert proven and proven[0]["Proven"] == "oracle:packet-residue", proven
    assert "packet-residue:W:ciphertext:counter=5" in proven[0]["Detail"], proven
    absent = rows(_wg_message("ciphertext", key=MAC_KEY))
    assert [r["Proven"] for r in absent] == ["unverified"], absent


# -- protocol ssh, chacha20-poly1305@openssh.com (mode P) -------------------------------------
# Packets built with ``cryptography`` (tests/_ssh_chacha_fixtures.py), independent of the
# stdlib ``chacha`` primitive the oracle drives.

CP_KEY = hashlib.sha512(b"packet-residue chacha20-poly1305 key").digest()  # K_2 || K_1
CP_SITE = 0x2C08


def _cp_packet(form, key=CP_KEY, seq=6):
    """enc_len || ciphertext || tag (``wire``) or plain len || plaintext || tag (``in-place``)."""
    plain = bytes([4, 80]) + struct.pack(">I", 21) + b"keepalive@openssh.com" + bytes(1) + bytes(4)
    plain += bytes(-len(plain) % 8)
    return F.assemble(form, key, seq, plain)


def _cp_memory(packet=b""):
    data = _filler()
    _place(data, CP_SITE, packet)
    return data


@pytest.mark.parametrize("form", ["wire", "in-place"])
def test_chacha_key_is_proven_from_each_residue_form(form):
    verdict = _verify(CP_KEY, _cp_memory(_cp_packet(form, seq=6)))
    assert verdict["status"] == "proven", verdict
    assert verdict["detail"].startswith("packet-residue:P:%s:seq=6:va=0x%x" % (
        form, BASE + CP_SITE)), verdict
    derived = verdict["derived"]
    assert (derived["mode"], derived["form"], derived["seq"], derived["msg_type"]) == (
        "P", form, 6, 80)


@pytest.mark.parametrize("key", [
    CP_KEY[:32] + bytes(32),  # wrong K_1
    bytes(32) + CP_KEY[32:],  # wrong K_2
    F.flip(CP_KEY),  # one bit off
])
@pytest.mark.parametrize("form", ["wire", "in-place"])
def test_chacha_wrong_key_is_unverified_never_rejected(form, key):
    _assert_unverified(_verify(key, _cp_memory(_cp_packet(form))))


def test_chacha_absent_residue_is_unverified():
    verdict = _verify(CP_KEY, _cp_memory())
    _assert_unverified(verdict)
    assert "chacha20-poly1305" in verdict["detail"] and verdict["derived"]["mode"] == "P"


def test_chacha_seq_window_and_length_caps_are_params():
    data = _cp_memory(_cp_packet("wire", seq=50))
    _assert_unverified(_verify(CP_KEY, data, seq_max=50))
    assert _verify(CP_KEY, data, seq_max=51)["status"] == "proven"
    _assert_unverified(_verify(CP_KEY, data, length_max=16))
    blob = pr.make_sample(length_max=16)
    oracle = get_format(pr.KIND).build_oracle({}, blob)
    assert oracle.chacha_caps["length_max"] == 16


def test_chacha_mode_needs_role_auto():
    data = _cp_memory(_cp_packet("wire"))
    for role in ("mac", "enc"):
        _assert_unverified(_verify(CP_KEY, data, role=role))


@pytest.mark.parametrize("params, message", [
    ({"length_min": 0}, "length_min"),
    ({"inplace_length_max": -1}, "inplace_length_max"),
])
def test_chacha_bad_caps_fail_fast(params, message):
    with pytest.raises(ValueError, match=message):
        get_format(pr.KIND).build_oracle(params, b"")


def test_ssh_needs_chacha_only_for_a_64_byte_key(monkeypatch):
    aes_modes, chacha_mode = pr.MODE_PRIMITIVES["AC"], pr.MODE_PRIMITIVES["P"]
    assert set(pr.PROTOCOL_PRIMITIVES["ssh"]) == set(aes_modes) | set(chacha_mode)
    assert set(pr.PROTOCOL_PRIMITIVES["wireguard"]) == set(pr.MODE_PRIMITIVES["W"])
    assert pr.ssh_primitives(CP_KEY) == chacha_mode
    assert pr.ssh_primitives(CP_KEY, "mac") == pr.ssh_primitives(MAC_KEY) == aes_modes
    assert pr.ssh_primitives(None) == aes_modes  # a malformed candidate: modes A/C
    data = _cp_memory(_cp_packet("wire"))
    monkeypatch.setattr(pr, "aes", None)
    assert _verify(CP_KEY, data)["status"] == "proven"
    monkeypatch.undo()
    monkeypatch.setattr(pr, "chacha", None)
    assert _verify(CP_KEY, data)["detail"] == "primitive chacha is not available"


_INLINED_CP_SCRIPT = """\
import sys
for _blocked in ("memdiver", "cryptography", "Crypto"):
    sys.modules[_blocked] = None
exec(open("bundle.py").read())
fmt = load_inlined("packet-residue", {sources})
key, data = (bytes.fromhex(line) for line in open("cp.hex").read().split())
runs = [(0x5000, data)]
oracle = fmt.build_oracle({{}}, b"")
good = oracle.verify(key, {{"readable": lambda: runs}})
bad = oracle.verify(bytes([key[0] ^ 1]) + key[1:], {{"readable": lambda: runs}})
print(good["status"], good["detail"].split(";")[0], bad["status"], bad.get("undecided"))
"""


def test_inlined_bundle_proves_a_chacha_key_in_an_isolated_subprocess(tmp_path):
    bundle = render_bundle([inline_module(get_format(pr.KIND))])
    (tmp_path / "bundle.py").write_text(bundle, encoding="utf-8")
    data = bytes(64) + _cp_packet("in-place", seq=3) + bytes(64)
    (tmp_path / "cp.hex").write_text(CP_KEY.hex() + "\n" + data.hex(), encoding="utf-8")
    script = tmp_path / "run.py"
    script.write_text(_INLINED_CP_SCRIPT.format(sources=BUNDLE_SOURCES_NAME), encoding="utf-8")
    result = subprocess.run([sys.executable, "-I", script.name], cwd=tmp_path,
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["proven", "packet-residue:P:in-place:seq=3:va=0x5040",
                                     "error", "True"]
