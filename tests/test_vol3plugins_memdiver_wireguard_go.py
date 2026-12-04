"""Check WireGuard-Go memory proofs and plugin exports.

Build synthetic memory from the Go definitions independently of the
parser layouts. Check identity, handshake, and transport verdicts.
The transport tests require packet evidence and the PSK tests
distinguish bound and unverified results. The suite also checks the
format oracles and X25519 helpers.

If ``MEMDIVER_WG_GO_CORPUS`` is set, compare captured results with
the recorded keylog by direction. No dump before ``pre_active`` may
prove transport keys. Each run and role must prove all four keys.
The separate C-WGGO1 claim uses stock Volatility.
"""
import base64
import hashlib
import hmac
import json
import random
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.oracles import get_format, list_formats, missing_contract, verdict_from
from memdiver.vol3plugins.linux.secrets import x25519
from memdiver.vol3plugins.memdiver import wireguard_go_engine as E
from tests import _wg_go_corpus as corpus

REPO = Path(__file__).resolve().parents[1]
RNG = random.Random(0x3C25519)
ARENA = 0xC000000000
DEVICE = ARENA + 0x1000
PEER = ARENA + 0x2000
KEYPAIR = ARENA + 0x4000
SEND_KEY_VA = ARENA + 0x6000
RECV_KEY_VA = ARENA + 0x6040
CK0 = hashlib.blake2s(b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s").digest()


def rand(n):
    return bytes(RNG.getrandbits(8) for _ in range(n))


def private():
    return x25519.clamp(rand(32))


def kdf1(ck, data):
    """HKDF-BLAKE2s, first output (independent of the engine's helper)."""
    prk = hmac.new(ck, data, hashlib.blake2s).digest()
    return hmac.new(prk, b"\x01", hashlib.blake2s).digest()


class Process(object):
    """A wireguard-go heap: Device, one Peer with its Handshake, one Keypair."""

    def __init__(self, psk=None, state=0, device_pointer=True):
        self.mem = bytearray(0x10000)
        self.static = private()
        self.public = x25519.public_key(self.static)
        self.peer_static = private()
        self.peer_public = x25519.public_key(self.peer_static)
        self.ss = x25519.scalarmult(self.static, self.peer_public)
        self.psk = psk
        self.send, self.recv = rand(32), rand(32)
        self.put(DEVICE + 96, struct.pack("<H", 51820))          # Device.net.port
        self.put(DEVICE + 136, self.static + self.public)        # staticIdentity
        self.put(PEER, struct.pack("<I", 1))                      # isRunning
        self.put(PEER + 32, struct.pack("<Q", KEYPAIR))          # keypairs.current
        hs = PEER + 56
        self.put(hs, struct.pack("<Q", state))
        if psk:
            self.put(hs + 96, psk)
        self.put(hs + 160, struct.pack("<II", 0x11223344, 0x55667788))
        self.put(hs + 168, self.peer_public)
        self.put(hs + 232, self.ss)
        if device_pointer:
            self.put(hs + 328, struct.pack("<Q", DEVICE))        # Peer.device
        self.put(PEER + 576, hashlib.blake2s(b"mac1----" + self.peer_public).digest())  # cookieGenerator.mac1.key
        self.put(KEYPAIR + 8, struct.pack("<QQQQ", ARENA + 0x8000, SEND_KEY_VA,
                                          ARENA + 0x8000, RECV_KEY_VA))
        self.put(KEYPAIR + 1072, b"\x01")
        self.put(KEYPAIR + 1104, struct.pack("<II", 0xAABBCCDD, 0x01020304))
        self.put(SEND_KEY_VA, self.send)
        self.put(RECV_KEY_VA, self.recv)

    @property
    def remote_static_va(self):
        return PEER + 56 + 168

    def put(self, va, data):
        self.mem[va - ARENA:va - ARENA + len(data)] = data

    def handshake_put(self, offset, data):
        self.put(PEER + 56 + offset, data)

    def memory(self, extra=()):
        return E.Memory([(ARENA, bytes(self.mem))] + list(extra))

    def initiation_created(self):
        """State 1 with the chaining key ``CreateMessageInitiation`` leaves behind."""
        e = private()
        ck = CK0
        for data in (x25519.public_key(e), x25519.scalarmult(e, self.peer_public), self.ss):
            ck = kdf1(ck, data)
        self.handshake_put(0, struct.pack("<Q", 1))
        self.handshake_put(64, ck)
        self.handshake_put(128, e)
        return e

    def response_created(self):
        """State 3 (responder) with the chaining key of ``CreateMessageResponse``."""
        e, initiator_e = private(), private()
        e_i = x25519.public_key(initiator_e)
        ck = CK0
        for data in (e_i, x25519.scalarmult(self.static, e_i), self.ss, x25519.public_key(e),
                     x25519.scalarmult(e, e_i), x25519.scalarmult(e, self.peer_public),
                     self.psk or bytes(32)):
            ck = kdf1(ck, data)
        self.handshake_put(0, struct.pack("<Q", 3))
        self.handshake_put(64, ck)
        self.handshake_put(128, e)
        self.handshake_put(200, e_i)
        return e


def rows(analysis, kind=None, proven=None):
    return [r for r in analysis.rows
            if (kind is None or r.kind == kind) and (proven is None or r.proven == proven)]


# --------------------------------------------------------------------------- x25519 helpers


def test_x25519_helpers_prove_and_refuse_to_decide():
    a, b = private(), private()
    pub_b = x25519.public_key(b)
    assert x25519.proves_public(a, x25519.public_key(a))
    assert not x25519.proves_public(a, pub_b) and not x25519.proves_public(bytes(32), pub_b)
    shared = x25519.scalarmult(a, pub_b)
    assert x25519.dh_consistency(a, pub_b, shared) is True
    assert x25519.dh_consistency(a, pub_b, rand(32)) is False
    assert x25519.dh_consistency(a, bytes(32), bytes(32)) is None          # small order
    assert x25519.dh_consistency(a, pub_b, bytes(32)) is None              # zeroed shared
    non_canonical = (2 ** 255 - 19 + 1).to_bytes(32, "little")             # aliases u = 1
    assert x25519.dh_consistency(a, non_canonical, shared) is None
    assert x25519.is_canonical_u(pub_b) and not x25519.is_canonical_u(b"\xff" * 32)


# --------------------------------------------------------------------------- format oracles


@pytest.mark.parametrize("kind", ["x25519-pubkey", "x25519-dh-consistency"])
def test_oracles_are_registered_and_follow_the_contract(kind):
    assert kind in list_formats()
    module = get_format(kind)
    assert missing_contract(module) == [] and module.REQUIRES_PRIMITIVES == ("x25519",)
    assert module.CANDIDATE_LENGTHS == (32,)


def test_pubkey_oracle_proves_rejects_and_errors():
    module = get_format("x25519-pubkey")
    key = private()
    oracle = module.build_oracle({}, module.make_sample(x25519.public_key(key)))
    assert verdict_from(oracle.verify(key)).status == "proven"
    assert oracle.verify(private())["status"] == "rejected"
    assert oracle.verify(bytes(32))["status"] == "error"
    assert oracle.verify("text")["status"] == "error"
    in_memory = module.build_oracle({}, b"")
    assert in_memory.verify(key)["status"] == "error"                     # nothing to compare
    assert in_memory.verify(key, {"public": x25519.public_key(key)})["status"] == "proven"
    with pytest.raises(ValueError):
        module.build_oracle({}, b"garbage")


def test_dh_oracle_proves_rejects_and_never_decides_on_degenerate_points():
    module = get_format("x25519-dh-consistency")
    proc = Process()
    ctx = {"remote_public": proc.peer_public, "shared": proc.ss}
    oracle = module.build_oracle({}, b"")
    assert oracle.verify(proc.static, ctx)["status"] == "proven"
    assert oracle.verify(private(), ctx)["status"] == "rejected"
    zeroed = {"remote_public": bytes(32), "shared": bytes(32)}
    assert oracle.verify(proc.static, zeroed)["status"] == "error"
    pinned = module.build_oracle(None, module.make_sample(proc.peer_public, proc.ss))
    assert pinned.verify(proc.static)["status"] == "proven"
    assert module.parse_sample(module.make_sample()) == (None, None)


# --------------------------------------------------------------------------- engine


def test_static_key_and_peer_are_proven_on_trusted_structure():
    proc = Process()
    analysis = E.analyze(proc.memory())
    (identity,) = rows(analysis, "static-private")
    assert identity.proven == E.PROVEN_ID and identity.key == proc.static
    assert identity.addresses == [DEVICE + 136]
    (peer,) = rows(analysis, "peer-public")
    assert peer.proven == E.PROVEN_DH and peer.key == proc.peer_public
    assert peer.locator == "device_backpointer" and peer.addresses == [proc.remote_static_va]
    assert (peer.local_index, peer.remote_index) == (0x11223344, 0x55667788)
    assert list(analysis.identities.values())[0].listen_port == 51820
    assert not rows(analysis, proven=E.REJECTED)


def test_identity_copies_are_one_row():
    proc = Process()
    copy = (ARENA + 0x9000, proc.static + proc.public)
    analysis = E.analyze(proc.memory())
    assert len(rows(analysis, "static-private")) == 1
    with_copy = E.Memory([(ARENA, bytes(proc.mem[:0x9000])), copy,
                          (ARENA + 0x9040, bytes(proc.mem[0x9040:]))])
    (identity,) = rows(E.analyze(with_copy), "static-private")
    assert identity.addresses == [DEVICE + 136, ARENA + 0x9000]


def test_transport_keys_are_reported_but_never_proven():
    proc = Process(psk=rand(32))
    proc.initiation_created()
    analysis = E.analyze(proc.memory())
    transport = rows(analysis, "send") + rows(analysis, "receive")
    assert {(r.kind, r.key) for r in transport} == {("send", proc.send), ("receive", proc.recv)}
    assert all(r.proven == E.UNVERIFIED and E.TRANSPORT_NOTE in r.detail for r in transport)
    assert {r.addresses[0] for r in transport} == {SEND_KEY_VA, RECV_KEY_VA}
    assert all(r.slot == "current" and r.local_index == 0xAABBCCDD for r in transport)


def test_psk_is_bound_only_to_a_proven_peer_of_a_trusted_handshake():
    psk = rand(32)
    analysis = E.analyze(Process(psk=psk).memory())
    (row,) = rows(analysis, "preshared")
    assert row.proven == E.BOUND_PSK and row.key == psk


def test_psk_of_an_untrusted_handshake_is_unverified():
    """No Peer.device back-pointer: the adjacency fallback proves the peer, not the PSK."""
    proc = Process(psk=rand(32), device_pointer=False)
    analysis = E.analyze(proc.memory())
    (peer,) = rows(analysis, "peer-public")
    assert peer.proven == E.PROVEN_DH and peer.locator == "adjacency"
    (row,) = rows(analysis, "preshared")
    assert row.proven == E.UNVERIFIED and "untrusted" in row.detail
    assert not rows(analysis, "send") and not rows(analysis, "ephemeral-private")
    assert not rows(E.analyze(proc.memory(), adjacency_fallback=False), "peer-public")


def test_tampered_precomputed_is_rejected_and_its_psk_unverified():
    proc = Process(psk=rand(32))
    proc.handshake_put(232, rand(32))
    analysis = E.analyze(proc.memory())
    (peer,) = rows(analysis, "peer-public")
    assert peer.proven == E.REJECTED and peer.locator == "device_backpointer"
    (psk,) = rows(analysis, "preshared")
    assert psk.proven == E.UNVERIFIED and not rows(analysis, "send")
    assert rows(analysis, "static-private")[0].proven == E.PROVEN_ID


def test_device_with_a_forged_public_key_is_rejected():
    """The Device copy is tampered; an intact copy elsewhere still proves the key."""
    proc = Process()
    proc.put(ARENA + 0x9000, proc.static + proc.public)     # intact stack/heap copy
    proc.put(DEVICE + 168, rand(32))
    analysis = E.analyze(proc.memory())
    assert rows(analysis, "static-private", E.PROVEN_ID)[0].addresses == [ARENA + 0x9000]
    (rejected,) = rows(analysis, "static-private", E.REJECTED)
    assert rejected.addresses == [DEVICE + 136]
    (peer,) = rows(analysis, "peer-public")
    assert peer.proven == E.PROVEN_DH and peer.locator == "adjacency"


def test_untrusted_adjacency_hit_never_reads_a_device_conflict():
    """R2-4: a bare adjacency hit (no Peer shape, no mac1 key) whose qword at ``hs_device``
    lands on an unrelated struct holding the private key must not yield ``rejected``."""
    static = private()
    public = x25519.public_key(static)
    while True:
        remote = bytearray(rand(32))
        remote[31] &= 0x3F
        remote = bytes(remote)
        if E.high_entropy(remote):
            break
    mem = bytearray(0x4000)
    mem[0x100:0x140] = static + public                         # stack copy of the identity
    mem[0x1000:0x1020] = remote                                # adjacency: remote ...
    mem[0x1040:0x1060] = x25519.scalarmult(static, remote)     # ... and DH(static, remote) @+64
    mem[0x2000 + 136:0x2000 + 200] = static + b"\x11" * 32     # unrelated struct, not a Device
    mem[0x1000 + 160:0x1000 + 168] = struct.pack("<Q", ARENA + 0x2000)
    analysis = E.analyze(E.Memory([(ARENA, bytes(mem))]))
    assert [h.trusted for h in analysis.handshakes] == [False]
    assert not rows(analysis, proven=E.REJECTED)
    assert rows(analysis, "peer-public")[0].proven == E.PROVEN_DH


def test_peer_ending_a_segment_keeps_its_trusted_status():
    """R2-x: the O_mac1 window of a real Peer runs past its segment end; the readable part
    still holds the mac1 key, so the back-pointer handshake stays trusted."""
    proc = Process(psk=rand(32))
    cut = PEER + 576 + 32 - ARENA                    # segment ends right after the mac1 key
    rest = 0x3000
    memory = E.Memory([(ARENA, bytes(proc.mem[:cut])), (ARENA + rest, bytes(proc.mem[rest:]))])
    analysis = E.analyze(memory)
    (peer,) = rows(analysis, "peer-public")
    assert peer.proven == E.PROVEN_DH and peer.locator == "device_backpointer"
    assert rows(analysis, "preshared")[0].proven == E.BOUND_PSK
    assert {r.kind for r in rows(analysis, proven=E.UNVERIFIED)} == {"send", "receive"}


def test_initiation_created_proves_the_local_ephemeral():
    proc = Process()
    ephemeral = proc.initiation_created()
    (row,) = rows(E.analyze(proc.memory()), "ephemeral-private")
    assert row.proven == E.PROVEN_CK and row.key == ephemeral


def test_response_created_proves_ephemeral_and_psk():
    proc = Process(psk=rand(32))
    ephemeral = proc.response_created()
    analysis = E.analyze(proc.memory())
    assert [(r.proven, r.key) for r in rows(analysis, "ephemeral-private")] == [
        (E.PROVEN_CK, ephemeral)]
    assert [(r.proven, r.key) for r in rows(analysis, "preshared")] == [(E.PROVEN_CK, proc.psk)]


def test_wrong_chaining_key_leaves_the_ephemeral_unverified():
    proc = Process()
    proc.initiation_created()
    proc.handshake_put(64, rand(32))
    (row,) = rows(E.analyze(proc.memory()), "ephemeral-private")
    assert row.proven == E.UNVERIFIED


def test_small_order_peer_and_zeroed_precompute_never_prove():
    proc = Process()
    proc.handshake_put(168, bytes(32))
    proc.handshake_put(232, bytes(32))
    analysis = E.analyze(proc.memory())
    assert not rows(analysis, "peer-public") and not rows(analysis, proven=E.REJECTED)


def test_other_device_back_pointers_never_surface_as_rejections():
    """A ``*Device`` qword in a closure with Peer-shaped random bytes around it is not a Peer:
    state/isRunning/keypair slots fit (zeros) and the keys are high entropy, but no mac1 key."""
    proc = Process()
    proc.put(ARENA + 0xA000, rand(0x200))
    proc.put(ARENA + 0xA000 + 0x100, struct.pack("<Q", DEVICE))
    analysis = E.analyze(proc.memory())
    assert len(rows(analysis, "peer-public")) == 1 and not rows(analysis, proven=E.REJECTED)


def test_nothing_in_random_memory():
    analysis = E.analyze(E.Memory([(ARENA, rand(1 << 16))]))
    assert analysis.rows == [] and analysis.handshakes == []


def _adjacency_reference(memory, identity, budget):
    """The per-identity, every-offset scan the single-pass search must equal."""
    found, tried = [], 0
    for start, data in memory.segments:
        for offset in range((-start) % 8, len(data) - 96 + 1, 8):
            remote, shared = data[offset:offset + 32], data[offset + 64:offset + 96]
            if remote[31] & 0x80 or not E.high_entropy(remote) or not E.high_entropy(shared):
                continue
            tried += 1
            if tried > budget:
                return found
            if x25519.dh_consistency(identity.private, remote, shared):
                found.append(start + offset)
    return found


@pytest.mark.parametrize("budget", [10 ** 6, 3])
def test_adjacency_search_tests_every_identity_in_one_exact_pass(budget):
    """Mostly-zero memory (the block skip), handshakes straddling a block edge, two identities,
    random filler, and the candidate budget: equal to a naive per-identity scan."""
    mem = bytearray(0x6000)
    ids = []
    for at in (0x0FC8, 0x2FF0, 0x4800):          # remote/shared straddle 4 KiB block edges
        priv = private()
        identity = E.Identity(priv, x25519.public_key(priv))
        peer = x25519.public_key(private())
        mem[at:at + 32] = peer
        mem[at + 64:at + 96] = x25519.scalarmult(priv, peer)
        ids.append(identity)
    mem[0x5100:0x5900] = rand(0x800)
    memory = E.Memory([(ARENA + 8, bytes(mem))])  # segment start 8-aligned, block edges shifted
    found = E.find_adjacency_handshakes(memory, ids[:2], budget=budget)
    expected = sorted((va, i) for i, identity in enumerate(ids[:2])
                      for va in _adjacency_reference(memory, identity, budget))
    assert [(h.address, ids.index(h.identity)) for h in found] == expected
    if budget > 3:
        assert len(found) == 2 and all(h.dh and not h.trusted for h in found)


def test_process_names():
    assert E.is_wireguard_process("wireguard-go") and E.is_wireguard_process("tailscaled")
    assert E.is_wireguard_process("com.wireguard.a") and not E.is_wireguard_process("sshd")


# --------------------------------------------------------------------------- plugin under vol


def _vol():
    beside = Path(sys.executable).with_name("vol")
    found = str(beside) if beside.is_file() else shutil.which("vol")
    return found


def _synthetic_msl(proc, tmp_path):
    flat = tmp_path / "wg.bin"
    flat.write_bytes(bytes(proc.mem))
    maps = tmp_path / "wg.maps"
    maps.write_text("%x-%x rw-p 00000000 00:00 0 [heap]\n" % (ARENA, ARENA + len(proc.mem)))
    from memdiver.msl.importer import import_regioned_raw
    out = tmp_path / "wg.msl"
    import_regioned_raw(flat, maps, out, pid=4242)
    return out


def _run_vol(msl, tmp_path, *args):
    vol = _vol()
    if vol is None:
        pytest.skip("no vol executable beside this interpreter or on PATH")
    out = tmp_path / ("out-%d" % len(list(tmp_path.glob("out-*"))))
    cache = tmp_path / "cache"
    out.mkdir()
    cache.mkdir(exist_ok=True)
    proc = subprocess.run([vol, "-q", "-r", "json", "--offline", "--cache-path", str(cache),
                           "-p", str(REPO / "vol3plugins"), "-f", str(msl), "-o", str(out),
                           "memdiver.wireguard_go.WireGuardGo", *args],
                          capture_output=True, text=True, timeout=600, cwd=str(out))
    assert proc.returncode == 0, proc.stderr[-3000:]
    return json.loads(proc.stdout[proc.stdout.index("["):]), out


def _b64(data):
    return base64.b64encode(data).decode()


def test_plugin_rows_and_exports_on_a_synthetic_msl(tmp_path):
    proc = Process(psk=rand(32))
    ephemeral = proc.initiation_created()
    msl = _synthetic_msl(proc, tmp_path)
    table, _ = _run_vol(msl, tmp_path)
    proven = {(r["Kind"], r["Proven"]) for r in table}
    assert ("static-private", "oracle:x25519-pubkey") in proven
    assert ("peer-public", "oracle:x25519-dh-consistency") in proven
    assert ("preshared", "bound:peer-handshake") in proven
    assert ("ephemeral-private", "oracle:noise-chaining-key") in proven
    assert {r["Proven"] for r in table if r["Kind"] in ("send", "receive")} == {"unverified"}
    assert {r["Scope"] for r in table} == {"msl:4242"}

    _, out = _run_vol(msl, tmp_path, "--export", "keylog")
    keylog = (out / "wireguard_go.keylog").read_text().splitlines()
    assert "LOCAL_STATIC_PRIVATE_KEY = " + _b64(proc.static) in keylog
    assert "REMOTE_STATIC_PUBLIC_KEY = " + _b64(proc.peer_public) in keylog
    at = keylog.index("LOCAL_EPHEMERAL_PRIVATE_KEY = " + _b64(ephemeral))
    assert keylog[at + 1] == "PRESHARED_KEY = " + _b64(proc.psk)
    transport = json.loads((out / "wireguard_go.wg-transport.json").read_text())
    assert transport["keypairs"] and all(e["send_key"] is None and e["recv_key"] is None
                                         for e in transport["keypairs"])
    assert _b64(proc.send) not in (out / "wireguard_go.wg-transport.json").read_text()

    _, out = _run_vol(msl, tmp_path, "--export", "showconf")
    conf = (out / "wireguard_go.4242.0.conf").read_text()
    assert "PrivateKey = " + _b64(proc.static) in conf and "ListenPort = 51820" in conf
    assert "PresharedKey = " + _b64(proc.psk) in conf

    _, out = _run_vol(msl, tmp_path, "--export", "json")
    document = json.loads((out / "wireguard_go.json").read_text())
    exported = {r["kind"]: r for r in document[0]["rows"]}
    assert exported["static-private"]["key_hex"] == proc.static.hex()
    assert exported["send"]["key_hex"] is None                 # unverified: no key bytes


def test_unbound_psk_stays_out_of_showconf(tmp_path):
    proc = Process(psk=rand(32), device_pointer=False)
    msl = _synthetic_msl(proc, tmp_path)
    _, out = _run_vol(msl, tmp_path, "--export", "showconf")
    conf = (out / "wireguard_go.4242.0.conf").read_text()
    assert "PublicKey = " + _b64(proc.peer_public) in conf
    assert "PresharedKey" not in conf
    _, out = _run_vol(msl, tmp_path, "--export", "showconf", "--export-unverified")
    assert "PresharedKey = " + _b64(proc.psk) in (out / "wireguard_go.4242.0.conf").read_text()


# --------------------------------------------------------------------------- corpus (gated)


@pytest.mark.parametrize("session", corpus.sessions() or [None],
                         ids=lambda s: "%s-%s" % (s[0].name, s[1]) if s else "no-corpus")
def test_every_corpus_dump_proves_the_ground_truth_keys(session):
    if session is None:
        pytest.skip("%s not set or holds no wireguard-go run" % corpus.CORPUS_ENV)
    run, role = session
    truth = corpus.ground_truth(run, role)
    direction_of = _keylog_directions(run, role)
    proven_keys = set()
    assert x25519.public_key(truth["static_private"]) == truth["static_public"]
    for dump in corpus.dumps(run, role):
        analysis = E.analyze(E.Memory(corpus.load_segments(dump)))
        where = (run.name, role, corpus.phase(dump))
        assert [r.key for r in rows(analysis, "static-private", E.PROVEN_ID)] == [
            truth["static_private"]], where
        assert [(r.key, r.locator) for r in rows(analysis, "peer-public", E.PROVEN_DH)] == [
            (truth["peer_public"], "device_backpointer")], where
        assert not rows(analysis, proven=E.REJECTED), where
        transport = rows(analysis, "send") + rows(analysis, "receive")
        assert all(r.proven in (E.UNVERIFIED, E.PROVEN_PKT) and r.key in truth["transport"]
                   for r in transport), where
        proven = [r for r in transport if r.proven == E.PROVEN_PKT]
        assert all(direction_of[r.key] == r.kind for r in proven), where
        if corpus.phase(dump) in PRE_KEY_PHASES:
            assert not proven, where
        proven_keys |= {r.key for r in proven}
        for row in rows(analysis, "ephemeral-private", E.PROVEN_CK):
            assert row.key in truth["ephemerals"], where
    assert len(proven_keys) == 4, (run.name, role)   # SEND/RECV of both epochs


PRE_KEY_PHASES = {"pre_handshake_start", "post_handshake_start", "pre_keys_installed",
                  "post_keys_installed"}


def _keylog_directions(run, role):
    """``{transport key: "send" | "receive"}`` from the keylog's ``WG_SEND/RECV_KEY_*`` names."""
    found = {}
    for line in corpus.keylog_path(run, role).read_text().splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2].startswith(("WG_SEND_KEY_", "WG_RECV_KEY_")):
            found[bytes.fromhex(parts[3])] = "send" if "_SEND_" in parts[2] else "receive"
    return found


# --------------------------------------------------------------------------- O_pkt (packet residue)

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305  # noqa: E402

from memdiver.vol3plugins.linux.secrets import residue_proof  # noqa: E402

LOCAL_INDEX, REMOTE_INDEX = 0xAABBCCDD, 0x01020304   # Process's Keypair.localIndex/remoteIndex
POOL = ARENA + 0x100000                                # a separate segment of 4 KiB pool buffers


def ipv4_packet(total=84):
    """An IPv4 packet of ``total`` bytes with a valid header checksum."""
    header = bytearray(struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0x4242, 0x4000, 64, 1, 0,
                                   bytes([10, 9, 0, 1]), bytes([10, 9, 0, 2])))
    words = sum(struct.unpack(">10H", bytes(header)))
    while words >> 16:
        words = (words & 0xFFFF) + (words >> 16)
    header[10:12] = struct.pack(">H", ~words & 0xFFFF)
    return bytes(header) + bytes(range(total - 20))


def sealed(key, index, counter, form):
    """A data message to ``index`` sealed with ``cryptography``'s ChaCha20Poly1305, as it
    stays in memory: ``ciphertext`` (on the wire), ``plaintext`` (decrypted in place) or
    ``keepalive``."""
    header = b"\x04\x00\x00\x00" + struct.pack("<IQ", index, counter)
    plain = b"" if form == "keepalive" else ipv4_packet()
    plain += bytes(-len(plain) % 16)
    out = ChaCha20Poly1305(key).encrypt(bytes(4) + struct.pack("<Q", counter), plain, None)
    return header + (plain if form == "plaintext" else out[:-16]) + out[-16:]


def pool(*messages):
    """``(va, bytes)``: each message at the start of its own 4 KiB buffer."""
    data = bytearray(0x1000 * len(messages))
    for n, message in enumerate(messages):
        data[n * 0x1000:n * 0x1000 + len(message)] = message
    return POOL, bytes(data)


def transport(analysis):
    return {r.kind: r for r in rows(analysis, "send") + rows(analysis, "receive")}


def test_needle_is_the_data_message_prefix_of_the_receiver_index():
    assert residue_proof.wireguard_needle(0x157A4FF5) == bytes.fromhex("04000000f54f7a15")
    keypair = E.Keypair("current", 0, (1, b"s" * 32), (2, b"r" * 32), True, 7, 9)
    assert (keypair.index("recv"), keypair.index("send")) == (7, 9)  # local proves recv
    assert keypair.key("send") == b"s" * 32 and keypair.present() == ["recv", "send"]


def test_receive_key_proven_by_ciphertext_send_left_unverified():
    proc = Process()
    analysis = E.analyze(proc.memory([pool(sealed(proc.recv, LOCAL_INDEX, 3, "ciphertext"))]))
    found = transport(analysis)
    assert found["receive"].proven == E.PROVEN_PKT and found["send"].proven == E.UNVERIFIED
    label = "O_pkt(recv); send:unverified (no packet residue found)"
    assert all(r.detail.startswith(label) for r in found.values())
    assert "ciphertext counter=3 va=0x%x copies=1" % POOL in found["receive"].detail
    assert E.TRANSPORT_NOTE in found["send"].detail
    assert analysis.stats["packet-residue"] == {
        "search": "receiver-index", "receiver-indices": 2, "needle-hits": 1, "proven": 1,
        "keys": 2}


def test_both_directions_proven_in_every_form_with_duplicates():
    proc = Process()
    messages = [sealed(proc.send, REMOTE_INDEX, 5, "keepalive"),
                sealed(proc.recv, LOCAL_INDEX, 7, "plaintext"),
                sealed(proc.recv, LOCAL_INDEX, 7, "plaintext"),     # a duplicate copy
                sealed(proc.recv, LOCAL_INDEX, 8, "ciphertext")]
    analysis = E.analyze(proc.memory([pool(*messages)]))
    found = transport(analysis)
    assert {r.proven for r in found.values()} == {E.PROVEN_PKT}
    assert all(r.detail.startswith("O_pkt(recv+send); ") for r in found.values())
    (keypair,) = analysis.handshakes[0].keypairs
    assert E.keypair_status(keypair) == "proven"
    assert keypair.packets["send"]["form"] == "keepalive" and keypair.packets["send"]["copies"] == 1
    recv = keypair.packets["recv"]
    assert (recv["form"], recv["counter"], recv["va"], recv["copies"]) == (
        "plaintext", 7, POOL + 0x1000, 3)                     # lowest VA, every verifying hit
    assert recv["receiver_index"] == LOCAL_INDEX and recv["search"] == E.SEARCH_INDEX


def test_non_verifying_hits_never_prove_and_never_reject():
    proc = Process()
    garbage = b"\x04\x00\x00\x00" + struct.pack("<IQ", LOCAL_INDEX, 1) + rand(200)
    swapped = sealed(proc.send, LOCAL_INDEX, 2, "ciphertext")   # wrong key for this index
    reused = bytearray(sealed(proc.recv, LOCAL_INDEX, 3, "ciphertext"))
    reused[-1] ^= 1                                               # buffer reused: tag broken
    analysis = E.analyze(proc.memory([pool(garbage, swapped, bytes(reused))]))
    found = transport(analysis)
    assert {r.proven for r in found.values()} == {E.UNVERIFIED}
    assert not rows(analysis, proven=E.REJECTED)
    assert all(r.detail.startswith("unverified: no packet residue found") for r in found.values())
    assert analysis.stats["packet-residue"]["needle-hits"] == 3


def test_send_key_is_proven_only_through_the_remote_index():
    proc = Process()
    analysis = E.analyze(proc.memory([pool(sealed(proc.send, LOCAL_INDEX, 4, "keepalive"))]))
    assert {r.proven for r in transport(analysis).values()} == {E.UNVERIFIED}
    analysis = E.analyze(proc.memory([pool(sealed(proc.send, REMOTE_INDEX, 4, "keepalive"))]))
    assert transport(analysis)["send"].proven == E.PROVEN_PKT


def test_opt_out_leaves_every_transport_key_unverified_and_other_rows_unchanged():
    proc = Process(psk=rand(32))
    proc.initiation_created()
    memory = proc.memory([pool(sealed(proc.send, REMOTE_INDEX, 1, "ciphertext"),
                               sealed(proc.recv, LOCAL_INDEX, 1, "ciphertext"))])
    searched, skipped = E.analyze(memory), E.analyze(memory, packet_residue=False)
    assert {r.proven for r in transport(searched).values()} == {E.PROVEN_PKT}
    assert {r.proven for r in transport(skipped).values()} == {E.UNVERIFIED}
    assert all(r.detail.startswith("unverified: " + E.NOT_SEARCHED)
               for r in transport(skipped).values())
    assert "packet-residue" not in skipped.stats and not skipped.packets_searched

    def others(analysis):
        return [r.as_dict() for r in analysis.rows if r.kind not in ("send", "receive")]

    assert others(searched) == others(skipped)


def test_unknown_index_falls_back_to_the_site_scan():
    proc = Process()
    proc.put(KEYPAIR + 1104, bytes(8))                       # localIndex = remoteIndex = 0
    analysis = E.analyze(proc.memory([pool(sealed(proc.recv, LOCAL_INDEX, 9, "ciphertext"))]))
    found = transport(analysis)
    assert found["receive"].proven == E.PROVEN_PKT and found["send"].proven == E.UNVERIFIED
    assert "(site-scan)" in found["receive"].detail
    assert analysis.stats["packet-residue"]["search"] == E.SEARCH_SITES


def test_keypair_labels_are_stable():
    keypair = E.Keypair("current", 0, (1, b"s" * 32), (2, b"r" * 32), True, 7, 9)
    assert E.keypair_label(keypair, True) == "unverified: no packet residue found"
    assert E.keypair_label(keypair, False) == "unverified: " + E.NOT_SEARCHED
    keypair.packets["send"] = {}
    assert E.keypair_label(keypair, True) == (
        "O_pkt(send); recv:unverified (no packet residue found)")
    assert E.keypair_status(keypair) == E.UNVERIFIED
    keypair.packets["recv"] = {}
    assert E.keypair_label(keypair, True) == "O_pkt(recv+send)"
    assert E.keypair_status(keypair) == "proven"
    only_send = E.Keypair("next", 0, (1, b"s" * 32), None, False, 7, 9)
    only_send.packets["send"] = {}
    assert E.keypair_label(only_send, True) == "O_pkt(send)"
    assert E.keypair_status(only_send) == "proven"


def _residue_msl(proc, tmp_path, *messages):
    """The synthetic process with the messages in 4 KiB buffers inside its own heap."""
    for n, message in enumerate(messages):
        proc.put(ARENA + 0xA000 + n * 0x1000, message)
    return _synthetic_msl(proc, tmp_path)


def test_plugin_proves_transport_keys_and_exports_them(tmp_path):
    proc = Process()
    msl = _residue_msl(proc, tmp_path, sealed(proc.recv, LOCAL_INDEX, 2, "ciphertext"))
    table, _ = _run_vol(msl, tmp_path)
    verdicts = {r["Kind"]: r for r in table if r["Kind"] in ("send", "receive")}
    assert verdicts["receive"]["Proven"] == "oracle:packet-residue"
    assert verdicts["send"]["Proven"] == "unverified"
    assert verdicts["receive"]["Detail"].startswith(
        "O_pkt(recv); send:unverified (no packet residue found); recv: ciphertext counter=2 "
        "va=0x%x copies=1" % (ARENA + 0xA000))

    _, out = _run_vol(msl, tmp_path, "--export", "keylog")
    (entry,) = json.loads((out / "wireguard_go.wg-transport.json").read_text())["keypairs"]
    assert (entry["recv_key"], entry["send_key"]) == (_b64(proc.recv), None)
    assert (entry["recv_status"], entry["send_status"]) == ("proven", "unverified")
    assert entry["status"] == "unverified" and entry["send_evidence"] is None
    assert entry["verified"] == "O_pkt(recv); send:unverified (no packet residue found)"
    evidence = entry["recv_evidence"]
    assert (evidence["form"], evidence["counter"], evidence["va"], evidence["copies"]) == (
        "ciphertext", 2, ARENA + 0xA000, 1)

    _, out = _run_vol(msl, tmp_path, "--export", "keylog", "--export-unverified")
    (entry,) = json.loads((out / "wireguard_go.wg-transport.json").read_text())["keypairs"]
    assert (entry["recv_key"], entry["send_key"]) == (_b64(proc.recv), _b64(proc.send))

    _, out = _run_vol(msl, tmp_path, "--export", "json")
    exported = {r["kind"]: r for r in json.loads((out / "wireguard_go.json").read_text())[0]["rows"]}
    assert exported["receive"]["key_hex"] == proc.recv.hex()
    assert exported["send"]["key_hex"] is None


def test_plugin_opt_out_skips_packet_residue(tmp_path):
    proc = Process()
    msl = _residue_msl(proc, tmp_path, sealed(proc.recv, LOCAL_INDEX, 2, "ciphertext"),
                       sealed(proc.send, REMOTE_INDEX, 3, "keepalive"))
    table, _ = _run_vol(msl, tmp_path)
    assert {r["Proven"] for r in table if r["Kind"] in ("send", "receive")} == {
        "oracle:packet-residue"}
    skipped, out = _run_vol(msl, tmp_path, "--no-packet-residue", "--export", "keylog")
    assert {r["Proven"] for r in skipped if r["Kind"] in ("send", "receive")} == {"unverified"}
    (entry,) = json.loads((out / "wireguard_go.wg-transport.json").read_text())["keypairs"]
    assert entry["send_key"] is None and entry["recv_key"] is None
    assert entry["verified"] == "unverified: " + E.NOT_SEARCHED

    def others(table):
        return [r for r in table if r["Kind"] not in ("send", "receive")]

    assert others(table) == others(skipped)


def test_quick_report_and_export_collision(tmp_path):
    vol = _vol()
    if vol is None:
        pytest.skip("vol executable unavailable")
    process = Process(psk=b"p" * 32)
    sample = _residue_msl(process, tmp_path, sealed(process.recv, LOCAL_INDEX, 2, "ciphertext"))
    command = [vol, "-q", "--offline", "--cache-path", str(tmp_path),
               "-p", str(REPO / "vol3plugins"), "-f", str(sample), "-o", str(tmp_path),
               "memdiver.wireguard_go", "--export", "keylog"]
    brief = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    detailed = subprocess.run(command + ["--details"], capture_output=True, text=True,
                              check=True).stdout
    assert "Peer pairs:       0" in brief
    assert "1 process analyzed" in brief or "1 wireguard-go process" in brief
    assert "1 verified record," in brief
    assert "Transport keys:\n" not in brief
    assert "Preshared key:\n" not in brief
    assert _b64(process.static) not in brief
    assert "1/2 packet-verified" in brief
    assert "To export, add" not in brief
    assert "Exported: keylog (" + str(tmp_path / "wireguard_go.keylog") + ")" in brief
    assert "Recovered material" in detailed
    assert "Value (Base64)" in detailed
    assert _b64(process.static) in detailed
    assert "Packet evidence" in detailed
    assert "receiver-index" in detailed
    skipped = subprocess.run(command[:-2] + ["--details", "--no-packet-residue"],
                             capture_output=True, text=True, check=True).stdout
    assert "Packet evidence\n\n  None reported" in skipped
    assert skipped.rstrip().endswith("Use -o out before the plugin name to choose the output directory.")
    assert "To export, add --export keylog" in skipped
    assert "Exported: keylog (" + str(tmp_path / "wireguard_go-1.keylog") + ")" in detailed
    assert (tmp_path / "wireguard_go-1.keylog").is_file()


def test_empty_quick_report():
    from memdiver.vol3plugins.memdiver import wireguard_go_text

    for details in (False, True):
        lines = wireguard_go_text.report([], details)
        assert any("Material records: 0" in line for line in lines)
        assert "Packet oracle" not in lines
