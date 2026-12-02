"""``KeyRow.context``: the per-process derivation context the c2s and s2c rows of one session
share (so a view can group them), on the synthetic fixtures of each tier. The rows' details
must stay what they were (the context is a field of its own, never rendered into them).
"""
from memdiver.vol3plugins.linux.secrets import ssh_kdf
from memdiver.vol3plugins.memdiver import ssh_engine as E
from tests import test_vol3plugins_memdiver_ssh as S
from tests import test_vol3plugins_memdiver_ssh_dropbear_ctr as DB
from tests import test_vol3plugins_memdiver_ssh_paramiko as P


def test_keyrow_context_defaults_to_empty_and_is_exported():
    row = E.KeyRow("x", "C", "?", "key", "aes128", b"\1" * 16, [], E.UNVERIFIED, "d")
    assert row.context == "" and row.as_dict()["context"] == ""
    row = E.KeyRow("x", "C", "?", "key", "aes128", b"\1" * 16, [], E.UNVERIFIED, "d",
                   context="H 0x10")
    assert row.as_dict()["context"] == "H 0x10"


def test_tier_a_context_is_the_h_address_else_the_first_located_field():
    assert E.tier_a_context({"K": 0x20, "H": 0x10}) == "H 0x10"
    assert E.tier_a_context({"sessionId": 0x30, "h": 0x10, "k": 0x54}) == "h 0x10"
    assert E.tier_a_context({}) == ""


def test_tier_a_libssh_rows_share_the_h_address():
    k_raw, h = S.low_bit(32), S.rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_raw), h, h, 64, "sha256")
    heap = S._libssh_heap(k_raw, h, d)
    proven = S._rows(E.analyze(heap.memory(), "client"), tier="A", proven=E.PROVEN)
    assert {r.direction for r in proven} == {"c2s", "s2c"}
    assert {r.context for r in proven} == {"H 0x%x" % (heap.base + 0xA40)}
    assert all("H 0x%x" % (heap.base + 0xA40) in r.detail for r in proven)


def test_tier_a_go_rows_share_the_h_address():
    heap = S.Heap()
    k_enc, h = ssh_kdf.encode_mpint(S.high_bit(32)), S.rand(32)
    d = ssh_kdf.derive_all(k_enc, h, h, 64, "sha256")
    h_va, k_va = heap.put(0x1000, h), heap.put(0x2000, k_enc)
    heap.put(0x4000, S.struct.pack("<16Q", h_va, 32, 32, k_va, len(k_enc), 48,
                                   heap.base + 0x3000, 51, 64, heap.base + 0x3100, 83, 96, 5,
                                   h_va, 32, 32))
    heap.put(0x5000, d["C"][32:] + d["C"][:32])
    heap.put(0x5200, d["D"][32:] + d["D"][:32])
    rows = S._rows(E.analyze(heap.memory(), "client"), tier="A")
    assert {r.direction for r in rows} == {"c2s", "s2c"}
    assert {r.context for r in rows} == {"H 0x%x" % h_va}


def test_tier_a_wolfssh_rows_use_the_first_located_field():
    heap = S.Heap(1 << 15)
    k_raw, h = S.high_bit(32), S.rand(32)
    d = ssh_kdf.derive_all(ssh_kdf.encode_mpint(k_raw), h, h, 64, "sha256")
    layout = (h + S.rand(32) + S.struct.pack("<I", 32) + k_raw + S.rand(1028 - 32)
              + S.struct.pack("<I", 32) + h + S.rand(32) + S.struct.pack("<I", 32)
              + d["A"][:16] + b"\x10" + d["C"][:32] + b"\x20" + d["E"][:32])
    h_va = heap.put(0x1000, layout)
    rows = S._rows(E.analyze(heap.memory(), "client"), tier="A", proven=E.PROVEN)
    assert rows and {r.context for r in rows} == {"h 0x%x" % h_va}


def test_tier_b_rows_share_the_newkeys_array_of_their_session():
    heap, _d = S._openssh_heap(k_resident=False)
    rows = S._rows(E.analyze(heap.memory(), "ssh"), tier="B")
    assert {r.direction for r in rows} == {"c2s", "s2c"}
    assert {r.context for r in rows} == {"newkeys[] 0x%x" % (heap.base + 0x2000)}
    assert all("context" not in r.detail and "newkeys[]" not in r.detail for r in rows)


def test_tier_b_without_the_newkeys_array_falls_back_to_openssh():
    heap, _d = S._openssh_heap(k_resident=False)
    heap.put(0x2000, S.rand(16))                               # newkeys[MODE_MAX] gone
    rows = S._rows(E.analyze(heap.memory(), "ssh"), tier="B")
    assert rows and {r.context for r in rows} == {"openssh"}


def test_tier_a_openssh_resident_k_rows_share_the_h_address():
    heap, _d = S._openssh_heap(k_resident=True)
    proven = S._rows(E.analyze(heap.memory(), "ssh"), tier="A", proven=E.PROVEN)
    assert {r.letter for r in proven} == {"C", "D"}
    assert len({r.context for r in proven}) == 1 and proven[0].context.startswith("H 0x")


def _dropbear_chacha_heap():
    heap = S.Heap(1 << 15)
    recv, trans = S.rand(64), S.rand(64)
    for at, key in ((0x1000, recv), (0x1000 + E.DROPBEAR_DIRECTIONAL, trans)):
        heap.put(at, S._chacha_state(key[:32]) + S._chacha_state(key[32:]))
    return heap


def test_tier_c_dropbear_chacha_in_address_order_share_the_recv_key_context():
    heap = _dropbear_chacha_heap()
    rows = S._rows(E.analyze(heap.memory(), "dropbear"), tier="C")
    keys = heap.base + 0x1000 - E.DROPBEAR_CIPHER_STATE
    assert {r.direction for r in rows} == {"c2s", "s2c"}
    assert {r.context for r in rows} == {"key_context 0x%x" % keys}


def test_tier_c_dropbear_chacha_anchored_on_ses_keys_share_the_key_context():
    heap = _dropbear_chacha_heap()
    keys = heap.base + 0x1000 - E.DROPBEAR_CIPHER_STATE
    heap.put(0x6000, S.struct.pack("<Q", keys))                # ses.keys
    analysis = E.analyze(heap.memory(), "dropbear")
    rows = S._rows(analysis, tier="C")
    assert all("(ses.keys)" in r.detail for r in rows)
    assert {r.direction for r in rows} == {"c2s", "s2c"}
    assert {r.context for r in rows} == {"key_context 0x%x" % keys}


def test_tier_c_lone_chacha_pairs_fall_back_per_process():
    pairs = [(0x1000, b"", "libtomcrypt"), (0x5000, b"", "openssh-chacha_ctx")]
    assert E.chacha_contexts(pairs, {}, "address order") == {0x1000: "dropbear",
                                                           0x5000: "openssh"}


def test_tier_c_dropbear_ctr_halves_share_the_key_context():
    rows = DB.session_rows(DB.dropbear_heap())
    assert {(r.direction, r.kind) for r in rows} == {("c2s", "key"), ("c2s", "mac"),
                                                     ("s2c", "key"), ("s2c", "mac")}
    assert {r.context for r in rows} == {"key_context 0x%x" % (DB.BASE + DB.KEYS)}


def test_unbound_aes_rows_have_no_context():
    rows = DB.session_rows(DB.dropbear_heap(anchors=()))
    assert rows and {r.context for r in rows} == {""}


def test_peer_bound_rows_carry_the_peer_proofs_context():
    peer, d = P._libssh_peer()
    memory, server = P._keyless_server(d)
    (peer_context,) = {r.context for r in peer.rows if r.tier == "A"}
    assert peer_context.startswith("H 0x")
    bound, _reads = P._bind([(11587, peer), (11578, server)], [None, memory])
    assert bound == 3
    assert {r.context for r in server.rows} == {"peer 11587 %s" % peer_context}
    assert all(r.context not in r.detail for r in server.rows)
