"""``vol3plugins/memdiver/gocryptfs_engine``: gocryptfs keys via Go itabs, proven on a vault.

The Go module (pcHeader, types, itabs, moduledata) comes from ``tests/_go_itab_fixtures.py``;
the heap run is rebuilt here with gocryptfs-like objects behind the interface values: an
``*aes.gcmAsm`` whose ``ks`` slice points at an AES-256 encryption schedule, an XChaCha key
object, an ``*aes.aesCipherGCM`` (enc + dec slices), inline (Go 1.24-like) and two-hop
(generic ``cipher.gcm``) variants, and decoys. Vaults are sealed by the independent
``tests/_oracle_gocryptfs_fixtures.py`` helpers.
"""
import ast
import os
import struct
from pathlib import Path

import pytest

from memdiver.vol3plugins.linux.secrets import aes
from memdiver.vol3plugins.memdiver import go_itab as gi
from memdiver.vol3plugins.memdiver import gocryptfs_engine as ge
from tests._go_itab_fixtures import DATA, HEAP, RUN_SIZE, build_go_process
from tests._oracle_gocryptfs_fixtures import (
    FEATURE_FLAGS, conf_json, encrypt_file, encrypt_name_ref)

pytest.importorskip("cryptography")

EME_KEY = bytes(range(0x40, 0x60))
GCM_KEY = bytes(range(0x80, 0xA0))
XCHACHA_KEY = bytes(range(0xC0, 0xE0))
HEAP_SIZE = 0x10000
SLOT = 0x800  # objects are spaced so no data window reaches a neighbour
#: The writable runs: firstmoduledata's data run and the heap.
WRITABLE = [(DATA, DATA + RUN_SIZE), (HEAP, HEAP + HEAP_SIZE)]

ENCODINGS = {
    "enc-natural": aes.expand_key,
    "enc-swapped": lambda key: aes.swap_words(aes.expand_key(key)),
    "dec-natural": lambda key: aes.kernel_key_dec(key, "little"),
}


class _Heap(object):
    def __init__(self):
        self.buf = bytearray(os.urandom(HEAP_SIZE))
        self.next = 0x100
        self.values = []

    def put(self, data):
        va = HEAP + self.next
        self.buf[self.next:self.next + len(data)] = data
        self.next += SLOT
        return va

    def value(self, itab, data_ptr):
        """An interface word pair, 8-aligned, in its own slot."""
        word_va = self.put(struct.pack("<QQ", itab, data_ptr))
        self.values.append(word_va)
        return word_va


def _itab(fixture, concrete):
    return next(va for va, (_, name) in fixture.itabs.items() if name == concrete)


def _gcm_asm(heap, schedule):
    ks = heap.put(schedule)
    return heap.put(struct.pack("<QQQ", ks, 60, 60) + os.urandom(256))


def _aes_cipher(heap, key):
    enc = heap.put(aes.expand_key(key))
    dec = heap.put(aes.kernel_key_dec(key, "little"))
    return heap.put(struct.pack("<QQQQQQ", enc, 60, 60, dec, 60, 60))


def _process(content="aes-gcm", encoding="enc-natural", decoys=True, extra=None):
    """``(memory, writable ranges, fixture)``: the Go module plus a gocryptfs heap."""
    fixture = build_go_process()
    heap = _Heap()
    if content == "aes-gcm":
        heap.value(_itab(fixture, "*aes.gcmAsm"), _gcm_asm(heap, ENCODINGS[encoding](GCM_KEY)))
    else:
        heap.value(_itab(fixture, "*chacha20poly1305.xchacha20poly1305"),
                   heap.put(XCHACHA_KEY + os.urandom(32)))
    heap.value(_itab(fixture, "*aes.aesCipherGCM"), _aes_cipher(heap, EME_KEY))
    if decoys:
        gcm = _itab(fixture, "*aes.gcmAsm")
        heap.value(gcm, _gcm_asm(heap, os.urandom(240)))
        flipped = bytearray(aes.expand_key(os.urandom(32)))
        flipped[100] ^= 0x10
        heap.value(gcm, _gcm_asm(heap, bytes(flipped)))
        heap.value(gcm, heap.put(bytes(64)))
    if extra:
        extra(fixture, heap)
    segments = [(va, data) for va, data in fixture.segments if va != HEAP]
    segments.append((HEAP, bytes(heap.buf)))
    return gi.SegmentMemory(segments), WRITABLE, fixture


def _vault(root, cipher, eme_key=EME_KEY, content_key=None):
    """A cipher dir: conf, diriv, two encrypted names, one content file."""
    root.mkdir(parents=True)
    (root / "gocryptfs.conf").write_bytes(conf_json(FEATURE_FLAGS[cipher]))
    diriv = bytes(range(16))
    (root / "gocryptfs.diriv").write_bytes(diriv)
    content_key = content_key or (GCM_KEY if cipher == "aes-gcm" else XCHACHA_KEY)
    sealed = encrypt_file(cipher, content_key, b"hello gocryptfs\n" * 8)
    (root / encrypt_name_ref(eme_key, diriv, "secret.txt")).write_bytes(sealed)
    (root / encrypt_name_ref(eme_key, diriv, "notes.md")).write_bytes(sealed)
    return str(root)


def _verdicts(analysis):
    return {(row.role, row.cipher, row.key): row.proven for row in analysis.rows}


# --------------------------------------------------------------------------- classification


@pytest.mark.parametrize(("iface", "concrete", "expected"), [
    ("cipher.AEAD", "*aes.gcmAsm", ("content", "aes-gcm")),
    ("cipher.AEAD", "*cipher.gcm", ("content", "aes-gcm")),
    ("cipher.AEAD", "*gcm.GCM", ("content", "aes-gcm")),
    ("cipher.AEAD", "*chacha20poly1305.xchacha20poly1305", ("content", "xchacha")),
    ("cipher.Block", "*aes.aesCipherGCM", ("eme-names", "aes")),
    ("cipher.Block", "*aes.Block", ("eme-names", "aes")),
    ("cipher.AEAD", "*chacha20poly1305.chacha20poly1305", None),
    ("cipher.Block", "*des.desCipher", None),
    ("io.Reader", "*os.File", None),
])
def test_classify(iface, concrete, expected):
    assert ge.classify(iface, concrete) == expected


@pytest.mark.parametrize("encoding", sorted(ENCODINGS) + ["dec-swapped"])
def test_schedule_prefilter_accepts_every_encoding(encoding):
    encode = ENCODINGS.get(encoding) or (lambda key: aes.kernel_key_dec(key, "big"))
    assert ge.schedule_shaped(encode(os.urandom(32)))
    assert not ge.schedule_shaped(bytes(240))
    assert not ge.schedule_shaped(os.urandom(240))


# --------------------------------------------------------------------------- extraction


@pytest.mark.parametrize("encoding", sorted(ENCODINGS))
def test_keys_without_vault_are_unverified(encoding):
    memory, writable, _ = _process(encoding=encoding)
    analysis = ge.analyze(memory, None, writable)
    assert analysis.reason == ""
    assert _verdicts(analysis) == {("content", "aes-gcm", GCM_KEY): ge.UNVERIFIED,
                                   ("eme-names", "aes", EME_KEY): ge.UNVERIFIED}
    gcm = next(r for r in analysis.rows if r.cipher == "aes-gcm")
    assert gcm.encoding == encoding and "no --vault" in gcm.detail
    assert analysis.stats["values"] == 5 and analysis.stats["keys"] == 2


def test_xchacha_key_is_read_at_the_data_pointer():
    memory, writable, _ = _process(content="xchacha")
    rows = {r.cipher: r for r in ge.analyze(memory, None, writable).rows}
    assert rows["xchacha"].key == XCHACHA_KEY and rows["xchacha"].encoding == "key"


def test_inline_and_two_hop_schedules_are_found():
    """No hard-coded hop: an inline ``[60]uint32`` (Go 1.24-like) and a schedule two pointers
    down (generic ``cipher.gcm`` -> ``cipher.Block`` -> ``enc``)."""
    inline_key, deep_key = os.urandom(32), os.urandom(32)

    def extra(fixture, heap):
        block = _itab(fixture, "*aes.aesCipherGCM")
        heap.value(block, heap.put(struct.pack("<Q", 14) + aes.expand_key(inline_key)))
        inner = _aes_cipher(heap, deep_key)
        outer = heap.put(struct.pack("<QQQQ", block, inner, 12, 16))
        heap.value(_itab(fixture, "*aes.gcmAsm"), outer)

    memory, writable, _ = _process(decoys=False, extra=extra)
    keys = {r.key for r in ge.analyze(memory, None, writable).rows}
    assert {inline_key, deep_key, GCM_KEY, EME_KEY} == keys


def test_duplicate_keys_are_one_row_with_copies():
    def extra(fixture, heap):
        heap.value(_itab(fixture, "*aes.aesCipherGCM"), _aes_cipher(heap, EME_KEY))

    memory, writable, _ = _process(decoys=False, extra=extra)
    rows = ge.analyze(memory, None, writable).rows
    eme = [r for r in rows if r.key == EME_KEY]
    assert len(eme) == 1 and len(eme[0].copies) == 2


# --------------------------------------------------------------------------- proof


@pytest.mark.parametrize("cipher", ["aes-gcm", "xchacha"])
def test_vault_proves_exactly_the_two_roles(tmp_path, cipher):
    memory, writable, _ = _process(content=cipher)
    vault = _vault(tmp_path / "cipher", cipher)
    analysis = ge.analyze(memory, None, writable, [vault])
    content = GCM_KEY if cipher == "aes-gcm" else XCHACHA_KEY
    assert _verdicts(analysis) == {
        ("content", cipher, content): ge.PROVEN_CONTENT,
        ("eme-names", "aes", EME_KEY): ge.PROVEN_EME}
    assert all(r.vault == vault for r in analysis.rows)


def test_wrong_vault_rejects(tmp_path):
    memory, writable, _ = _process()
    vault = _vault(tmp_path / "other", "aes-gcm", eme_key=os.urandom(32),
                   content_key=os.urandom(32))
    analysis = ge.analyze(memory, None, writable, [vault])
    assert set(_verdicts(analysis).values()) == {ge.REJECTED}
    assert all("every check rejected" in r.detail for r in analysis.rows)


def test_one_right_vault_among_wrong_ones_proves(tmp_path):
    memory, writable, _ = _process()
    wrong = _vault(tmp_path / "wrong", "aes-gcm", eme_key=os.urandom(32),
                   content_key=os.urandom(32))
    right = _vault(tmp_path / "right", "aes-gcm")
    analysis = ge.analyze(memory, None, writable, [wrong, right])
    assert set(_verdicts(analysis).values()) == {ge.PROVEN_CONTENT, ge.PROVEN_EME}
    assert all(r.vault == right for r in analysis.rows)


def test_xchacha_key_on_aes_gcm_vault_is_not_rejected(tmp_path):
    """No applicable check (cipher mismatch) is never a rejection."""
    memory, writable, _ = _process(content="xchacha")
    analysis = ge.analyze(memory, None, writable, [_vault(tmp_path / "c", "aes-gcm")])
    verdicts = _verdicts(analysis)
    assert verdicts[("content", "xchacha", XCHACHA_KEY)] == ge.UNVERIFIED
    assert verdicts[("eme-names", "aes", EME_KEY)] == ge.PROVEN_EME


def test_aes_siv_vault_says_not_supported(tmp_path):
    root = tmp_path / "siv"
    root.mkdir()
    (root / "gocryptfs.conf").write_bytes(conf_json(FEATURE_FLAGS["aes-siv"]))
    memory, writable, _ = _process()
    rows = ge.analyze(memory, None, writable, [str(root)]).rows
    gcm = next(r for r in rows if r.cipher == "aes-gcm")
    assert gcm.proven == ge.UNVERIFIED and "aes-siv not supported" in gcm.detail


def test_missing_vault_dir_is_unverified(tmp_path):
    memory, writable, _ = _process()
    rows = ge.analyze(memory, None, writable, [str(tmp_path / "nope")]).rows
    assert {r.proven for r in rows} == {ge.UNVERIFIED}


# --------------------------------------------------------------------------- no Go


def test_non_go_memory_gives_a_reason_not_a_traceback(tmp_path):
    memory = gi.SegmentMemory([(0x1000, os.urandom(0x4000)), (HEAP, aes.expand_key(GCM_KEY))])
    analysis = ge.analyze(memory, None, None, [_vault(tmp_path / "c", "aes-gcm")])
    assert analysis.rows == [] and "pcHeader" in analysis.reason


def test_go_module_without_cipher_values_gives_a_reason():
    fixture = build_go_process()
    segments = [(va, data) for va, data in fixture.segments if va != HEAP]
    analysis = ge.analyze(gi.SegmentMemory(segments + [(HEAP, bytes(HEAP_SIZE))]), None,
                          WRITABLE)
    assert analysis.rows == [] and "no key extracted" in analysis.reason


# --------------------------------------------------------------------------- plugin module


def test_plugin_module_imports_only_stdlib_volatility_and_siblings():
    from tests.test_vol3plugins_import_rules import PLUGINS_DIR, import_violations

    for name in ("gocryptfs.py", "gocryptfs_engine.py"):
        path = PLUGINS_DIR / "memdiver" / name
        assert import_violations(path.read_text(encoding="utf-8"), path) == []
    engine_src = Path(ge.__file__).read_text(encoding="utf-8")
    assert "volatility3" not in {n.names[0].name.split(".")[0] for n in ast.walk(
        ast.parse(engine_src)) if isinstance(n, ast.Import)}
