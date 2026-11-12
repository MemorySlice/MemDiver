"""The writer's declared HashAlgo always matches the hash it computes (W1).

Regression: without the ``blake3`` package, ``msl.hashing`` falls back to SHA-256 but the writer
still declared HashAlgo BLAKE3 in the header, so every file it wrote failed verification in
every reader. Now the default is BLAKE3 only when it can be computed (else SHA-256, declared as
such), an explicit BLAKE3 without ``blake3`` is refused, and SHA-256 / SHA-512/256 chains are
checked with the standard library alone (the slim reader of ``vol3plugins/``).
"""

import hashlib
from uuid import UUID

import pytest

from memdiver.msl import hashing
from memdiver.msl.enums import FILE_HEADER_SIZE, BlockType, HashAlgo
from memdiver.msl.hashing import HashAlgoUnavailable, integrity_hasher_factory
from memdiver.msl.integrity import verify_chain
from memdiver.msl.reader import MslReader
from memdiver.msl.writer import (ExtensionBlock, MslEncryptionConfig, MslWriter,
                                 default_hash_algo, resolve_hash_algo)
from memdiver.vol3plugins import msl_slim

PAGE = 4096
DATA = bytes(range(256)) * (2 * PAGE // 256)
RAW_KEY = bytes(range(32))


@pytest.fixture
def no_blake3(monkeypatch):
    monkeypatch.setattr(hashing, "_blake3", None)


def _write(path, streaming=False, **kwargs):
    writer = MslWriter(path, pid=7, imported=False, timestamp_ns=1, **kwargs)
    writer.add_memory_region(0x10000, DATA)
    writer.add_end_of_capture()
    writer.add_extension_segment(
        "test/1.0", [ExtensionBlock(block_type=BlockType.KEY_HINT, payload=b"\x00" * 16)])
    (writer.write_streaming if streaming else writer.write)()
    return writer


def _declared(path) -> int:
    return path.read_bytes()[0x3D]


def _slim_verdict(path) -> bool:
    reader = msl_slim.MslSlimReader(str(path)).open()
    try:
        return msl_slim.verify_container(reader).valid
    finally:
        reader.close()


def _memdiver_valid(path) -> bool:
    with MslReader(path) as reader:
        return verify_chain(reader).valid


def test_without_blake3_the_default_declares_and_hashes_sha256(tmp_path, no_blake3):
    path = tmp_path / "fallback.msl"
    assert _write(path).hash_algo == HashAlgo.SHA256
    assert _declared(path) == HashAlgo.SHA256
    assert _slim_verdict(path)  # stdlib-only reader: the chain checks out
    assert _memdiver_valid(path)
    head = path.read_bytes()[:FILE_HEADER_SIZE]
    block0_prev = path.read_bytes()[FILE_HEADER_SIZE + 0x30:FILE_HEADER_SIZE + 0x50]
    assert block0_prev == hashlib.sha256(head).digest()


def test_explicit_blake3_without_blake3_is_refused(tmp_path, no_blake3):
    with pytest.raises(HashAlgoUnavailable, match="pip install blake3"):
        MslWriter(tmp_path / "x.msl", hash_algo=HashAlgo.BLAKE3)
    with pytest.raises(HashAlgoUnavailable):
        with default_hash_algo(HashAlgo.BLAKE3):
            pass
    assert not (tmp_path / "x.msl").exists()


def test_default_is_blake3_when_available(tmp_path):
    pytest.importorskip("blake3")
    path = tmp_path / "b3.msl"
    assert _write(path).hash_algo == HashAlgo.BLAKE3
    assert _declared(path) == HashAlgo.BLAKE3
    assert _memdiver_valid(path)
    with pytest.raises(msl_slim.MslSlimHashUnavailable):
        _slim_verdict(path)


@pytest.mark.parametrize("algo", [HashAlgo.SHA256, HashAlgo.SHA512_256])
@pytest.mark.parametrize("streaming", [False, True], ids=["write", "write_streaming"])
def test_explicit_nist_algo_verifies_in_both_readers(tmp_path, algo, streaming):
    path = tmp_path / "nist.msl"
    _write(path, streaming=streaming, hash_algo=algo)
    assert _declared(path) == algo
    assert _slim_verdict(path)
    assert _memdiver_valid(path)


def test_streaming_and_in_memory_writes_are_identical_under_sha256(tmp_path):
    path = tmp_path / "a.msl"
    writer = _write(path, hash_algo=HashAlgo.SHA256)
    in_memory = path.read_bytes()
    writer.write_streaming()  # same writer: same UUIDs and timestamps
    assert path.read_bytes() == in_memory
    assert _declared(path) == HashAlgo.SHA256


def test_context_default_reaches_writers_built_elsewhere(tmp_path):
    with default_hash_algo(HashAlgo.SHA256):
        assert resolve_hash_algo() == HashAlgo.SHA256
        assert resolve_hash_algo(HashAlgo.SHA512_256) == HashAlgo.SHA512_256  # explicit wins
        path = tmp_path / "ctx.msl"
        _write(path)
    assert _declared(path) == HashAlgo.SHA256
    assert resolve_hash_algo() == hashing.default_integrity_algo()  # reset on exit


def test_one_algo_tampering_is_detected_by_slim_reader(tmp_path):
    path = tmp_path / "t.msl"
    _write(path, hash_algo=HashAlgo.SHA256)
    data = bytearray(path.read_bytes())
    at = bytes(data).find(DATA[:64])
    data[at] ^= 0x01
    path.write_bytes(bytes(data))
    assert not _slim_verdict(path)
    assert not _memdiver_valid(path)


def test_encrypted_container_declares_the_algo_it_hashes(tmp_path):
    pytest.importorskip("cryptography")
    path = tmp_path / "enc.msl"
    _write(path, hash_algo=HashAlgo.SHA256, encryption=MslEncryptionConfig(raw_key=RAW_KEY))
    assert _declared(path) == HashAlgo.SHA256
    with MslReader(path, key=RAW_KEY) as reader:
        assert reader.file_header.hash_algo == HashAlgo.SHA256
        assert verify_chain(reader).valid


@pytest.mark.parametrize("code", [HashAlgo.OTHER, 0x7F])
def test_codes_without_a_hash_function_are_refused(code):
    with pytest.raises(ValueError):
        integrity_hasher_factory(code)
    with pytest.raises(ValueError):
        resolve_hash_algo(code)


# --- MemDiver-extension digests are fixed BLAKE3: refuse, never substitute ---------------

def _pointer_graph():
    from memdiver.msl.types import MslPointerGraphEdge, MslPointerGraphNode
    return ([MslPointerGraphNode(1, 0x1000, "a"), MslPointerGraphNode(1, 0x2000, "b")],
            [MslPointerGraphEdge(0, 1, 1)])


def test_hash_helpers_default_to_blake3_and_honour_a_factory():
    blake3 = pytest.importorskip("blake3")
    assert hashing.hash_bytes(b"abc") == blake3.blake3(b"abc").digest()
    assert hashing.hash_stream([b"a", b"", b"bc"]) == blake3.blake3(b"abc").digest()
    assert hashing.hash_bytes(b"abc", factory=hashlib.sha256) == hashlib.sha256(b"abc").digest()
    assert hashing.hash_stream([b"a", b"bc"], factory=hashlib.sha256) == \
        hashlib.sha256(b"abc").digest()


def test_extension_digest_helpers_refuse_without_blake3(tmp_path, no_blake3):
    src = tmp_path / "src.bin"
    src.write_bytes(b"x")
    for call in (lambda: hashing.hash_bytes(b"x"), lambda: hashing.hash_stream([b"x"]),
                 lambda: hashing.hash_file(src), hashing._new_hasher):
        with pytest.raises(HashAlgoUnavailable, match="pip install blake3"):
            call()


def test_writer_refuses_source_hash_without_blake3(tmp_path, no_blake3):
    src = tmp_path / "src.bin"
    src.write_bytes(b"source")
    writer = MslWriter(tmp_path / "x.msl")  # the chain itself defaults to SHA-256
    assert writer.hash_algo == HashAlgo.SHA256
    with pytest.raises(HashAlgoUnavailable):
        writer.add_import_provenance(1, "t", 6, source_path=src)
    with pytest.raises(HashAlgoUnavailable):
        writer.add_related_dump(UUID(int=7), 1, 1, target_path=src)
    with pytest.raises(HashAlgoUnavailable):
        writer.add_pointer_graph(*_pointer_graph())
    # Without a source / target / trailer nothing BLAKE3 is needed.
    writer.add_import_provenance(1, "t", 6)
    writer.add_pointer_graph(*_pointer_graph(), emit_integrity=False)


def test_xref_verify_without_blake3_is_unverifiable_not_a_mismatch(tmp_path, monkeypatch):
    pytest.importorskip("blake3")
    from memdiver.msl.xref_resolver import XrefResolver
    target = tmp_path / "target.msl"
    _write(target)
    with MslReader(target) as reader:
        target_uuid = reader.file_header.dump_uuid
    source = tmp_path / "source.msl"
    writer = MslWriter(source, pid=8)
    writer.add_related_dump(target_uuid, 7, 1, target_path=target)
    writer.add_end_of_capture()
    writer.write()

    def resolve():
        resolver = XrefResolver()
        resolver.index_file(source)
        resolver.index_file(target)
        return resolver.resolve(verify=True)

    assert resolve()[0].hash_verified is True
    monkeypatch.setattr(hashing, "_blake3", None)
    entries = resolve()
    assert entries[0].target_path == target
    assert entries[0].hash_verified is None


def test_pointer_graph_verify_without_blake3_is_unverifiable(tmp_path, monkeypatch):
    pytest.importorskip("blake3")
    from memdiver.msl.decoders_ext import verify_pointer_graph_integrity
    path = tmp_path / "pg.msl"
    writer = MslWriter(path, pid=9)
    writer.add_memory_region(0x10000, DATA)
    writer.add_end_of_capture()
    writer.add_pointer_graph(*_pointer_graph())
    writer.write()
    with MslReader(path) as reader:
        graph = reader.collect_pointer_graphs()[0]
        raw = reader.read_block_payload(graph.block_header)
    assert verify_pointer_graph_integrity(graph, raw) is True
    monkeypatch.setattr(hashing, "_blake3", None)
    assert verify_pointer_graph_integrity(graph, raw) is None
