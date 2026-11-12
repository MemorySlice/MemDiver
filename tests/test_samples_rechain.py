"""``samples/rechain_msl.py``: re-chain a plaintext ``.msl`` under another HashAlgo, nothing else.

Used once to move the committed samples from BLAKE3 to SHA-256 so that a bare Volatility 3
(stdlib only) can verify them. The properties checked here: the output verifies in both
readers, only integrity fields change (a round trip back to BLAKE3 restores the input byte for
byte), and inputs that cannot be re-chained honestly (broken chain, encrypted, a DiskHash of a
binary that is not here) are refused.
"""

import sys
from pathlib import Path

import pytest

from memdiver.msl.enums import BLOCK_HEADER_SIZE, BlockType, HashAlgo
from memdiver.msl.reader import MslReader
from memdiver.msl.writer import (ExtensionBlock, ModuleEntrySpec, MslEncryptionConfig,
                                 MslWriter)
from memdiver.vol3plugins import msl_slim

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "samples"))
import rechain_msl  # noqa: E402

DATA = bytes(range(256)) * 32


def _write(path, disk_hash=b"", encryption=None):
    pytest.importorskip("blake3")  # the inputs are BLAKE3-chained, as the old samples were
    writer = MslWriter(path, pid=9, imported=False, hash_algo=HashAlgo.BLAKE3,
                       encryption=encryption)
    writer.add_module_list_index([ModuleEntrySpec(0x400000, 0x1000, "/bin/x", "1", disk_hash=disk_hash)])
    writer.add_memory_region(0x10000, DATA)
    writer.add_end_of_capture()
    writer.add_extension_segment("t/1", [ExtensionBlock(BlockType.KEY_HINT, b"\x01" * 16)])
    writer.write()
    return path


def _integrity_slots(data: bytes) -> set:
    """Byte offsets of every field the re-chain may change."""
    slots = {0x3D}
    for offset, block_type, _length in rechain_msl._blocks(bytearray(data), data[9]):
        slots.update(range(offset + 0x30, offset + 0x50))
        if block_type in (BlockType.END_OF_CAPTURE, BlockType.END_OF_EXTENSION):
            slots.update(range(offset + BLOCK_HEADER_SIZE, offset + BLOCK_HEADER_SIZE + 32))
    return slots


def _slim_valid(path) -> bool:
    reader = msl_slim.MslSlimReader(str(path)).open()
    try:
        return msl_slim.verify_container(reader).valid
    finally:
        reader.close()


@pytest.mark.parametrize("algo", [HashAlgo.SHA256, HashAlgo.SHA512_256])
def test_rechain_changes_only_integrity_fields_and_verifies(tmp_path, algo):
    src, dst = _write(tmp_path / "in.msl"), tmp_path / "out.msl"
    rechain_msl.rechain_file(src, dst, algo)
    old, new = src.read_bytes(), dst.read_bytes()
    assert len(old) == len(new) and new[0x3D] == algo
    changed = {i for i in range(len(old)) if old[i] != new[i]}
    assert changed and changed <= _integrity_slots(old)
    assert _slim_valid(dst)
    with MslReader(src) as a, MslReader(dst) as b:
        assert [r.page_states for r in a.collect_regions()] == \
               [r.page_states for r in b.collect_regions()]


def test_round_trip_back_to_blake3_restores_the_input(tmp_path):
    src = _write(tmp_path / "in.msl")
    sha = rechain_msl.rechain_bytes(src.read_bytes(), HashAlgo.SHA256)
    assert rechain_msl.rechain_bytes(sha, HashAlgo.BLAKE3) == src.read_bytes()


def test_broken_input_is_refused(tmp_path):
    src = _write(tmp_path / "in.msl")
    data = bytearray(src.read_bytes())
    data[data.find(DATA[:64])] ^= 0x01
    src.write_bytes(bytes(data))
    with pytest.raises(rechain_msl.RechainError, match="does not verify"):
        rechain_msl.rechain_file(src, tmp_path / "out.msl", HashAlgo.SHA256)


def test_nonzero_disk_hash_is_refused(tmp_path):
    src = _write(tmp_path / "in.msl", disk_hash=b"\x07" * 32)
    with pytest.raises(rechain_msl.RechainError, match="DiskHash"):
        rechain_msl.rechain_file(src, tmp_path / "out.msl", HashAlgo.SHA256)


def test_encrypted_input_is_refused(tmp_path):
    pytest.importorskip("cryptography")
    key = bytes(range(32))
    src = _write(tmp_path / "in.msl", encryption=MslEncryptionConfig(raw_key=key))
    with pytest.raises(rechain_msl.RechainError, match="encrypted"):
        rechain_msl.rechain_file(src, tmp_path / "out.msl", HashAlgo.SHA256)


def test_cli_rewrites_in_place(tmp_path, capsys):
    src = _write(tmp_path / "in.msl")
    assert rechain_msl.main(["--algo", "sha256", str(src)]) == 0
    assert src.read_bytes()[0x3D] == HashAlgo.SHA256 and _slim_valid(src)
    assert "HashAlgo SHA256" in capsys.readouterr().out
    assert not list(tmp_path.glob("*.tmp"))
    assert src.read_bytes()[:8] == b"MEMSLICE"


SAMPLES = Path(__file__).resolve().parents[1] / "samples"


@pytest.mark.parametrize("packed", sorted(SAMPLES.glob("*.msl.gz")), ids=lambda p: p.name)
def test_every_committed_sample_has_a_stdlib_verifiable_sha256_chain(tmp_path, packed):
    import gzip
    import shutil

    msl = tmp_path / packed.name[:-3]
    with gzip.open(packed, "rb") as src, open(msl, "wb") as out:
        shutil.copyfileobj(src, out, 1 << 20)
    assert msl.read_bytes()[0x3D] == HashAlgo.SHA256
    assert _slim_valid(msl) is ("tampered" not in packed.name)


def test_encrypted_sample_declares_sha256():
    encrypted = SAMPLES / "gocryptfs_aes_encrypted.msl"
    assert encrypted.read_bytes()[0x3D] == HashAlgo.SHA256
