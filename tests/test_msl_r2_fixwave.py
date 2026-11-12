"""Regressions for the R2 ``.msl`` findings (both readers, ``msl.info`` / ``msl.verify``).

* R2-2: a region's held bytes end at its OWN block, never at end of file, so a region that
  declares more CAPTURED pages than its block carries is not served the next block's bytes
  (MemDiver's ``MslReader`` and ``msl_slim`` alike; real memslicer captures hit this).
* R2-1: a chain that cannot be checked (BLAKE3 without the ``blake3`` package, an unknown
  ``HashAlgo``) is ``not verified``, never ``BROKEN``/``tampered``; MemDiver's
  ``verify_chain`` no longer compares SHA-256 digests against a BLAKE3 chain.
* R2-7: an intact chain cut on a block boundary (no End-of-Capture block) is ``incomplete``.
* R2-10: NotResident pages are mapped only up to a page-size and a byte cap.
"""

import hashlib
import json
import struct
import subprocess
import sys
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.core.dump_source import open_dump  # noqa: E402
from memdiver.msl import hashing, integrity  # noqa: E402
from memdiver.msl.enums import HashAlgo  # noqa: E402
from memdiver.msl.reader import MslReader  # noqa: E402
from memdiver.vol3plugins import msl_layer, msl_slim  # noqa: E402
from memdiver.vol3plugins.msl import info, verify  # noqa: E402
from tests.test_vol3plugins_msl_slim import (  # noqa: E402
    _rechain, plain_rows, rich_slice, run_plugin, write_rich_slice)  # noqa: F401

PAGE = 4096
REPO_PARENT = str(Path(__file__).resolve().parents[2])


@pytest.fixture(autouse=True)
def _fresh_layer_cache():
    yield
    msl_layer.close_slices()


# --- a raw .msl builder (lets a test write what MemDiver's writer refuses to) -----------

def _header(hash_algo: int = 1) -> bytes:
    head = bytearray(64)
    head[0:8] = b"MEMSLICE"
    head[8], head[9] = 1, 64
    struct.pack_into("<H", head, 0x0A, 0x0100)
    head[0x18:0x28] = uuid.UUID(int=1).bytes
    struct.pack_into("<QHHI", head, 0x28, 1, 1, 1, 1234)
    head[0x3D] = hash_algo
    return bytes(head)


def _block(block_type: int, payload: bytes) -> bytes:
    head = bytearray(80)
    head[0:4] = b"MSLC"
    struct.pack_into("<HHIH", head, 4, block_type, 0, 80 + len(payload), 1)
    head[0x10:0x20] = uuid.uuid4().bytes
    return bytes(head) + payload


def _region(base: int, states, data: bytes, log2: int = 12) -> bytes:
    payload = bytearray(0x20)
    struct.pack_into("<QQ", payload, 0, base, len(states) << log2)
    payload[0x10], payload[0x11], payload[0x12] = 1, 1, log2
    page_map = bytearray(((len(states) + 3) // 4 + 7) & ~7)
    for index, state in enumerate(states):
        page_map[index // 4] |= state << (6 - 2 * (index % 4))
    return bytes(payload) + bytes(page_map) + data


def _write(path: Path, *regions: bytes) -> Path:
    path.write_bytes(_header() + b"".join(_block(1, region) for region in regions))
    return path


def _slices(path: Path):
    """``{label: MslSlice}`` through MemDiver's reader and through ``msl_slim``."""
    return {"memdiver": msl_layer._open_memdiver_slice(str(path)),
            "slim": msl_layer.MslSlice(msl_slim.MslSlimSource(str(path)).open())}


def _read(slice_, position, length):
    """``length`` stream bytes at ``position`` (``piece`` stops at each run edge)."""
    out, end = b"", position + length
    while position < end:
        data, size = slice_.piece(position, end)
        assert data is not None, f"unreadable at stream offset {position}"
        out, position = out + data, position + size
    return out


def _segment_for(slice_, va):
    return [seg for seg in slice_.va_segments if seg[0] <= va < seg[0] + seg[2]]


# --- R2-2: held bytes end at the region's own block ------------------------------------

@pytest.fixture
def overread_msl(tmp_path):
    """Region A declares 2 CAPTURED pages, its block holds 1; region B's block follows."""
    return _write(tmp_path / "overread.msl", _region(0x10000, [0, 0], b"A" * PAGE),
                  _region(0x80000, [0], b"B" * PAGE))


@pytest.mark.parametrize("label", ["memdiver", "slim"])
def test_short_region_page_is_not_served_from_the_next_block(overread_msl, label):
    slice_ = _slices(overread_msl)[label]
    assert _segment_for(slice_, 0x11000) == []  # page 1 of A: not held, not mapped
    va, mapped, length = _segment_for(slice_, 0x10000)[0]
    assert (va, length) == (0x10000, PAGE)
    assert slice_.piece(mapped, mapped + PAGE)[0] == b"A" * PAGE
    va, mapped, length = _segment_for(slice_, 0x80000)[0]
    assert slice_.piece(mapped, mapped + PAGE)[0] == b"B" * PAGE


def test_both_readers_agree_on_the_short_region_run_index(overread_msl):
    with MslReader(overread_msl) as full:
        full_runs = [(r.va_start, r.length, full.run_span(r))
                     for r in full.captured_run_index().runs]
    slim = msl_slim.MslSlimReader(str(overread_msl)).open()
    try:
        slim_runs = [(r.va_start, r.length, slim.run_span(r))
                     for r in slim.captured_run_index().runs]
    finally:
        slim.close()
    assert full_runs == slim_runs == [(0x10000, 2 * PAGE, PAGE), (0x80000, PAGE, PAGE)]


def test_memdiver_dump_source_never_returns_the_next_block_header(overread_msl):
    with open_dump(overread_msl) as source:
        data = source.read_range(0, 3 * PAGE, view="vas")
    assert b"MSLC" not in data


@pytest.mark.parametrize("label", ["memdiver", "slim"])
def test_well_formed_multi_page_region_reads_unchanged(tmp_path, label):
    data = bytes(range(256)) * (2 * PAGE // 256)
    path = _write(tmp_path / "ok.msl", _region(0x10000, [0, 0], data),
                  _region(0x80000, [0], b"B" * PAGE))
    slice_ = _slices(path)[label]
    va, mapped, length = _segment_for(slice_, 0x11000)[0]
    assert (va, length) == (0x10000, 2 * PAGE)
    assert slice_.piece(mapped, mapped + length)[0] == data


# --- R2-1: an unverifiable chain is "not verified" -------------------------------------

def _memdiver_hashing_without_blake3(monkeypatch):
    """What ``memdiver.msl.hashing`` is when ``import blake3`` failed.

    The BLAKE3 factory entry is also swapped for SHA-256: should any path reach
    the table without the availability check, it would compare SHA-256 digests
    against BLAKE3 ones and report "Hash mismatch" -- which the tests forbid.
    """
    monkeypatch.setattr(hashing, "_blake3", None)  # what a failed `import blake3` leaves
    monkeypatch.setitem(hashing._INTEGRITY_FACTORIES, HashAlgo.BLAKE3, hashlib.sha256)


def test_verify_chain_blake3_without_package_is_unverifiable(rich_slice, monkeypatch):
    _memdiver_hashing_without_blake3(monkeypatch)
    with MslReader(rich_slice[0]) as reader:
        report = integrity.verify_chain(reader)
    assert report.unverifiable and not report.valid
    assert report.broken_at is None
    assert "blake3" in report.errors[0] and "Hash mismatch" not in " ".join(report.errors)


def test_verify_chain_without_blake3_in_a_real_interpreter(rich_slice):
    """No monkeypatching: a fresh interpreter where ``import blake3`` fails."""
    script = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "sys.modules['blake3'] = None\n"
        "from memdiver.msl.integrity import verify_chain\n"
        "from memdiver.msl.reader import MslReader\n"
        "with MslReader(Path(sys.argv[1])) as r:\n"
        "    rep = verify_chain(r)\n"
        "print(json.dumps([rep.valid, rep.unverifiable, rep.errors]))\n")
    out = subprocess.run([sys.executable, "-c", script, str(rich_slice[0])],
                         capture_output=True, text=True, check=True, cwd=REPO_PARENT)
    valid, unverifiable, errors = json.loads(out.stdout.strip().splitlines()[-1])
    assert (valid, unverifiable) == (False, True)
    assert "blake3" in errors[0]


def test_verify_chain_unknown_hash_algo_is_unverifiable(tmp_path, rich_slice):
    path = tmp_path / "algo_ff.msl"
    raw = bytearray(rich_slice[0].read_bytes())
    raw[0x3D] = 0xFF
    path.write_bytes(raw)
    with MslReader(path) as reader:
        report = integrity.verify_chain(reader)
    assert report.unverifiable and report.errors == ["Unsupported HashAlgo 0xFF"]


def test_supported_chains_are_still_verifiable(rich_slice):
    with MslReader(rich_slice[0]) as reader:
        report = integrity.verify_chain(reader)
    assert report.valid and not getattr(report, "unverifiable", False)


def test_info_integrity_blake3_without_package_is_not_verified(rich_slice, monkeypatch):
    _memdiver_hashing_without_blake3(monkeypatch)
    with MslReader(rich_slice[0]) as reader:
        status = info.integrity_status(reader)
    assert status.startswith("not verified (") and "blake3" in status


def test_info_integrity_unknown_algo_is_not_verified(tmp_path, rich_slice):
    path = tmp_path / "algo_ff.msl"
    raw = bytearray(rich_slice[0].read_bytes())
    raw[0x3D] = 0xFF
    path.write_bytes(raw)
    with MslReader(path) as reader:
        assert info.integrity_status(reader) == "not verified (Unsupported HashAlgo 0xFF)"


def test_info_integrity_of_a_slim_reader_uses_the_slim_report(rich_slice):
    reader = msl_slim.MslSlimReader(str(rich_slice[0])).open()
    try:
        assert info.integrity_status(reader) == "valid"
    finally:
        reader.close()


def test_slim_blake3_hint_names_blake3_when_memdiver_is_importable(rich_slice, monkeypatch):
    reader = msl_slim.MslSlimReader(str(rich_slice[0])).open()
    monkeypatch.setattr(info, "blake3_module", lambda: None)
    try:
        status = info.integrity_status(reader)
    finally:
        reader.close()
    assert status.startswith("not verified (") and "pip install blake3" in status


def test_chain_verdict_words():
    eoc = SimpleNamespace(collect_end_of_capture=lambda: [object()])
    no_eoc = SimpleNamespace(collect_end_of_capture=lambda: [])
    ok = SimpleNamespace(valid=True, unverifiable=False)
    assert info.chain_verdict(ok, eoc) == "valid"
    assert info.chain_verdict(ok, no_eoc) == "incomplete"
    assert info.chain_verdict(SimpleNamespace(valid=False, unverifiable=True), eoc) \
        == "not verified"
    assert info.chain_verdict(SimpleNamespace(valid=False, unverifiable=False), eoc) \
        == "tampered"


# --- R2-7: cut on a block boundary -> "incomplete" --------------------------------------

@pytest.fixture
def boundary_truncated(tmp_path):
    """The rich slice cut exactly where its End-of-Capture block starts.

    Header BlockCount 0 (a streaming producer never patches it, as memslicer's captures),
    re-chained with SHA-256, so nothing but the missing End-of-Capture block is wrong.
    """
    written = tmp_path / "written.msl"
    write_rich_slice(written)
    raw = bytearray(written.read_bytes())
    struct.pack_into("<I", raw, 0x39, 0)
    written.write_bytes(raw)
    full = _rechain(written, 1)
    reader = msl_slim.MslSlimReader(str(full)).open()
    try:
        cut = [b for b in reader.blocks if b.block_type == msl_slim.END_OF_CAPTURE][0].file_offset
    finally:
        reader.close()
    path = tmp_path / "cut.msl"
    path.write_bytes(full.read_bytes()[:cut])
    return path


def _verdict_row(path):
    rows = plain_rows(run_plugin(verify.Verify, path)[0])
    return [r for r in rows if r[3] == "verdict"][0]


def test_verify_boundary_truncated_capture_is_incomplete(boundary_truncated):
    verdict = _verdict_row(boundary_truncated)
    assert verdict[5] == "incomplete"
    assert "no End-of-Capture block" in verdict[6]


def test_verify_boundary_truncated_capture_is_incomplete_bare(boundary_truncated, monkeypatch):
    monkeypatch.setitem(sys.modules, "memdiver", None)
    assert _verdict_row(boundary_truncated)[5] == "incomplete"


def test_slim_report_flags_the_missing_end_of_capture(boundary_truncated, rich_slice):
    for path, expected in ((boundary_truncated, False), (rich_slice[0], True)):
        reader = msl_slim.MslSlimReader(str(path)).open()
        try:
            report = msl_slim.verify_container(reader, info.blake3_module())
            assert report.end_of_capture is expected
        finally:
            reader.close()


def test_info_integrity_boundary_truncated_is_incomplete(boundary_truncated):
    rows = dict(plain_rows(run_plugin(info.Info, boundary_truncated)[0]))
    assert rows["Integrity"].startswith("incomplete (no End-of-Capture block")


def test_complete_capture_is_still_valid(rich_slice):
    assert _verdict_row(rich_slice[0])[5] == "valid"
    assert dict(plain_rows(run_plugin(info.Info, rich_slice[0])[0]))["Integrity"] == "valid"


# --- R2-10: NotResident mapping is capped ----------------------------------------------

@pytest.mark.parametrize("label", ["memdiver", "slim"])
def test_terabyte_not_resident_pages_are_not_mapped(tmp_path, label, caplog):
    path = _write(tmp_path / "nr_huge.msl", _region(0x1000, [0], b"K" * PAGE),
                  _region(1 << 44, [3] * 4, b"", log2=40))
    slice_ = _slices(path)[label]
    assert slice_.zero_size == 0
    assert [seg[0] for seg in slice_.va_segments] == [0x1000]
    assert "Not mapping 4398046511104 NotResident bytes" in caplog.text


@pytest.mark.parametrize("label", ["memdiver", "slim"])
def test_ordinary_not_resident_pages_are_still_zero_mapped(tmp_path, label):
    path = _write(tmp_path / "nr.msl", _region(0x1000, [0, 3, 3], b"K" * PAGE))
    slice_ = _slices(path)[label]
    va, mapped, length = _segment_for(slice_, 0x2000)[0]
    assert (va, length) == (0x1000, 3 * PAGE)  # captured page + zero region, coalesced
    assert _read(slice_, mapped, length) == b"K" * PAGE + bytes(2 * PAGE)


def test_not_resident_byte_cap_cuts_in_va_order(monkeypatch, caplog):
    monkeypatch.setattr(msl_layer, "MAX_NOT_RESIDENT_BYTES", 3 * PAGE)
    interval = SimpleNamespace(state=msl_layer.PAGE_STATE_NOT_RESIDENT, start_page=0, count=2)
    regions = [SimpleNamespace(base_addr=base, page_size=PAGE, page_intervals=[interval])
               for base in (0x9000, 0x1000, 0x5000)]
    assert msl_layer.mappable_not_resident(regions) == [(0x1000, 2 * PAGE), (0x5000, PAGE)]
    assert "Not mapping 12288 NotResident bytes" in caplog.text


def test_one_gib_pages_are_the_largest_mapped():
    interval = SimpleNamespace(state=msl_layer.PAGE_STATE_NOT_RESIDENT, start_page=0, count=1)
    regions = [SimpleNamespace(base_addr=1 << 40, page_size=1 << 30, page_intervals=[interval]),
               SimpleNamespace(base_addr=1 << 42, page_size=1 << 31, page_intervals=[interval])]
    assert msl_layer.mappable_not_resident(regions) == [(1 << 40, 1 << 30)]


# --- R2-2 follow-up: the vol3 stream counts held bytes, as MemDiver's view="vas" ------

@pytest.fixture
def sub_page_msl(tmp_path):
    """A 1-page region at an unaligned VA whose block holds 88 bytes (as memslicer writes
    for a sub-page mapping), between two full regions."""
    return _write(tmp_path / "sub_page.msl", _region(0x10000, [0], b"A" * PAGE),
                  _region(0x20FA8, [0], bytes(range(88))),
                  _region(0x80000, [0], b"B" * PAGE))


@pytest.mark.parametrize("label", ["memdiver", "slim"])
def test_vas_stream_offsets_equal_memdiver_vas_view_for_a_sub_page_region(sub_page_msl, label):
    slice_ = _slices(sub_page_msl)[label]
    with open_dump(sub_page_msl) as source:
        assert slice_.vas_size == source.size_for("vas") == 2 * PAGE + 88
        expected = source.read_range(0, source.size_for("vas"), view="vas")
        runs = source.captured_runs()
    assert _read(slice_, 0, slice_.vas_size) == expected
    assert slice_.vas_starts == tuple(vas for _va, _len, vas in runs)


@pytest.mark.parametrize("label", ["memdiver", "slim"])
def test_va_layer_maps_only_the_held_bytes_of_a_sub_page_region(sub_page_msl, label):
    slice_ = _slices(sub_page_msl)[label]
    va, mapped, length = _segment_for(slice_, 0x20FA8)[0]
    assert (va, mapped, length) == (0x20FA8, PAGE, 88)
    assert _read(slice_, mapped, length) == bytes(range(88))
    assert _segment_for(slice_, 0x20FA8 + 88) == []
    va, mapped, length = _segment_for(slice_, 0x80000)[0]
    assert mapped == PAGE + 88 and _read(slice_, mapped, PAGE) == b"B" * PAGE
