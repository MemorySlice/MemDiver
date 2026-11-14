"""R14: the ``.msl`` share-class block (``memdiver.shareclass/1``) in an extension segment.

Covers the codec (round trip, run-length rules, tag, unknown class), the writer/reader pair
(block only in a verified extension segment, capture segment byte-identical to a file
without it, EoC FileHash over the capture only), tamper detection on the segment, a reader
that does not know the type skipping it via BlockLength, the extractor hook, and
``PrivateFrameSource`` built from the ``.msl`` alone.
"""

import itertools
import struct
import uuid
from collections import namedtuple
from types import SimpleNamespace

import pytest

from memdiver.core.service_errors import CapabilityError
from memdiver.msl import writer as writer_mod
from memdiver.msl.enums import ArchType, OSType, PageState
from memdiver.msl.image_extract import MemberFrameClasses, extract_process_to_msl
from memdiver.msl.integrity import verify_chain
from memdiver.msl.reader import MslReader
from memdiver.msl.share_classes import (
    BLOCK_TYPE, CLASS_CODES, NO_PFN, TAG, UNCLASSIFIED, RegionShareClasses,
    ShareClassFormatError, ShareClassMap, ShareRun, class_spans, decode_blocks,
    decode_payload, encode_payload, expand_pages, runs_from_pages)
from memdiver.msl.writer import MslWriter

PAGE = 4096
BASE_A, BASE_B = 0x7F0000000000, 0x7F0000100000
Page = namedtuple("Page", "va length pfn share_class smear_conflict possibly_shared")


def _page(va, cls, pfn=None, length=PAGE, smear=False, possibly=False):
    return Page(va, length, pfn, cls, smear, possibly)


def _sample_map(uuid_a, uuid_b):
    runs_a = runs_from_pages(BASE_A, 6, [
        _page(BASE_A, "private_dirty", 100), _page(BASE_A + PAGE, "private_dirty", 101),
        _page(BASE_A + 2 * PAGE, "private_dirty", 500),           # PFN break -> new run
        _page(BASE_A + 3 * PAGE, "shared_lineage", 7, smear=True),
        _page(BASE_A + 4 * PAGE, "not_resident", None, length=2 * PAGE)])
    runs_b = runs_from_pages(BASE_B, 2, [_page(BASE_B, "private_clean", 9, possibly=True)])
    return ShareClassMap(4242, (4242, 4243), (RegionShareClasses(uuid_a, BASE_A, runs_a),
                                               RegionShareClasses(uuid_b, BASE_B, runs_b)))


# --- codec -------------------------------------------------------------------------------

def test_runs_merge_only_consecutive_pfns_of_one_class_and_flag_set():
    smap = _sample_map(uuid.uuid4(), uuid.uuid4())
    assert smap.regions[0].runs == (
        ShareRun(2, "private_dirty", 100, ()), ShareRun(1, "private_dirty", 500, ()),
        ShareRun(1, "shared_lineage", 7, ("smear_conflict",)),
        ShareRun(2, "not_resident", None, ()))
    # a page no record covers is unclassified, never guessed
    assert smap.regions[1].runs == (ShareRun(1, "private_clean", 9, ("possibly_shared",)),
                                    ShareRun(1, UNCLASSIFIED, None, ()))


def test_payload_round_trips_and_starts_with_the_producer_tag():
    smap = _sample_map(uuid.uuid4(), uuid.uuid4())
    payload = encode_payload(smap)
    assert payload.startswith(TAG + b"\x00") and len(payload) % 8 == 0
    assert decode_payload(payload) == smap
    pages = list(expand_pages(smap))
    assert len(pages) == 8 and pages[1].pfn == 101 and pages[4].pfn is None
    assert class_spans(smap)[0] == (BASE_A, 2 * PAGE, "private_dirty")


def test_payload_carries_its_own_class_table():
    payload = encode_payload(_sample_map(uuid.uuid4(), uuid.uuid4()))
    for name in CLASS_CODES:
        assert name.encode() + b"\x00" in payload
    assert struct.pack("<Q", NO_PFN) in payload


def test_class_names_match_frames_py():
    frames = pytest.importorskip("memdiver.vol3plugins.memdiver.frames")
    assert CLASS_CODES[1:] == frames.SHARE_CLASSES


def test_foreign_or_truncated_payloads_are_refused_or_skipped():
    payload = encode_payload(_sample_map(uuid.uuid4(), uuid.uuid4()))
    with pytest.raises(ShareClassFormatError):
        decode_payload(b"other.producer/1\x00" + payload)
    with pytest.raises(ShareClassFormatError):
        decode_payload(payload[:-5])
    # another producer's block on the same number, and a broken one of ours: both skipped
    assert decode_blocks([(BLOCK_TYPE, b"x" * 64), (BLOCK_TYPE, payload[:-5])]) is None
    assert decode_blocks([(BLOCK_TYPE, payload), (0x1003, payload)]) is not None
    with pytest.raises(ValueError, match="unknown share class"):
        encode_payload(ShareClassMap(1, (1,), (RegionShareClasses(
            uuid.uuid4(), 0, (ShareRun(1, "bogus", None),)),)))


def test_type_is_a_structural_number_the_spec_does_not_define():
    assert 0x1000 <= BLOCK_TYPE <= 0x1FFF and BLOCK_TYPE not in (0x1001, 0x1002, 0x1003)


# --- writer / reader ---------------------------------------------------------------------

@pytest.fixture
def deterministic_writer(monkeypatch):
    counter = itertools.count(1)
    monkeypatch.setattr(writer_mod, "uuid4", lambda: uuid.UUID(int=next(counter)))
    monkeypatch.setattr(writer_mod.time, "time", lambda: 1_700_000_000.0)


def _write(path, with_block):
    writer = MslWriter(path, pid=4242, os_type=OSType.LINUX, arch_type=ArchType.X86_64)
    states = [int(PageState.CAPTURED)] * 4 + [int(PageState.NOT_RESIDENT)] * 2
    uuid_a = writer.add_memory_region(BASE_A, bytes(range(256)) * 64, page_states=states)
    uuid_b = writer.add_memory_region(BASE_B, b"\x5a" * 2 * PAGE)
    writer.add_end_of_capture()
    if with_block:
        writer.add_share_class_map(_sample_map(uuid_a, uuid_b))
    writer.write()
    return uuid_a, uuid_b


def _verify(path):
    with MslReader(path) as reader:
        return verify_chain(reader)


def _eoc_end(path):
    with MslReader(path) as reader:
        eoc = [h for h, _ in reader.iter_blocks() if h.block_type == 0x0FFF][0]
        return eoc.file_offset + eoc.block_length


def test_block_lives_in_a_verified_extension_segment(tmp_path):
    path = tmp_path / "s.msl"
    uuid_a, uuid_b = _write(path, True)
    with MslReader(path) as reader:
        assert BLOCK_TYPE not in {h.block_type for h, _ in reader.iter_blocks()}
        assert [h.block_type for h, _ in reader.iter_extension_blocks()] == [BLOCK_TYPE, 0x0FFE]
        smap = reader.share_classes()
        assert smap == _sample_map(uuid_a, uuid_b)
        # the referenced UUIDs are the Memory Region blocks (Key Hint style, spec 8)
        assert [r.block_header.block_uuid for r in reader.collect_regions()] == [uuid_a, uuid_b]
    result = _verify(path)
    assert result.valid and result.segments and all(s.verified for s in result.segments)


def test_capture_segment_is_byte_identical_with_and_without_the_block(
        tmp_path, deterministic_writer, monkeypatch):
    with_block, without = tmp_path / "with.msl", tmp_path / "without.msl"
    _write(with_block, True)
    monkeypatch.setattr(writer_mod, "uuid4", _restart_counter())
    _write(without, False)
    end = _eoc_end(without)
    assert without.stat().st_size == end  # no block: nothing after EoC
    assert with_block.read_bytes()[:end] == without.read_bytes()
    with MslReader(without) as reader:
        assert reader.share_classes() is None
        assert list(reader.iter_extension_blocks()) == []


def _restart_counter():
    counter = itertools.count(1)
    return lambda: uuid.UUID(int=next(counter))


def test_tampering_with_the_segment_is_detected_and_the_capture_still_verifies(tmp_path):
    path = tmp_path / "s.msl"
    _write(path, True)
    end = _eoc_end(path)
    raw = bytearray(path.read_bytes())
    raw[end + 0x50 + 40] ^= 0xFF  # inside the share-class payload
    path.write_bytes(raw)
    result = _verify(path)
    assert not result.valid
    assert result.segments and not result.segments[0].verified
    assert any("SegmentHash" in e for e in result.errors)
    with MslReader(path) as reader:
        assert reader.share_classes() is None  # an unverified segment is never presented
        assert len(reader.collect_regions()) == 2  # the capture is still read


def test_a_reader_that_does_not_know_the_type_skips_it_by_block_length(tmp_path):
    """Spec 4.3: unknown types are skipped via BlockLength; the walk lands on EoX + EOF."""
    path = tmp_path / "s.msl"
    _write(path, True)
    raw, offset, seen = path.read_bytes(), _eoc_end(path), []
    while offset < len(raw):
        assert raw[offset:offset + 4] == b"MSLC"
        block_type, block_length = struct.unpack_from("<HxxI", raw, offset + 4)
        seen.append(block_type)
        offset += block_length
    assert seen == [BLOCK_TYPE, 0x0FFE] and offset == len(raw)


def test_slim_reader_skips_the_block_and_reads_the_capture(tmp_path):
    from memdiver.vol3plugins import msl_shareclass, msl_slim
    path = tmp_path / "s.msl"
    uuid_a, uuid_b = _write(path, True)
    with msl_slim.MslSlimReader(str(path)) as slim:
        assert [h.block_type for h in slim.blocks][-1] == 0x0FFF
        assert len(slim.collect_regions()) == 2
        assert msl_slim.verify_container(slim, _blake3()).valid
        assert msl_shareclass.share_class_map_of(slim, _blake3()) == _sample_map(uuid_a, uuid_b)


def _blake3():
    return pytest.importorskip("blake3")


# --- extractor hook ----------------------------------------------------------------------

Vma = namedtuple("Vma", "start end name protection is_heap file_backed vm_flags")
Run = namedtuple("Run", "start end state")


class FakeView:
    """A process view: 2 VMAs, every page captured with a deterministic byte."""

    descriptor = SimpleNamespace(pid=77)

    def metadata(self):
        return {"layer": {"pid": 77, "comm": "t"}}

    def vmas(self):
        return [Vma(BASE_A, BASE_A + 3 * PAGE, "[heap]", "rw-", True, False, 0x73),
                Vma(BASE_B, BASE_B + PAGE, "/lib/x.so", "r--", False, True, 0x71)]

    def layer_runs(self):
        return [Run(BASE_A, BASE_A + 3 * PAGE, SimpleNamespace(value="captured")),
                Run(BASE_B, BASE_B + PAGE, SimpleNamespace(value="captured"))]

    def read_location(self, va, length):
        return SimpleNamespace(data=bytes([va >> 12 & 0xFF]) * length)

    def size_for(self, view):
        return 4 * PAGE


def _frame_classes():
    return MemberFrameClasses((77, 78), [
        _page(BASE_B, "shared_file", 50),
        _page(BASE_A, "private_dirty", 10), _page(BASE_A + PAGE, "shared_lineage", 11),
        _page(BASE_A + 2 * PAGE, "private_dirty", 12)])


def test_extractor_writes_the_block_only_when_given_frame_classes(tmp_path):
    plain = extract_process_to_msl(FakeView(), tmp_path / "p.msl", note_fields={})
    classed = extract_process_to_msl(FakeView(), tmp_path / "c.msl", note_fields={},
                                     frame_classes=_frame_classes())
    assert plain.share_class_regions == 0 and classed.share_class_regions == 2
    with MslReader(tmp_path / "p.msl") as reader:
        assert reader.share_classes() is None
    with MslReader(tmp_path / "c.msl") as reader:
        smap = reader.share_classes()
        regions = reader.collect_regions()
    assert smap.subject_pid == 77 and smap.member_pids == (77, 78)
    assert [r.region_uuid for r in smap.regions] == [r.block_header.block_uuid for r in regions]
    assert [(p.va, p.share_class, p.pfn) for p in expand_pages(smap)] == [
        (BASE_A, "private_dirty", 10), (BASE_A + PAGE, "shared_lineage", 11),
        (BASE_A + 2 * PAGE, "private_dirty", 12), (BASE_B, "shared_file", 50)]
    assert _verify(tmp_path / "c.msl").valid


# --- PrivateFrameSource from the .msl alone ----------------------------------------------

def test_private_frame_source_from_the_msl_alone(tmp_path):
    from memdiver.core.dump_source import open_dump
    from memdiver.core.image.msl_private_frames import (
        classify_msl_sources, private_frame_source_from_msl)
    extract_process_to_msl(FakeView(), tmp_path / "c.msl", note_fields={},
                           frame_classes=_frame_classes())
    with open_dump(tmp_path / "c.msl") as source:
        private = private_frame_source_from_msl(source)
        assert [(va, n) for va, n, _o in private.captured_runs()] == [
            (BASE_A, PAGE), (BASE_A + 2 * PAGE, PAGE)]
        assert private.bytes_by_class() == {"private_dirty": 2 * PAGE,
                                            "shared_lineage": PAGE, "shared_file": PAGE}
        with pytest.raises(CapabilityError, match="different member"):
            classify_msl_sources([source, source])  # one process twice


def test_private_frame_source_refuses_an_msl_without_the_block(tmp_path):
    from memdiver.core.dump_source import open_dump
    from memdiver.core.image.msl_private_frames import private_frame_source_from_msl
    extract_process_to_msl(FakeView(), tmp_path / "p.msl", note_fields={})
    with open_dump(tmp_path / "p.msl") as source:
        with pytest.raises(CapabilityError) as err:
            private_frame_source_from_msl(source)
    assert err.value.code == "consensus.frames_unavailable"


# --- sparse runs (F2): equal to the per-page reference, without a slot per page -----------

def _slot_reference(base, count, pages):
    from memdiver.vol3plugins import msl_shareclass as S
    slots = [None] * count
    for page in pages:
        S._fill_slots(slots, base, page, PAGE)
    return S._merge_slots(slots)


def test_sparse_runs_equal_the_per_page_reference_on_random_records():
    import random
    rng = random.Random(0xF25)
    classes = ["private_dirty", "private_clean", "shared_file", "not_resident", UNCLASSIFIED]
    for _ in range(400):
        count = rng.randint(0, 40)
        pages = [_page(BASE_A + rng.randint(-5, 45) * PAGE + rng.choice([0, 0, 17]),
                       rng.choice(classes), rng.choice([None, rng.randint(0, 60)]),
                       length=rng.choice([PAGE, PAGE, 3 * PAGE, 0, PAGE + 5]),
                       smear=rng.random() < 0.2, possibly=rng.random() < 0.2)
                 for _ in range(rng.randint(0, 12))]       # overlapping, unsorted, clipped
        assert runs_from_pages(BASE_A, count, pages) == _slot_reference(BASE_A, count, pages)


def test_a_huge_sparse_reservation_costs_its_records_and_encodes_identically(monkeypatch):
    """A 64 GiB Go arena reservation with 3 resident pages: no 16M-slot list, same bytes."""
    from memdiver.vol3plugins import msl_shareclass as S
    huge = (64 << 30) // PAGE
    pages = [_page(BASE_A + 5 * PAGE, "private_dirty", 10),
             _page(BASE_A + 6 * PAGE, "private_dirty", 11),
             _page(BASE_A + (huge - 1) * PAGE, "shared_file", 99)]
    monkeypatch.setattr(S, "_fill_slots", lambda *a: pytest.fail("per-page slots built"))
    runs = runs_from_pages(BASE_A, huge, pages)
    assert runs == (ShareRun(5, UNCLASSIFIED, None, ()), ShareRun(2, "private_dirty", 10, ()),
                    ShareRun(huge - 8, UNCLASSIFIED, None, ()),
                    ShareRun(1, "shared_file", 99, ()))
    monkeypatch.undo()
    small = 4096                                      # the reference is affordable here
    small_pages = pages[:2] + [_page(BASE_A + (small - 1) * PAGE, "shared_file", 99)]
    uid = uuid.UUID(int=1)
    got, want = runs_from_pages(BASE_A, small, small_pages), _slot_reference(BASE_A, small, small_pages)
    assert got == want
    assert encode_payload(ShareClassMap(1, (1,), (RegionShareClasses(uid, BASE_A, got),))) \
        == encode_payload(ShareClassMap(1, (1,), (RegionShareClasses(uid, BASE_A, want),)))
