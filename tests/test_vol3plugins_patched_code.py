"""``memdiver.page_sharing --patched-code`` (vol3plugins/memdiver/patched_code.py) and the
``PssKB`` column (page_sharing.py), unit level.

The diff, verdicts and Pss arithmetic are pure; the end-to-end case walks synthetic x86_64
page tables under a REAL vol3 ``LinuxIntel32e`` layer (tests/_synthetic_pagetables.py). The
real-image claim C-PATCH1 (capture v2d) is in tests/test_vol3plugins_corpus_gate.py.
"""
import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import frames as F  # noqa: E402
from memdiver.vol3plugins.memdiver import page_sharing as PS  # noqa: E402
from memdiver.vol3plugins.memdiver import patched_code as PC  # noqa: E402
from tests._synthetic_pagetables import (  # noqa: E402
    ACCESSED, DIRTY, P, RW, USER, PageTables, PhysMemory, layers,
)

CODE, HEAP = 0x555500000000, 0x555500100000
VM_RX = PS.VM_READ | PS.VM_EXEC
VM_RW = PS.VM_READ | PS.VM_WRITE
MAPPING = 0xFFFF888001234000
ORIGINAL = bytes.fromhex("f30f1efa554889e5897dfc8b151b5000") + bytes(range(256)) * 15 + bytes(240)
HOOKED = bytes.fromhex("e9fb1f0000") + ORIGINAL[5:]
INT3 = b"\xcc" + ORIGINAL[1:]


def _vma(start, end, flags=VM_RX, file_backed=True, name="/bin/patch_target", pgoff=3,
         mapping=MAPPING):
    return PS.VmaRecord(start, end, flags, file_backed, "", name, pgoff, mapping)


def _page(va, share_class, pfn=7):
    return F.ClassifiedPage(1, va, F.PAGE_SIZE, pfn, share_class, "T0", False, False,
                            share_class != F.SHARED_FILE, False)


# --- pure diff ----------------------------------------------------------------------------

def test_differing_ranges_are_maximal_runs():
    assert PC.differing_ranges(ORIGINAL, ORIGINAL) == []
    assert PC.differing_ranges(ORIGINAL, HOOKED) == [(0, 5)]
    assert PC.differing_ranges(ORIGINAL, INT3) == [(0, 1)]
    two = bytearray(ORIGINAL)
    two[10] ^= 1
    two[4095] ^= 1
    assert PC.differing_ranges(ORIGINAL, bytes(two)) == [(10, 11), (4095, 4096)]


def test_verdict_never_calls_a_missing_reference_patched():
    assert PC.verdict(None, HOOKED) == PC.NO_REFERENCE
    assert PC.verdict(ORIGINAL, ORIGINAL) == PC.IDENTICAL
    assert PC.verdict(ORIGINAL, HOOKED) == PC.PATCHED
    assert set(PC.VERDICTS) == {"patched", "identical-private", "private-no-reference"}


def test_hexdump_and_ranges_text():
    assert PC.hexdump(ORIGINAL, HOOKED, [(0, 5)]) == "+0x0: f30f1efa55 -> e9fb1f0000"
    assert PC.format_ranges(CODE, [(0, 5), (16, 17)]) == "%#x-%#x,%#x-%#x" % (
        CODE, CODE + 5, CODE + 16, CODE + 17)
    assert PC.format_ranges(CODE, []) == "-"
    long_patch = bytes(b ^ 0xFF for b in ORIGINAL[:40]) + ORIGINAL[40:]
    text = PC.hexdump(ORIGINAL, long_patch, [(0, 40)])
    assert text.startswith("+0x0: " + ORIGINAL[:16].hex() + "... -> ") and text.endswith("...")
    many = [(i * 2, i * 2 + 1) for i in range(PC.HEXDUMP_RANGES + 2)]
    assert PC.hexdump(ORIGINAL, INT3, many).endswith("(+2 ranges)")


def test_file_page_index_and_file_offset():
    assert PC.file_page_index(CODE, 3, CODE) == 3
    assert PC.file_page_index(CODE, 1, CODE + 0x3000) == 4
    row = PC.finding(9, "x", _vma(CODE, CODE + 0x5000, pgoff=1), CODE + 0x3000, ORIGINAL, INT3)
    assert row.file_offset == 0x4000 and row.page_va == CODE + 0x3000


def test_candidates_are_private_written_copies_of_code_pages():
    code, data, anon = _vma(CODE, CODE + 0x1000), _vma(HEAP, HEAP + 0x1000, VM_RW), \
        _vma(HEAP, HEAP + 0x1000, VM_RX, file_backed=False, mapping=0)
    assert PC.is_candidate(code, _page(CODE, F.PRIVATE_FILE_COW))
    assert PC.is_candidate(code, _page(CODE, F.PRIVATE_DIRTY))
    assert not PC.is_candidate(code, _page(CODE, F.SHARED_FILE))       # the page-cache page
    assert not PC.is_candidate(code, _page(CODE, F.SHARED_LINEAGE))
    assert not PC.is_candidate(code, _page(CODE, F.PRIVATE_CLEAN))
    assert not PC.is_candidate(data, _page(HEAP, F.PRIVATE_FILE_COW))  # writable: not code
    assert not PC.is_candidate(anon, _page(HEAP, F.PRIVATE_DIRTY))     # anonymous r-x (JIT)


def _findings(pairs, memory, cache):
    return list(PC.member_findings(11886, "patch_target", pairs, memory.get,
                                   lambda mapping, index: cache.get((mapping, index))))


def test_member_findings_patched_identical_and_page_cache_miss():
    vma = _vma(CODE, CODE + 0x3000, pgoff=3)
    pairs = [(vma, _page(CODE, F.PRIVATE_FILE_COW)), (vma, _page(CODE + 0x1000, F.PRIVATE_FILE_COW)),
             (vma, _page(CODE + 0x2000, F.PRIVATE_FILE_COW)), (vma, _page(CODE, F.SHARED_FILE))]
    memory = {CODE: HOOKED, CODE + 0x1000: ORIGINAL, CODE + 0x2000: INT3}
    cache = {(MAPPING, 3): ORIGINAL, (MAPPING, 4): ORIGINAL}          # index 5 not resident
    rows = _findings(pairs, memory, cache)
    assert [(r.page_va, r.verdict, r.byte_count) for r in rows] == [
        (CODE, PC.PATCHED, 5), (CODE + 0x1000, PC.IDENTICAL, 0), (CODE + 0x2000, PC.NO_REFERENCE, 0)]
    assert rows[0].ranges == "%#x-%#x" % (CODE, CODE + 5) and rows[0].file_offset == 0x3000
    assert rows[0].hexdump == "+0x0: f30f1efa55 -> e9fb1f0000"
    assert (rows[1].ranges, rows[1].hexdump, rows[2].ranges) == ("-", "-", "-")


def test_member_findings_without_a_page_cache_layout_reports_no_reference():
    vma = _vma(CODE, CODE + 0x1000)
    rows = list(PC.member_findings(1, "x", [(vma, _page(CODE, F.PRIVATE_FILE_COW))],
                                   {CODE: HOOKED}.get, None))
    assert [r.verdict for r in rows] == [PC.NO_REFERENCE]
    no_mapping = _vma(CODE, CODE + 0x1000, mapping=0)
    rows = _findings([(no_mapping, _page(CODE, F.PRIVATE_FILE_COW))], {CODE: HOOKED},
                     {(0, 3): ORIGINAL})
    assert [r.verdict for r in rows] == [PC.NO_REFERENCE]


def test_member_findings_skips_an_unreadable_page():
    vma = _vma(CODE, CODE + 0x1000)
    assert _findings([(vma, _page(CODE, F.PRIVATE_FILE_COW))], {}, {(MAPPING, 3): ORIGINAL}) == []


def test_code_page_summary_counts_resident_and_candidate_code_pages():
    vma, heap = _vma(CODE, CODE + 0x3000), _vma(HEAP, HEAP + 0x1000, VM_RW)
    pairs = [(vma, _page(CODE, F.PRIVATE_FILE_COW)), (vma, _page(CODE + 0x1000, F.SHARED_FILE)),
             (vma, _page(CODE + 0x2000, F.NOT_RESIDENT)), (heap, _page(HEAP, F.PRIVATE_DIRTY))]
    assert PC.code_page_summary(pairs) == (2, 1)


# --- end to end on a real vol3 layer -------------------------------------------------------

def test_patched_page_found_through_a_real_process_layer():
    """Member B wrote 5 bytes into its text: its PTE points at an anonymous copy (dirty);
    member A still maps the page-cache page. Only B's page is a row, verdict patched."""
    mem = PhysMemory()
    cache_pa, copy_pa = 0x10000, 0x31000
    mem.buf[cache_pa:cache_pa + F.PAGE_SIZE] = ORIGINAL
    mem.buf[copy_pa:copy_pa + F.PAGE_SIZE] = HOOKED
    a, b = PageTables(mem), PageTables(mem)
    a.map4k(CODE, cache_pa, P | USER | ACCESSED)
    b.map4k(CODE, copy_pa, P | USER | ACCESSED | DIRTY)
    for pt, heap_pa in ((a, 0x21000), (b, 0x22000)):
        pt.map4k(HEAP, heap_pa, P | RW | USER | ACCESSED | DIRTY)
    vmas = [_vma(CODE, CODE + 0x1000), _vma(HEAP, HEAP + 0x1000, VM_RW, False, "[heap]", 0, 0)]
    lay_a, lay_b = layers(mem, [a, b])
    walked = {1: list(F.member_frames(lay_a, vmas)), 2: list(F.member_frames(lay_b, vmas))}
    labelled = PS.split_by_member(F.classify_frames(walked), walked)
    reference = {(MAPPING, 3): ORIGINAL}

    def rows(pid, lay):
        return list(PC.member_findings(pid, "t", labelled[pid], PS._page_reader(lay),
                                       lambda m, i: reference.get((m, i))))

    assert rows(1, lay_a) == []
    (found,) = rows(2, lay_b)
    assert (found.verdict, found.ranges, found.byte_count) == (
        PC.PATCHED, "%#x-%#x" % (CODE, CODE + 5), 5)


# --- PssKB ---------------------------------------------------------------------------------

def test_pss_units_follow_smaps_account():
    full = F.PAGE_SIZE << PS.PSS_SHIFT
    assert [PS.pss_units(m) for m in (None, 0, 1, 2, 3)] == [full, full, full, full // 2, full // 3]


def test_pss_bytes_skips_zero_swapped_and_pfnmap_pages():
    code, vvar = _vma(CODE, CODE + 0x4000), _vma(HEAP, HEAP + 0x1000, PS.VM_READ | PS.VM_PFNMAP,
                                                   False, "", 0, 0)
    pairs = [(code, _page(CODE, F.SHARED_FILE, pfn=1)), (code, _page(CODE + 0x1000, F.SHARED_FILE, pfn=2)),
             (code, _page(CODE + 0x2000, F.ZERO, pfn=3)), (code, _page(CODE + 0x3000, F.SWAPPED, pfn=None)),
             (vvar, _page(HEAP, F.PRIVATE_CLEAN, pfn=4))]
    counts = {1: 1, 2: 3}
    assert PS.pss_bytes(pairs) == 2 * F.PAGE_SIZE
    assert PS.pss_bytes(pairs, counts.get) == F.PAGE_SIZE + ((F.PAGE_SIZE << 12) // 3 >> 12)
    assert PS.tally(pairs, counts.get)["pss"] == PS.pss_bytes(pairs, counts.get)


def test_pss_fallback_counts_the_analysed_ptes():
    code = _vma(CODE, CODE + 0x2000)
    labelled = {1: [(code, _page(CODE, F.SHARED_FILE, pfn=5)), (code, _page(CODE + 0x1000, F.ZERO, 9))],
                2: [(code, _page(CODE, F.SHARED_FILE, pfn=5))]}
    assert PS.frame_mapcounts(labelled) == {5: 2}
    assert PS.mapcount_source(None, labelled)(5) == 2
    probe = {5: 7}.get
    assert PS.mapcount_source(probe, labelled)(5) == 7          # struct page wins
    assert PS.mapcount_source(lambda pfn: None, labelled)(5) == 2  # unreadable: fallback


class _Reader(object):
    """A ``SafeReader`` over a dict of little-endian words."""

    def __init__(self, words):
        self.words = words

    def u32(self, address):
        return self.words.get(address, 0) & 0xFFFFFFFF if address in self.words else None

    def u64(self, address):
        return self.words.get(address, 0)

    def ptr(self, address):
        return self.words.get(address, 0)


BASE, SIZE = 0xFFFFEA0000000000, 64
OFFSETS = {"mapcount": 48, "compound_head": 8, "entire": 88}


def _probe(words):
    return PS.PageMapcount(_Reader(words), BASE, SIZE, OFFSETS, head_bit=6)


def test_page_mapcount_reads_struct_page():
    page = lambda pfn: BASE + pfn * SIZE  # noqa: E731
    neg = lambda v: v & 0xFFFFFFFF  # noqa: E731
    words = {page(1) + 48: 0,                                    # mapped once
             page(2) + 48: 2,                                    # mapped 3 times
             page(3) + 48: neg(-1),                              # not mapped
             page(4) + 48: neg(-128),                            # a typed page (page_type)
             page(10): 1 << 6, page(10) + 48: neg(-1), page(10) + 88: 1,       # head, PMD x2
             page(11) + 8: page(10) | 1, page(11) + 48: 0}       # tail: + entire mapcount
    probe = _probe(words)
    assert [probe(p) for p in (1, 2, 3, 4, 10, 11)] == [1, 3, 0, 0, 2, 3]
    assert _probe({})(99) is None  # struct page unreadable


def test_page_mapcount_unreadable_is_none():
    class Broken(_Reader):
        def u32(self, address):
            return None

    assert PS.PageMapcount(Broken({}), BASE, SIZE, OFFSETS)(1) is None


# --- plugin surface ------------------------------------------------------------------------

def test_plugin_declares_patched_code_and_the_pss_column():
    names = {r.name for r in PS.PageSharing.get_requirements()}
    assert "patched_code" in names
    columns = [c for c, _t in PS.COUNTER_COLUMNS]
    assert columns.index("PssKB") == columns.index("SwappedKB") + 1
    assert [c for c, _t in PC.COLUMNS] == ["PID", "COMM", "Path", "PageVA", "FileOffset", "Verdict",
                                          "PatchedRanges", "Bytes", "Hexdump"]
    assert len(PC.COLUMNS) == len(PC.PatchFinding._fields)


def test_vma_record_defaults_keep_six_field_construction():
    record = PS.VmaRecord(1, 2, 3, True, "r-x", "/x")
    assert (record.pgoff, record.mapping) == (0, 0)
    assert PS.is_code(_vma(0, 1)) and not PS.is_code(_vma(0, 1, VM_RX | PS.VM_WRITE))


def test_counter_values_carry_pss_kb():
    counts = PS.tally([(_vma(CODE, CODE + 0x1000), _page(CODE, F.SHARED_FILE, pfn=1))], {1: 2}.get)
    values = PS.counter_values(counts)
    assert values[[c for c, _t in PS.COUNTER_COLUMNS].index("PssKB")] == 2


def _byte_loop_ranges(original, memory):
    """The pre-chunking per-byte reference of ``differing_ranges``."""
    ranges, start = [], None
    for offset in range(min(len(original), len(memory))):
        if original[offset] != memory[offset]:
            start = offset if start is None else start
        elif start is not None:
            ranges.append((start, offset))
            start = None
    if start is not None:
        ranges.append((start, min(len(original), len(memory))))
    return ranges


def test_chunked_differing_ranges_equal_the_byte_loop():
    import random
    rng = random.Random(0xF2)
    page = bytes(rng.getrandbits(8) for _ in range(4096))
    cases = [page, page[:4000], page + b"x"]
    for _ in range(300):
        patched = bytearray(page)
        for _hit in range(rng.randint(1, 6)):
            at = rng.randrange(4096)
            span = rng.choice([1, 2, 63, 64, 65, 128, 200])
            for i in range(at, min(4096, at + span)):
                patched[i] ^= rng.choice([0, 0xFF])
        cases.append(bytes(patched))
    for edge in (63, 64, 127, 128, 4095):          # runs ending / starting on chunk edges
        patched = bytearray(page)
        patched[edge] ^= 1
        patched[edge + 1 if edge + 1 < 4096 else 0] ^= 1
        cases.append(bytes(patched))
    for memory in cases:
        assert PC.differing_ranges(page, memory) == _byte_loop_ranges(page, memory)
        assert PC.differing_ranges(memory, page) == _byte_loop_ranges(memory, page)
