"""vol3plugins/memdiver/sibling_evidence.py: the kernel evidence of fork lineage.

The readers run over fake task/mm/VMA objects and a byte-addressed fake kernel memory; E3
(shared anonymous frames) runs over synthetic x86_64 page tables under a REAL vol3
``LinuxIntel32e`` layer (tests/_synthetic_pagetables.py). Real data: the v2b gates in
tests/test_sibling_grouping_parity.py.
"""
import struct
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import exceptions  # noqa: E402

from memdiver.vol3plugins.memdiver import sibling_evidence as E  # noqa: E402
from memdiver.vol3plugins.memdiver import sibling_shape as S  # noqa: E402
from tests._synthetic_pagetables import (  # noqa: E402
    ACCESSED, DIRTY, P, RW, USER, PageTables, PhysMemory, layers,
)

OFFSETS = {"anon_vma.root": 0x8, "pid.numbers": 0x50, "upid.nr": 0, "page.mapping": 0x18}


class Memory(object):
    """A ``SafeReader``-like view of sparse kernel memory (``None`` = unreadable)."""

    pointer_size, byteorder = 8, "little"

    def __init__(self):
        self.bytes = {}

    def put(self, address, data):
        for i, value in enumerate(data):
            self.bytes[address + i] = value

    def put_ptr(self, address, value):
        self.put(address, struct.pack("<Q", value))

    def read(self, address, length):
        if not all(address + i in self.bytes for i in range(length)):
            return None
        return bytes(self.bytes[address + i] for i in range(length))

    def ptr(self, address):
        data = self.read(address, 8)
        return None if data is None else struct.unpack("<Q", data)[0]

    def u32(self, address):
        data = self.read(address, 4)
        return None if data is None else struct.unpack("<I", data)[0]


class Pointer(int):
    """An int that dereferences to an object (vol3 pointer stand-in)."""

    def __new__(cls, value, target=None):
        obj = int.__new__(cls, value)
        obj.target = target
        return obj

    def dereference(self):
        return self.target


class Layer(object):
    def __init__(self, pages):
        self.pages = pages

    def read(self, va, length):
        for base, blob in self.pages.items():
            if base <= va and va + length <= base + len(blob):
                return blob[va - base:va - base + length]
        raise exceptions.InvalidAddressException("proc", va, "not resident")


AT_RANDOM_VA = 0x7FFC00001000
RANDOM = bytes(range(1, 17))


def fake_task(memory, vmas, auxv=None, sid=4242, max_fds=4):
    memory.put_ptr(0x9000 + 0x8, 0xA0)                    # anon_vma 0x9000 -> root 0xA0
    memory.put_ptr(0x9100 + 0x8, 0xA0)                    # a second anon_vma, same root
    memory.put_ptr(0x9200 + 0x8, 0xB0)
    memory.put(0x5000 + 0x50, struct.pack("<I", sid))    # struct pid: numbers[0].nr
    memory.put(0x6000, struct.pack("<4Q", 0xF1, 0, 0xF2, 0xF1))  # fd table: 3 files, one dup
    fdt = SimpleNamespace(max_fds=max_fds, fd=0x6000)
    signal = SimpleNamespace(pids=[0, 0, 0, 0x5000])
    mm = SimpleNamespace(exe_file=0xE0E0, saved_auxv=auxv if auxv is not None else
                         [6, 4096, E.AT_RANDOM, AT_RANDOM_VA, E.AT_NULL, 0],
                         get_vma_iter=lambda: iter(vmas))
    return SimpleNamespace(pid=77, mm=mm, files=Pointer(0x7000, SimpleNamespace(
        fdt=Pointer(0x7100, fdt))), signal=Pointer(0x7200, signal), self_exec_id=13,
        parent_exec_id=12)


def vma(start, anon_vma=0, file_backed=False, flags=0x3):
    return SimpleNamespace(vm_start=start, vm_end=start + 0x2000, vm_flags=flags,
                           vm_file=0xF11E if file_backed else 0, anon_vma=anon_vma)


def test_collect_reads_every_field():
    memory = Memory()
    vmas = [vma(0x1000, 0x9000), vma(0x4000, 0x9100), vma(0x8000, 0x9200),
            vma(0xC000, 0, True)]
    task = fake_task(memory, vmas)
    found = E.EvidenceReader(memory, OFFSETS).collect(task, Layer({AT_RANDOM_VA: RANDOM}))
    assert found == S.Evidence(exe_file=0xE0E0, anon_vma_roots=frozenset({0xA0, 0xB0}),
                               at_random=RANDOM.hex(), files=frozenset({0xF1, 0xF2}),
                               sid=4242, self_exec_id=13, parent_exec_id=12)


def test_unreadable_parts_read_as_none():
    memory = Memory()
    task = fake_task(memory, [vma(0x1000, 0x9999)], auxv=[E.AT_NULL, 0])
    task.signal = Pointer(0x7200, SimpleNamespace(pids=[]))      # no signal->pids (old kernel)
    task.files = Pointer(0x7000, None)
    found = E.EvidenceReader(memory, {"anon_vma.root": None}).collect(task, Layer({}))
    assert found == S.Evidence(exe_file=0xE0E0, self_exec_id=13, parent_exec_id=12)
    # AT_RANDOM present in auxv but its page is not resident; no process layer at all
    reader = E.EvidenceReader(memory, OFFSETS)
    assert reader.at_random(fake_task(memory, []).mm, Layer({})) is None
    assert reader.at_random(fake_task(memory, []).mm, None) is None


def test_fd_table_is_capped():
    memory = Memory()
    task = fake_task(memory, [], max_fds=1 << 30)
    assert E.EvidenceReader(memory, OFFSETS).files(task) is None  # the capped read fails
    task = fake_task(memory, [], max_fds=2)
    assert E.EvidenceReader(memory, OFFSETS).files(task) == frozenset({0xF1})


def test_auxv_value_stops_at_at_null():
    assert E.auxv_value([6, 4096, 25, 0x1234, 0, 0], 25) == 0x1234
    assert E.auxv_value([6, 4096, 0, 0, 25, 0x1234], 25) is None
    assert E.auxv_value([], 25) is None


def test_read_vmas_keeps_what_was_read_before_an_unreadable_node():
    def broken():
        yield "vma-1"
        yield "vma-2"
        raise exceptions.InvalidAddressException("layer", 0xDEAD, "maple node")

    task = SimpleNamespace(pid=5, mm=SimpleNamespace(get_vma_iter=broken))
    assert E.read_vmas(task) == ["vma-1", "vma-2"]


def test_for_kernel_reads_the_offsets_from_the_isf(monkeypatch):
    calls = []
    monkeypatch.setattr(E.kernel_common, "kernel_reader",
                        lambda context, name: ("vmlinux", "layer", "reader"))
    monkeypatch.setattr(E.kernel_common, "isf_offset",
                        lambda module, type_name, member: calls.append((type_name, member)) or 8)
    reader = E.EvidenceReader.for_kernel(None, "kernel")
    assert reader.reader == "reader" and set(reader.offsets) == {k for k, _t, _m in E.OFFSET_KEYS}
    assert ("anon_vma", "root") in calls


# --- E3 -------------------------------------------------------------------------------------

HEAP = 0x555500000000


@pytest.fixture
def forked_pair():
    """Parent and forked child: one CoW anon page shared (same VA, same frame), one private
    page each, one zero-page mapping, plus a different-VA alias of the shared frame."""
    mem = PhysMemory()
    a, b = PageTables(mem), PageTables(mem)
    for tables in (a, b):
        tables.map4k(HEAP, 0x20000, P | USER | ACCESSED | DIRTY)          # fork CoW
        tables.map4k(HEAP + 0x2000, 0x40000, P | USER | ACCESSED)          # the zero page
    a.map4k(HEAP + 0x1000, 0x21000, P | RW | USER | ACCESSED | DIRTY)
    b.map4k(HEAP + 0x1000, 0x22000, P | RW | USER | ACCESSED | DIRTY)
    b.map4k(HEAP + 0x3000, 0x20000, P | USER | ACCESSED)                  # other VA
    return layers(mem, [a, b])


def test_anon_frame_map_and_shared_count(forked_pair):
    layer_a, layer_b = forked_pair
    ranges = [(HEAP, HEAP + 0x4000)]
    map_a = E.anon_frame_map(layer_a, ranges, zero={0x40})
    map_b = E.anon_frame_map(layer_b, ranges, zero={0x40})
    assert map_a == {HEAP: 0x20, HEAP + 0x1000: 0x21}
    assert map_b == {HEAP: 0x20, HEAP + 0x1000: 0x22, HEAP + 0x3000: 0x20}
    assert E.shared_anon_count(map_a, map_b, lambda pfn: True) == 1
    assert E.shared_anon_count(map_a, map_b, lambda pfn: False) == 0  # KSM / file page


def test_private_anon_ranges_skip_file_and_shared_vmas():
    vmas = [vma(0x1000), vma(0x4000, file_backed=True), vma(0x8000, flags=0x3 | E.VM_SHARED)]
    assert E.private_anon_ranges(vmas) == [(0x1000, 0x3000)]


def test_page_anon_probe_reads_page_mapping_low_bits():
    memory = Memory()
    base, size = 0xFFFFEA0000000000, 64
    memory.put_ptr(base + 5 * size + 0x18, 0xFFFF888000001001)    # anon_vma | PAGE_MAPPING_ANON
    memory.put_ptr(base + 6 * size + 0x18, 0xFFFF888000001003)    # KSM
    memory.put_ptr(base + 7 * size + 0x18, 0xFFFF888000002000)    # page cache
    probe = E.PageAnonProbe(memory, base, size, 0x18)
    assert [probe(pfn) for pfn in (5, 6, 7, 8)] == [True, False, False, None]
    assert probe.cache[5] is True


def test_shared_anon_frames_builds_maps_lazily_and_once():
    built = []

    def frame_map(pid):
        built.append(pid)
        return {1: {0x1000: 7}, 2: {0x1000: 7}, 3: None}[pid]

    shared = E.SharedAnonFrames(frame_map, lambda pfn: True)
    assert shared(1, 2) == 1 and shared(1, 2) == 1 and shared(1, 3) is None
    assert built == [1, 2, 3]
    assert E.SharedAnonFrames(frame_map, None)(1, 2) is None


def test_shared_anon_for_tasks_reuses_the_members_layers_and_vmas(forked_pair, monkeypatch):
    layer_a, layer_b = forked_pair
    monkeypatch.setattr(E.PageAnonProbe, "for_kernel",
                        classmethod(lambda cls, context, name: (lambda pfn: pfn == 0x20)))
    vmas = [vma(HEAP, flags=0x3), vma(HEAP + 0x2000, flags=0x3)]
    subjects = {1: E.Subject("task1", layer_a, vmas), 2: E.Subject("task2", layer_b, vmas),
                3: E.Subject("task3", None, vmas)}
    shared = E.shared_anon_for_tasks(SimpleNamespace(layers={}), "kernel", subjects)
    assert shared(1, 2) == 1 and shared(1, 9) is None and shared(1, 3) is None
    verdict = S.pair_relation(S.Record(1, 0, "x", evidence=S.Evidence()),
                              S.Record(2, 1, "x", evidence=S.Evidence()), shared)
    assert (verdict.relation, verdict.decided_by, verdict.e3) == (S.SAME_EXEC, "E3", 1)


def test_collect_for_reads_only_wanted_subjects_and_degrades_to_none(monkeypatch):
    seen = []

    class Reader:
        def collect(self, task, layer, vmas):
            seen.append((task, layer, vmas))
            return S.Evidence(exe_file=len(seen))

    monkeypatch.setattr(E.EvidenceReader, "for_kernel",
                        classmethod(lambda cls, context, name: Reader()))
    subjects = {1: E.Subject("t1", "L1", ["v1"]), 2: E.Subject("t2", None, ["v2"])}
    assert E.collect_for(None, "kernel", subjects, [2, 7]) == {2: S.Evidence(exe_file=1)}
    assert seen == [("t2", None, ["v2"])]
    assert E.collect_for(None, "kernel", subjects, []) == {} and len(seen) == 1

    def broken(cls, context, name):
        raise ValueError("no ISF types")
    monkeypatch.setattr(E.EvidenceReader, "for_kernel", classmethod(broken))
    assert E.collect_for(None, "kernel", subjects, [1, 2]) == {}


# --- argv / script (R7) --------------------------------------------------------------------

def _argv_task(argv_bytes, start=0x7000):
    from types import SimpleNamespace
    mm = SimpleNamespace(arg_start=start, arg_end=start + len(argv_bytes))
    layer = SimpleNamespace(read=lambda va, n: argv_bytes[va - start:va - start + n])
    return SimpleNamespace(mm=mm), layer


def test_read_argv_splits_the_nul_separated_block():
    from memdiver.vol3plugins.memdiver import sibling_evidence as E
    task, layer = _argv_task(b"python3\0-m\0http.server\0")
    assert E.read_argv(task, layer) == ["python3", "-m", "http.server"]
    assert E.read_argv(task, None) is None


def test_read_script_only_for_interpreters():
    from memdiver.vol3plugins.memdiver import sibling_evidence as E
    task, layer = _argv_task(b"python3\0-m\0http.server\0")
    assert E.read_script(task, layer, "/usr/bin/python3", "python3") == "module:http.server"
    assert E.read_script(task, layer, "/usr/sbin/dropbear", "dropbear") is None
    big, big_layer = _argv_task(b"a" * 5000)
    assert E.read_argv(big, big_layer) is None
