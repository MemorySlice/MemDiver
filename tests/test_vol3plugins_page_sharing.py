"""vol3plugins/memdiver/page_sharing.py (``memdiver.page_sharing.PageSharing``), unit level.

The page walk + classification run over synthetic x86_64 page tables under a REAL vol3
``LinuxIntel32e`` layer (tests/_synthetic_pagetables.py); grouping, shape and ELF build-id
parsing are pure. The real-image claim (C-SIB1, stock vol) is in
tests/test_vol3plugins_corpus_gate.py.
"""
import struct
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from memdiver.vol3plugins.memdiver import frames as F  # noqa: E402
from memdiver.vol3plugins.memdiver import page_sharing as PS  # noqa: E402
from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from memdiver.vol3plugins.memdiver import sibling_shape as SS  # noqa: E402
from tests._synthetic_pagetables import (  # noqa: E402
    ACCESSED, DIRTY, P, RW, USER, PageTables, PhysMemory, layers,
)

CODE, HEAP = 0x555500000000, 0x555500100000
VM_RX = PS.VM_READ | PS.VM_EXEC
VM_RW = PS.VM_READ | PS.VM_WRITE


# --- ELF build-id ---------------------------------------------------------------------------

def _note(name=b"GNU\0", desc=bytes(range(20)), ntype=PS.NT_GNU_BUILD_ID):
    pad = lambda b: b + b"\0" * (-len(b) % 4)  # noqa: E731
    return struct.pack("<III", len(name), len(desc), ntype) + pad(name) + pad(desc)


def _elf(load_vaddr, note_vaddr, note_size):
    header = bytearray(4096)
    header[:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", header, 32, 64)        # e_phoff
    struct.pack_into("<HH", header, 54, 56, 2)    # e_phentsize, e_phnum
    struct.pack_into("<IIQQQQQQ", header, 64, PS.PT_LOAD, 5, 0, load_vaddr, load_vaddr,
                     0x2000, 0x2000, 0x1000)
    struct.pack_into("<IIQQQQQQ", header, 120, PS.PT_NOTE, 4, 0x2000, note_vaddr, note_vaddr,
                     note_size, note_size, 4)
    return bytes(header)


@pytest.mark.parametrize("load_vaddr,base", [(0, CODE), (0x400000, 0x400000)])
def test_build_id_from_pie_and_et_exec_with_the_load_bias(load_vaddr, base):
    notes = _note(b"stapsdt\0", b"x" * 8, 3) + _note()   # a non-GNU note first
    memory = {base + 0x2000: notes}
    header = _elf(load_vaddr, load_vaddr + 0x2000, len(notes))
    assert PS.parse_build_id(header, base, lambda va, size: memory.get(va, b"")[:size]) == \
        bytes(range(20)).hex()


def test_build_id_absent_or_unreadable_or_not_elf():
    header = _elf(0, 0x2000, 32)
    assert PS.parse_build_id(header, CODE, lambda va, size: None) is None
    assert PS.parse_build_id(b"\x7fELF\x01\x01" + bytes(100), CODE, lambda va, s: None) is None
    assert PS.parse_build_id(b"MZ" + bytes(100), CODE, lambda va, s: None) is None
    assert PS.note_build_id(_note(ntype=1)) is None
    assert PS.note_build_id(b"\xff" * 12) is None  # oversized namesz: stop, never overrun


# --- grouping and shape: the plugin adapter over sibling_shape.py --------------------------

def _ev(exec_id):
    return SS.Evidence(exe_file=0xF000 + exec_id, anon_vma_roots=frozenset({0xA000 + exec_id}))


def _member(pid, ppid, layout, identity="build-id:aa", exec_id=1, build_id="aa", exe="/x"):
    return PS.Member(pid, ppid, "x", "proc%d" % pid, [], identity, build_id, exe, layout,
                     _ev(exec_id))


def _shapes(groups):
    return [(g.number, g.rule.shape, [m.pid for m in g.members]) for g in groups]


def test_forked_siblings_listener_listed_but_not_in_the_shape():
    members = [_member(10, 1, (1,)), _member(11, 10, (1,)), _member(12, 10, (1,))]
    (group,) = PS.sibling_groups(members, split=True)
    assert _shapes([group]) == [(1, PS.FORKED, [10, 11, 12])]
    assert group.layouts == {10: "L1", 11: "L1", 12: "L1"}
    assert [(m.record.pid, m.role, m.analysed) for m in group.rule.members] == [
        (10, "listener", False), (11, "child", True), (12, "child", True)]


def test_independent_instances_and_same_layout_without_fork_evidence():
    members = [_member(20, 1, (1,), exec_id=20), _member(21, 1, (1,), exec_id=21),
               _member(22, 1, (3,), exec_id=22)]
    (group,) = PS.sibling_groups(members, split=True)
    assert group.rule.shape == PS.INDEPENDENT and group.rule.family_root is None
    assert group.layouts == {20: "L1", 21: "L1", 22: "L2"}  # diagnostic only


def test_reexec_monitor_with_forked_child_is_mixed():
    """OpenSSH 9.6: each monitor is re-exec'd (own exec), its session is forked from it."""
    members = [_member(40, 1, (1,), exec_id=1), _member(41, 40, (2,), exec_id=2),
               _member(42, 41, (2,), exec_id=2), _member(43, 40, (3,), exec_id=3),
               _member(44, 43, (3,), exec_id=3)]
    (group,) = PS.sibling_groups(members, split=True)
    assert group.rule.shape == PS.MIXED and group.rule.family_root == 40
    assert group.layouts == {40: "L1", 41: "L2", 42: "L2", 43: "L3", 44: "L3"}


def test_group_splits_identities_and_families_singles_kept():
    members = [_member(1, 0, (1,), "build-id:b", build_id="b"),
               _member(2, 0, (1,), "exe:/a", build_id=None, exe="/a"),
               _member(3, 0, (1,), "build-id:b", build_id="b")]
    groups = PS.sibling_groups(members, split=True)
    assert [(g.rule.shape, [m.pid for m in g.members]) for g in groups] == [
        (PS.FORKED, [1, 3]), (PS.SINGLE, [2])]
    (whole,) = PS.sibling_groups(members, split=False)
    assert whole.rule.identity_kind == "selection" and [m.pid for m in whole.members] == [1, 2, 3]
    assert PS.sibling_groups([], split=False) == []


def test_member_record_and_pair_rows():
    members = [_member(10, 1, (1, 2, 3, 4)), _member(11, 10, (1, 2, 3, 4)),
               _member(12, 10, (1, 2, 3, 4), exec_id=9)]
    record = PS.member_record(members[0])
    assert (record.layout, record.build_id_source, record.evidence) == (
        (1, 2, 3, 4), "elf_note", _ev(1))
    (group,) = PS.sibling_groups(members, split=True)
    rows = [row for _depth, row in PS.pair_rows([group])]
    # the listener's pairs are listed for audit; only 11-12 decides the shape
    assert [r[:7] for r in rows] == [
        (1, PS.INDEPENDENT, 10, 11, False, "same_exec", "E5+E2"),
        (1, PS.INDEPENDENT, 10, 12, False, "different_exec", "E5+E2"),
        (1, PS.INDEPENDENT, 11, 12, True, "different_exec", "E5+E2")]
    assert rows[0][7:] == ("-", "same", "-", "-", "same")
    assert [c for c, _t in PS.PAIR_COLUMNS][:7] == [
        "Group", "Shape", "PID", "PeerPID", "InShape", "Relation", "DecidedBy"]


def test_vma_records_keeps_the_vmas_read_before_an_unreadable_node():
    """R2-8: one unreadable maple node no longer kills the run."""
    from volatility3.framework import exceptions

    class Vma(SimpleNamespace):
        def get_protection(self):
            return "rw-"

        def get_name(self, context, task):
            return "anon"

    def vma_iter():
        yield Vma(vm_start=0x1000, vm_end=0x2000, vm_flags=VM_RW, vm_file=0)
        raise exceptions.InvalidAddressException("layer", 0xdead, "maple node unreadable")

    task = SimpleNamespace(pid=7, mm=SimpleNamespace(start_brk=0, brk=0, get_vma_iter=vma_iter))
    (record,) = PS.vma_records(None, task)
    assert (record.start, record.end, record.perms) == (0x1000, 0x2000, "rw-")


def test_comm_option_documents_one_flag_with_several_names():
    """S-2: stock vol keeps only the last of a repeated --comm; the help says so."""
    (comm,) = [r for r in PS.PageSharing.get_requirements() if r.name == "comm"]
    assert "--comm dropbear sshd" in comm.description and "last" in comm.description
    assert "--comm dropbear sshd --group" in PS.__doc__
    assert "--comm dropbear --comm" not in PS.__doc__


# --- selection helpers (process_scope additions) -----------------------------------------

def test_dedup_by_mm_keeps_one_task_per_address_space():
    tasks = [SimpleNamespace(pid=1, mm=0x100), SimpleNamespace(pid=2, mm=0x200),
             SimpleNamespace(pid=3, mm=0x100)]
    kept, dropped = process_scope.dedup_by_mm(tasks)
    assert [t.pid for t in kept] == [1, 2] and dropped == {3: 1}


def test_selected_tasks_is_the_union_of_pid_and_comm(monkeypatch):
    from volatility3.plugins.linux import pslist

    def task(pid, name, mm=0x1000):
        return SimpleNamespace(pid=pid, mm=mm, comm=SimpleNamespace(
            cast=lambda *a, **k: name))

    tasks = [task(1, "init"), task(2, "sshd"), task(3, "dropbear"), task(4, "kthread", mm=0)]
    monkeypatch.setattr(pslist.PsList, "list_tasks", classmethod(lambda cls, ctx, k: iter(tasks)))
    pick = lambda **kw: [t.pid for t in process_scope.selected_tasks(None, "k", **kw)]  # noqa: E731
    assert pick() == [1, 2, 3]
    assert pick(pids=[1], comms=["dropbear"]) == [1, 3]
    assert pick(comms=["sshd"]) == [2]


# --- walk + classify + tally on a real vol3 layer ----------------------------------------

def _vma(start, end, flags, file_backed, name):
    return PS.VmaRecord(start, end, flags, file_backed, "", name)


@pytest.fixture
def siblings():
    """Two forked siblings: shared code page, one shared CoW heap page, one private heap
    page each, and a patched (dirty, private) code page in member B."""
    mem = PhysMemory()
    a, b = PageTables(mem), PageTables(mem)
    for pt in (a, b):
        pt.map4k(CODE, 0x10000, P | USER | ACCESSED)                   # page cache text
        pt.map4k(HEAP, 0x20000, P | USER | ACCESSED | DIRTY)           # fork CoW, W=0
    a.map4k(CODE + 0x1000, 0x11000, P | USER | ACCESSED)
    b.map4k(CODE + 0x1000, 0x31000, P | USER | ACCESSED | DIRTY)       # in-place patch
    a.map4k(HEAP + 0x1000, 0x21000, P | RW | USER | ACCESSED | DIRTY)
    b.map4k(HEAP + 0x1000, 0x22000, P | RW | USER | ACCESSED | DIRTY)
    vmas = [_vma(CODE, CODE + 0x2000, VM_RX, True, "/bin/x"),
            _vma(HEAP, HEAP + 0x3000, VM_RW, False, "[heap]")]
    walked = {pid: list(F.member_frames(lay, vmas)) for pid, lay in zip((1, 2), layers(mem, [a, b]))}
    return walked, PS.split_by_member(F.classify_frames(walked), walked)


def test_split_by_member_reattaches_each_vma(siblings):
    walked, labelled = siblings
    assert [len(labelled[m]) for m in (1, 2)] == [len(walked[1]), len(walked[2])]
    assert all(vma.start <= page.va < vma.end for pairs in labelled.values()
               for vma, page in pairs)


def test_tally_counts_the_classes_and_the_patched_code_page(siblings):
    _walked, labelled = siblings
    a, b = PS.tally(labelled[1]), PS.tally(labelled[2])
    assert (a["rss"], a["private_dirty"], a["shared_lineage"], a["shared_file"]) == \
        (0x4000, 0x1000, 0x1000, 0x2000)
    assert a["patched_code"] == 0 and b["patched_code"] == 1
    assert (b["private_dirty"], b["shared_file"]) == (0x2000, 0x1000)
    assert b["private_pct"] == 50.0 and a["private_pct"] == 25.0
    assert PS.counter_values(a)[:4] == (16, 4, 0, 4)


def test_class_runs_merge_adjacent_equal_pages(siblings):
    _walked, labelled = siblings
    runs = PS.class_runs(page for _vma, page in labelled[1])
    # the two code pages differ in evidence (T1: B maps it too; T0: only A), so no merge
    assert [r[:4] for r in runs] == [
        [hex(CODE), 0x1000, F.SHARED_FILE, "T1"], [hex(CODE + 0x1000), 0x1000, F.SHARED_FILE, "T0"],
        [hex(HEAP), 0x1000, F.SHARED_LINEAGE, "T1"],
        [hex(HEAP + 0x1000), 0x1000, F.PRIVATE_DIRTY, "T0"],
        [hex(HEAP + 0x2000), 0x1000, F.NOT_RESIDENT, "T0"]]
    same = F.ClassifiedPage(1, 0, 0x1000, 5, F.PRIVATE_DIRTY, "T0", False, False, True, True)
    assert PS.class_runs([same, same._replace(va=0x1000)]) == [
        ["0x0", 0x2000, F.PRIVATE_DIRTY, "T0", False, False]]


def test_is_code_needs_file_backed_exec_without_write():
    assert PS.is_code(_vma(0, 1, VM_RX, True, ""))
    assert not PS.is_code(_vma(0, 1, VM_RX | PS.VM_WRITE, True, ""))
    assert not PS.is_code(_vma(0, 1, VM_RX, False, ""))


def test_plugin_declares_the_documented_options():
    names = {r.name for r in PS.PageSharing.get_requirements()}
    assert {"kernel", "pid", "comm", "group", "pairs", "per_vma", "global", "dump"} <= names
    assert [c for c, _t in PS.COUNTER_COLUMNS][-1] == "PatchedCode"


def test_member_identity_is_the_rule_identity():
    """One identity concept: ``Member.identity`` is :func:`sibling_shape.identity` labelled."""
    assert PS.identity_label(SS.Record(1, 0, "x", "/a", "bb")) == "build-id:bb"
    assert PS.identity_label(SS.Record(1, 0, "x", "/a", None)) == "exe:/a"
    assert PS.identity_label(SS.Record(1, 0, "x", None, None)) == "comm:x"
    member = _member(2, 0, (1,), "exe:/a", build_id=None, exe="/a")
    assert PS.identity_label(PS.member_record(member)) == member.identity


def test_with_evidence_reads_each_member_with_its_own_layer_and_vmas(monkeypatch):
    seen = []

    class Reader:
        def collect(self, task, layer, vmas):
            seen.append((task, layer, vmas))
            return _ev(task)

    monkeypatch.setattr(PS.sibling_evidence.EvidenceReader, "for_kernel",
                        classmethod(lambda cls, context, name: Reader()))
    context = SimpleNamespace(layers={"proc1": "L1", "proc2": "L2"})
    members = [_member(1, 0, (1,))._replace(evidence=None, raw_vmas=["v1"]),
               _member(2, 0, (1,))._replace(evidence=None, raw_vmas=["v2"])]
    out = PS.with_evidence(context, "kernel", members, {1: 1, 2: 2}, [2])
    assert seen == [(2, "L2", ["v2"])]
    assert (out[0].evidence, out[1].evidence) == (None, _ev(2))


def test_e3_frame_map_comes_from_the_page_walk():
    """``walked_anon_map`` keeps resident private-anon frames (file/VM_SHARED/zero out)."""
    anon = PS.VmaRecord(0x1000, 0x3000, 0x3, False, "rw-", "")
    lib = PS.VmaRecord(0x8000, 0x9000, 0x5, True, "r-x", "/lib")
    shm = PS.VmaRecord(0x9000, 0xA000, 0x3 | PS.sibling_evidence.VM_SHARED, False, "rw-", "")

    def frame(va, pfn, state=F.RESIDENT):
        return F.PageFrame(va=va, length=F.PAGE_SIZE, pfn=pfn, entry=0, page_size=F.PAGE_SIZE,
                           state=state)

    walked = [(anon, frame(0x1000, 7)), (anon, frame(0x2000, 9)),
              (anon, frame(0x2000 + F.PAGE_SIZE, None, F.NOT_RESIDENT)),
              (lib, frame(0x8000, 11)), (shm, frame(0x9000, 12))]
    assert PS.sibling_evidence.walked_anon_map(walked, zero={9}) == {0x1000: 7}
