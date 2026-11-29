"""The Windows x64 ``--pid`` adapter of the MemDiver vol3 plugins (``windows_scope``).

Fake EPROCESS / ETHREAD / KTRAP_FRAME / VAD objects drive the pure helpers: the thread
filter by ``Cid.UniqueProcess``, the cycle guard, the ``SegCs == 0x33`` check, the trap
frame source order (base trap frame first, then ``KTHREAD.TrapFrame``), the VAD section
kinds and the writable selection (image VADs contribute only their writable PE sections),
and the dispatch in ``process_scope.targets``. The real-image proof lives in the W4 log.
"""
import ast
import logging
import struct
from types import SimpleNamespace

import pytest

pytest.importorskip("volatility3")

from volatility3.framework import exceptions  # noqa: E402

from memdiver.vol3plugins.memdiver import process_scope  # noqa: E402
from memdiver.vol3plugins.memdiver import windows_scope as WS  # noqa: E402

TRAP_SIZE = 0x190
BASE = 0x7FF600000000


# --------------------------------------------------------------------------- fakes


def thread(offset, owner, tid=None, initial=None, trap=None):
    """A fake ``_ETHREAD``: list offset, ``Cid`` and the two trap-frame sources."""
    return SimpleNamespace(vol=SimpleNamespace(offset=offset),
                           Cid=SimpleNamespace(UniqueProcess=owner, UniqueThread=tid),
                           Tcb=SimpleNamespace(InitialStack=initial, TrapFrame=trap))


class FakeKernel(object):
    """``object(_KTRAP_FRAME, offset)`` from a ``{address: (cs, rip, rsp, rbp)}`` map."""

    symbol_table_name = "nt"

    def __init__(self, frames):
        self.frames = frames
        self.reads = []

    def object(self, object_type, offset, absolute=False):
        assert object_type == "_KTRAP_FRAME" and absolute
        self.reads.append(offset)
        if offset not in self.frames:
            raise exceptions.InvalidAddressException("kernel", offset, "paged out")
        cs, rip, rsp, rbp = self.frames[offset]
        return SimpleNamespace(SegCs=cs, Rip=rip, Rsp=rsp, Rbp=rbp)

    def get_type(self, name):
        assert name == "_KTRAP_FRAME"
        return SimpleNamespace(size=TRAP_SIZE)


class FakeList(object):
    def __init__(self, entries):
        self.entries = entries

    def to_list(self, symbol_type, member):
        assert symbol_type == "nt!_ETHREAD" and member == "ThreadListEntry"
        return iter(self.entries)


def fake_proc(pid, threads, name="ssh.exe"):
    image = SimpleNamespace(vol=SimpleNamespace(count=15),
                            cast=lambda *a, **k: name)
    return SimpleNamespace(UniqueProcessId=pid, ImageFileName=image,
                           ThreadListHead=FakeList(threads))


def fake_vad(start, end, protection, vad_type=0, private=1, file_name=None):
    flags = SimpleNamespace(Protection=protection, VadType=vad_type)
    vad = SimpleNamespace(u=SimpleNamespace(VadFlags=flags),
                          get_start=lambda: start, get_end=lambda: end,
                          get_private_memory=lambda: private,
                          get_file_name=lambda: file_name,
                          has_member=lambda name: name in ("u", "VadFlags"))
    vad.u.has_member = lambda name: name == "VadFlags"
    return vad


def pe_image(sections, e_lfanew=0x80):
    """A PE header with *sections* ``[(rva, virtual_size, characteristics)]``."""
    data = bytearray(0x1000)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, e_lfanew)
    data[e_lfanew:e_lfanew + 4] = b"PE\0\0"
    struct.pack_into("<H", data, e_lfanew + 6, len(sections))
    struct.pack_into("<H", data, e_lfanew + 20, 0xF0)
    table = e_lfanew + 24 + 0xF0
    for index, (rva, size, flags) in enumerate(sections):
        struct.pack_into("<III", data, table + 40 * index + 8, size, rva, size)
        struct.pack_into("<I", data, table + 40 * index + 36, flags)
    return bytes(data)


def reader_of(blob, base=BASE):
    def read(address, length):
        offset = address - base
        if offset < 0 or offset + length > len(blob):
            return None
        return blob[offset:offset + length]
    return read


# --------------------------------------------------------------------------- threads


def test_own_threads_drops_foreign_threads_of_a_smeared_list():
    entries = [thread(0x10, 9212), thread(0x20, 4), thread(0x30, 9212)]
    kept = WS.own_threads(entries, 9212, lambda t: t.vol.offset, WS._owner)
    assert [t.vol.offset for t in kept] == [0x10, 0x30]


def test_own_threads_stops_at_a_cycle():
    first, second = thread(0x10, 7), thread(0x20, 7)
    looped = [first, second, first, second, first]
    kept = WS.own_threads(looped, 7, lambda t: t.vol.offset, WS._owner)
    assert kept == [first, second]


def test_user_registers_accepts_only_a_64_bit_user_cs():
    kernel_frame = (0x10, 0xFFFFF80000001000, 0xFFFF800000002000, 0)
    wow64_frame = (0x23, 0x401000, 0x12FF00, 0x12FF40)
    user_frame = (0x33, 0x7FFCB2E6DC24, 0x5A8C8FB958, 0)
    assert WS.user_registers([kernel_frame, wow64_frame]) is None
    assert WS.user_registers([kernel_frame, user_frame]) == (0x5A8C8FB958, 0, 0x7FFCB2E6DC24)
    # only the low 16 bits are the selector
    assert WS.user_registers([(0xABCD0033, 1, 2, 3)]) == (2, 3, 1)


def test_user_registers_skips_unreadable_frames_and_keeps_rbp_zero():
    assert WS.user_registers([None, (None, 1, 2, 3)]) is None
    assert WS.user_registers([(0x33, 1, 2, None)]) == (2, 0, 1)


def test_trap_frame_addresses_try_the_base_trap_frame_first():
    assert WS.trap_frame_addresses(0x9000, 0x5000, TRAP_SIZE) == [
        ("basetrap", 0x9000 - TRAP_SIZE), ("trapframe", 0x5000)]
    assert WS.trap_frame_addresses(None, 0x5000, TRAP_SIZE) == [("trapframe", 0x5000)]
    assert WS.trap_frame_addresses(0, None, TRAP_SIZE) == []


def test_thread_registers_prefer_the_base_trap_frame():
    kernel = FakeKernel({0x9000 - TRAP_SIZE: (0x33, 0xAAA, 0x1000, 0),
                         0x5000: (0x33, 0xBBB, 0x2000, 0)})
    found = WS.thread_user_registers(kernel, thread(1, 1, initial=0x9000, trap=0x5000),
                                     TRAP_SIZE)
    assert found == (0x1000, 0, 0xAAA)


def test_thread_registers_fall_back_to_ktrap_frame_when_the_base_frame_is_not_user():
    kernel = FakeKernel({0x9000 - TRAP_SIZE: (0x10, 0xAAA, 0x1000, 0),
                         0x5000: (0x33, 0xBBB, 0x2000, 0x2100)})
    found = WS.thread_user_registers(kernel, thread(1, 1, initial=0x9000, trap=0x5000),
                                     TRAP_SIZE)
    assert found == (0x2000, 0x2100, 0xBBB)
    assert kernel.reads == [0x9000 - TRAP_SIZE, 0x5000]


def test_thread_registers_none_when_the_kernel_stack_is_paged_out():
    kernel = FakeKernel({})
    assert WS.thread_user_registers(kernel, thread(1, 1, initial=0x9000, trap=0x5000),
                                    TRAP_SIZE) is None


def test_process_thread_registers_have_the_template_shape_and_main_first():
    frames = {0x9000 - TRAP_SIZE: (0x33, 0xAAA, 0x1000, 0),
              0x7000 - TRAP_SIZE: (0x33, 0xCCC, 0x3000, 0)}
    proc = fake_proc(9212, [thread(0x10, 9212, 7692, initial=0x9000),
                            thread(0x20, 4, 99, initial=0x8000),        # foreign: dropped
                            thread(0x30, 9212, 232, initial=0x7000),
                            thread(0x40, 9212, 3628, initial=0x6000)])  # paged out
    context = SimpleNamespace(modules={"kernel": FakeKernel(frames)})
    assert WS.process_thread_contexts(context, "kernel", proc) == [
        (7692, (0x1000, 0, 0xAAA), True), (232, (0x3000, 0, 0xCCC), False), (3628, None, False)]
    assert WS.process_thread_registers(context, "kernel", proc) == [
        ((0x1000, 0, "x86_64"), True), ((0x3000, 0, "x86_64"), False), (None, False)]


# --------------------------------------------------------------------------- sections


def test_is_writable_by_mm_protection_index():
    assert [WS.is_writable(p) for p in (1, 2, 3, 4, 5, 6, 7)] == [
        False, False, False, True, True, True, True]
    assert WS.is_writable(0x18) is False      # MM_DECOMMIT / no access
    assert WS.is_writable(0x14) is True       # guard | read-write
    assert WS.is_writable(None) is False


@pytest.mark.parametrize("args,kind", [
    ((2, "\\Windows\\System32\\ntdll.dll", 0), WS.KIND_IMAGE),
    ((0, "\\Windows\\locale.nls", 0), WS.KIND_MAPPED),
    ((0, None, 1), WS.KIND_PRIVATE),
    ((0, None, 0), WS.KIND_SHARED),
])
def test_region_kind_by_vad_type_file_and_private_flag(args, kind):
    vad_type, file_name, private = args
    assert WS.region_kind(0x1000, 0x2000, vad_type, file_name, private, [], []) == kind


def test_region_kind_stack_and_heap_by_thread_sp_and_peb_heaps():
    assert WS.region_kind(0x1000, 0x9000, 0, None, 1, [], [0x8FF8]) == WS.KIND_STACK
    assert WS.region_kind(0x1000, 0x9000, 0, None, 1, [0x1000], []) == WS.KIND_HEAP
    assert WS.region_kind(0x1000, 0x9000, 0, None, 1, [0x9000], [0x9000]) == WS.KIND_PRIVATE


def test_pe_writable_spans_finds_the_data_sections():
    blob = pe_image([(0x1000, 0x5432, 0x60000020),            # .text  RX
                     (0x7000, 0x0800, 0xC0000040),            # .data  RW
                     (0x8000, 0x1200, 0x40000040)])           # .rdata R
    assert WS.pe_writable_spans(reader_of(blob), BASE, 0xA000) == [(BASE + 0x7000, 0x1000)]


def test_pe_writable_spans_empty_without_readable_headers():
    assert WS.pe_writable_spans(lambda a, n: None, BASE, 0x10000) == []
    assert WS.pe_writable_spans(reader_of(b"\0" * 0x1000), BASE, 0x10000) == []


def test_select_sections_writable_regions_and_writable_image_sections():
    regions = [WS.Region(0x1000, 0x1000, WS.KIND_HEAP, True),
               WS.Region(0x2000, 0x1000, WS.KIND_MAPPED, False),
               WS.Region(BASE, 0xA000, WS.KIND_IMAGE, False, spans=[(BASE + 0x7000, 0x1000)])]
    assert WS.select_sections(regions, False) == [(0x1000, 0x1000), (BASE + 0x7000, 0x1000)]
    assert WS.select_sections(regions, True) == [(0x1000, 0x1000), (0x2000, 0x1000),
                                                 (BASE, 0xA000)]


def test_vad_regions_sorted_with_kinds_and_image_spans():
    blob = pe_image([(0x7000, 0x0800, 0xC0000040)])
    vads = [fake_vad(BASE, BASE + 0x9FFF, 7, vad_type=2, private=0, file_name="ssh.exe"),
            fake_vad(0x5A8C800000, 0x5A8C8FFFFF, 4),
            fake_vad(0x19C42100000, 0x19C421FFFFF, 4),
            fake_vad(0x7FFE0000, 0x7FFE0FFF, 1)]
    proc = SimpleNamespace(UniqueProcessId=9212, get_vad_root=lambda: SimpleNamespace(
        traverse=lambda: iter(vads)))
    regions = WS.vad_regions(proc, heaps=[0x19C42100000], stack_sps=[0x5A8C8FB958],
                             read=reader_of(blob))
    assert [(hex(r.start), r.kind, r.writable) for r in regions] == [
        ("0x7ffe0000", WS.KIND_PRIVATE, False), ("0x5a8c800000", WS.KIND_STACK, True),
        ("0x19c42100000", WS.KIND_HEAP, True), (hex(BASE), WS.KIND_IMAGE, False)]
    assert regions[-1].spans == [(BASE + 0x7000, 0x1000)] and regions[-1].size == 0xA000


def test_vad_regions_none_when_the_tree_is_unreadable():
    def broken():
        raise exceptions.InvalidAddressException("layer", 0, "bad")
    proc = SimpleNamespace(UniqueProcessId=1, get_vad_root=broken)
    assert WS.vad_regions(proc) is None


# --------------------------------------------------------------------------- selection


def test_names_match_with_and_without_exe():
    assert WS.normalized_name("SSH.EXE") == "ssh"
    assert WS.normalized_name("C:\\Program Files\\OpenSSH\\sshd.exe") == "sshd"
    assert WS.name_matches("ssh.exe", ["ssh"]) and WS.name_matches("ssh.exe", ["SSH.exe"])
    assert not WS.name_matches("sshd.exe", ["ssh"])
    assert WS.wanted_by(lambda comm: comm == "sshd", "sshd.exe")
    assert WS.wanted_by(None, "anything")


def test_select_processes_union_of_pids_and_names_else_wanted():
    procs = [fake_proc(4, [], "System"), fake_proc(9212, [], "ssh.exe"),
             fake_proc(2908, [], "sshd.exe"), fake_proc(1, [], "smss.exe")]
    pids_of = lambda chosen: [WS.process_pid(p) for p in chosen]  # noqa: E731
    assert pids_of(WS.select_processes(procs, [4], ["sshd"])) == [4, 2908]
    assert pids_of(WS.select_processes(procs, wanted=lambda n: n in ("ssh", "sshd"))) == [
        9212, 2908]
    assert pids_of(WS.select_processes(procs)) == [4, 9212, 2908, 1]


# --------------------------------------------------------------------------- dispatch


class WindowsMixin(object):
    """Named like vol's ``layers.intel.WindowsMixin``."""


class FakeWindowsLayer(WindowsMixin):
    def __init__(self):
        self.metadata = {"os": "Unknown"}
        self.config = {"memory_layer": "base"}


def windows_context():
    return (SimpleNamespace(layers={"layer_name": FakeWindowsLayer()}, modules={},
                            symbol_space={}, config={}),
            {"kernel": False, "kernel.layer_name": "layer_name", "pid": [9212]})


def test_targets_dispatch_a_windows_image_to_the_adapter(monkeypatch):
    context, config = windows_context()
    calls = []
    monkeypatch.setattr(WS, "build_kernel", lambda ctx, layer: calls.append(layer) or "kmod")
    monkeypatch.setattr(WS, "windows_targets", lambda ctx, kernel, pids, comms, wanted, all_r,
                        cls: [cls("proc_layer", [(1, 2)], 9212, "ssh.exe", "process:9212")])
    monkeypatch.setattr(process_scope, "selected_tasks", lambda *a, **k: pytest.fail("linux"))
    found = process_scope.targets(context, config, "memdiver.ssh", lambda comm: True)
    assert [(t.pid, t.name, t.scope) for t in found] == [(9212, "ssh.exe", "process:9212")]
    assert calls == ["layer_name"]


def test_targets_refuse_by_name_when_windows_symbols_do_not_resolve(monkeypatch, caplog):
    context, config = windows_context()
    monkeypatch.setattr(WS, "build_kernel", lambda ctx, layer: None)
    with caplog.at_level(logging.ERROR, logger=process_scope.vollog.name):
        assert process_scope.targets(context, config, "memdiver.ssh", lambda c: True) == []
    assert "memdiver.ssh refused (no_kernel): Windows kernel image without usable" in caplog.text


def test_build_kernel_is_none_on_a_context_it_cannot_scan():
    context, _config = windows_context()
    assert WS.build_kernel(context, "layer_name") is None
    assert WS.build_kernel(SimpleNamespace(), "layer_name") is None


def test_windows_selection_reports_missing_pids_and_names(monkeypatch):
    context, config = windows_context()
    monkeypatch.setattr(WS, "build_kernel", lambda ctx, layer: "kmod")
    monkeypatch.setattr(WS, "windows_targets", lambda ctx, kernel, pids, comms, wanted, all_r,
                        cls: [cls("l", [], 9212, "ssh.exe", "process:9212")])
    targets, pids, names = process_scope.windows_selection(context, config, [9212, 5],
                                                           ["ssh", "notepad.exe"])
    assert [t.pid for t in targets] == [9212] and pids == [5] and names == ["notepad.exe"]


def test_target_thread_registers_windows_target_and_reason_elsewhere():
    regs = [((0x1000, 0, "x86_64"), True)]
    windows = process_scope.Target("l", [], 9212, "ssh.exe", "process:9212",
                                   thread_registers=regs)
    assert process_scope.target_thread_registers(None, {}, windows) == (regs, None)
    linux = process_scope.Target("l", [], 1, "systemd", "process:1")
    found, reason = process_scope.target_thread_registers(None, {}, linux)
    assert found is None and reason.startswith("thread.no_thread_context")


def test_linux_and_msl_targets_keep_their_shape():
    target = process_scope.Target("l", None, 1, "x", "msl:1")
    assert (target.regions, target.process, target.thread_registers) == (None, None, None)


# --------------------------------------------------------------------------- import rules


def _module_level_imports(module):
    import inspect

    tree = ast.parse(inspect.getsource(module), feature_version=(3, 8))
    names = []
    for node in tree.body:
        if isinstance(node, ast.Import):
            names += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names.append(("." * node.level) + (node.module or ""))
    return names


def test_windows_scope_imports_only_stdlib_and_the_vol_framework_at_load():
    for name in _module_level_imports(WS):
        assert not name.startswith("volatility3.plugins"), name
        assert name.split(".")[0] in ("logging", "re", "struct", "typing", "volatility3"), name


def test_process_scope_never_imports_a_windows_plugin_at_load():
    assert not any("plugins.windows" in n for n in _module_level_imports(process_scope))
