"""Thread Context blocks for a process extracted from a memory image (opt-in ``threads``).

Covers ``core/image/thread_regs.py`` (pt_regs at the top of each kernel stack -> the ELF-core
register file), ``extract_process_to_msl(threads=...)`` (blocks before the first region, read
back with their role bits), ``image_extract_process_result(threads=True)`` (payload key only
when asked) and the ``memdiver.extract`` vol plugin's ``--threads`` pass-through. A fake
kernel layer and fake tasks stand in for the image; no corpus.
"""
from __future__ import annotations

import struct
import sys
import threading
import types
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.core.image import thread_regs as TR
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.msl.enums import (REG_ROLE_FLAGS, REG_ROLE_FP, REG_ROLE_PC, REG_ROLE_SP,
                                REG_ROLE_TLS, TC_FLAG_CURRENT, TC_FLAG_PARTIAL,
                                TC_FLAG_SUSPENDED, BlockType)
from memdiver.msl.image_extract import extract_process_to_msl
from memdiver.msl.reader import MslReader
from memdiver.msl.thread_registers import elf_x86_64_prstatus_regs
from memdiver.msl.writer import CapBit
from tests.test_import_image import FakeProcAdapter

PT_REGS_NAMES = ("r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax",
                 "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss")
ELF_NAMES = PT_REGS_NAMES[:18] + ("rflags", "rsp", "ss", "fs_base", "gs_base",
                                  "ds", "es", "fs", "gs")
USER_CS, USER_SS = 0x33, 0x2B
KERNEL_CS, KERNEL_SS = 0x10, 0x18
STACK = 0xC90000010000          # de-canonicalized kernel VA (48-bit layer)
STACK_CANONICAL = 0xFFFF000000000000 | STACK
FS_BASE = 0x7F0000001740
SUSPENDED_CURRENT = TC_FLAG_SUSPENDED | TC_FLAG_CURRENT


def pt_regs(**values):
    """21 pt_regs slots: distinct fillers, user-mode cs/ss unless overridden."""
    defaults = {name: 0x1000 + index for index, name in enumerate(PT_REGS_NAMES)}
    defaults.update(cs=USER_CS, ss=USER_SS, rip=0x555500001000, rsp=0x7FFD00002000,
                    rbp=0x7FFD00002100, eflags=0x246)
    defaults.update(values)
    return struct.pack("<21Q", *(defaults[name] for name in PT_REGS_NAMES))


class FakeKernelLayer:
    """Read only the configured pt_regs blocks. Treat other addresses as unmapped."""
    metadata = {"architecture": "Intel64"}
    address_mask = (1 << 48) - 1

    def __init__(self, blocks=None):
        self.blocks = dict(blocks or {})
        self.reads = []

    def read(self, address, length, pad=False):
        self.reads.append(address)
        data = self.blocks.get(address)
        if data is None or len(data) < length:
            raise LookupError(f"unmapped {address:#x}")
        return data[:length]


def top_of(stack, thread_size=16384):
    return stack + thread_size - TR.PT_REGS_SIZE


def thread_struct(**values):
    fields = dict(fsbase=FS_BASE, gsbase=0, ds=0, es=0, fsindex=0, gsindex=0)
    fields.update(values)
    return SimpleNamespace(**{k: v for k, v in fields.items() if v is not None})


def task(tid, stack=STACK, comm="sshd", threads=None, thread=None):
    obj = SimpleNamespace(pid=tid, stack=stack, thread=thread or thread_struct(),
                          comm=SimpleNamespace(cast=lambda *a, **k: comm))
    if threads is not None:
        obj.get_threads = lambda: iter(threads)
    return obj


def by_name(registers):
    return {r.name: r for r in registers}


def u64(register):
    return int.from_bytes(register.value, "little")


# -- pt_regs decode + THREAD_SIZE / user-mode selection --------------------------------------

def test_pt_regs_decode_is_the_elf_core_register_file():
    layer = FakeKernelLayer({top_of(STACK): pt_regs()})
    thread_struct_values = thread_struct(gsbase=0x1234, ds=1, es=2, fsindex=3, gsindex=4)
    (thread,) = TR.thread_contexts(layer, task(100, thread=thread_struct_values))
    assert [r.name for r in thread.registers] == list(ELF_NAMES)
    pr_reg = pt_regs() + struct.pack("<6Q", FS_BASE, 0x1234, 1, 2, 3, 4)
    assert thread.registers == elf_x86_64_prstatus_regs(pr_reg).registers
    regs = by_name(thread.registers)
    assert (u64(regs["rip"]), u64(regs["rsp"]), u64(regs["rbp"])) == (
        0x555500001000, 0x7FFD00002000, 0x7FFD00002100)
    assert (u64(regs["fs_base"]), u64(regs["gs_base"])) == (FS_BASE, 0x1234)
    assert [u64(regs[n]) for n in ("ds", "es", "fs", "gs")] == [1, 2, 3, 4]
    roles = {r.name: r.flags for r in thread.registers if r.flags}
    assert roles == {"rip": REG_ROLE_PC, "rsp": REG_ROLE_SP, "rbp": REG_ROLE_FP,
                     "fs_base": REG_ROLE_TLS, "rflags": REG_ROLE_FLAGS}
    assert (thread.thread_id, thread.flags, thread.name) == (100, SUSPENDED_CURRENT, "sshd")


def test_kasan_thread_size_is_used_when_16k_frame_is_kernel_mode():
    layer = FakeKernelLayer({
        top_of(STACK): pt_regs(cs=KERNEL_CS, ss=KERNEL_SS, rsp=0x1),
        top_of(STACK, 32768): pt_regs(rsp=0x7FFD0000AA00)})
    (thread,) = TR.thread_contexts(layer, task(100))
    assert u64(by_name(thread.registers)["rsp"]) == 0x7FFD0000AA00


def test_kasan_thread_size_is_used_when_16k_frame_is_unreadable():
    layer = FakeKernelLayer({top_of(STACK, 32768): pt_regs(rsp=0x7FFD0000BB00)})
    assert TR.linux_user_pt_regs(TR._kernel_reader(layer), STACK)[19] == 0x7FFD0000BB00
    assert layer.reads == [top_of(STACK), top_of(STACK, 32768)]


def test_16k_wins_without_reading_the_kasan_slot():
    layer = FakeKernelLayer({top_of(STACK): pt_regs()})
    assert TR.linux_user_pt_regs(TR._kernel_reader(layer), STACK) is not None
    assert layer.reads == [top_of(STACK)]


@pytest.mark.parametrize("cs,ss,user", [
    (USER_CS, USER_SS, True), (KERNEL_CS, KERNEL_SS, False),
    (USER_CS, KERNEL_SS, False), (KERNEL_CS, USER_SS, False)])
def test_user_mode_needs_rpl3_in_cs_and_ss(cs, ss, user):
    assert TR.linux_is_user_mode(struct.unpack("<21Q", pt_regs(cs=cs, ss=ss))) is user


@pytest.mark.parametrize("blocks,stack", [
    ({}, STACK),                                                  # stack page unmapped
    ({top_of(STACK): pt_regs(cs=KERNEL_CS, ss=KERNEL_SS)}, STACK),  # kernel frame only
    ({top_of(STACK): pt_regs()}, 0),                              # no stack (exited task)
    ({top_of(STACK): pt_regs()[:100]}, STACK),                    # short read
])
def test_thread_without_user_pt_regs_is_skipped(blocks, stack):
    assert TR.thread_contexts(FakeKernelLayer(blocks), task(100, stack=stack)) == []


def test_canonical_stack_pointer_is_masked_to_the_layer():
    layer = FakeKernelLayer({top_of(STACK): pt_regs()})
    (thread,) = TR.thread_contexts(layer, task(100, stack=STACK_CANONICAL))
    assert thread.thread_id == 100


# -- thread group: leader first, dedupe, flags --------------------------------------------------

def _group_layer(*stacks):
    return FakeKernelLayer({top_of(s): pt_regs(rsp=0x7FFD00000000 + s % 0x100000)
                            for s in stacks})


def test_leader_first_deduplicated_and_only_leader_current():
    s1, s2, s3 = STACK, STACK + 0x10000, STACK + 0x20000
    workers = [task(101, s2, "worker"), task(100, s1), task(102, s3, "worker"),
               task(101, s2, "worker")]
    leader = task(100, s1, "sshd", threads=workers)
    threads = TR.thread_contexts(_group_layer(s1, s2, s3), leader)
    assert [t.thread_id for t in threads] == [100, 101, 102]
    assert [t.name for t in threads] == ["sshd", "worker", "worker"]
    assert [t.flags for t in threads] == [SUSPENDED_CURRENT, TC_FLAG_SUSPENDED,
                                          TC_FLAG_SUSPENDED]


def test_undecodable_leader_leaves_no_current_thread():
    s2 = STACK + 0x10000
    leader = task(100, 0, threads=[task(101, s2, "worker")])
    (thread,) = TR.thread_contexts(_group_layer(s2), leader)
    assert (thread.thread_id, thread.flags) == (101, TC_FLAG_SUSPENDED)


def test_missing_or_broken_thread_list_keeps_the_leader():
    layer = _group_layer(STACK)
    assert [t.thread_id for t in TR.thread_contexts(layer, task(100))] == [100]
    broken = task(100)

    def boom():
        raise LookupError("smashed thread_group list")
    broken.get_threads = boom
    assert [t.thread_id for t in TR.thread_contexts(layer, broken)] == [100]


def test_a_thread_list_that_breaks_part_way_keeps_the_threads_read_before():
    """The same walk the plugin's ``--pid`` mode inlines (the pt_regs runtime block)."""
    s2 = STACK + 0x10000
    leader = task(100)

    def smashed():
        yield task(101, s2, "worker")
        raise LookupError("smashed thread_group list")
    leader.get_threads = smashed
    threads = TR.thread_contexts(_group_layer(STACK, s2), leader)
    assert [t.thread_id for t in threads] == [100, 101]


def test_unreadable_fsbase_marks_partial_and_writes_zero():
    layer = FakeKernelLayer({top_of(STACK): pt_regs()})
    (thread,) = TR.thread_contexts(layer, task(100, thread=thread_struct(fsbase=None)))
    assert thread.flags == SUSPENDED_CURRENT | TC_FLAG_PARTIAL
    assert u64(by_name(thread.registers)["fs_base"]) == 0


def test_unreadable_selectors_are_zero_but_not_partial():
    layer = FakeKernelLayer({top_of(STACK): pt_regs()})
    values = thread_struct(ds=None, es=None, fsindex=None, gsindex=None)
    (thread,) = TR.thread_contexts(layer, task(100, thread=values))
    assert thread.flags == SUSPENDED_CURRENT
    assert [u64(by_name(thread.registers)[n]) for n in ("ds", "es", "fs", "gs")] == [0] * 4


# -- process_thread_contexts: arch gate + task lookup -----------------------------------------

def _image_ctx(layer, has_kernel=True):
    return SimpleNamespace(has_kernel=has_kernel, lock=threading.RLock(),
                           context=SimpleNamespace(layers={"kl": layer}),
                           kernel=SimpleNamespace(layer_name="kl"))


def test_process_thread_contexts_looks_up_the_pid(monkeypatch):
    from memdiver.core.image import adapters
    seen = []
    monkeypatch.setattr(adapters, "find_task", lambda ctx, pid: seen.append(pid) or task(pid))
    threads = TR.process_thread_contexts(_image_ctx(_group_layer(STACK)), 100)
    assert seen == [100] and [t.thread_id for t in threads] == [100]


@pytest.mark.parametrize("architecture,has_kernel", [("AArch64", True), ("Intel32", True),
                                                     ("Intel64", False)])
def test_other_architectures_or_no_kernel_yield_nothing(monkeypatch, architecture, has_kernel):
    from memdiver.core.image import adapters

    def never(*a):
        raise AssertionError("find_task must not run")
    monkeypatch.setattr(adapters, "find_task", never)
    layer = _group_layer(STACK)
    layer.metadata = {"architecture": architecture}
    assert TR.process_thread_contexts(_image_ctx(layer, has_kernel), 100) == []


# -- extract_process_to_msl(threads=...) --------------------------------------------------------

@pytest.fixture
def source(tmp_path):
    (tmp_path / "img.lime").write_bytes(b"\x00" * 5000)
    desc = ViewDescriptor("img.lime", "ab" * 32, ViewKind.PROCESS, pid=4242,
                          profile=ProfileRef("p.json"))
    src = Vol3LayerSource(desc.write(tmp_path / "v.mdview"),
                          adapter_factory=lambda d, p: FakeProcAdapter())
    src.open()
    yield src
    src.close()


def _two_threads():
    s2 = STACK + 0x10000
    leader = task(4242, STACK, "victim", threads=[task(4243, s2, "victim-w")])
    return TR.thread_contexts(_group_layer(STACK, s2), leader)


def _block_types(path):
    with MslReader(path) as reader:
        return [int(h.block_type) for h, _ in reader.iter_blocks()]


def test_extract_writes_thread_blocks_before_the_first_region(source, tmp_path):
    out = tmp_path / "t.msl"
    result = extract_process_to_msl(source, out, note_fields={}, threads=_two_threads())
    assert result.thread_contexts == 2
    types_ = _block_types(out)
    first_region = types_.index(int(BlockType.MEMORY_REGION))
    tc_positions = [i for i, t in enumerate(types_) if t == int(BlockType.THREAD_CONTEXT)]
    assert len(tc_positions) == 2 and max(tc_positions) < first_region
    with MslReader(out) as reader:
        assert reader.file_header.cap_bitmap & CapBit.THREAD_CONTEXTS
        contexts = reader.collect_thread_contexts()
    assert [(c.thread_id, c.name, c.flags) for c in contexts] == [
        (4242, "victim", SUSPENDED_CURRENT), (4243, "victim-w", TC_FLAG_SUSPENDED)]
    for context in contexts:
        sp = [r for r in context.registers if r.flags & REG_ROLE_SP]
        fp = [r for r in context.registers if r.flags & REG_ROLE_FP]
        assert [r.name for r in sp] == ["rsp"] and [r.name for r in fp] == ["rbp"]
    assert u64(by_name(contexts[0].registers)["rsp"]) == 0x7FFD00000000 + STACK % 0x100000


@pytest.mark.parametrize("threads", [None, []])
def test_extract_without_threads_writes_no_block(source, tmp_path, threads):
    out = tmp_path / "p.msl"
    kwargs = {} if threads is None else {"threads": threads}
    result = extract_process_to_msl(source, out, note_fields={}, **kwargs)
    assert result.thread_contexts == 0
    assert int(BlockType.THREAD_CONTEXT) not in _block_types(out)
    with MslReader(out) as reader:
        assert not reader.file_header.cap_bitmap & CapBit.THREAD_CONTEXTS
        assert reader.collect_thread_contexts() == []


# -- image_extract_process_result(threads=...) -------------------------------------------------

class _PhysLayer:
    maximum_address = 0x1FFF


def _fake_ctx():
    return SimpleNamespace(
        context=SimpleNamespace(layers={"phys": _PhysLayer()}), physical_layer="phys",
        kernel=SimpleNamespace(name="kernel"), lock=threading.RLock(),
        canonical_kernel_va=lambda a: a, describe=lambda: {})


class _FakeSource:
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return None

    def metadata(self):
        return {"layer": {"view": "process", "pid": 7, "comm": "sshd"}}


@pytest.fixture
def app_env(tmp_path, monkeypatch):
    from memdiver.app import tools_image as ti
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    image, isf = tmp_path / "img" / "box.lime", tmp_path / "img" / "box.isf.json"
    image.parent.mkdir()
    image.write_bytes(b"\x00" * 8192)
    isf.write_text("{}", encoding="utf-8")
    desc = ViewDescriptor(str(image), "ef" * 32, ViewKind.PROCESS, pid=7,
                          profile=ProfileRef(str(isf), "cd" * 32, "explicit"))
    seen = {"calls": [], "built": []}

    def extract(source, output_path, *, note_fields, physical_ranges=None, **kwargs):
        seen["calls"].append(kwargs)
        Path(output_path).write_bytes(b"MSL")
        return SimpleNamespace(output_path=Path(output_path), pid=7, regions_written=3,
                               captured_bytes=0, state_bytes={}, physical_ranges=1,
                               thread_contexts=len(kwargs.get("threads") or ()))
    module = types.ModuleType("memdiver.msl.image_extract")
    module.extract_process_to_msl = extract
    monkeypatch.setitem(sys.modules, "memdiver.msl.image_extract", module)
    monkeypatch.setattr("memdiver.core.dump_source.open_dump", lambda p, **k: _FakeSource(p))
    monkeypatch.setattr(ti, "get_image_context", lambda *a, **k: _fake_ctx())
    monkeypatch.setattr(TR, "process_thread_contexts",
                        lambda ctx, pid: seen["built"].append(pid) or ["t0", "t1"])
    return SimpleNamespace(ti=ti, view=str(desc.write(tmp_path / "process.mdview")),
                           out=tmp_path / "o", seen=seen)


def test_app_default_call_and_payload_are_unchanged(app_env):
    payload = app_env.ti.image_extract_process_result(app_env.view,
                                                      str(app_env.out / "a.msl")).payload
    assert "thread_contexts" not in payload
    assert app_env.seen["calls"] == [{}] and app_env.seen["built"] == []


def test_app_threads_true_passes_threads_and_reports_the_count(app_env):
    payload = app_env.ti.image_extract_process_result(
        app_env.view, str(app_env.out / "b.msl"), threads=True).payload
    assert payload["thread_contexts"] == 2
    assert app_env.seen["calls"] == [{"threads": ["t0", "t1"]}]
    assert app_env.seen["built"] == [7]


# -- vol plugin: memdiver.extract --threads --------------------------------------------------

@pytest.fixture
def vol_extract():
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import extract
    return extract


def test_threads_requirement_is_optional_and_off_by_default(vol_extract):
    reqs = {r.name: r for r in vol_extract.Extract.get_requirements()}
    assert reqs["threads"].optional and reqs["threads"].default is False
    assert "registers" in reqs["threads"].description


@pytest.mark.parametrize("share_pids,threads,expected", [
    (None, False, {}),
    ([1, 2], False, {"share_pids": [1, 2]}),
    (None, True, {"threads": True}),
    ([1, 2], True, {"threads": True, "share_pids": [1, 2]}),
])
def test_extract_member_passes_threads_only_when_set(vol_extract, share_pids, threads,
                                                     expected):
    calls = []

    def extract(view_path, target, **kwargs):
        calls.append((view_path, target, kwargs))
        return SimpleNamespace(payload={"regions_written": 1})
    if threads:
        out = vol_extract.extract_member(extract, "v.mdview", "x.msl", share_pids, threads)
    else:
        out = vol_extract.extract_member(extract, "v.mdview", "x.msl", share_pids)
    assert out == {"regions_written": 1}
    assert calls == [("v.mdview", "x.msl", expected)]


@pytest.fixture
def plugin_env(vol_extract, tmp_path, monkeypatch):
    from memdiver.app import tools_image
    from memdiver.vol3plugins.memdiver import process_scope
    image = tmp_path / "image.lime"
    image.write_bytes(b"\0")
    layers = {"kl": SimpleNamespace(dependencies=["base"], config={}, metadata={}),
              "base": SimpleNamespace(dependencies=[], metadata={},
                                      config={"location": image.as_uri()})}
    context = SimpleNamespace(
        layers=layers,
        modules={"kernel": SimpleNamespace(layer_name="kl", symbol_table_name="st")},
        symbol_space={"st": SimpleNamespace(config={})})
    monkeypatch.setattr(process_scope, "selected_tasks", lambda ctx, k, pids=None,
                        comms=None: [task(20, comm="dropbear")])
    calls = []
    monkeypatch.setattr(tools_image, "image_open_view_result",
                        lambda image_path, view, pid, isf=None, out_path=None, **kw:
                        SimpleNamespace(payload={"view_path": out_path}))

    def extractor(view_path, out_path, **kwargs):
        calls.append(kwargs)
        Path(out_path).write_bytes(b"msl")
        return SimpleNamespace(payload={"regions_written": 7})
    monkeypatch.setattr(tools_image, "image_extract_process_result", extractor)

    class Plugin(vol_extract.Extract):
        def __init__(self, config):  # noqa: D401 - no vol config tree
            self._cfg = config

        config = property(lambda self: self._cfg)
        context = property(lambda self: context)

    def rows(**config):
        grid = Plugin(dict({"kernel": "kernel", "pid": [20]}, **config)).run()
        out = []
        grid.populate(lambda node, acc: out.append(node.values) or True, None)
        return out
    return SimpleNamespace(rows=rows, calls=calls, tmp=tmp_path)


def test_plugin_threads_flag_reaches_the_extractor(plugin_env):
    (row,) = plugin_env.rows(out=str(plugin_env.tmp / "t.msl"), threads=True)
    assert row[0] == "written" and plugin_env.calls == [{"threads": True}]


def test_plugin_without_threads_keeps_the_default_call(plugin_env):
    (row,) = plugin_env.rows(out=str(plugin_env.tmp / "d.msl"))
    assert row[0] == "written" and plugin_env.calls == [{}]
