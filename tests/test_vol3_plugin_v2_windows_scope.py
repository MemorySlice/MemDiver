"""The recipe-v2 template's Windows ``--pid`` / ``--comm`` branch (``vol3_windows_scope.py.tmpl``).

* a recipe WITHOUT a pointer path renders byte-for-byte as before (the Windows adapter is
  inlined only when a recipe has one); a pointer-path plugin stays stdlib + volatility3 and
  Python 3.8 clean;
* the inlined helpers (thread list guard, trap-frame order, user CS, main thread, PE
  writable sections, VAD maps, image-name matching) on plain values;
* ``_process_layers`` takes the Windows branch only on a Windows kernel layer (any other
  image keeps the Linux path), notes scope / sections / mappings per process, and the
  thread-rooted locator reaches the key from a Windows thread's saved trap frame.
"""

from __future__ import annotations

import struct
from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from tests import _vol3_recipe_fixtures as fx
from tests.test_vol3_plugin_v2_multikey import _plugin, _ProcLayer
from tests.test_vol3_plugin_v2_thread_roots import (
    KEY, RECORD, SP, _memory, _recipe, _sp_path, _thread_path)

pytest.importorskip("volatility3")

TRAP_SIZE = 0x190
PID = 9212


def _module_path():
    return {"label": "enc_1", "module": "app", "build_id": None, "root_offset": 0x10,
            "hops": [], "final_offset": 0, "path": "app+0x10"}


def _module():
    _plugin_obj, module = _plugin(_recipe([_module_path()]))
    return module


# -- rendering ---------------------------------------------------------------------------


def test_a_recipe_without_a_pointer_path_renders_exactly_as_the_template_did(tmp_path,
                                                                            monkeypatch):
    recipe = fx.synthetic_recipe()
    rendered = vr.render(recipe, bundle="B")
    before = tmp_path / "vol3_plugin_v2.py.tmpl"   # the template without the Windows lines
    lines = vr.TEMPLATE_PATH.read_text(encoding="utf-8").splitlines(keepends=True)
    before.write_text("".join(line for line in lines if not line.startswith("@@WINDOWS_")),
                      encoding="utf-8")
    monkeypatch.setattr(vr, "TEMPLATE_PATH", before)
    assert rendered == vr.render(recipe, bundle="B")
    assert "windows_process_layers" not in rendered and not vr.has_windows_scope(recipe)


@pytest.mark.parametrize("paths", [[_module_path()], [_thread_path()]],
                         ids=["module-root", "thread-root"])
def test_a_pointer_path_plugin_inlines_the_windows_adapter_once(paths):
    import ast

    from tests.test_vol3_plugin_v2_template import _top_level_imports
    from tests.test_vol3plugins_import_rules import py38_violations

    source = vr.render(_recipe(paths))
    assert vr.has_windows_scope(_recipe(paths))
    assert source.count("def windows_process_layers(") == 1
    assert source.count("windows = windows_process_layers(self, pids, comms)") == 1
    assert "@@" not in source
    assert py38_violations(source) == []
    tree = ast.parse(source)
    roots = {name.split(".")[0] for name in _top_level_imports(tree)}
    assert roots - {"volatility3"} <= set(__import__("sys").stdlib_module_names)
    assert len(source.encode("utf-8")) < 262144


# -- the pure helpers --------------------------------------------------------------------


def test_own_threads_stops_at_a_cycle_and_drops_foreign_threads():
    module = _module()
    threads = [("a", PID), ("b", 4), ("c", PID), ("a", PID), ("d", PID)]
    kept = module.windows_own_threads(threads, PID, lambda t: t[0], lambda t: t[1])
    assert kept == [("a", PID), ("c", PID)]


def test_trap_frames_base_first_and_only_64_bit_user_mode_counts():
    module = _module()
    assert module.windows_trap_frame_addresses(0x1000, 0x800, 0x190) == [
        ("basetrap", 0x1000 - 0x190), ("trapframe", 0x800)]
    assert module.windows_trap_frame_addresses(None, 0x800, 0x190) == [("trapframe", 0x800)]
    kernel_frame, user_frame = (0x10, 1, 2, 3), (0xABCD0033, 0x7FF0, 0x5000, None)
    assert module.windows_user_registers([kernel_frame, None, user_frame]) == (0x5000, 0, 0x7FF0)
    assert module.windows_user_registers([kernel_frame, (None, 1, 2, 3)]) is None


def test_register_entries_mark_the_first_thread_main_and_keep_rbp_zero():
    module = _module()
    assert module.windows_register_entries([None, (0x50, 0, 0x99)]) == [
        (None, True), ((0x50, 0, "x86_64"), False)]


def test_comm_matches_the_image_name_with_or_without_exe():
    module = _module()
    assert module.windows_name_matches("ssh.exe", ["ssh.exe"])
    assert module.windows_name_matches("SSH.EXE", ["ssh"])
    assert not module.windows_name_matches("sshd.exe", ["ssh.exe"])


def _pe(sections):
    """A PE header page with ``(rva, virtual_size, flags)`` sections."""
    page = bytearray(0x1000)
    page[:2] = b"MZ"
    struct.pack_into("<I", page, 0x3C, 0x80)
    page[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HH", page, 0x84 + 2, len(sections), 0)
    struct.pack_into("<H", page, 0x84 + 16, 0xF0)
    table = 0x80 + 24 + 0xF0
    for index, (rva, size, flags) in enumerate(sections):
        struct.pack_into("<III", page, table + 40 * index + 8, size, rva, size)
        struct.pack_into("<I", page, table + 40 * index + 36, flags)
    return bytes(page)


def test_pe_writable_spans_are_the_write_flagged_sections_page_rounded():
    module = _module()
    base, page = 0x7FF6_0000_0000, _pe([(0x1000, 0x2345, 0x60000020),
                                         (0x4000, 0x10, 0xC0000040)])

    def read(address, length):
        offset = address - base
        return page[offset:offset + length] if 0 <= offset < len(page) else None
    assert module.windows_pe_writable_spans(read, base, 0x8000) == [(base + 0x4000, 0x1000)]
    assert module.windows_pe_writable_spans(lambda a, n: None, base, 0x8000) == []


def test_sections_and_maps_of_regions():
    module = _module()
    region = module.WindowsRegion
    regions = [region(0x1000, 0x1000, "private", True),
               region(0x5000, 0x8000, "image", False, r"\Windows\ssh.exe", [(0x9000, 0x1000)]),
               region(0x20000, 0x1000, "mapped_file", False, r"\Windows\locale.nls"),
               region(0x30000, 0x1000, "shared", False)]
    assert module.windows_sections(regions) == [(0x1000, 0x1000), (0x9000, 0x1000)]
    assert module.windows_maps(regions) == [
        (0x1000, 0x2000, "", False), (0x5000, 0xD000, r"\Windows\ssh.exe", True),
        (0x20000, 0x21000, r"\Windows\locale.nls", True), (0x30000, 0x31000, "", False)]
    assert module.windows_region_kind(2, None, 0) == "image"
    assert module.windows_region_kind(0, "x", 0) == "mapped_file"
    assert module.windows_region_kind(0, None, 1) == "private"
    assert module.windows_region_kind(0, None, 0) == "shared"


# -- _process_layers on fake vol objects -------------------------------------------------


class _Node(SimpleNamespace):
    def has_member(self, name):
        return hasattr(self, name)


def _vad(start, end, vad_type=0, protection=4, name=None, private=1):
    return _Node(
        get_start=lambda: start, get_end=lambda: end, get_file_name=lambda: name,
        get_private_memory=lambda: private,
        u=_Node(VadFlags=SimpleNamespace(Protection=protection, VadType=vad_type)))


def _image_name(name):
    return SimpleNamespace(vol=SimpleNamespace(count=15),
                           cast=lambda *_a, **_k: name)


def _proc(pid, name, layer, vads=(), threads=()):
    return SimpleNamespace(
        UniqueProcessId=pid, ImageFileName=_image_name(name),
        add_process_layer=lambda: layer,
        get_vad_root=lambda: SimpleNamespace(traverse=lambda: list(vads)),
        ThreadListHead=SimpleNamespace(to_list=lambda *_a: list(threads)))


def _windows_plugin(procs, kernel="kmod", windows=True):
    segments, maps = _memory()
    plugin, module = _plugin(_recipe([_sp_path()]), _ProcLayer(segments), maps)
    plugin._layer_maps = {}
    plugin._context.layers["base"] = SimpleNamespace(
        metadata={"os": "Windows" if windows else "Linux"})
    plugin._base_layer = lambda: "base"
    plugin._kernel_module = lambda: None
    module.windows_build_kernel = lambda context, layer_name: kernel
    module.windows_list_processes = lambda context, kernel_name, pids=(): list(procs)
    return plugin, module


def test_a_non_windows_image_keeps_the_linux_path():
    plugin, _module = _windows_plugin([])
    plugin._context.layers["base"] = SimpleNamespace(metadata={"os": "Linux"})
    assert plugin._process_layers([PID]) == []          # the Linux path: no kernel module
    assert not hasattr(plugin, "_layer_procs")


def test_a_windows_image_without_kernel_symbols_selects_nothing(caplog):
    plugin, _module = _windows_plugin([_proc(PID, "ssh.exe", "proc")], kernel=None)
    assert plugin._process_layers([PID]) == []
    assert "ntkrnlmp" in caplog.text


def test_pid_and_comm_select_processes_with_their_vads():
    stack, heap = _vad(0x7FFC_0000_0000, 0x7FFC_0000_1FFF), _vad(0x5560_0000_0000,
                                                                  0x5560_0000_0FFF)
    readonly = _vad(0x1000_0000, 0x1000_0FFF, protection=1, name=r"\Windows\x.nls")
    ssh = _proc(PID, "ssh.exe", "proc", [readonly, stack, heap])
    other = _proc(796, "ssh.exe", "proc796", [heap])
    plugin, _module = _windows_plugin([other, ssh, _proc(4, "System", None)])
    assert plugin._process_layers([PID]) == [
        ("proc", [(0x5560_0000_0000, 0x1000), (0x7FFC_0000_0000, 0x2000)])]
    assert plugin._scope_of("proc") == "process:%d" % PID
    assert plugin._layer_procs["proc"] is ssh
    assert plugin._layer_maps["proc"][0] == (0x1000_0000, 0x1000_1000, r"\Windows\x.nls", True)
    plugin._context.layers["proc796"] = plugin._context.layers["proc"]
    assert [name for name, _s in plugin._process_layers([], ["ssh"])] == ["proc796", "proc"]


def _thread(offset, owner, initial_stack, trap_frame=0):
    return SimpleNamespace(vol=SimpleNamespace(offset=offset),
                           Cid=SimpleNamespace(UniqueProcess=owner, UniqueThread=offset),
                           Tcb=SimpleNamespace(InitialStack=initial_stack, TrapFrame=trap_frame))


def _kernel(frames):
    return SimpleNamespace(
        symbol_table_name="nt", get_type=lambda name: SimpleNamespace(size=TRAP_SIZE),
        object=lambda object_type, offset, absolute: frames[offset])


def _frame(sp, fp, cs=0x33):
    return SimpleNamespace(SegCs=cs, Rip=0x7FF0, Rsp=sp, Rbp=fp)


def _locate_windows(threads, frames, path):
    plugin, _module = _windows_plugin([])
    segments, maps = _memory()
    plugin._layer_maps = {"proc": maps}
    plugin._context.modules = {"kmod": _kernel(frames)}
    plugin._layer_procs = {"proc": _proc(PID, "ssh.exe", "proc", threads=threads)}
    plugin._windows_kernel = "kmod"
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": [path]}, candidates, stats)
    return candidates, stats


def test_a_thread_path_reaches_the_key_from_a_windows_trap_frame():
    """Thread 1: foreign (dropped); the main thread's base trap frame is kernel mode, so its
    KTHREAD.TrapFrame is used; a second own thread has no readable frame."""
    frames = {0xA000 - TRAP_SIZE: _frame(0, 0, cs=0x10), 0xB000: _frame(SP, RECORD)}
    threads = [_thread(1, 4, 0x9000), _thread(2, PID, 0xA000, 0xB000), _thread(3, PID, 0)]
    frames[0x9000 - TRAP_SIZE] = _frame(SP + 0x400, 0)
    for path in (_sp_path(), _sp_path(thread="main")):
        candidates, _ = _locate_windows(threads, frames, path)
        assert [candidate.key for candidate in candidates.values()] == [KEY]


def test_a_windows_process_without_user_trap_frames_is_skipped_by_name():
    frames = {0xA000 - TRAP_SIZE: _frame(SP, RECORD, cs=0x10)}
    candidates, stats = _locate_windows([_thread(2, PID, 0xA000)], frames, _sp_path())
    assert candidates == {}
    assert stats["thread_skipped"].startswith("thread.no_thread_context")
