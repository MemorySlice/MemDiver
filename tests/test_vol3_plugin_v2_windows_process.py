"""The compact Windows x64 ``--pid`` / ``--comm`` adapter (``vol3_windows_process.py.tmpl`` +
``vol3_windows_threads.py.tmpl``) and which adapter a pointer-path recipe inlines.

* flavour: no pointer path -> none; sources known not x86_64 (a Win11 ARM64 learner) -> none
  (a thread path then gets a stub ``windows_target_registers``); learned on Windows (the
  recipe's ``source_platform``, else every path module an ``.exe`` / ``.dll``) -> compact;
  any other pointer-path recipe -> the full adapter, byte-identical to before (golden pin);
* the regression this adapter exists for: on a Windows image a VAD names its file
  ``\\Windows\\System32\\OpenSSH\\ssh.exe``; the template's ``module_bases`` uses
  ``os.path.basename``, which never splits a backslash path on POSIX, so every module- and
  value-rooted path found no module base on the image (it did on the ``.msl``, whose region
  paths use ``/``). The compact maps use ``/`` and the recipe's spelling of the basename;
* end to end on fake vol objects: a value-rooted path reaches the key in a ``--pid``
  process and in a ``--comm`` selection; a thread path reaches it from a trap frame.
"""

from __future__ import annotations

import dataclasses
import struct

import pytest

from memdiver.architect import vol3_recipe as vr
from tests import _vol3_recipe_fixtures as fx
from tests.test_vol3_plugin_v2_multikey import _plugin, _ProcLayer
from tests.test_vol3_plugin_v2_thread_roots import KEY, RECORD, SP, _memory, _recipe, _sp_path
from tests.test_vol3_plugin_v2_windows_scope import (
    PID, TRAP_SIZE, _frame, _kernel, _proc, _thread, _vad)

pytest.importorskip("volatility3")

WINDOWS_X64 = {"os": "windows", "arch": "x86_64"}
WINDOWS_ARM64 = {"os": "windows", "arch": "arm64"}
IMAGE, HEAP = 0x7FF6_2F70_0000, 0x19C_4210_0000
VALUE_OFFSET, TAG_AT, KEY_AT = 0xE9608, HEAP + 0x6C8, HEAP + 0x16E0
SSH_VAD_NAME = r"\Windows\System32\OpenSSH\ssh.exe"


def _value_path(module="ssh.exe"):
    return {"label": "enc_1", "root": "value", "module": module, "build_id": None,
            "value_offset": VALUE_OFFSET, "root_offset": 0x18, "hops": [], "final_offset": 0,
            "key_length": 32, "path": "[%s+0xe9608]@T+0x18 -> key+0x0" % module}


def _module_path(module="app"):
    return {"label": "enc_1", "module": module, "build_id": None, "root_offset": 0x10,
            "hops": [], "final_offset": 0, "path": module + "+0x10"}


def _with_platform(recipe, platform):
    return dataclasses.replace(recipe, provenance={"source_platform": platform})


# -- which adapter -----------------------------------------------------------------------


def test_the_flavour_of_each_recipe_kind():
    assert vr.windows_scope_flavour(fx.synthetic_recipe()) is None
    assert vr.windows_scope_flavour(_recipe([_module_path()])) == vr.WINDOWS_FLAVOUR_FULL
    assert vr.windows_scope_flavour(_recipe([_module_path("ssh.exe")])) == \
        vr.WINDOWS_FLAVOUR_COMPACT
    assert vr.windows_scope_flavour(_recipe([_module_path("BCRYPT.DLL")])) == \
        vr.WINDOWS_FLAVOUR_COMPACT
    assert vr.windows_scope_flavour(_with_platform(_recipe([_module_path()]), WINDOWS_X64)) \
        == vr.WINDOWS_FLAVOUR_COMPACT
    assert vr.windows_scope_flavour(
        _with_platform(_recipe([_module_path()]), {"os": "linux", "arch": "x86_64"})) == \
        vr.WINDOWS_FLAVOUR_FULL
    arm64 = _with_platform(_recipe([_value_path()]), WINDOWS_ARM64)
    assert vr.windows_scope_flavour(arm64) is None and not vr.has_windows_scope(arm64)


def _check_plugin_source(source):
    import ast

    from tests.test_vol3_plugin_v2_template import _top_level_imports
    from tests.test_vol3plugins_import_rules import py38_violations

    assert "@@" not in source
    assert py38_violations(source) == []
    roots = {name.split(".")[0] for name in _top_level_imports(ast.parse(source))}
    assert roots - {"volatility3"} <= set(__import__("sys").stdlib_module_names)


def test_the_compact_adapter_renders_once_and_its_thread_part_only_with_a_thread_path():
    value = vr.render(_with_platform(_recipe([_value_path()]), WINDOWS_X64))
    thread = vr.render(_with_platform(_recipe([_sp_path()]), WINDOWS_X64))
    for source in (value, thread):
        _check_plugin_source(source)
        assert source.count("def windows_process_layers(") == 1
        assert source.count("windows = windows_process_layers(self, pids, comms)") == 1
        assert "def windows_map_name(" in source and "def windows_kernel_name(" not in source
    assert "def windows_target_registers(" not in value
    assert thread.count("def windows_target_registers(") == 1
    full = vr.render(_recipe([_value_path("app")]))
    assert len(value.encode("utf-8")) < len(full.encode("utf-8"))


def test_an_arm64_recipe_inlines_no_windows_adapter_and_a_thread_stub():
    value = vr.render(_with_platform(_recipe([_value_path()]), WINDOWS_ARM64), bundle="B")
    assert "windows_process_layers" not in value and "windows_target_registers" not in value
    thread_recipe = _with_platform(_recipe([_sp_path(arch="arm64")]), WINDOWS_ARM64)
    thread = vr.render(thread_recipe)
    _check_plugin_source(thread)
    assert "windows_process_layers" not in thread
    plugin, module = _plugin(thread_recipe)
    assert module.windows_target_registers(plugin, "proc") is None


# -- the maps: the regression ------------------------------------------------------------


def _compact(paths=None):
    recipe = _with_platform(_recipe(paths or [_value_path()]), WINDOWS_X64)
    return _plugin(recipe)[1]


def test_a_backslash_vad_name_gives_the_module_base_and_the_recipe_spelling_wins():
    module = _compact([_value_path(), _module_path("KERNELBASE.dll")])
    regions = [(IMAGE, IMAGE + 0x15A000, "image", False, SSH_VAD_NAME, []),
               (0x7FFB_0000_0000, 0x7FFB_0010_0000, "image", False,
                r"\Windows\System32\KernelBase.dll", []),
               (HEAP, HEAP + 0x10000, "private", True, None, []),
               (0x2000, 0x3000, "mapped_file", False, r"\Windows\locale.nls", [])]
    maps = module.windows_maps(regions)
    assert maps == [(0x2000, 0x3000, "/Windows/locale.nls", True),
                    (HEAP, HEAP + 0x10000, "", False),
                    (IMAGE, IMAGE + 0x15A000, "/Windows/System32/OpenSSH/ssh.exe", True),
                    (0x7FFB_0000_0000, 0x7FFB_0010_0000, "/Windows/System32/KERNELBASE.dll",
                     True)]
    assert module.module_bases(maps, "ssh.exe") == {
        "/Windows/System32/OpenSSH/ssh.exe": IMAGE}
    assert list(module.module_bases(maps, "KERNELBASE.dll").values()) == [0x7FFB_0000_0000]
    # The full adapter's raw names: the bug this replaces (no base for a backslash path).
    assert module.module_bases([(IMAGE, IMAGE + 0x15A000, SSH_VAD_NAME, True)], "ssh.exe") == {}


def test_compact_helpers_on_plain_values():
    module = _compact()
    assert module.windows_name_matches("ssh.exe", ["ssh.exe"])
    assert module.windows_name_matches("SSH.EXE", ["ssh"])
    assert not module.windows_name_matches("sshd.exe", ["ssh.exe"])
    assert module.windows_region_kind(2, None, 0) == "image"
    assert module.windows_region_kind(0, "x", 0) == "mapped_file"
    assert module.windows_region_kind(0, None, 1) == "private"
    assert module.windows_region_kind(0, None, 0) == "shared"
    regions = [(0x1000, 0x2000, "private", True, None, []),
               (0x5000, 0xD000, "image", False, "x", [(0x9000, 0x1000), (0xA000, 0)])]
    assert module.windows_sections(regions) == [(0x1000, 0x1000), (0x9000, 0x1000)]
    assert module.windows_map_name("", {}) == ""
    assert module.windows_map_name("ssh.EXE", {"ssh.exe": "ssh.exe"}) == "ssh.exe"


def test_pe_writable_spans_match_the_full_adapter():
    from tests.test_vol3_plugin_v2_windows_scope import _module as full_module
    from tests.test_vol3_plugin_v2_windows_scope import _pe

    base, page = 0x7FF6_0000_0000, _pe([(0x1000, 0x2345, 0x60000020),
                                         (0x4000, 0x10, 0xC0000040),
                                         (0x9000, 0x10, 0xC0000040)])

    def read(address, length):
        offset = address - base
        return page[offset:offset + length] if 0 <= offset < len(page) else None
    compact, full = _compact(), full_module()
    for image_size in (0x8000, 0x9800):
        assert compact.windows_pe_writable_spans(read, base, image_size) == \
            full.windows_pe_writable_spans(read, base, image_size)
    assert compact.windows_pe_writable_spans(lambda a, n: None, base, 0x8000) == []


# -- end to end on fake vol objects ------------------------------------------------------


def _ssh_process_memory():
    """The image's first page (no PE: no writable spans) and a heap with the tagged object."""
    heap = bytearray(0x2000)
    struct.pack_into("<Q", heap, TAG_AT - HEAP, IMAGE + VALUE_OFFSET)
    struct.pack_into("<Q", heap, TAG_AT + 0x18 - HEAP, KEY_AT)
    heap[KEY_AT - HEAP:KEY_AT - HEAP + 32] = KEY
    return {IMAGE: bytes(0x1000), HEAP: bytes(heap)}


def _windows_target(recipe, procs):
    plugin, module = _plugin(recipe, _ProcLayer(_ssh_process_memory()))
    plugin._layer_maps = {}
    plugin._layer_sections = {}
    plugin._context.layers["base"] = type("L", (), {"metadata": {"os": "Windows"}})()
    plugin._base_layer = lambda: "base"
    plugin._kernel_module = lambda: None
    module.windows_build_kernel = lambda context, layer_name: "kmod"
    module.windows_list_processes = lambda context, kernel_name, pids=(): list(procs)
    return plugin, module


def _ssh_vads():
    return [_vad(IMAGE, IMAGE + 0x15A000 - 1, vad_type=2, protection=7, name=SSH_VAD_NAME),
            _vad(HEAP, HEAP + 0x1FFF)]


@pytest.mark.parametrize("select", [([PID], []), ([], ["ssh.exe"])], ids=["pid", "comm"])
def test_a_value_rooted_path_reaches_the_key_in_a_windows_process(select):
    recipe = _with_platform(_recipe([_value_path()]), WINDOWS_X64)
    plugin, _module = _windows_target(recipe, [_proc(PID, "ssh.exe", "proc", _ssh_vads())])
    assert plugin._process_layers(*select) == [("proc", [(HEAP, 0x2000)])]
    assert plugin._scope_of("proc") == "process:%d" % PID
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": [_value_path()]}, candidates, stats)
    assert [c.key for c in candidates.values()] == [KEY] and next(iter(candidates.values())).labels == ["enc_1"]
    assert stats["value_roots"] == 1 and next(iter(candidates.values())).sites[0][0] == KEY_AT


def test_raw_vad_names_find_no_module_base_for_the_same_process():
    """The bug: the same process with the full adapter's raw (backslash) map names -> no
    module base, so no value root at all (gate C-XOS2 image rows: 0 roots, 8 unverified)."""
    path = dict(_value_path(), module="ssh.exe")
    plugin, _module = _windows_target(_recipe([path]), [])
    plugin._layer_maps = {"proc": [(IMAGE, IMAGE + 0x15A000, SSH_VAD_NAME, True),
                                   (HEAP, HEAP + 0x2000, "", False)]}
    plugin._layer_sections = {"proc": [(HEAP, 0x2000)]}
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": [path]}, candidates, stats)
    assert candidates == {} and stats.get("value_roots", 0) == 0


def test_a_thread_path_reaches_the_key_from_a_windows_trap_frame_with_the_compact_adapter():
    recipe = _with_platform(_recipe([_sp_path()]), WINDOWS_X64)
    segments, maps = _memory()
    plugin, _module = _plugin(recipe, _ProcLayer(segments), maps)
    frames = {0xA000 - TRAP_SIZE: _frame(0, 0, cs=0x10), 0xB000: _frame(SP, RECORD),
              0x9000 - TRAP_SIZE: _frame(SP + 0x400, 0)}
    threads = [_thread(1, 4, 0x9000), _thread(2, PID, 0xA000, 0xB000), _thread(3, PID, 0)]
    plugin._context.modules = {"kmod": _kernel(frames)}
    plugin._layer_procs = {"proc": _proc(PID, "ssh.exe", "proc", threads=threads)}
    plugin._windows_kernel = "kmod"
    for path in (_sp_path(), _sp_path(thread="main")):
        candidates, stats = {}, {"hits": 0}
        plugin._pointer_path_locator("proc", {"paths": [path]}, candidates, stats)
        assert [c.key for c in candidates.values()] == [KEY]


# -- the recorded platform ---------------------------------------------------------------


def test_source_platform_reads_every_msl_header(tmp_path):
    from memdiver.msl.enums import ArchType, OSType
    from memdiver.msl.writer import MslWriter

    def msl(name, os_type, arch_type):
        path = tmp_path / name
        writer = MslWriter(path, os_type=os_type, arch_type=arch_type)
        writer.write()
        return path

    x64 = msl("a.msl", OSType.WINDOWS, ArchType.X86_64)
    arm = msl("b.msl", OSType.WINDOWS, ArchType.ARM64)
    unknown = msl("c.msl", OSType.UNKNOWN, ArchType.X86_64)
    flat = tmp_path / "d.bin"
    flat.write_bytes(bytes(4096))
    assert vr.source_platform([x64, x64]) == WINDOWS_X64
    assert vr.source_platform([arm]) == WINDOWS_ARM64
    assert vr.source_platform([x64, arm]) is None
    assert vr.source_platform([unknown]) is None
    assert vr.source_platform([x64, flat]) is None
