"""The recipe-v2 template's thread-rooted pointer paths (``root: thread``), synthetic.

* every recipe WITHOUT a thread path renders byte-for-byte as before (the thread runtime is
  inlined only when a recipe has one);
* the plugin finds a thread path's slot from a ``.msl`` slice's Thread Context blocks or,
  for ``--pid`` on a Linux image, from the ``pt_regs`` at the top of each thread's kernel
  stack (leader first, then ``get_threads()``), and refuses by name without them;
* end to end: three image-extracted ``.msl`` files with Thread Context blocks; a thread
  path learned (multi-key, fallbacks) on two is proven by the plugin on the third under
  Volatility, and a slice without Thread Context blocks gives nothing.
"""

from __future__ import annotations

import hashlib
import struct
from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.vol3plugins.linux.secrets import aes
from tests.test_vol3_plugin_v2_multikey import DERIVED_AES, _plugin, _ProcLayer

pytest.importorskip("volatility3")

KEY = hashlib.sha256(b"thread root plugin key").digest()
PAGE = 0x1000
BASE, HEAP, STACK = 0x5550_0000_0000, 0x5560_0000_0000, 0x7FFC_0000_0000
RET = 0x123
SP = STACK + 0x1000
RECORD = SP + 0x80
OBJ, KEY_AT = HEAP + 0x100, HEAP + 0x800


def _thread_path(**over):
    path = {"label": "enc_1", "root": "thread", "anchor": "frame", "frame_module": "app",
            "frame_return": RET, "frame_build_id": None, "slot_offset": -0x18,
            "root_offset": 0, "hops": [0x18], "final_offset": 0, "key_length": 32,
            "thread": "any", "arch": "x86_64", "path": "thread[app+0x123]@F-0x18"}
    path.update(over)
    return path


def _recipe(paths):
    return vr.PluginRecipe(
        name="memdiver_thread_roots", class_name="MemDiverSynthThreadRoots", description="t",
        locators=(vr.Locator("pointer_path", {"paths": paths}),), decoder=vr.Decoder(0, 32),
        oracle=DERIVED_AES, label_oracles={"enc_1": (DERIVED_AES,)})


def _memory():
    text, heap, stack = bytearray(PAGE), bytearray(0x1000), bytearray(0x2000)
    struct.pack_into("<QQ", stack, RECORD - STACK, 0, BASE + RET)
    struct.pack_into("<Q", stack, RECORD - 0x18 - STACK, OBJ)
    struct.pack_into("<Q", heap, OBJ + 0x18 - HEAP, KEY_AT)
    heap[KEY_AT - HEAP:KEY_AT - HEAP + 32] = KEY
    maps = [(BASE, BASE + PAGE, "/opt/app", True), (HEAP, HEAP + 0x1000, "", False),
            (STACK, STACK + 0x2000, "[stack]", False)]
    return {BASE: bytes(text), HEAP: bytes(heap), STACK: bytes(stack)}, maps


def _reg(name, value, flags):
    return SimpleNamespace(name=name, flags=flags, width=8, value=value.to_bytes(8, "little"))


class _SliceLayer(_ProcLayer):
    """A process layer with an ``.msl`` reader's Thread Context blocks."""

    def __init__(self, segments, contexts):
        super().__init__(segments)
        self.reader = SimpleNamespace(collect_thread_contexts=lambda: contexts)


CURRENT = 0x1     # MSL Thread Context flag bit 0: the main thread


def _context(sp=SP, fp=RECORD, flags=0):
    return SimpleNamespace(flags=flags, registers=[_reg("rsp", sp, 0x2), _reg("rbp", fp, 0x4),
                                                   _reg("rip", BASE + 0x10, 0x1)])


class _KernelLayer(_ProcLayer):
    metadata = {"architecture": "Intel64"}


def _locate(paths, layer, maps):
    plugin, _module = _plugin(_recipe(paths), layer, maps)
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": paths}, candidates, stats)
    return candidates, stats


# -- rendering ---------------------------------------------------------------------------


def test_a_recipe_without_thread_paths_renders_exactly_as_the_template_did(tmp_path,
                                                                           monkeypatch):
    module_path = {"label": "enc_1", "module": "app", "build_id": None, "root_offset": 0x10,
                   "hops": [], "final_offset": 0, "path": "app+0x10"}
    recipe = _recipe([module_path])
    rendered = vr.render(recipe, bundle="B")
    before = tmp_path / "vol3_plugin_v2.py.tmpl"   # the template without the two placeholders
    before.write_text(vr.TEMPLATE_PATH.read_text(encoding="utf-8")
                      .replace("@@THREAD_RUNTIME@@", "").replace("@@THREAD_DISPATCH@@", ""),
                      encoding="utf-8")
    monkeypatch.setattr(vr, "TEMPLATE_PATH", before)
    assert rendered == vr.render(recipe, bundle="B")
    assert "def thread_roots(" not in rendered and not vr.has_thread_paths(recipe)


def test_a_thread_plugin_stays_stdlib_volatility3_and_py38_clean():
    import ast

    from tests.test_vol3_plugin_v2_template import _top_level_imports
    from tests.test_vol3plugins_import_rules import py38_violations

    source = vr.render(_recipe([_thread_path()]))
    assert py38_violations(source) == []
    tree = ast.parse(source)
    roots = {name.split(".")[0] for name in _top_level_imports(tree)}
    assert roots - {"volatility3"} <= set(__import__("sys").stdlib_module_names)
    assert not any(isinstance(n, ast.ImportFrom) and (n.module or "").startswith("memdiver")
                   for n in ast.walk(tree))
    assert source.count("def walk_frame_records(") == 1


# -- the template locator ----------------------------------------------------------------


def test_a_frame_anchored_path_reaches_the_key_from_a_slice_thread():
    segments, maps = _memory()
    candidates, stats = _locate([_thread_path()], _SliceLayer(segments, [_context()]), maps)
    assert [c.key for c in candidates.values()] == [KEY] and next(iter(candidates.values())).labels == ["enc_1"]
    assert stats["thread_roots"] == 1 and stats["hits"] == 1


def _sp_path(**over):
    return _thread_path(anchor="sp", frame_module=None, frame_return=None,
                        slot_offset=RECORD - 0x18 - SP, **over)


def test_an_sp_anchored_path_and_the_main_thread_selector():
    segments, maps = _memory()
    other = _context(sp=SP + 0x400, fp=0)          # a second thread, deeper in its stack
    layer = _SliceLayer(segments, [_context(flags=CURRENT), other])
    assert [c.key for c in _locate([_sp_path()], layer, maps)[0].values()] == [KEY]
    assert [c.key for c in _locate([_sp_path(thread="main")], layer, maps)[0].values()] == [KEY]
    layer = _SliceLayer(segments, [_context(), _flagged(other, CURRENT)])
    assert _locate([_sp_path(thread="main")], layer, maps)[0] == {}


def _flagged(context, flags):
    return SimpleNamespace(flags=flags, registers=context.registers)


def test_main_is_the_current_flagged_context_not_the_first_block():
    """A malformed block (no registers) or another thread ahead of the Current one never
    becomes main: the flag decides, the position does not."""
    segments, maps = _memory()
    malformed = SimpleNamespace(payload=b"\x00")                # an MslGenericBlock
    layer = _SliceLayer(segments, [malformed, _context(sp=SP + 0x400, fp=0),
                                   _context(flags=CURRENT)])
    assert [c.key for c in _locate([_sp_path(thread="main")], layer, maps)[0].values()] == [KEY]


def test_a_main_path_without_a_main_thread_is_skipped_by_name():
    segments, maps = _memory()
    layer = _SliceLayer(segments, [_context()])                  # no Current flag at all
    candidates, stats = _locate([_sp_path(thread="main")], layer, maps)
    assert candidates == {} and stats["thread_skipped"].startswith("thread.no_main_thread")
    assert [c.key for c in _locate([_sp_path()], layer, maps)[0].values()] == [KEY]  # "any" still follows it


def test_a_frame_missing_from_every_thread_is_named():
    segments, maps = _memory()
    candidates, stats = _locate([_thread_path(frame_return=RET + 4)],
                                _SliceLayer(segments, [_context()]), maps)
    assert candidates == {} and stats["anchor_not_on_stack"] == 1


def test_a_slot_below_sp_is_never_followed():
    segments, maps = _memory()
    candidates, stats = _locate([_thread_path()],
                                _SliceLayer(segments, [_context(sp=RECORD - 0x10)]), maps)
    assert candidates == {} and stats["thread_roots"] == 0


@pytest.mark.parametrize("layer", [lambda s: _ProcLayer(s), lambda s: _SliceLayer(s, [])],
                         ids=["no-reader-no-task", "slice-without-threads"])
def test_without_thread_registers_the_path_is_skipped_by_name(layer):
    segments, maps = _memory()
    candidates, stats = _locate([_thread_path()], layer(segments), maps)
    assert candidates == {} and stats["thread_skipped"].startswith("thread.no_thread_context")


def _pt_regs(rsp, rbp, user=True):
    names = ("r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
             "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss")
    values = dict.fromkeys(names, 0)
    values.update(rbp=rbp, rsp=rsp, rip=BASE + 0x10, cs=0x33 if user else 0x10,
                  ss=0x2B if user else 0x18)
    return struct.pack("<21Q", *(values[n] for n in names))


def test_linux_pid_threads_come_from_pt_regs_leader_first():
    """Leader with a kernel-mode frame at THREAD_SIZE 16 KiB (wrong guess), user regs at 32 KiB;
    a second thread (``get_threads`` omits the leader) whose stack holds the key's frame."""
    segments, maps = _memory()
    kernel = {0xFFFF_0000_0000 + 0x8000 - 168: _pt_regs(SP + 0x800, 0),
              0xFFFF_0000_0000 + 0x4000 - 168: _pt_regs(0, 0, user=False),
              0xFFFF_1000_0000 + 0x4000 - 168: _pt_regs(SP, RECORD)}
    worker = SimpleNamespace(pid=11, stack=0xFFFF_1000_0000)
    leader = SimpleNamespace(pid=10, stack=0xFFFF_0000_0000,
                             get_threads=lambda: [worker])
    plugin, _module = _plugin(_recipe([_thread_path()]), _ProcLayer(segments), maps)
    plugin._context.layers["kernel"] = _KernelLayer(kernel)
    plugin._layer_tasks = {"proc": leader}
    plugin._kernel_module = lambda: SimpleNamespace(layer_name="kernel")
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": [_thread_path()]}, candidates, stats)
    assert [c.key for c in candidates.values()] == [KEY]
    threads, _reason = _module_threads(plugin)
    assert [t[0] for t in threads] == [0, 1] and threads[0][1] == SP + 0x800
    assert [t[6] for t in threads] == [True, False]              # main: the leader only


def _pid_plugin(paths, kernel, leader, kernel_layer=_KernelLayer):
    segments, maps = _memory()
    plugin, _module = _plugin(_recipe(paths), _ProcLayer(segments), maps)
    plugin._context.layers["kernel"] = kernel_layer(kernel)
    plugin._layer_tasks = {"proc": leader}
    plugin._kernel_module = lambda: SimpleNamespace(layer_name="kernel")
    return plugin


def _pid_locate(paths, kernel, leader, kernel_layer=_KernelLayer):
    plugin = _pid_plugin(paths, kernel, leader, kernel_layer)
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": paths}, candidates, stats)
    return candidates, stats


def test_linux_pid_undecodable_leader_is_never_replaced_as_main():
    """The leader's pt_regs are unreadable: the worker (which holds the key's frame) is
    followed by an ``any`` path but never becomes ``main``, exactly like an extracted slice
    (the leader's block missing, no block flagged Current)."""
    kernel = {0xFFFF_1000_0000 + 0x4000 - 168: _pt_regs(SP, RECORD)}
    worker = SimpleNamespace(pid=11, stack=0xFFFF_1000_0000)
    leader = SimpleNamespace(pid=10, stack=0xFFFF_0000_0000, get_threads=lambda: [worker])
    assert [c.key for c in _pid_locate([_thread_path()], kernel, leader)[0].values()] == [KEY]
    candidates, stats = _pid_locate([_thread_path(thread="main")], kernel, leader)
    assert candidates == {} and stats["thread_skipped"].startswith("thread.no_main_thread")


def test_linux_pid_off_x86_64_has_no_thread_registers():
    kernel = {0xFFFF_1000_0000 + 0x4000 - 168: _pt_regs(SP, RECORD)}
    leader = SimpleNamespace(pid=10, stack=0xFFFF_1000_0000, get_threads=lambda: [])
    candidates, stats = _pid_locate([_thread_path()], kernel, leader, _ProcLayer)
    assert candidates == {} and stats["thread_skipped"].startswith("thread.no_thread_context")


def test_linux_pid_broken_thread_list_keeps_the_threads_read_before_the_break():
    kernel = {0xFFFF_1000_0000 + 0x4000 - 168: _pt_regs(SP, RECORD)}
    worker = SimpleNamespace(pid=11, stack=0xFFFF_1000_0000)

    def smashed():
        yield worker
        raise LookupError("smashed thread_group list")
    leader = SimpleNamespace(pid=10, stack=0, get_threads=smashed)
    plugin = _pid_plugin([_thread_path()], kernel, leader)
    threads, _reason = _module_threads(plugin)
    assert [(t[0], t[6]) for t in threads] == [(1, False)]


def _module_threads(plugin):
    import sys

    module = sys.modules[type(plugin).__module__]
    return module.target_threads(plugin, "proc", plugin.context.layers["proc"],
                                 plugin._layer_maps["proc"])


# -- end to end over .msl files ----------------------------------------------------------


def _write_msl(path, index, *, threads=True):
    """An image-extracted-style slice: app (r-x), anon heap (key + its AES schedule), stack."""
    from memdiver.msl.enums import ArchType, OSType, RegionType, SourceFormat
    from memdiver.msl.source_format import IMAGE_EXTRACT_NOTE_MARKER
    from memdiver.msl.thread_registers import elf_x86_64_prstatus_regs, thread_context_flags
    from memdiver.msl.types import MslVasEntry
    from memdiver.msl.writer import MslWriter

    base = BASE + index * 0x10_0000_0000
    heap_va, stack_va = HEAP + index * 0x10_0000_0000, STACK + index * 0x1_0000_0000
    sp = stack_va + 0x1000 + index * 0x30
    record = sp + 0x80 + index * 0x10
    obj, key_at = heap_va + 0x100 + index * 0x40, heap_va + 0x800 + index * 0x100
    text, heap, stack = bytearray(PAGE), bytearray(0x2000), bytearray(0x2000)
    struct.pack_into("<QQ", stack, record - stack_va, 0, base + RET)
    struct.pack_into("<Q", stack, record - 0x18 - stack_va, obj)
    struct.pack_into("<Q", heap, obj + 0x18 - heap_va, key_at)
    heap[key_at - heap_va:key_at - heap_va + 240] = aes.expand_key(KEY)
    writer = MslWriter(path, pid=100 + index, os_type=OSType.LINUX, arch_type=ArchType.X86_64,
                       imported=True)
    if threads:
        regs = [0] * 27
        regs[4], regs[16], regs[17], regs[19], regs[20] = record, base + 0x10, 0x33, sp, 0x2B
        writer.add_thread_context(100 + index,
                                  elf_x86_64_prstatus_regs(struct.pack("<27Q", *regs)).registers,
                                  flags=thread_context_flags(crashed=False, current=True,
                                                             partial=True))
    layout = [(base, bytes(text), 0x5, RegionType.IMAGE, "/opt/app"),
              (heap_va, bytes(heap), 0x3, RegionType.ANONYMOUS, ""),
              (stack_va, bytes(stack), 0x3, RegionType.STACK, "[stack]")]
    for va, data, protection, kind, _name in layout:
        writer.add_memory_region(va, data, protection=protection, region_type=int(kind))
    writer.add_vas_map([MslVasEntry(va, len(data), protection, int(kind), name)
                        for va, data, protection, kind, name in layout])
    writer.add_import_provenance(source_format=int(SourceFormat.OTHER), tool_name="memdiver",
                                 orig_file_size=0,
                                 note="%s; pid=%d" % (IMAGE_EXTRACT_NOTE_MARKER, 100 + index))
    writer.add_end_of_capture()
    writer.write()
    return path


@pytest.fixture
def slices(tmp_path):
    return [_write_msl(tmp_path / ("p%d.msl" % i), i) for i in range(3)]


def _run(source, path):
    from memdiver.engine.vol3_verify import load_plugin_class
    from memdiver.vol3plugins import msl_layer
    from tests.test_vol3plugins_msl_slim import run_plugin

    cls = load_plugin_class(source, "memdiver_thread_e2e_%d" % abs(hash(str(path))))
    try:
        return run_plugin(cls, path)[0]
    finally:
        msl_layer.close_slices()


def test_learned_on_two_slices_the_plugin_proves_the_third(slices, tmp_path):
    from memdiver.architect import vol3_recipe_multikey as mk

    item = mk.LabelledKey("enc_1", KEY.hex(), (mk.OracleRequest("derived-state",
                                                                {"chain": "aes"}),))
    recipe, extras = mk.recipe_from_labelled_pointer_paths([str(p) for p in slices[:2]],
                                                           [item], fallbacks=True)
    assert extras["label_locators"] == {"enc_1": "thread_path"}
    assert extras["label_roots"] == {"enc_1": "thread"}
    assert extras["pointer_paths"]["enc_1"][0] == \
        "thread[app+0x123]@F-0x18 -> +0x18 -> key+0x0"
    rows = _run(vr.render(recipe), slices[2])
    proven = [r for r in rows if str(r[6]).startswith("oracle:")]
    assert len(proven) == 1 and proven[0][1] == KEY.hex() and "path enc_1" in proven[0][7]
    bare = _write_msl(tmp_path / "bare.msl", 2, threads=False)   # only the entropy fallback
    assert not [r for r in _run(vr.render(recipe), bare) if "pointer_path" in str(r[7])]


def test_single_key_synthesis_records_the_thread_root_kind(slices):
    recipe, extras = vr.recipe_from_pointer_paths([str(p) for p in slices[:2]], KEY.hex(),
                                                  oracle_kind="derived-state",
                                                  oracle_params={"chain": "aes"},
                                                  key_label="enc_1")
    assert recipe.provenance["root_kind"] == "thread"
    assert recipe.locators[0].params["paths"][0]["root"] == "thread"


def test_without_thread_contexts_the_chain_is_exactly_as_before(tmp_path):
    from memdiver.architect import vol3_recipe_multikey as mk

    bare = [_write_msl(tmp_path / ("b%d.msl" % i), i, threads=False) for i in range(2)]
    item = mk.LabelledKey("enc_1", KEY.hex(), (mk.OracleRequest("derived-state",
                                                                {"chain": "aes"}),))
    try:
        _recipe_, extras = mk.recipe_from_labelled_pointer_paths([str(p) for p in bare], [item],
                                                                 fallbacks=True)
        assert "thread" not in str(extras.get("label_locators"))
    except vr.NoPointerPathError as exc:
        assert "thread" not in str(exc)
    with pytest.raises(vr.NoPointerPathError) as excinfo:
        vr.recipe_from_pointer_paths([str(p) for p in bare], KEY.hex(), oracle_kind=None)
    assert "thread" not in str(excinfo.value)
