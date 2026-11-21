"""Thread-rooted pointer paths (``engine.thread_paths``), synthetic processes.

Each fake x86_64 process maps ``/opt/x/bin/app`` (r-x text holding the return addresses,
rw- data), a ``[heap]`` with process-specific object offsets and a ``[stack]`` whose top
and SP move between processes (stack randomisation, a different depth at the blocking
point). No module slot and no type tag reaches the key; a local of ``main`` does::

    [stack]  record R1 = [saved rbp -> R2][ret = app+0x123]   (R1 - 0x18: the local -> obj)
    obj + 0x18 -> key buffer                     =>  thread[app+0x123]@F-0x18 -> +0x18 -> key+0x0

The path is learned only from the live stack (a stale copy below SP is refused), with a
compatible build-id of the frame module, when it re-resolves to the key and to nothing else
that passes the plugin's entropy prefilter; frame anchors win over SP offsets, and the
module-rooted path wins over both.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import replace
from types import SimpleNamespace
from typing import Dict, List, Optional

import pytest

from memdiver.core.module_relative import AlignmentVma
from memdiver.engine import pointer_paths as pp
from memdiver.engine import thread_paths as tp
from memdiver.engine.pointer_alignment import Member, ObjectExtent
from memdiver.engine.pointer_paths import IndexedMember, learn_windows_bounded_paths
from memdiver.engine.thread_frames import (THREAD_FLAG_CURRENT, THREAD_ROLE_FP,
                                           THREAD_ROLE_SP)
from tests.test_image_siblings import _note, elf64

PAGE = 0x1000
KEY = hashlib.sha256(b"thread rooted key").digest()
APP = "/opt/x/bin/app"
RET_MAIN, RET_START = 0x123, 0x456       # return addresses into the app's text
EXPECTED = "thread[app+0x123]@F-0x18 -> +0x18 -> key+0x0"


class _Memory:
    def __init__(self, segments: Dict[int, bytearray]) -> None:
        self.segments = segments

    def read(self, va: int, n: int) -> Optional[bytes]:
        for start, data in self.segments.items():
            if start <= va and va + n <= start + len(data):
                return bytes(data[va - start:va - start + n])
        return None


class _Objects:
    size_slack = 0

    def __init__(self, extents: List[ObjectExtent]) -> None:
        self.extents = extents

    def object_at(self, va: int) -> Optional[ObjectExtent]:
        return next((e for e in self.extents if e.start <= va < e.start + e.size), None)


def _reg(name: str, value: int, flags: int = 0) -> SimpleNamespace:
    return SimpleNamespace(name=name, flags=flags, value=value.to_bytes(8, "little"))


class _Proc:
    """One process; *index* moves the module, heap, stack top and SP."""

    def __init__(self, index: int, *, live: bool = True, build_id: Optional[bytes] = None,
                 rival: bool = False, key: bytes = KEY, current: bool = True) -> None:
        self.current = current       # the first thread's Thread Context is flagged Current
        self.base = 0x5550_0000_0000 + index * 0x10_0000_0000
        self.heap_va = 0x5560_0000_0000 + index * 0x10_0000_0000
        self.stack_va = 0x7FFC_0000_0000 + index * 0x1_0000_0000
        self.text = bytearray(elf64(_note(desc=build_id)) if build_id else bytes(PAGE))
        self.data = bytearray(PAGE)
        self.heap = bytearray(4 * PAGE)
        self.stack = bytearray(4 * PAGE)
        self.obj = self.heap_va + 0x100 + index * 0x200
        self.key_buf = self.heap_va + 0x2000 + index * 0x100
        self.sp = self.stack_va + 0x1000 + index * 0x40
        r1, r2 = self.sp + 0x80 + index * 0x10, self.sp + 0x200   # main blocks deeper
        self._put(self.stack, self.stack_va, r1, r2)
        self._put(self.stack, self.stack_va, r1 + 8, self.base + RET_MAIN)
        self._put(self.stack, self.stack_va, r2, 0)
        self._put(self.stack, self.stack_va, r2 + 8, self.base + RET_START)
        local = r1 - 0x18 if live else self.sp - 0x40      # below SP: dead stack
        self._put(self.stack, self.stack_va, local, self.obj)
        self._put(self.heap, self.heap_va, self.obj + 0x18, self.key_buf)
        start = self.key_buf - self.heap_va
        self.heap[start:start + len(key)] = key
        self.extents = [ObjectExtent(self.obj, 0x40, "in_use"),
                        ObjectExtent(self.key_buf, 0x40, "in_use")]
        if rival:   # a second thread whose frame has the same return address -> another key
            self._rival_thread()
        self.rbp = r1

    @staticmethod
    def _put(buf: bytearray, base: int, va: int, value: int) -> None:
        buf[va - base:va - base + 8] = struct.pack("<Q", value)

    def _rival_thread(self) -> None:
        self.stack2_va = self.stack_va + 0x10_0000
        self.stack2 = bytearray(2 * PAGE)
        self.sp2 = self.stack2_va + 0x800
        record = self.sp2 + 0x80
        self._put(self.stack2, self.stack2_va, record, 0)
        self._put(self.stack2, self.stack2_va, record + 8, self.base + RET_MAIN)
        other_obj, other_key = self.heap_va + 0x3000, self.heap_va + 0x3800
        self._put(self.stack2, self.stack2_va, record - 0x18, other_obj)
        self._put(self.heap, self.heap_va, other_obj + 0x18, other_key)
        start = other_key - self.heap_va
        self.heap[start:start + 32] = hashlib.sha256(b"another session").digest()
        self.extents += [ObjectExtent(other_obj, 0x40, "in_use"),
                         ObjectExtent(other_key, 0x40, "in_use")]

    def contexts(self) -> List[SimpleNamespace]:
        flags = THREAD_FLAG_CURRENT if self.current else 0
        threads = [SimpleNamespace(flags=flags, registers=[
            _reg("rsp", self.sp, THREAD_ROLE_SP), _reg("rbp", self.rbp, THREAD_ROLE_FP),
            _reg("rip", self.base + 0x10, 0x1)])]
        if hasattr(self, "stack2"):
            threads.append(SimpleNamespace(registers=[
                _reg("rsp", self.sp2, THREAD_ROLE_SP),
                _reg("rbp", self.sp2 + 0x80, THREAD_ROLE_FP)]))
        return threads

    def source(self) -> SimpleNamespace:
        reader = SimpleNamespace(collect_thread_contexts=self.contexts)
        return SimpleNamespace(format_name="msl", get_reader=lambda: reader)

    def member(self) -> Member:
        vmas = [AlignmentVma(self.base, self.base + PAGE, APP, True, False, "r-x"),
                AlignmentVma(self.base + PAGE, self.base + 2 * PAGE, APP, True, False, "rw-"),
                AlignmentVma(self.heap_va, self.heap_va + len(self.heap), "[heap]", False,
                             True, "rw-"),
                AlignmentVma(self.stack_va, self.stack_va + len(self.stack), "[stack]", False,
                             False, "rw-")]
        segments = {self.base: self.text, self.base + PAGE: self.data,
                    self.heap_va: self.heap, self.stack_va: self.stack}
        if hasattr(self, "stack2"):
            vmas.append(AlignmentVma(self.stack2_va, self.stack2_va + len(self.stack2), "",
                                     False, False, "rw-"))
            segments[self.stack2_va] = self.stack2
        return Member(_Memory(segments), _Objects(self.extents), vmas)

    def indexed(self) -> IndexedMember:
        member = self.member()
        return IndexedMember.of_source(member, self.source())


def _learn(procs, keys=None):
    return tp.learn_thread_paths_from_indexed([p.indexed() for p in procs],
                                              keys or [KEY] * len(procs))


# -- the path and its JSON ---------------------------------------------------------------


def test_signature_params_and_description_of_a_frame_and_an_sp_path():
    frame = tp.ThreadRootedPath("frame", "app", RET_MAIN, -0x18, (0x18,), 0, 32, "x86_64",
                                build_id="ab", frames_above=1)
    assert frame.describe() == EXPECTED and frame.depth == 2 and frame.root_offset == 0
    assert frame.signature == ("thread", "frame", "app", RET_MAIN, -0x18, (0x18,), 0, 32)
    assert frame == tp.ThreadRootedPath("frame", "app", RET_MAIN, -0x18, (0x18,), 0, 32,
                                        "x86_64", build_id="ab", frames_above=0)
    params = frame.to_params("enc_1")
    assert params == {"label": "enc_1", "root": "thread", "anchor": "frame",
                      "frame_module": "app", "frame_return": RET_MAIN, "frame_build_id": "ab",
                      "slot_offset": -0x18, "root_offset": 0, "hops": [0x18],
                      "final_offset": 0, "key_length": 32, "thread": "any",
                      "arch": "x86_64", "path": EXPECTED}
    sp = tp.ThreadRootedPath("sp", None, None, 0x698, (0x10,), 0x20, 32, "arm64")
    assert sp.describe() == "thread[sp]+0x698 -> +0x10 -> key+0x20" and sp.module == ""
    assert sp.signature != frame.signature


def test_thread_facts_walk_each_threads_frames_from_its_registers():
    proc = _Proc(0)
    facts = tp.thread_facts(proc.source(), proc.member())
    assert facts.arch == "x86_64" and len(facts.threads) == 1
    thread = facts.threads[0]
    assert (thread.sp, thread.stack_start) == (proc.sp, proc.stack_va)
    assert [ret - proc.base for _r, ret in thread.frames] == [RET_MAIN, RET_START]
    assert tp.thread_facts(SimpleNamespace(format_name="mdview"), proc.member()) is None
    assert not tp.has_thread_contexts(SimpleNamespace(format_name="msl", get_reader=None))


# -- learning ----------------------------------------------------------------------------


def test_a_live_stack_local_is_learned_as_a_frame_anchored_path():
    learned = _learn([_Proc(0), _Proc(1)])
    assert learned.root_kind == pp.ROOT_THREAD and learned.reason is None
    assert learned.paths[0].describe() == EXPECTED
    assert all(p.anchor == "frame" for p in learned.paths)


def test_the_learned_path_resolves_on_a_held_out_process():
    learned = _learn([_Proc(0), _Proc(1)])
    held = _Proc(2)
    facts = tp.thread_facts(held.source(), held.member())
    assert list(tp.resolved_candidates(held.member(), facts, learned.paths[0]).values()) == [KEY]


def test_main_is_the_current_flagged_thread_in_the_learner_as_in_the_plugin():
    learned = _learn([_Proc(0), _Proc(1)])
    main_path = replace(learned.paths[0], thread=tp.THREAD_MAIN)
    held = _Proc(2)
    facts = tp.thread_facts(held.source(), held.member())
    assert [t.main for t in facts.threads] == [True]
    assert list(tp.resolved_candidates(held.member(), facts, main_path).values()) == [KEY]
    leaderless = _Proc(2, current=False)          # the leader's block is missing / unflagged
    facts = tp.thread_facts(leaderless.source(), leaderless.member())
    assert [t.main for t in facts.threads] == [False]
    assert tp.resolved_candidates(leaderless.member(), facts, main_path) == {}
    assert tp._resolution_problem(leaderless.member(), facts, main_path,
                                  KEY) == tp.NO_MAIN_THREAD
    assert tp._resolution_problem(leaderless.member(), facts, learned.paths[0], KEY) is None


def test_a_malformed_thread_context_neither_shifts_main_nor_hides_the_threads():
    proc = _Proc(0)
    contexts = proc.contexts()
    proc.contexts = lambda: [SimpleNamespace(payload=b"")] + contexts   # MslGenericBlock first
    facts = tp.thread_facts(proc.source(), proc.member())
    assert [(t.index, t.main) for t in facts.threads] == [(1, True)]
    assert tp.has_thread_contexts(proc.source())


def test_a_copy_below_sp_is_dead_stack_and_never_a_root():
    learned = _learn([_Proc(0, live=False), _Proc(1, live=False)])
    assert learned.paths == [] and "no thread-rooted pointer path" in learned.reason
    assert all(row["dead_stack"] >= 1 for row in learned.per_source)


def test_frame_modules_with_different_build_ids_are_refused():
    learned = _learn([_Proc(0, build_id=b"\x01" * 20), _Proc(1, build_id=b"\x02" * 20)])
    assert learned.paths == [] and "different build-ids" in learned.reason
    agreeing = _learn([_Proc(0, build_id=b"\x01" * 20), _Proc(1, build_id=b"\x01" * 20)])
    assert agreeing.paths[0].build_id == "01" * 20


def test_a_path_that_also_reaches_another_plausible_key_is_ambiguous():
    learned = _learn([_Proc(0, rival=True), _Proc(1, rival=True)])
    assert learned.paths == [] and "ambiguous" in learned.reason


def test_without_a_frame_anchor_only_the_sp_offset_is_kept_and_flagged():
    procs = [_Proc(0), _Proc(1)]
    for proc in procs:   # the frame record returns outside every module
        proc._put(proc.stack, proc.stack_va, proc.rbp + 8, 0xDEAD_0000)
        proc.sp = proc.stack_va + 0x1000                      # one blocking site
        proc._put(proc.stack, proc.stack_va, proc.sp + 0x68, proc.obj)
    learned = _learn(procs)
    assert learned.root_kind == pp.ROOT_THREAD_SP
    assert learned.paths[0].describe() == "thread[sp]+0x68 -> +0x18 -> key+0x0"


def test_a_source_without_thread_registers_refuses_the_stage_by_name():
    indexed = [_Proc(0).indexed(), IndexedMember.of(_Proc(1).member())]
    learned = tp.learn_thread_paths_from_indexed(indexed, [KEY, KEY])
    assert learned.paths == [] and learned.reason.startswith(tp.NO_THREAD_CONTEXT)


def test_a_module_rooted_path_wins_the_windows_precedence():
    procs = [_Proc(0), _Proc(1)]
    for proc in procs:   # app's .data also points at the object
        proc._put(proc.data, proc.base + PAGE, proc.base + PAGE + 0x40, proc.obj)
    learned = learn_windows_bounded_paths([p.indexed() for p in procs], [KEY, KEY])
    assert learned.root_kind == pp.ROOT_MODULE
    assert learned.paths[0].describe() == "app+0x1040 -> +0x18 -> key+0x0"


def test_the_thread_stage_follows_module_and_value_in_the_windows_precedence():
    learned = learn_windows_bounded_paths([p.indexed() for p in (_Proc(0), _Proc(1))],
                                          [KEY, KEY])
    assert learned.root_kind == pp.ROOT_THREAD and learned.paths[0].describe() == EXPECTED
    none = learn_windows_bounded_paths([IndexedMember.of(_Proc(i).member()) for i in (0, 1)],
                                       [KEY, KEY])
    assert none.paths == [] and "heap-bounded thread-rooted: thread.no_thread_context" in \
        none.reason


# -- recipe validation -------------------------------------------------------------------


def _thread_params(**over):
    params = tp.ThreadRootedPath("frame", "app", RET_MAIN, -0x18, (0x18,), 0, 32,
                                 "x86_64").to_params("enc_1")
    params.update(over)
    return params


@pytest.mark.parametrize("bad", [
    {"anchor": "register"}, {"anchor": "frame", "frame_module": ""},
    {"frame_return": -1}, {"frame_return": "0x123"}, {"slot_offset": 1.5},
    {"root_offset": 8}, {"hops": ["0x18"]}, {"arch": "mips"}, {"thread": "worker"},
    {"key_length": 0}, {"label": ""}])
def test_malformed_thread_paths_are_refused(bad):
    from memdiver.architect import vol3_recipe as vr

    recipe = vr.PluginRecipe(name="x_y", class_name="XY", description="", decoder=vr.Decoder(0, 32),
                             locators=(vr.Locator("pointer_path",
                                                  {"paths": [_thread_params(**bad)]}),))
    with pytest.raises(vr.RecipeError):
        vr.render(recipe)


def test_a_thread_path_needs_no_module_and_an_sp_anchor_no_frame():
    from memdiver.architect import vol3_recipe as vr

    sp = _thread_params(anchor="sp", frame_module=None, frame_return=None)
    recipe = vr.PluginRecipe(name="x_y", class_name="XY", description="", decoder=vr.Decoder(0, 32),
                             locators=(vr.Locator("pointer_path",
                                                  {"paths": [_thread_params(), sp]}),))
    assert "def thread_roots(" in vr.render(recipe)
    assert "thread" in vr.POINTER_PATH_ROOTS


# -- the multi-key chain on Windows (bounded stage stubbed) -------------------------------

from tests.test_windows_static_anchor_precedence import multikey  # noqa: E402,F401


def test_windows_labels_found_by_thread_paths_record_root_kind_and_flag_sp_only(multikey,
                                                                                 monkeypatch):
    mk, dumps, items, keys = multikey
    frame = tp.ThreadRootedPath("frame", "ssh.exe", 0x3E894, 0xF8, (0x130,), 0x20, 32, "arm64")
    sp = tp.ThreadRootedPath("sp", None, None, 0x698, (0x128,), 0x20, 32, "arm64")

    def bounded(_self, k):
        if k[0] == keys["enc_c2s"]:
            return pp.LearnedPaths([frame], [], root_kind=pp.ROOT_THREAD)
        return pp.LearnedPaths([sp], [], root_kind=pp.ROOT_THREAD_SP)
    monkeypatch.setattr(mk._IndexedSources, "learn_bounded", bounded)
    monkeypatch.setattr(mk._IndexedSources, "bounded", lambda _self: ["bounded"])
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, items, fallbacks=True)
    assert extras["label_locators"] == {"enc_c2s": "thread_path", "enc_s2c": "thread_path"}
    assert extras["label_roots"] == {"enc_c2s": "thread", "enc_s2c": "thread_sp"}
    assert recipe.provenance["labels"]["enc_s2c"]["root_kind"] == "thread_sp"
    flagged = [d["details"]["label"] for d in extras["diagnostics"]
               if d["code"] == "vol3_recipe.thread_sp_only"]
    assert flagged == ["enc_s2c"]
    params = recipe.locators[0].params["paths"]
    assert [(p["label"], p["root"], p["anchor"]) for p in params] == [
        ("enc_c2s", "thread", "frame"), ("enc_s2c", "thread", "sp")]
    from memdiver.architect import vol3_recipe as vr
    assert "def thread_roots(" in vr.render(recipe)
