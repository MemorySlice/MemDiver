"""The window thread-rooted search as the LAST fallback behind a heap-bounded stage.

On Win10 x64 OpenSSH the NT heap parses, so ``pointer_precedence`` leads with the
heap-bounded stage and (before this fix) left the window thread search out; but the keys
sit in an LFH subsegment the parser cannot decode, so every stage found nothing and
held-out synthesis was refused although the main thread's SP-relative chain proves the
keys. ``vol3_recipe.with_window_thread_fallback`` appends that search after every other
stage: it changes nothing where an earlier stage finds a path, and nothing off Windows.
Synthetic only.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.architect import vol3_recipe_multikey as mk
from memdiver.engine import pointer_paths as pp
from memdiver.engine import thread_paths as tp
from memdiver.engine.pointer_paths import (
    LearnedPaths, PointerPath, RootStage, StageNames, learn_by_precedence, pointer_precedence)

PATH = PointerPath("app", 0x10, (0x18,), 0, 32)
THREAD = LearnedPaths([PATH], [], None, pp.ROOT_THREAD_SP)
NAMES = StageNames(bounded="B", module="M", value="V", thread="T")


def _members(*threads):
    return [SimpleNamespace(threads=t) for t in threads]


def _empty(reason):
    return lambda keys: LearnedPaths([], [], reason)


@pytest.fixture
def thread_learner(monkeypatch):
    """The window thread learner, stubbed: records each call, finds :data:`THREAD`."""
    calls = []

    def learn(members, keys, **kwargs):
        calls.append(len(keys))
        return THREAD
    monkeypatch.setattr(tp, "learn_thread_paths_from_indexed", learn)
    return calls


# -- the helper ------------------------------------------------------------------------


def test_without_a_bounded_stage_the_stage_list_is_returned_unchanged():
    stages = pointer_precedence(_members("t"), None, NAMES, value=True)
    assert vr.with_window_thread_fallback(stages, _members("t"), None, "T") is stages


def test_behind_a_bounded_stage_the_thread_search_is_appended_last():
    default = _members(None, "t")
    stages = pointer_precedence(default, ["bounded"], NAMES, value=True)
    extended = vr.with_window_thread_fallback(stages, default, ["bounded"], "T")
    assert [s.name for s in extended] == ["B", "M", "V", "T"]
    assert extended[:3] == stages and len(stages) == 3      # the input list is untouched
    assert extended[-1].applies() is True                   # some member carries threads


def test_the_appended_thread_search_does_not_apply_without_thread_registers():
    default = _members(None, None)
    extended = vr.with_window_thread_fallback(
        pointer_precedence(default, ["bounded"], NAMES, value=False), default, ["bounded"], "T")
    assert extended[-1].applies() is False
    assert vr.with_window_thread_fallback([], default, ["b"], "T", when=lambda: True)[0] \
        .applies() is True


# -- precedence outcomes ---------------------------------------------------------------


def _windows_stages(bounded, module, value):
    default = _members("t", "t")
    stages = pointer_precedence(default, ["bounded"], NAMES, value=True,
                                learners={"bounded": bounded, "module": module,
                                          "value": value})
    return vr.with_window_thread_fallback(stages, default, ["bounded"], "T")


def test_a_heap_bounded_path_still_wins_and_the_thread_search_never_runs(thread_learner):
    found = LearnedPaths([PATH], [], None, pp.ROOT_VALUE)
    result = learn_by_precedence(_windows_stages(lambda keys: found, _empty("m"), _empty("v")),
                                 [b"k", b"k"])
    assert result.stage.name == "B" and result.learned is found and thread_learner == []


def test_a_window_module_path_still_wins_over_the_thread_search(thread_learner):
    window = LearnedPaths([PATH], [])
    result = learn_by_precedence(_windows_stages(_empty("b"), lambda keys: window, _empty("v")),
                                 [b"k", b"k"])
    assert result.stage.name == "M" and result.root_kind == pp.ROOT_MODULE_WINDOW
    assert thread_learner == []


def test_when_every_other_stage_finds_nothing_the_thread_search_finds_the_key(thread_learner):
    result = learn_by_precedence(_windows_stages(_empty("opaque"), _empty("m"), _empty("v")),
                                 [b"k", b"k"])
    assert result.stage.name == "T" and result.root_kind == pp.ROOT_THREAD_SP
    assert [f.stage.name for f in result.failed] == ["B", "M", "V"]
    assert thread_learner == [2]


# -- the single-key recipe -------------------------------------------------------------


def _single_key(monkeypatch, bounded):
    monkeypatch.setattr(vr, "_open_pointer_sources", lambda *a: [object()])
    monkeypatch.setattr(vr, "_indexed_pointer_sources",
                        lambda s, c: (_members("t"), bounded))
    monkeypatch.setattr(pp, "learn_paths_from_indexed",
                        lambda *a, **k: LearnedPaths([], [], "no module path"))
    monkeypatch.setattr(pp, "learn_windows_bounded_paths",
                        lambda *a, **k: LearnedPaths([], [], "no bounded path"))
    return vr._learn_pointer_paths(["a"], [b"k"], None, None, None)


def test_single_key_falls_back_to_the_thread_search_behind_a_bounded_stage(monkeypatch,
                                                                         thread_learner):
    learned = _single_key(monkeypatch, ["bounded"])
    assert learned.paths == [PATH] and learned.root_kind == pp.ROOT_THREAD_SP
    assert thread_learner == [1]


def test_single_key_without_a_bounded_stage_runs_the_one_thread_search(monkeypatch,
                                                                     thread_learner):
    learned = _single_key(monkeypatch, None)
    assert learned.root_kind == pp.ROOT_THREAD_SP and thread_learner == [1]  # not twice


# -- the multi-key recipe --------------------------------------------------------------


def _indexed(monkeypatch, bounded, threads=("t", "t")):
    monkeypatch.setattr(mk._IndexedSources, "bounded", lambda _self: bounded)
    monkeypatch.setattr(mk._IndexedSources, "_built", lambda _self: _members(*threads))
    return mk._IndexedSources(None, ["a", "b"], None, None, None)


@pytest.mark.parametrize("bounded,names", [
    (["bounded"], ["heap-bounded", "pointer_path", "value_path", "thread_path"]),
    (None, ["pointer_path", "value_path", "thread_path"]),
])
def test_multikey_stage_order(monkeypatch, bounded, names):
    assert [s.name for s in _indexed(monkeypatch, bounded).stages(2)] == names


def _multikey_result(monkeypatch, bounded_learned, threads=("t", "t")):
    indexed = _indexed(monkeypatch, ["bounded"], threads)
    monkeypatch.setattr(mk._IndexedSources, "learn_bounded", lambda _s, k: bounded_learned)
    monkeypatch.setattr(mk._IndexedSources, "learn", lambda _s, k: LearnedPaths([], [], "m"))
    monkeypatch.setattr(mk._IndexedSources, "learn_value",
                        lambda _s, k: LearnedPaths([], [], "v"))
    return learn_by_precedence(indexed.stages(2), [b"k", b"k"],
                               tolerate=(mk.NoPointerPathError,))


def test_multikey_opaque_heap_falls_back_to_a_thread_path(monkeypatch, thread_learner):
    result = _multikey_result(monkeypatch, LearnedPaths([], [], "nt_lfh_subsegment_opaque"))
    assert result.stage.name == mk.LABEL_THREAD_PATH
    assert mk._how(result.stage.name, result.root_kind) == mk.LABEL_THREAD_PATH
    assert result.root_kind == pp.ROOT_THREAD_SP


def test_multikey_heap_bounded_success_is_unchanged(monkeypatch, thread_learner):
    found = LearnedPaths([PATH], [], None, pp.ROOT_MODULE)
    result = _multikey_result(monkeypatch, found)
    assert result.stage.name == mk.LABEL_HEAP_BOUNDED and thread_learner == []
    assert mk._how(result.stage.name, result.root_kind) == mk.LABEL_POINTER_PATH


def test_multikey_without_thread_registers_still_refuses_with_every_reason(monkeypatch,
                                                                         thread_learner):
    result = _multikey_result(monkeypatch, LearnedPaths([], [], "opaque"), threads=(None, None))
    assert result.found is None and thread_learner == []
    assert [f.stage.name for f in result.failed] == [
        mk.LABEL_HEAP_BOUNDED, mk.LABEL_POINTER_PATH, mk.LABEL_VALUE_PATH]


def test_the_stage_type_is_the_engines():
    assert all(isinstance(s, RootStage) for s in vr.with_window_thread_fallback(
        [], _members("t"), ["b"], "T"))
