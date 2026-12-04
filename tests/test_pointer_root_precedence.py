"""The one root-precedence mechanism (``engine.pointer_paths``) and the simplified search.

* :func:`learn_by_precedence` runs stages in order, records each failure with its reason or
  error, skips a stage that does not apply, records the stage's root kind;
* :func:`pointer_precedence` is THE order: Windows heap-bounded -> window module [-> value];
  elsewhere module [-> value] -> thread (only when some source carries thread registers);
* the single-key and multi-key recipes and the learner's thread stage agree on it;
* ``_Index.referrers`` / ``find`` answer exactly as the plain scans; thread-path lookups
  (``_SpanLookup``) answer exactly as the linear ones; the thread learner stops checking
  paths once its result is fixed;
* the thread-root fragment masks a de-canonicalized ``task->stack`` and looks a frame
  module's bases up once per target.
Synthetic only.
"""

from __future__ import annotations

import random
from types import SimpleNamespace

import numpy as np
import pytest

from memdiver.engine import pointer_paths as pp
from memdiver.engine import thread_paths as tp
from memdiver.engine.pointer_paths import (
    LearnedPaths, PointerPath, RootStage, StageNames, learn_by_precedence, pointer_precedence)

PATH = PointerPath("app", 0x10, (0x18,), 0, 32)
NAMES = StageNames(bounded="B", module="M", value="V", thread="T")


def _stage(name, paths=(), reason="none", root_kind=None, applies=True, calls=None):
    def learn(keys):
        if calls is not None:
            calls.append(name)
        return LearnedPaths(list(paths), [{"stage": name}], None if paths else reason)
    return RootStage(name, learn, root_kind, lambda: applies)


# -- learn_by_precedence ----------------------------------------------------------------


def test_the_first_stage_with_paths_wins_and_records_its_root_kind():
    calls = []
    result = learn_by_precedence([_stage("a", calls=calls),
                                  _stage("b", [PATH], root_kind="module", calls=calls),
                                  _stage("c", [PATH], calls=calls)], [b"k"])
    assert calls == ["a", "b"] and result.stage.name == "b" and result.ran
    assert result.root_kind == "module" and result.learned.root_kind == "module"
    assert result.found.root_kind is None          # the learner's own result is untouched
    assert [f.stage.name for f in result.failed] == ["a"]


def test_a_learner_root_kind_beats_the_stage_and_an_unstamped_result_is_returned_as_is():
    own = LearnedPaths([PATH], [], None, "thread_sp")
    result = learn_by_precedence([RootStage("t", lambda keys: own, "module")], [b"k"])
    assert result.learned is own and result.root_kind == "thread_sp"
    plain = LearnedPaths([PATH], [])
    assert learn_by_precedence([RootStage("m", lambda keys: plain)], [b"k"]).learned is plain


def test_stages_that_do_not_apply_are_skipped_and_errors_are_tolerated_by_type():
    def boom(keys):
        raise KeyError("no sources")

    def boom_applies():
        raise KeyError("no sources")
    result = learn_by_precedence([_stage("off", [PATH], applies=False),
                                  RootStage("err", boom), RootStage("q", boom, applies=boom_applies),
                                  _stage("last", reason="nothing")], [b"k"],
                                 tolerate=(KeyError,))
    assert result.found is None and not result.learned
    assert [(f.stage.name, type(f.error).__name__ if f.error else None) for f in result.failed] \
        == [("err", "KeyError"), ("last", None)]
    assert result.joined_reason() == "err: 'no sources'; last: nothing"
    with pytest.raises(KeyError):
        learn_by_precedence([RootStage("err", boom)], [b"k"])
    assert not learn_by_precedence([_stage("off", applies=False)], [b"k"]).ran


def test_explained_keeps_the_primary_result_and_appends_the_other_reasons():
    result = learn_by_precedence([_stage("", reason="bounded failed"),
                                  _stage("M", reason="window failed"),
                                  _stage("T", reason="no threads")], [b"k"])
    explained = result.explained("M")
    assert explained.reason == "window failed; bounded failed; T: no threads"
    assert explained.per_source == [{"stage": "M"}]
    alone = learn_by_precedence([_stage("M", reason="only")], [b"k"])
    assert alone.explained("M") is alone.failed[0].learned


# -- pointer_precedence: the one order ------------------------------------------------


def _indexed(threads):
    return [SimpleNamespace(threads=t) for t in threads]


def test_the_windows_order_is_bounded_then_window_module_then_value_and_no_thread():
    stages = pointer_precedence(_indexed([None, None]), ["bounded"], NAMES, value=True)
    assert [(s.name, s.root_kind) for s in stages] == [
        ("B", None), ("M", pp.ROOT_MODULE_WINDOW), ("V", None)]


@pytest.mark.parametrize("threads,applies", [((None, None), False), ((None, "t"), True),
                                             (("t", "t"), True)])
def test_elsewhere_the_thread_stage_follows_and_applies_when_any_source_has_threads(
        threads, applies):
    stages = pointer_precedence(_indexed(threads), None, NAMES, value=False)
    assert [(s.name, s.root_kind) for s in stages] == [("M", None), ("T", None)]
    assert stages[1].applies() is applies


def test_a_partial_thread_set_is_refused_by_name_not_learned(monkeypatch):
    stages = pointer_precedence(
        [SimpleNamespace(threads=None, member=None, index=None),
         SimpleNamespace(threads="t", member=None, index=None)], None, NAMES, value=False,
        learners={"module": lambda keys: LearnedPaths([], [], "no module path")})
    result = learn_by_precedence(stages, [b"k", b"k"])
    assert result.found is None
    assert result.explained("M").reason == (
        "no module path; T: thread.no_thread_context: source(s) [0] carry no thread "
        "registers (MSL Thread Context blocks)")


def test_learners_replace_a_stage_by_field_and_keep_the_order():
    seen = []
    stages = pointer_precedence(_indexed([None]), ["b"], NAMES, value=True, learners={
        "bounded": lambda keys: seen.append("bounded") or LearnedPaths([], [], "x"),
        "value": lambda keys: seen.append("value") or LearnedPaths([PATH], [])})
    stages[1] = RootStage("M", lambda keys: seen.append("module") or LearnedPaths([], [], "y"),
                          pp.ROOT_MODULE_WINDOW)
    result = learn_by_precedence(stages, [b"k"])
    assert seen == ["bounded", "module", "value"] and result.root_kind is None


def test_windows_bounded_members_checks_every_source_before_parsing_a_heap(monkeypatch):
    from memdiver.engine import pointer_alignment as PA

    parsed = []
    monkeypatch.setattr("memdiver.core.module_relative.is_minidump_module_msl",
                        lambda source: source != "linux")
    monkeypatch.setattr(PA, "windows_heap_bounded_member",
                        lambda source: parsed.append(source) or "member")
    assert pp.windows_bounded_members(["win", "linux"]) is None and parsed == []
    default = [pp.IndexedMember("window", "index", "threads")]
    (bounded,) = pp.windows_bounded_members(["win"], default)
    assert (bounded.member, bounded.index, bounded.threads) == ("member", "index", "threads")


# -- the pointer index ------------------------------------------------------------------


def _index(values, slots):
    index = pp._Index.__new__(pp._Index)
    order = np.argsort(np.array(values, dtype=np.uint64), kind="stable")
    index.values = np.array(values, dtype=np.uint64)[order]
    index.slots = np.array(slots, dtype=np.uint64)[order]
    index.runs, index._found = [], {}
    return index


def _plain_referrers(index, lo, hi, limit):
    found = [(int(s), int(v)) for s, v in zip(index.slots, index.values) if lo <= v <= hi]
    found.sort(key=lambda sv: (-sv[1], sv[0]))
    return found[:limit]


def test_referrers_are_the_plain_scan_with_ties_at_the_cut():
    rng = random.Random(7)
    values = [rng.choice([0x1000, 0x1008, 0x1010, 0x1018]) + 8 * rng.randrange(4)
              for _ in range(400)]
    index = _index(values, [0x9000 + 8 * i for i in range(400)])
    for limit in (0, 1, 3, 16, 50, 1000):
        for lo, hi in ((0x1000, 0x1030), (0x1008, 0x1010), (0x2000, 0x3000)):
            assert index.referrers(lo, hi, limit) == _plain_referrers(index, lo, hi, limit)


def test_find_is_cached_per_needle_and_callers_get_their_own_list():
    index = _index([], [])
    index.runs = [(0x1000, b"xxKEYxxKEY"), (0x5000, b"KEY")]
    first = index.find(b"KEY")
    assert first == [0x1002, 0x1007, 0x5000]
    first.append(1)
    index.runs = []                                   # a second call is served from the cache
    assert index.find(b"KEY") == [0x1002, 0x1007, 0x5000]


# -- thread-path lookups -----------------------------------------------------------------


@pytest.mark.parametrize("spans", [
    [(0x1000, 0x2000, "a"), (0x3000, 0x4000, "b"), (0x3000, 0x4000, "c"), (0x5000, 0x5000, "e")],
    [(0x1000, 0x4000, "outer"), (0x2000, 0x3000, "inner"), (0x3800, 0x5000, "late")]],
    ids=["disjoint", "overlapping"])
def test_span_lookup_answers_as_the_linear_scan(spans):
    lookup = tp._SpanLookup(spans)
    for address in range(0x800, 0x5800, 0x100):
        expected = next((item for start, end, item in spans if start <= address < end), None)
        assert lookup.at(address) == expected


def _path(anchor, n):
    return tp.ThreadRootedPath(anchor, "app" if anchor == "frame" else None,
                               0x10 if anchor == "frame" else None, n, (), 0, 32, "x86_64")


@pytest.mark.parametrize("anchors,bad,max_kept", [
    (["frame"] * 5 + ["sp"] * 5, {1}, 2), (["frame"] * 2 + ["sp"] * 5, {0, 1}, 3),
    (["sp"] * 6, {2}, 2), (["frame", "sp"], set(), 1), (["frame"] * 3, set(), 0)])
def test_the_resolution_check_stops_once_the_result_is_fixed(monkeypatch, anchors, bad,
                                                             max_kept):
    paths = [_path(anchor, i * 8) for i, anchor in enumerate(anchors)]
    checked = []

    def problems(path, indexed, maps, keys):
        checked.append(path)
        yield "unresolved" if paths.index(path) in bad else None
    monkeypatch.setattr(tp, "_problems", problems)
    def chosen(kept):    # what learn_thread_paths_from_indexed keeps of the resolvable paths
        frames = [p for p in kept if p.anchor == "frame"]
        return (frames or kept)[:max_kept]
    kept = tp._resolvable(paths, [], [], [], max_kept, {})
    assert chosen(kept) == chosen([p for i, p in enumerate(paths) if i not in bad])
    assert len(checked) <= len(paths)


def test_the_entropy_prefilter_is_the_candidate_oracle_one():
    from memdiver.engine.candidate_oracle import LOW_ENTROPY_BITS, entropy_bits

    assert LOW_ENTROPY_BITS == 3.0                      # the template's PREFILTER_MIN_ENTROPY
    assert entropy_bits(bytes(range(16))) == 4.0 and entropy_bits(b"") == 0.0


# -- the thread-root fragment -----------------------------------------------------------


def test_a_decanonicalized_task_stack_is_masked_to_the_kernel_layer(monkeypatch):
    pytest.importorskip("volatility3")
    from tests import test_vol3_plugin_v2_thread_roots as T

    segments, maps = T._memory()
    kernel = T._KernelLayer({0xFFFF_1000_0000 + 0x4000 - 168: T._pt_regs(T.SP, T.RECORD)})
    kernel.address_mask = (1 << 48) - 1
    task = SimpleNamespace(pid=10, stack=0xFFFF_FFFF_1000_0000, get_threads=lambda: [])
    plugin, _module = T._plugin(T._recipe([T._thread_path()]), T._ProcLayer(segments), maps)
    plugin._context.layers["kernel"] = kernel
    plugin._layer_tasks = {"proc": task}
    plugin._kernel_module = lambda: SimpleNamespace(layer_name="kernel")
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": [T._thread_path()]}, candidates, stats)
    assert [candidate.key for candidate in candidates.values()] == [T.KEY]


def test_a_frame_modules_bases_are_looked_up_once_and_mismatches_still_counted(monkeypatch):
    pytest.importorskip("volatility3")
    from tests import test_vol3_plugin_v2_thread_roots as T

    segments, maps = T._memory()
    paths = [T._thread_path(), T._thread_path(label="enc_1", slot_offset=-0x18,
                                              hops=[0x18], final_offset=0)]
    plugin, _module = T._plugin(T._recipe(paths), T._SliceLayer(segments, [T._context()]), maps)
    calls = []
    real = plugin._path_bases

    def counted(layer, maps_, path, stats):
        calls.append(path["module"])
        stats["build_id_mismatch"] = stats.get("build_id_mismatch", 0) + 1
        return real(layer, maps_, path, stats)
    plugin._path_bases = counted
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", {"paths": paths}, candidates, stats)
    assert calls == ["app"] and stats["build_id_mismatch"] == 2
