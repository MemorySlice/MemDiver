"""core/image/share_class_export.py: member set, one-entry group cache, None paths."""

from types import SimpleNamespace

import pytest

from memdiver.core.image import page_sharing, share_class_export as X
from memdiver.core.service_errors import CapabilityError, ErrorCategory


@pytest.fixture(autouse=True)
def _clean():
    X.clear_cache()
    yield
    X.clear_cache()


def _result(accounting_pids, pages=(), same=None):
    return SimpleNamespace(
        classification=SimpleNamespace(accounting={p: {} for p in accounting_pids},
                                       pages=list(pages)),
        same_address_space=same or {})


def _ctx(has_kernel=True):
    return SimpleNamespace(has_kernel=has_kernel, image_path="a.lime", isf_path="a.json")


@pytest.fixture
def calls(monkeypatch):
    log = []

    def fake(ctx, pids, adapters=None):
        log.append(list(pids))
        return _result(pids, [SimpleNamespace(member=p, va=0, length=4096, share_class="x")
                              for p in pids])
    monkeypatch.setattr(page_sharing, "classify_processes", fake)
    return log


def test_member_pid_set_adds_pid_first_and_dedups():
    assert X.member_pid_set(5, None) == (5,)
    assert X.member_pid_set(5, [7, 8]) == (5, 7, 8)
    assert X.member_pid_set(7, [7, 8, 7]) == (7, 8)


def test_no_kernel_profile_returns_none(calls):
    assert X.member_frame_classes(_ctx(False), SimpleNamespace(), 1) is None
    assert calls == []


def test_cache_hit_across_members_and_key_is_the_ordered_member_tuple(calls):
    ctx, src = _ctx(), SimpleNamespace()
    a = X.member_frame_classes(ctx, src, 1, [1, 2, 3])
    b = X.member_frame_classes(ctx, src, 1, [1, 2, 3])
    assert len(calls) == 1 and a is not None and b is not None
    # the key is the ordered member tuple: same set, other order -> a new walk
    X.member_frame_classes(ctx, src, 2, [3, 2, 1])
    assert len(calls) == 2 and calls[1] == [3, 2, 1]


def test_cache_is_one_entry_and_keyed_on_context_identity(calls):
    src = SimpleNamespace()
    ctx1, ctx2 = _ctx(), _ctx()
    X.member_frame_classes(ctx1, src, 1, [1, 2])
    X.member_frame_classes(ctx2, src, 1, [1, 2])      # other ctx object: miss
    X.member_frame_classes(ctx2, src, 4, [4, 5])      # other members: miss, evicts
    X.member_frame_classes(ctx2, src, 1, [1, 2])      # evicted: miss again
    assert len(calls) == 4


def test_clear_cache_forces_a_new_walk(calls):
    ctx, src = _ctx(), SimpleNamespace()
    X.member_frame_classes(ctx, src, 1)
    X.clear_cache()
    X.member_frame_classes(ctx, src, 1)
    assert len(calls) == 2


def test_shared_mm_pid_returns_none(monkeypatch):
    monkeypatch.setattr(page_sharing, "classify_processes",
                        lambda c, p, a=None: _result([1], same={2: 1}))
    assert X.member_frame_classes(_ctx(), SimpleNamespace(), 2, [1, 2]) is None


def test_refused_walk_returns_none(monkeypatch):
    def boom(c, p, a=None):
        raise CapabilityError("no", category=ErrorCategory.UNSUPPORTED, code="x.y")
    monkeypatch.setattr(page_sharing, "classify_processes", boom)
    assert X.member_frame_classes(_ctx(), SimpleNamespace(), 1) is None
    assert X._last_group == {}  # failures are not cached


def test_only_the_extracted_pids_pages_are_returned(calls):
    out = X.member_frame_classes(_ctx(), SimpleNamespace(), 2, [1, 2])
    assert out.member_pids == (1, 2) and [p.member for p in out.pages] == [2]


def test_pages_are_bucketed_once_per_walk_and_match_a_filter(monkeypatch):
    """Each member gets exactly ``[p for p in pages if p.member == pid]``, in order, and
    the group's pages are iterated once per classification, not once per member."""
    pages = [SimpleNamespace(member=m, va=i * 4096, length=4096, share_class="x")
             for i, m in enumerate([1, 2, 1, 3, 2, 1])]

    class _Counted(list):
        iterations = 0

        def __iter__(self):
            type(self).iterations += 1
            return super().__iter__()

    counted = _Counted(pages)
    result = _result([1, 2, 3])
    result.classification.pages = counted
    monkeypatch.setattr(page_sharing, "classify_processes", lambda c, p, a=None: result)
    ctx, src = _ctx(), SimpleNamespace()
    for pid in (1, 2, 3):
        out = X.member_frame_classes(ctx, src, pid, [1, 2, 3])
        assert out.pages == [p for p in pages if p.member == pid]
    assert _Counted.iterations == 1
