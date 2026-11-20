"""L1: ``frames="private"`` from image-extracted ``.msl`` files, and the group extract.

``restrict_to_private_frames`` takes the share-class blocks when EVERY source is an
image-extracted ``.msl``; raw and mixed inputs keep the view path (and its
``frames_unavailable``) unchanged; single-member blocks get a hint. ``memdiver image
extract --share-pids`` and ``memdiver.extract --group`` pass ``share_pids``.
"""

import json
from collections import namedtuple
from types import SimpleNamespace

import pytest

from memdiver.core.dump_source import open_dump
from memdiver.core.image.private_frames import (
    FRAMES_UNAVAILABLE, all_image_extracted_msl, restrict_to_private_frames)
from memdiver.core.service_errors import CapabilityError
from memdiver.msl.image_extract import MemberFrameClasses, extract_process_to_msl

PAGE = 4096
BASE_A, BASE_B = 0x7F0000000000, 0x7F0000100000
Page = namedtuple("Page", "va length pfn share_class smear_conflict possibly_shared")
Vma = namedtuple("Vma", "start end name protection is_heap file_backed vm_flags")
Run = namedtuple("Run", "start end state")
VIEW_MESSAGE = "every dump must be a process view (.mdview) of a full memory image"


class FakeView:
    """A process view of ``pid``: 2 VMAs, every page captured."""

    def __init__(self, pid):
        self.pid = pid
        self.descriptor = SimpleNamespace(pid=pid)

    def metadata(self):
        return {"layer": {"pid": self.pid, "comm": "t"}}

    def vmas(self):
        return [Vma(BASE_A, BASE_A + 3 * PAGE, "[heap]", "rw-", True, False, 0x73),
                Vma(BASE_B, BASE_B + PAGE, "/lib/x.so", "r--", False, True, 0x71)]

    def layer_runs(self):
        return [Run(BASE_A, BASE_A + 3 * PAGE, SimpleNamespace(value="captured")),
                Run(BASE_B, BASE_B + PAGE, SimpleNamespace(value="captured"))]

    def read_location(self, va, length):
        return SimpleNamespace(data=bytes([(va >> 12) & 0xFF ^ self.pid & 0xFF]) * length)

    def size_for(self, view):
        return 4 * PAGE


def _page(va, cls, pfn):
    return Page(va, PAGE, pfn, cls, False, False)


def _classes(members, pid):
    """Page 0 and 2 of the heap private to ``pid``, page 1 shared, the library shared."""
    return MemberFrameClasses(tuple(members), [
        _page(BASE_A, "private_dirty", 10 + pid), _page(BASE_A + PAGE, "shared_lineage", 5),
        _page(BASE_A + 2 * PAGE, "private_dirty", 20 + pid), _page(BASE_B, "shared_file", 50)])


def _msl(tmp_path, pid, members=None, block=True):
    path = tmp_path / ("%d.msl" % pid)
    extra = {"frame_classes": _classes(members or (pid,), pid)} if block else {}
    extract_process_to_msl(FakeView(pid), path, note_fields={}, **extra)
    return path


def _raw(tmp_path, name="r.dump"):
    path = tmp_path / name
    path.write_bytes(b"\x00" * 4 * PAGE)
    return path


def _restrict(paths):
    sources = [open_dump(p) for p in paths]
    for src in sources:
        src.open()
    try:
        return restrict_to_private_frames(sources)
    finally:
        for src in sources:
            src.close()


def test_all_group_msl_sources_use_the_blocks(tmp_path):
    paths = [_msl(tmp_path, pid, members=(7, 8, 9)) for pid in (7, 8, 9)]
    wrapped, report = _restrict(paths)
    assert [[(va, n) for va, n, _o in w.captured_runs()] for w in wrapped] == [
        [(BASE_A, PAGE), (BASE_A + 2 * PAGE, PAGE)]] * 3
    assert [s["pid"] for s in report.per_source] == [7, 8, 9]
    assert report.private_bytes == 3 * 2 * PAGE and report.captured_bytes == 3 * 4 * PAGE
    assert report.classification is None
    assert report.diagnostic().details["excluded_bytes"] == 3 * 2 * PAGE


def test_detection_needs_a_block_on_every_msl(tmp_path):
    with open_dump(_msl(tmp_path, 7, members=(7, 8))) as a, \
            open_dump(_msl(tmp_path, 8, block=False)) as b:
        assert all_image_extracted_msl([a]) and not all_image_extracted_msl([a, b])
    assert not all_image_extracted_msl([])


@pytest.mark.parametrize("kind", ["raw", "mixed", "msl_without_block"])
def test_raw_and_mixed_inputs_keep_frames_unavailable(tmp_path, kind):
    paths = {"raw": [_raw(tmp_path, "a.dump"), _raw(tmp_path, "b.dump")],
             "mixed": [_msl(tmp_path, 7, members=(7, 8)), _raw(tmp_path)],
             "msl_without_block": [_msl(tmp_path, 7, block=False),
                                   _msl(tmp_path, 8, block=False)]}[kind]
    with pytest.raises(CapabilityError) as err:
        _restrict(paths)
    assert err.value.code == FRAMES_UNAVAILABLE
    assert str(err.value) == ("frames='private' is not available for these dumps: "
                              + VIEW_MESSAGE)


def test_a_custom_classifier_keeps_the_view_path(tmp_path):
    paths = [_msl(tmp_path, pid, members=(7, 8)) for pid in (7, 8)]
    sources = [open_dump(p) for p in paths]
    for src in sources:
        src.open()
    try:
        with pytest.raises(CapabilityError, match="process view"):
            restrict_to_private_frames(sources, classifier=lambda s: [[] for _ in s])
    finally:
        for src in sources:
            src.close()


def test_single_member_blocks_get_the_group_hint(tmp_path):
    paths = [_msl(tmp_path, pid) for pid in (7, 8)]
    with pytest.raises(CapabilityError) as err:
        _restrict(paths)
    message = str(err.value)
    assert err.value.code == FRAMES_UNAVAILABLE and "different member sets" in message
    assert "names only its own process" in message and "re-extract the members" in message
    assert "[7, 8]" in message


def test_group_blocks_have_no_hint_on_other_refusals(tmp_path):
    paths = [_msl(tmp_path, 7, members=(7, 8)), _msl(tmp_path, 9, members=(9, 10))]
    with pytest.raises(CapabilityError) as err:
        _restrict(paths)
    assert "different member sets" in str(err.value) and "hint" not in str(err.value)


# -- CLI: memdiver image extract --share-pids ---------------------------------------------

def _cli(argv, capsys):
    from memdiver.cli import _build_parser, _cmd_image
    rc = _cmd_image(_build_parser().parse_args(["image", *argv]))
    return rc, capsys.readouterr().out


@pytest.fixture()
def extract_calls(monkeypatch):
    from memdiver.app import tools_image
    calls = []

    def fake(view_path, out_path, **kwargs):
        calls.append((view_path, out_path, kwargs))
        return SimpleNamespace(payload={"output_path": out_path, **kwargs})

    monkeypatch.setattr(tools_image, "image_extract_process_result", fake)
    return calls


def test_cli_extract_default_call_is_unchanged(extract_calls, capsys):
    rc, out = _cli(["extract", "v.mdview", "--out", "p.msl"], capsys)
    assert rc == 0 and extract_calls == [("v.mdview", "p.msl", {})]
    assert json.loads(out) == {"output_path": "p.msl"}


def test_cli_extract_share_pids_passes_the_group(extract_calls, capsys):
    _cli(["extract", "v.mdview", "--out", "p.msl", "--share-pids", "11794,11848,11892"], capsys)
    assert extract_calls == [("v.mdview", "p.msl", {"share_pids": [11794, 11848, 11892]})]
