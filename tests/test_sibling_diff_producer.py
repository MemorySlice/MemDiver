"""Check sibling differential results across the four public surfaces.

Use synthetic process views and frame classifications. Run real
candidate ranking and region classification on the resulting slab.
"""

import json
from types import SimpleNamespace

import numpy as np
import pytest

from memdiver.app import tools_sibling_diff as T
from memdiver.core.image import siblings as S
from memdiver.core.image.view_descriptor import ProfileRef
from memdiver.core.service_errors import CapabilityError
from memdiver.engine.candidate_pipeline import DEFAULT_ALIGNMENT

SIZE = 4096
SECRET, LONG_TERM, LENGTH = 1024, 2048, 64
PIDS = [11, 12, 13]
LAYOUT = (0x5555_0000_0000, 0x7F00_0000_0000, 0x7FFF_0000_0000)


def _va(member, offset):
    return 0x10000 * (member + 1) + offset


class FakeConsensus:
    """The attributes of a ConsensusVector the producer reads."""

    def __init__(self, n):
        rng = np.random.default_rng(7)
        constant = rng.integers(0, 256, LENGTH, dtype=np.uint8).tobytes()
        self.member_slabs = []
        for _ in range(n):
            body = bytearray(SIZE)
            body[SECRET:SECRET + LENGTH] = rng.integers(0, 256, LENGTH, dtype=np.uint8).tobytes()
            body[LONG_TERM:LONG_TERM + LENGTH] = constant
            self.member_slabs.append(bytes(body))
        self.variance = np.zeros(SIZE, dtype=np.float32)
        self.variance[SECRET:SECRET + LENGTH] = 10_000.0
        self.reference_bytes = self.member_slabs[0]
        self.num_dumps, self.size, self.object_rows = n, SIZE, []
        self.alignment_report = SimpleNamespace(to_dict=lambda: {
            "method": "module_relative", "propagation": {"pairs": 1, "precedence": {}}})

    def classification_counts(self):
        return {"invariant": SIZE - LENGTH, "key_candidate": LENGTH}

    def slab_to_va(self, member, offset):
        return _va(member, offset)


def _member(pid, role, layout=LAYOUT):
    facts = SimpleNamespace(pid=pid, ppid=1, comm="gocryptfs", aslr=layout, start_brk=0)
    return SimpleNamespace(facts=facts, role=role, analysed=role != "listener")


def _group(shape, members):
    return SimpleNamespace(shape=shape, members=members, identity="7bf1", identity_kind="build_id",
                           family_root=None, pair_shapes={}, layout_clusters=[[m.facts.pid]
                                                                              for m in members])


@pytest.fixture
def fakes(monkeypatch, tmp_path):
    image = tmp_path / "box.lime"
    image.write_bytes(b"\x00" * 4096)
    profile = ProfileRef(str(tmp_path / "box.isf.json"), "ab" * 32, "explicit")
    calls = {"build": [], "open": [], "shared": set()}
    groups = [_group("independent", [_member(p, "standalone", (p,) + LAYOUT[1:])
                                     for p in PIDS])]
    monkeypatch.setattr(T, "_profiled_context", lambda img, isf: (SimpleNamespace(), profile))
    monkeypatch.setattr(S, "discover_siblings", lambda ctx, **kw: SimpleNamespace(
        groups=groups, seconds=0.1))

    def open_view(image_path, view, pid, isf, case_dir):
        calls["open"].append((view, pid, case_dir))
        return SimpleNamespace(payload={"view_path": f"/views/{pid}.mdview"})
    monkeypatch.setattr(T, "image_open_view_result", open_view)

    def build(paths, regime, frames, propagate):
        calls["build"].append((list(paths), regime, frames, propagate))
        return FakeConsensus(len(paths))
    monkeypatch.setattr(T, "_build", build)

    def classify(ctx, pids):
        pages = [SimpleNamespace(member=pid, va=_va(i, 0), length=SIZE,
                                 share_class="shared_lineage" if pid in calls["shared"]
                                 else "private_dirty")
                 for i, pid in enumerate(pids)]
        return SimpleNamespace(classification=SimpleNamespace(pages=pages))
    monkeypatch.setattr("memdiver.core.image.page_sharing.classify_processes", classify)
    return image, calls, groups


def test_producer_ranks_labels_and_reports_the_regime(fakes):
    image, calls, _ = fakes
    out = T.sibling_diff_result(str(image), comm="gocryptfs", case_dir="demo").payload
    assert calls["build"] == [([f"/views/{p}.mdview" for p in PIDS], "module_relative",
                               "private", True)]
    assert calls["open"] == [("process", p, "demo") for p in PIDS]
    assert out["regime"]["regime"] == "module_relative"
    assert out["regime"]["reason"] == "separate_exec" and out["regime"]["layouts_differ"]
    assert out["group"]["shape"] == "independent" and out["group"]["index"] == 0
    assert [m["pid"] for m in out["members"]] == PIDS
    assert out["alignment"]["propagation"]["pairs"] == 1
    top = out["candidates"][0]
    assert top["rank"] == 1 and top["taxonomy"] == "session_secret_candidate"
    assert SECRET <= top["slab_offset"] < SECRET + LENGTH
    assert [m["va"] for m in top["members"]] == [_va(i, top["slab_offset"]) for i in range(3)]
    assert top["members"][1]["va_hex"] == hex(_va(1, top["slab_offset"]))
    assert {m["share_class"] for m in top["members"]} == {"private_dirty"}
    assert top["class_counts"]["key_candidate"] > 0 and top["score"] > 0
    assert out["taxonomy_counts"] == {"session_secret_candidate": out["num_candidates"]}
    long_term = out["per_process_long_term"]
    assert long_term["num_regions"] >= 1
    assert all(r["taxonomy"] == "per_process_long_term" for r in long_term["regions"])
    # The off-grid entropy pass may pad the planted region by a few bytes per
    # side (fewer than one alignment step), but it must cover all of it.
    region = long_term["regions"][0]
    start, end = region["slab_offset"], region["slab_offset"] + region["length"]
    assert start <= LONG_TERM and end >= LONG_TERM + LENGTH
    assert LONG_TERM - start <= DEFAULT_ALIGNMENT - 1
    assert end - (LONG_TERM + LENGTH) <= DEFAULT_ALIGNMENT - 1
    assert out["entropy_from"] == "all" and out["frames"] == "private"
    json.dumps(out)


def test_shared_frames_make_group_tier_and_drop_long_term(fakes):
    image, calls, _ = fakes
    calls["shared"].add(12)
    out = T.sibling_diff_result(str(image), pids=[11, 12], frames="all", top=1).payload
    assert calls["build"][0][1:] == ("module_relative", "all", True)
    assert out["candidates"][0]["taxonomy"] == "group_tier" and len(out["candidates"]) == 1
    assert out["per_process_long_term"]["num_regions"] == 0
    assert out["per_process_long_term"]["excluded_not_private"] >= 1


def test_forked_group_defaults_to_module_relative_and_va_is_an_override(fakes):
    image, calls, groups = fakes
    groups[0] = _group("forked", [_member(10, "listener")] +
                       [_member(p, "child") for p in PIDS])
    out = T.sibling_diff_result(str(image), group=0, propagate=False).payload
    assert calls["build"][-1][1:] == ("module_relative", "private", False)
    assert [m["pid"] for m in out["members"]] == PIDS
    assert out["regime"]["shape"] == "forked"
    assert out["regime"]["reason"] == "forked_module_relative_default"
    out = T.sibling_diff_result(str(image), group=0, align_by="virtual_address").payload
    assert calls["build"][-1][1] == "virtual_address"
    assert out["regime"]["reason"] == "explicit"
    assert "the default is module_relative" in out["regime"]["explanation"]


def test_aslr_off_independent_group_is_module_relative(fakes):
    image, calls, groups = fakes
    groups[0] = _group("independent", [_member(p, "standalone") for p in PIDS])
    out = T.sibling_diff_result(str(image), comm="lineage_idle").payload
    assert calls["build"][-1][1] == "module_relative"
    assert out["regime"]["reason"] == "separate_exec_identical_layout"


@pytest.mark.parametrize("kwargs,code", [
    ({"comm": "x", "top": 0}, "sibling_diff.invalid_top"),
    ({"comm": "x", "frames": "some"}, "consensus.unknown_frames"),
    ({"comm": "x", "align_by": "file_offset"}, "sibling_diff.invalid_align_by"),
    ({}, "sibling_diff.no_selector"),
    ({"group": 5}, "sibling_diff.group_out_of_range"),
    ({"pids": [11]}, "sibling_diff.too_few_members"),
])
def test_bad_input_codes(fakes, kwargs, code):
    image, calls, _ = fakes
    with pytest.raises(CapabilityError) as err:
        T.sibling_diff_result(str(image), **kwargs)
    assert err.value.code == code
    assert calls["build"] == []


def test_missing_image(fakes, tmp_path):
    with pytest.raises(CapabilityError) as err:
        T.sibling_diff_result(str(tmp_path / "nope.lime"), comm="x")
    assert err.value.code == "image_not_found"


# --- surfaces ------------------------------------------------------------------------------

def test_library_surface_exports_the_producer():
    from memdiver import services
    assert services.sibling_diff_result is T.sibling_diff_result
    assert "sibling_diff_result" in services.__all__


def test_capability_is_registered_on_four_surfaces():
    from memdiver.app.capabilities import CAPABILITIES
    cap = next(c for c in CAPABILITIES if c.name == "analysis.sibling_diff")
    assert cap.producer == "memdiver.app.tools_sibling_diff.sibling_diff_result"
    assert set(cap.surfaces) == {"library", "cli", "web", "mcp"}


def test_cli_sibling_diff(fakes, capsys):
    from memdiver.cli import _build_parser, _cmd_image
    image, calls, _ = fakes
    rc = _cmd_image(_build_parser().parse_args(
        ["image", "sibling-diff", str(image), "--pids", "11,12", "--frames", "all",
         "--top", "3", "--no-propagate", "--case", "demo"]))
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["selector"]["pids"] == [11, 12] and out["top"] == 3
    assert calls["build"][-1][1:] == ("module_relative", "all", False)
    assert calls["open"][-1] == ("process", 12, "demo")


@pytest.fixture
def client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield TestClient(create_app())
    get_settings.cache_clear()


def test_rest_submits_a_contained_job(client, fakes, monkeypatch, tmp_path):
    image, _, _ = fakes
    submitted = []
    monkeypatch.setattr("memdiver.api.routers.image._submit",
                        lambda job, args: submitted.append((job, args)) or {"task_id": "t"})
    r = client.post("/api/image/sibling-diff", json={"image_path": str(image),
                                                     "pids": [11, 12], "case_dir": "demo"})
    assert r.status_code == 200 and r.json() == {"task_id": "t"}
    job, args = submitted[0]
    assert job == "sibling_diff" and args["pids"] == [11, 12] and args["case_dir"] == "demo"
    assert (args["frames"], args["top"], args["align_by"], args["propagate"]) == (
        "private", 50, "auto", True)
    r = client.post("/api/image/sibling-diff", json={"image_path": str(image),
                                                     "case_dir": str(tmp_path / "out")})
    assert r.status_code == 403 and len(submitted) == 1
    r = client.post("/api/image/sibling-diff", json={"image_path": str(image), "bogus": 1})
    assert r.status_code == 422


def test_job_runner_dispatches_to_the_producer(fakes):
    from memdiver.app.pipeline import image_task_runner
    image, _, _ = fakes
    assert "sibling_diff" in image_task_runner.JOBS
    payload = image_task_runner._call_producer(
        "sibling_diff", {"image_path": str(image), "comm": "gocryptfs"})
    assert payload["regime"]["regime"] == "module_relative" and payload["candidates"]


def test_mcp_tool(fakes):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    from memdiver.mcp_server.tool_policy import classify_tools
    server = create_server()
    tool = {t.name: t for t in server._tool_manager.list_tools()}["image_sibling_diff"]
    image, calls, _ = fakes
    out = json.loads(tool.fn(image_path=str(image), pids=[11, 13], top=2))
    assert [m["pid"] for m in out["members"]] == [11, 13] and len(out["candidates"]) <= 2
    assert classify_tools(server)["image_sibling_diff"].access == "write"


def test_share_index_reuses_the_consensus_classification(monkeypatch):
    """The classification travels on ``cm``; the global last-classification cache is unused."""
    pages = [SimpleNamespace(member=11, va=0x1000, length=0x1000, share_class="shmem")]
    cm = SimpleNamespace(frame_classification=SimpleNamespace(
        classification=SimpleNamespace(pages=pages)))

    def must_not_run(*a, **kw):
        raise AssertionError("classified again although cm carries the classification")
    monkeypatch.setattr("memdiver.core.image.page_sharing.classify_processes", must_not_run)
    monkeypatch.setattr("memdiver.core.image.private_frames.last_classification", must_not_run)
    index = T._share_index(SimpleNamespace(), [11, 12], cm)
    assert (index.share_class(0, 0x1800), index.share_class(1, 0x1800)) == ("shmem", None)


def test_share_index_classifies_when_the_consensus_carries_none(fakes):
    index = T._share_index(SimpleNamespace(), [11, 12],
                           SimpleNamespace(frame_classification=None))
    assert index.share_class(0, _va(0, 0)) == index.share_class(1, _va(1, 0)) == "private_dirty"
