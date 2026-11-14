"""``analysis.candidates`` consensus options (plan R3): ``align_by``, ``frames``,
``propagate``, ``entropy_from`` on all four surfaces.

Pins: the defaults reach the engine exactly as before (no member slabs, no object rows,
``entropy_from="first"``) and the default payload equals the payload of an explicit
all-defaults call; the options reach ``build_consensus`` / ``reduce_search_space``; the
engine honours an explicit ``file_offset`` / ``module_offset`` and refuses what the dumps
cannot supply.
"""

import json

import numpy as np
import pytest

from memdiver.app import tools_pipeline
from memdiver.core.service_errors import CapabilityError, ErrorCategory

NON_INVARIANT = ["structural", "pointer", "key_candidate"]
DEFAULTS = {"align_by": "auto", "frames": "all", "propagate": False, "entropy_from": "first"}


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))


@pytest.fixture
def dumps(tmp_path):
    rng = np.random.default_rng(11)
    background = rng.integers(0, 4, 8192, dtype=np.uint8)
    paths = []
    for i in range(4):
        body = background.copy()
        body[2048:2096] = rng.integers(0, 256, 48, dtype=np.uint8)
        path = tmp_path / f"phase_{i}.dump"
        path.write_bytes(body.tobytes())
        paths.append(str(path))
    return paths


@pytest.fixture
def spies(monkeypatch):
    """Record the keyword arguments of build_consensus and reduce_search_space."""
    from memdiver.engine import candidate_pipeline, consensus_service
    seen = {}
    real_build, real_reduce = consensus_service.build_consensus, \
        candidate_pipeline.reduce_search_space

    def build(*args, **kwargs):
        seen["build"] = kwargs
        return real_build(*args, **kwargs)

    def reduce(*args, **kwargs):
        seen["reduce"] = kwargs
        return real_reduce(*args, **kwargs)
    monkeypatch.setattr(consensus_service, "build_consensus", build)
    monkeypatch.setattr(candidate_pipeline, "reduce_search_space", reduce)
    return seen


def _stable(payload):
    """The payload minus the per-run persistence identity."""
    return {k: v for k, v in payload.items() if k not in ("consensus_id",)}


def test_defaults_reach_the_engine_unchanged(dumps, spies):
    tools_pipeline.analyze_candidates(dump_paths=dumps, classes=NON_INVARIANT)
    build, reduce = spies["build"], spies["reduce"]
    assert (build["alignment"], build["frames"], build["propagate"], build["member_slabs"]) == (
        "auto", "all", False, False)
    assert reduce["entropy_from"] == "first"
    assert reduce["member_data"] is None and reduce["object_rows"] is None


def test_default_payload_equals_the_explicit_defaults(dumps):
    implicit = tools_pipeline.analyze_candidates(dump_paths=dumps, classes=NON_INVARIANT)
    explicit = tools_pipeline.analyze_candidates(dump_paths=dumps, classes=NON_INVARIANT,
                                                 **DEFAULTS)
    assert _stable(implicit) == _stable(explicit)
    assert "entropy_from" not in implicit["thresholds"]
    assert "propagation" not in implicit["alignment"]
    assert implicit["alignment"]["method"] == "file_offset"
    assert implicit["regions"] and implicit["regions"][0]["offset"] == 2048


def test_entropy_from_all_reads_every_member(dumps, spies):
    out = tools_pipeline.analyze_candidates(dump_paths=dumps, classes=NON_INVARIANT,
                                            entropy_from="all")
    assert spies["build"]["member_slabs"] is True
    assert len(spies["reduce"]["member_data"]) == 4
    assert out["thresholds"]["entropy_from"] == "all" and out["regions"]


def test_explicit_file_offset_runs_and_module_offset_is_refused(dumps):
    out = tools_pipeline.analyze_candidates(dump_paths=dumps, classes=NON_INVARIANT,
                                            align_by="file_offset")
    assert out["alignment"]["method"] == "file_offset"
    with pytest.raises(CapabilityError) as err:
        tools_pipeline.analyze_candidates(dump_paths=dumps, align_by="module_offset")
    assert err.value.code == "consensus.alignment_unavailable"
    assert "native .msl" in err.value.message


@pytest.mark.parametrize("kwargs,code", [
    ({"align_by": "nope"}, "consensus.unknown_alignment"),
    ({"frames": "nope"}, "consensus.unknown_frames"),
    ({"frames": "private"}, "consensus.frames_unavailable"),
    ({"propagate": True}, "consensus.propagation_unavailable"),
])
def test_unsupported_options_are_refused_with_codes(dumps, kwargs, code):
    with pytest.raises(CapabilityError) as err:
        tools_pipeline.analyze_candidates(dump_paths=dumps, **kwargs)
    assert err.value.code == code


def test_unknown_entropy_from_is_invalid_input_before_building(dumps, spies):
    with pytest.raises(CapabilityError) as err:
        tools_pipeline.analyze_candidates(dump_paths=dumps, entropy_from="mean")
    assert err.value.category == ErrorCategory.INVALID_INPUT and "build" not in spies


def test_engine_alignment_choices_include_the_explicit_offsets():
    from memdiver.engine.consensus import ALIGNMENT_CHOICES
    assert set(ALIGNMENT_CHOICES) == {"auto", "virtual_address", "module_relative",
                                      "module_offset", "file_offset"}


# --- surfaces ------------------------------------------------------------------------------

def test_cli_flags_map_onto_the_producer(dumps, monkeypatch, tmp_path):
    from memdiver.cli import _build_parser
    from memdiver.cli import pipeline as cli_pipeline
    from memdiver.cli._consensus_options import ALIGN_BY_CHOICES, ENTROPY_FROM_CHOICES
    from memdiver.engine.candidate_pipeline import ENTROPY_FROM_CHOICES as ENGINE_ENTROPY
    from memdiver.engine.consensus import ALIGNMENT_CHOICES
    assert ENTROPY_FROM_CHOICES == ENGINE_ENTROPY and set(ALIGN_BY_CHOICES) == set(
        ALIGNMENT_CHOICES)
    seen = {}
    monkeypatch.setattr(tools_pipeline, "analyze_candidates",
                        lambda **kw: seen.update(kw) or {"warnings": [], "diagnostics": []})
    monkeypatch.setattr(cli_pipeline, "report_candidate_heap", lambda payload: None)
    out = tmp_path / "o.json"
    args = _build_parser().parse_args(["analyze-candidates", *dumps, "-o", str(out)])
    cli_pipeline._cmd_analyze_candidates(args)
    assert {k: seen[k] for k in DEFAULTS} == DEFAULTS
    args = _build_parser().parse_args(
        ["analyze-candidates", *dumps, "-o", str(out), "--align-by", "module_relative",
         "--frames", "private", "--propagate", "--entropy-from", "all", "--alignment", "4"])
    cli_pipeline._cmd_analyze_candidates(args)
    assert (seen["align_by"], seen["frames"], seen["propagate"], seen["entropy_from"],
            seen["alignment"]) == ("module_relative", "private", True, "all", 4)


def test_rest_model_defaults_and_forwarding(dumps, monkeypatch):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    from memdiver.api.models import AnalysisCandidatesRequest
    fields = AnalysisCandidatesRequest.model_fields
    assert {k: fields[k].default for k in DEFAULTS} == DEFAULTS
    seen = {}
    monkeypatch.setattr(tools_pipeline, "analyze_candidates",
                        lambda **kw: seen.update(kw) or {"ok": True})
    get_settings.cache_clear()
    client = TestClient(create_app())
    r = client.post("/api/analysis/candidates", json={
        "dump_paths": dumps, "align_by": "virtual_address", "frames": "private",
        "propagate": True, "entropy_from": "all"})
    get_settings.cache_clear()
    assert r.status_code == 200, r.text
    assert (seen["align_by"], seen["frames"], seen["propagate"], seen["entropy_from"]) == (
        "virtual_address", "private", True, "all")


def test_mcp_tool_forwards_the_options(dumps, monkeypatch):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}[
        "analyze_candidates"]
    out = json.loads(tool.fn(dump_paths=dumps, classes=NON_INVARIANT, entropy_from="all",
                             align_by="file_offset"))
    assert out["thresholds"]["entropy_from"] == "all"
    assert out["alignment"]["method"] == "file_offset"
