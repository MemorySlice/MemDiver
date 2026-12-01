"""Declining the plugin (``emit=False``) or escalation is neutral on every surface.

Only an EXPLICIT request (``emit=True`` / an ``emit`` params object, an explicit
``escalate=True``) pins ``positional`` under ``auto`` and is refused with a
heap-block method (``app.heap_block_options.plugin_requested``). ``emit=False``
and ``escalate=False`` decline something a heap method never runs anyway, so
the library, CLI, MCP and REST ``POST /api/pipeline/run`` all accept them and
let ``auto`` still choose the heap method.

The REST surface used to reject a boolean ``emit`` (``emit`` was an
``EmitParams`` object only), so ``emit: false`` was a 422 there while the
library accepted it.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.app.heap_block_options import plugin_requested
from tests.fixtures.generate_winheap_msl_fixtures import write_winheap_msl_runs
from tests.test_api_pipeline import tmp_env  # noqa: F401 - fixture
from tests.test_goheap_reduce import write_go_runs
from tests.test_pipeline_method_auto import _oracle_inputs, _rest_post, _rest_submit

#: dataset -> the heap method ``auto`` picks for it.
HEAP_METHOD = {"win": "windows_heap", "go": "go_heap"}
DECLINED = {"emit": False, "escalate": False}


@pytest.fixture(scope="module")
def dumps(tmp_path_factory) -> Dict[str, List[str]]:
    return {
        "win": [str(p) for p in write_winheap_msl_runs(tmp_path_factory.mktemp("win"), 3)],
        "go": write_go_runs(tmp_path_factory.mktemp("go")),
    }


class _Stop(Exception):
    """Raised by the stubbed runner: the run was accepted and fully resolved."""


@pytest.fixture
def runner_params(monkeypatch) -> Dict[str, Any]:
    """The params the library hands its runner (the run itself never starts)."""
    from memdiver.app import tools_pipeline_run

    seen: Dict[str, Any] = {}

    def stop(params, _ctx):
        seen.update(params)
        raise _Stop

    monkeypatch.setattr(tools_pipeline_run, "_run", stop)
    return seen


# -- the shared predicate ----------------------------------------------------------------


@pytest.mark.parametrize(
    "emit, requested",
    [
        (None, False),
        (False, False),
        (True, True),
        ({}, True),
        ({"name": "x"}, True),
    ],
)
def test_plugin_requested_counts_only_an_explicit_request(emit, requested):
    assert plugin_requested(emit) is requested


def test_rest_accepts_the_boolean_emit_of_the_other_surfaces():
    from memdiver.api.routers.pipeline import EmitParams, PipelineRunRequest

    def emit_of(value):
        return PipelineRunRequest(source_paths=["a", "b"], emit=value).emit

    assert emit_of(False) is None and emit_of(None) is None
    assert emit_of(True) == EmitParams() == emit_of({})


# -- library / CLI / MCP: declining is accepted and keeps the heap method -----------------


def _library(inputs, out_dir, **kw) -> None:
    from memdiver.app.tools_pipeline_run import pipeline_run

    with pytest.raises(_Stop):
        pipeline_run(
            dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"], **kw
        )


def _cli(inputs, out_dir, **kw) -> None:
    from memdiver.cli import _build_parser, _cmd_pipeline

    argv = [
        "pipeline",
        "run",
        *inputs["dumps"],
        "--output-dir",
        str(out_dir),
        "--oracle",
        inputs["oracle"],
        "--no-emit",
        "--no-escalate",
    ]
    if kw.get("method"):
        argv += ["--method", kw["method"]]
    with pytest.raises(_Stop):
        _cmd_pipeline(_build_parser().parse_args(argv))


def _mcp(inputs, out_dir, **kw) -> None:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["pipeline_run"]
    with pytest.raises(_Stop):
        tool.fn(
            dump_paths=inputs["dumps"], output_dir=str(out_dir), oracle_path=inputs["oracle"], **kw
        )


SURFACES = {"library": _library, "cli": _cli, "mcp": _mcp}


@pytest.mark.parametrize("surface", sorted(SURFACES))
@pytest.mark.parametrize("dataset", sorted(HEAP_METHOD))
@pytest.mark.parametrize("explicit", [False, True], ids=["auto", "explicit"])
def test_declining_keeps_the_heap_method(
    tmp_path, dumps, runner_params, surface, dataset, explicit
):
    method = HEAP_METHOD[dataset] if explicit else None
    SURFACES[surface](
        _oracle_inputs(tmp_path, dumps[dataset]), tmp_path / "out", method=method, **DECLINED
    )
    assert runner_params["method_effective"] == HEAP_METHOD[dataset]
    assert runner_params["method_source"] == (pm.SOURCE_EXPLICIT if explicit else pm.SOURCE_AUTO)
    assert "emit" not in runner_params and runner_params["escalate"] is False


def test_library_emit_true_still_pins_positional_under_auto(tmp_path, dumps, runner_params):
    _library(_oracle_inputs(tmp_path, dumps["go"]), tmp_path / "out", emit=True)
    assert runner_params["method_effective"] == pm.METHOD_POSITIONAL


# -- REST ---------------------------------------------------------------------------------


@pytest.mark.parametrize("dataset", sorted(HEAP_METHOD))
@pytest.mark.parametrize("explicit", [False, True], ids=["auto", "explicit"])
def test_rest_declining_keeps_the_heap_method(
    tmp_env,
    tmp_path,
    dumps,
    monkeypatch,  # noqa: F811
    dataset,
    explicit,
):
    extra = {**DECLINED, "method": HEAP_METHOD[dataset] if explicit else "auto"}
    body, seen = _rest_submit(
        monkeypatch, tmp_path, _oracle_inputs(tmp_path, dumps[dataset]), extra
    )
    assert body["method_effective"] == HEAP_METHOD[dataset]
    assert "emit" not in seen["params"] and seen["params"]["escalate"] is False
    assert not {"emit_plugin", "escalate"} & set(seen["stage_names"])


@pytest.mark.parametrize("emit", [True, {}])
def test_rest_emit_request_pins_positional_under_auto(
    tmp_env,
    tmp_path,
    dumps,  # noqa: F811
    monkeypatch,
    emit,
):
    body, seen = _rest_submit(
        monkeypatch, tmp_path, _oracle_inputs(tmp_path, dumps["go"]), {"emit": emit}
    )
    assert body["method_effective"] == pm.METHOD_POSITIONAL
    assert "emit_plugin" in seen["stage_names"]


@pytest.mark.parametrize("dataset", sorted(HEAP_METHOD))
def test_rest_emit_true_with_a_heap_method_is_the_library_refusal(
    tmp_env,
    tmp_path,
    dumps,
    dataset,  # noqa: F811
):
    from memdiver.app.tools_pipeline_run import pipeline_run
    from memdiver.core.service_errors import CapabilityError

    inputs = _oracle_inputs(tmp_path, dumps[dataset])
    with pytest.raises(CapabilityError) as exc_info:
        pipeline_run(
            dump_paths=inputs["dumps"],
            output_dir=str(tmp_path / "lib"),
            oracle_path=inputs["oracle"],
            method=HEAP_METHOD[dataset],
            emit=True,
        )
    r = _rest_post(inputs, {"method": HEAP_METHOD[dataset], "emit": True})
    assert r.status_code == 400, r.text
    body = json.loads(r.text)
    assert (body["code"], body["error"]) == (exc_info.value.code, exc_info.value.message)
