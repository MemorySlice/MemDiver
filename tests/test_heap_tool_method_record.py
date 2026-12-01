"""Every heap-method ``candidates.json`` carries the run's method record.

The stand-alone heap-block tools (library / MCP: ``search_reduce_android``
a.k.a. ``search_reduce_scudo``, ``search_reduce_windows_heap``,
``search_reduce_go_heap``) record their own method as explicitly requested;
a caller that resolved ``auto`` (a pipeline run, a collect session) hands its
record to the producer, which writes it once -- so the pipeline runner's
registered size / SHA-256 is that of the final file.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Dict, List

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.app.goheap_reduce import search_reduce_go_heap
from memdiver.app.heap_block_reduce import summary_with_method
from memdiver.app.pipeline import pipeline_runner as pr
from memdiver.app.tools_pipeline_android import search_reduce_android
from memdiver.app.tools_pipeline_windows import search_reduce_windows_heap
from tests.fixtures.generate_scudo_msl_fixtures import write_android_scudo_runs
from tests.fixtures.generate_winheap_msl_fixtures import write_winheap_msl_runs
from tests.test_goheap_reduce import write_go_runs

AUTO_RECORD = pm.auto_method_record({"method": "detected", "reason": "a cohort fact",
                                     "reason_code": "method.test", "reason_params": {"n": 1}})


@pytest.fixture(scope="module")
def scudo_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_android_scudo_runs(tmp_path_factory.mktemp("scudo"))]


@pytest.fixture(scope="module")
def win_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_winheap_msl_runs(tmp_path_factory.mktemp("win"), 3)]


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("go"))


def _tool(name: str) -> tuple:
    """``(producer, extra kwargs, method)`` of one stand-alone heap tool."""
    return {
        "scudo": (search_reduce_android, {"allocator": "scudo"}, pm.METHOD_SCUDO),
        "windows_heap": (search_reduce_windows_heap, {}, pm.METHOD_WINDOWS_HEAP),
        "go_heap": (search_reduce_go_heap, {}, pm.METHOD_GO_HEAP),
    }[name]


def _runs(request: pytest.FixtureRequest, name: str) -> List[str]:
    fixture = {"scudo": "scudo_runs", "windows_heap": "win_runs", "go_heap": "go_runs"}[name]
    return request.getfixturevalue(fixture)


def _reduce(producer: Callable[..., Dict[str, Any]], runs: List[str], out: Path,
            **kw: Any) -> Dict[str, Any]:
    result = producer(dump_paths=runs, reference_path=runs[0], output_dir=str(out), **kw)
    return json.loads(Path(result["candidates_path"]).read_text())


HEAP_TOOLS = ["scudo", "windows_heap", "go_heap"]


@pytest.mark.parametrize("name", HEAP_TOOLS)
def test_a_stand_alone_tool_records_its_method_as_requested(name, request, tmp_path):
    producer, extra, method = _tool(name)
    doc = _reduce(producer, _runs(request, name), tmp_path / "out", **extra)

    assert {k: doc[k] for k in pm.METHOD_FIELDS} == pm.explicit_method_record(method)
    assert doc["method_source"] == pm.SOURCE_EXPLICIT
    assert doc["method_reason"] == "requested"
    assert list(doc)[-1] == "regions"  # the fields precede the region list


@pytest.mark.parametrize("name", HEAP_TOOLS)
def test_a_callers_record_wins_over_the_default(name, request, tmp_path):
    producer, extra, _method = _tool(name)
    doc = _reduce(producer, _runs(request, name), tmp_path / "out",
                  method_record=AUTO_RECORD, **extra)

    assert {k: doc[k] for k in pm.METHOD_FIELDS} == AUTO_RECORD


@pytest.mark.parametrize("name", HEAP_TOOLS)
def test_the_return_value_mirrors_the_artifact(name, request, tmp_path):
    """The summary a surface returns is ``candidates.json`` minus its regions."""
    producer, extra, method = _tool(name)
    runs = _runs(request, name)
    result = producer(dump_paths=runs, reference_path=runs[0],
                      output_dir=str(tmp_path / "out"), **extra)
    doc = json.loads(Path(result["candidates_path"]).read_text())
    assert {k: result[k] for k in pm.METHOD_FIELDS} == pm.explicit_method_record(method)
    assert {k: v for k, v in result.items() if k not in ("candidates_path", "num_regions")} \
        == {k: v for k, v in doc.items() if k != "regions"}


def test_summary_with_method_defaults_to_the_explicit_record():
    summary = {"source": "s"}
    assert summary_with_method(summary, "go_heap") == {
        "source": "s", **pm.explicit_method_record("go_heap")}
    assert summary == {"source": "s"}  # not mutated


def test_summary_with_method_keeps_a_given_record():
    out = summary_with_method({"source": "s"}, "go_heap", AUTO_RECORD)
    assert {k: out[k] for k in pm.METHOD_FIELDS} == AUTO_RECORD


class _Ctx:
    def emit(self, event_type: str, **fields: Any) -> None:
        pass

    def is_cancelled(self) -> bool:
        return False


@pytest.mark.parametrize("method_record", [AUTO_RECORD, None])
def test_the_runner_registers_the_final_file(method_record, go_runs, tmp_path):
    """One write: the registered size and SHA-256 are those of the stamped file."""
    artifacts: List[Dict[str, Any]] = []
    path = pr._run_reduce_heap_blocks(
        "go_heap", go_runs, "auto", key_sizes=[32], mixed_ok=False,
        force_memory=True, ctx=_Ctx(), artifact_dir=tmp_path, artifacts=artifacts,
        method_record=method_record)

    doc = json.loads(path.read_text())
    expected = method_record or pm.explicit_method_record(pm.METHOD_GO_HEAP)
    assert {k: doc[k] for k in pm.METHOD_FIELDS} == expected
    (artifact,) = artifacts
    raw = path.read_bytes()
    assert artifact["size"] == len(raw)
    assert artifact["sha256"] == hashlib.sha256(raw).hexdigest()
