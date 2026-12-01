"""The automatic pipeline method choice and the ``go_heap`` option refusals.

* ``app.pipeline_method.resolve_pipeline_method`` / ``detect_pipeline_method``
  over synthetic Windows segment-heap runs, synthetic Go runs with and without
  runtime metadata, raw dumps and a single dump;
* the ``scudo`` rule over synthetic Android Scudo runs (real allocator
  detection), its order after ``go_heap``, and the cohorts it must leave
  ``positional`` (mixed, raw, encrypted, unnamed decoy, glibc);
* ``detect_heap_method`` (a reference that is not the first dump);
* ``refuse_heap_block_options("go_heap", ...)`` and its parity on the library
  ``pipeline_run`` and the REST ``POST /api/pipeline/run``;
* the REST method conflict, the persisted method record (``record_summary``)
  and the runner's fallback record (``_method_record``) when a caller did not
  resolve the method.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.app.goheap_reduce import (
    PLUGIN_UNSUPPORTED_CODE as GO_PLUGIN_CODE,
    PLUGIN_UNSUPPORTED_MESSAGE as GO_PLUGIN_MESSAGE,
    UNSUPPORTED_OPTION_CODE as GO_OPTION_CODE,
)
from memdiver.app.heap_block_options import refuse_heap_block_options
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from tests.fixtures.generate_winheap_msl_fixtures import write_winheap_msl_runs
from tests.test_api_pipeline import tmp_env  # noqa: F401 - fixture
from tests.test_goheap_reduce import run_key, write_go_runs


@pytest.fixture(scope="module")
def win_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_winheap_msl_runs(tmp_path_factory.mktemp("win"), 3)]


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("go"))


@pytest.fixture(scope="module")
def untyped_go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("gountyped"), with_module=False)


@pytest.fixture
def raw_dumps(tmp_path) -> List[str]:
    paths = []
    for i in range(2):
        path = tmp_path / f"raw_{i}.bin"
        path.write_bytes(bytes([i]) * 4096)
        paths.append(str(path))
    return paths


def _auto(paths, **kw) -> Dict[str, Any]:
    return pm.resolve_pipeline_method(None, paths, **kw)


# -- resolve_pipeline_method ---------------------------------------------------------------


@pytest.mark.parametrize("requested", ["positional", "windows_heap", "go_heap", "scudo",
                                       " Go_Heap "])
def test_an_explicit_method_wins(go_runs, requested):
    record = pm.resolve_pipeline_method(requested, go_runs,
                                        positional_options=["nsweep", "reduce"])
    assert record == {"method_effective": requested.strip().lower(),
                      "method_source": pm.SOURCE_EXPLICIT, "method_reason": "requested",
                      "method_reason_code": pm.REASON_REQUESTED, "method_reason_params": {}}
    assert tuple(record) == pm.METHOD_FIELDS


def test_an_explicit_method_outside_allowed_is_invalid(go_runs):
    with pytest.raises(CapabilityError) as exc_info:
        pm.resolve_pipeline_method("glibc_heap", go_runs, allowed=pm.AUTO_METHODS)
    assert exc_info.value.code == "pipeline.invalid_method"
    assert exc_info.value.category is ErrorCategory.INVALID_INPUT


@pytest.mark.parametrize("requested", [None, "auto", "AUTO"])
def test_positional_options_force_positional_and_are_named(win_runs, requested):
    record = pm.resolve_pipeline_method(requested, win_runs,
                                        positional_options=["plugin", "nsweep", "reduce"])
    assert record == {"method_effective": pm.METHOD_POSITIONAL,
                      "method_source": pm.SOURCE_AUTO,
                      "method_reason": "positional-only option(s) given: plugin, nsweep, reduce",
                      "method_reason_code": pm.REASON_POSITIONAL_OPTIONS,
                      "method_reason_params": {"options": ["plugin", "nsweep", "reduce"]}}


def test_one_dump_is_positional(win_runs):
    record = _auto(win_runs[:1])
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == "a heap method needs at least two dumps"


def test_a_non_msl_reference_is_positional(raw_dumps, win_runs):
    for paths in (raw_dumps, [raw_dumps[0], *win_runs]):
        record = _auto(paths)
        assert record["method_effective"] == pm.METHOD_POSITIONAL
        assert record["method_source"] == pm.SOURCE_AUTO
        assert record["method_reason"] == (
            "raw_0.bin is not a native .msl; the heap methods read .msl dumps only")


def test_windows_runs_resolve_to_windows_heap(win_runs):
    record = _auto(win_runs)
    assert record["method_effective"] == pm.METHOD_WINDOWS_HEAP
    assert record["method_source"] == pm.SOURCE_AUTO
    assert record["method_reason"].startswith("every dump is a Windows process slice")
    assert "segment_heap" in record["method_reason"]


def test_a_windows_reference_with_another_dump_is_positional(win_runs, raw_dumps):
    found = pm.detect_pipeline_method([win_runs[0], raw_dumps[0]])
    assert found["method"] == pm.METHOD_POSITIONAL
    assert found["reason"].endswith(": raw_0.bin")
    assert [Path(d["path"]).name for d in found["dumps"]] == [Path(win_runs[0]).name,
                                                               "raw_0.bin"]


def test_go_runs_with_runtime_metadata_resolve_to_go_heap(go_runs):
    record = _auto(go_runs)
    assert record["method_effective"] == pm.METHOD_GO_HEAP
    assert record["method_source"] == pm.SOURCE_AUTO
    assert "go1.22.2" in record["method_reason"]
    found = pm.detect_pipeline_method(go_runs)
    reference, *others = found["dumps"]
    assert reference["probe"] == "full" and reference["runtime_metadata"] is True
    assert reference["allocator"] == "golang" and reference["spans"] > 0
    assert all(d["probe"] == "quick" and d["go_arena"] for d in others)


def test_go_runs_without_runtime_metadata_are_positional(untyped_go_runs):
    record = _auto(untyped_go_runs)
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == (
        "gometa.msl has a Go heap but its runtime metadata (module data) could not be read")


def test_a_go_reference_with_a_non_go_dump_is_positional(go_runs, raw_dumps):
    record = _auto([go_runs[0], raw_dumps[1]])
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == "not every dump is a Go process .msl: raw_1.bin"


def test_a_windows_reference_never_resolves_to_go_heap(win_runs, go_runs):
    assert _auto([win_runs[0], go_runs[0]])["method_effective"] == pm.METHOD_POSITIONAL


def test_suggest_pipeline_method_is_detect(win_runs, go_runs, raw_dumps):
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    for paths in (win_runs, go_runs, raw_dumps, win_runs[:1]):
        assert suggest_pipeline_method(paths) == pm.detect_pipeline_method(paths)


# -- the go_heap option refusals -----------------------------------------------------------


GO_NSWEEP_MESSAGE = ("the Go heap method compares Go heap slots paired by span and has no "
                     "positional consensus, so these options do not apply: nsweep")


def _shared(**kw) -> CapabilityError:
    with pytest.raises(CapabilityError) as exc_info:
        refuse_heap_block_options("go_heap", **kw)
    return exc_info.value


def test_go_heap_refuses_the_plugin_first():
    err = _shared(plugin=True, options=["nsweep"])
    assert (err.code, err.message) == (GO_PLUGIN_CODE, GO_PLUGIN_MESSAGE)
    assert err.category is ErrorCategory.INVALID_INPUT


def test_go_heap_lists_the_positional_options_in_order():
    err = _shared(plugin=False, options=["reduce", "nsweep", "region_filter", "escalate"])
    assert err.code == GO_OPTION_CODE
    assert err.details == {"options": ["nsweep", "escalate", "region_filter", "reduce"]}
    assert err.message.endswith("do not apply: nsweep, escalate, region_filter, reduce")
    assert _shared(plugin=False, options=["nsweep"]).message == GO_NSWEEP_MESSAGE


def test_go_heap_with_nothing_requested_is_not_refused():
    refuse_heap_block_options("go_heap", plugin=False, options=[])


def _oracle_inputs(root: Path, dumps: List[str]) -> Dict[str, Any]:
    source = (f"KEY = bytes.fromhex({run_key(0).hex()!r})\n"
              "def verify(candidate):\n"
              "    return candidate[:len(KEY)] == KEY\n")
    oracle = root / "oracle.py"
    oracle.write_text(source)
    os.chmod(oracle, 0o600)
    return {"dumps": dumps, "oracle": str(oracle), "source": source}


def _library_refusal(inputs, out_dir: Path, **kw) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    with pytest.raises(CapabilityError) as exc_info:
        pipeline_run(dump_paths=inputs["dumps"], output_dir=str(out_dir),
                     oracle_path=inputs["oracle"], **kw)
    assert not out_dir.exists()
    err = exc_info.value
    return {"code": err.code, "message": err.message, "category": err.category.name}


def _rest_post(inputs, extra: Dict[str, Any]):
    from fastapi.testclient import TestClient

    from memdiver.api.main import create_app

    with TestClient(create_app()) as client:
        r = client.post("/api/oracles/upload", files={
            "file": ("oracle.py", inputs["source"].encode(), "text/x-python")})
        assert r.status_code == 200, r.text
        oracle_id, sha = r.json()["id"], r.json()["sha256"]
        assert client.post(f"/api/oracles/{oracle_id}/arm",
                           json={"sha256": sha}).status_code == 200
        return client.post("/api/pipeline/run", json={
            "source_paths": inputs["dumps"], "oracle_id": oracle_id, **extra})


def _rest_refusal(inputs, extra: Dict[str, Any]) -> Dict[str, Any]:
    r = _rest_post(inputs, extra)
    assert r.status_code == 400, r.text
    body = r.json()
    return {"code": body["code"], "message": body["error"], "category": body["category"]}


def test_library_and_rest_refuse_go_heap_nsweep_identically(tmp_env, tmp_path, go_runs):  # noqa: F811
    inputs = _oracle_inputs(tmp_path, go_runs)
    library = _library_refusal(inputs, tmp_path / "lib", method="go_heap",
                               nsweep_n_values=[2])
    rest = _rest_refusal(inputs, {"go_heap": {}, "nsweep": {"n_values": [2]}})
    assert library == rest == {"code": GO_OPTION_CODE, "message": GO_NSWEEP_MESSAGE,
                               "category": "INVALID_INPUT"}


def test_library_and_rest_refuse_a_go_heap_plugin_identically(tmp_env, tmp_path, go_runs):  # noqa: F811
    inputs = _oracle_inputs(tmp_path, go_runs)
    library = _library_refusal(inputs, tmp_path / "lib", method="go_heap", emit=True)
    rest = _rest_refusal(inputs, {"method": "go_heap", "emit": {}})
    assert library == rest == {"code": GO_PLUGIN_CODE, "message": GO_PLUGIN_MESSAGE,
                               "category": "INVALID_INPUT"}


def test_library_refuses_a_bad_go_heap_dump_set_before_the_oracle(tmp_path, go_runs):
    inputs = _oracle_inputs(tmp_path, [go_runs[0], go_runs[0]])
    inputs["oracle"] = str(tmp_path / "never_read.py")
    refused = _library_refusal(inputs, tmp_path / "lib", method="go_heap")
    assert refused["code"] == "goheap.duplicate_dumps"


@pytest.mark.parametrize("extra, methods", [
    ({"method": "windows_heap", "go_heap": {}}, ["go_heap", "windows_heap"]),
    ({"method": "go_heap", "scudo": {}}, ["go_heap", "scudo"]),
    ({"windows_heap": {}, "go_heap": {}}, ["go_heap", "windows_heap"]),
])
def test_rest_refuses_a_method_conflict(tmp_env, tmp_path, go_runs, extra, methods):  # noqa: F811
    r = _rest_post(_oracle_inputs(tmp_path, go_runs), extra)
    assert r.status_code == 400, r.text
    body = r.json()
    assert body["code"] == "pipeline.method_conflict"
    assert body["error"] == (f"choose one pipeline method: {' and '.join(methods)} "
                             "were both given")


@pytest.mark.parametrize("extra", [{"method": "go_heap", "go_heap": {}},
                                   {"method": "auto", "go_heap": {}}])
def test_rest_a_method_matching_its_params_is_no_conflict(tmp_env, tmp_path, go_runs,  # noqa: F811
                                                          monkeypatch, extra):
    from memdiver.api.routers import pipeline as router

    seen: Dict[str, Any] = {}

    class _Stop(Exception):
        pass

    def stop(request, **_kw):
        seen["go_heap"] = request.go_heap
        raise _Stop

    monkeypatch.setattr(router, "_build_worker_params", stop)
    with pytest.raises(_Stop):
        _rest_post(_oracle_inputs(tmp_path, go_runs), extra)
    assert seen["go_heap"] is not None


# -- the method announced at submit -----------------------------------------------------


def _rest_submit(monkeypatch, tmp_path, inputs, extra: Dict[str, Any]):
    """POST /run with the TaskManager's submit captured (no job runs)."""
    from types import SimpleNamespace

    from memdiver.api.routers import pipeline as router

    seen: Dict[str, Any] = {}

    class _Manager:
        artifact_store = SimpleNamespace(root=tmp_path / "tasks")

        def submit(self, **kw):
            seen.update(kw)
            return SimpleNamespace(task_id="t-1", status=SimpleNamespace(value="pending"))

    monkeypatch.setattr(router, "_task_manager_or_503", _Manager)
    r = _rest_post(inputs, extra)
    assert r.status_code == 200, r.text
    return r.json(), seen


@pytest.mark.parametrize("extra", [{}, {"method": "auto"}])
def test_rest_submit_announces_an_auto_go_heap_run(tmp_env, tmp_path, go_runs,  # noqa: F811
                                                   monkeypatch, extra):
    body, seen = _rest_submit(monkeypatch, tmp_path, _oracle_inputs(tmp_path, go_runs), extra)
    expected = pm.resolve_pipeline_method(None, go_runs)
    assert expected["method_effective"] == pm.METHOD_GO_HEAP
    assert {k: body[k] for k in pm.METHOD_FIELDS} == expected
    assert body["method_source"] == pm.SOURCE_AUTO
    # The same record the worker (and so the run summary) gets, and the seeded
    # stages already match it: a heap method has no separate consensus stage.
    assert {k: seen["params"][k] for k in pm.METHOD_FIELDS} == expected
    assert "consensus" not in seen["stage_names"]
    assert seen["stage_names"][0] == "search_reduce"


def test_rest_submit_announces_an_explicit_positional_run(tmp_env, tmp_path, go_runs,  # noqa: F811
                                                          monkeypatch):
    body, seen = _rest_submit(monkeypatch, tmp_path, _oracle_inputs(tmp_path, go_runs),
                              {"method": "positional"})
    assert (body["method_effective"], body["method_source"]) == (
        pm.METHOD_POSITIONAL, pm.SOURCE_EXPLICIT)
    assert seen["stage_names"][0] == "consensus"


# -- the persisted method record ---------------------------------------------------------


def test_record_summary_keeps_the_method_fields():
    from memdiver.app.pipeline.run_summary import METHOD_FIELDS, record_summary

    record = {"method_effective": "go_heap", "method_source": "auto",
              "method_reason": "every dump is a Go process slice"}
    assert METHOD_FIELDS == pm.METHOD_FIELDS
    assert record_summary({**record, "hits_path": "/x", "regions": 3}) == record
    assert record_summary({"method_effective": None, "hits_path": "/x"}) is None


@pytest.mark.parametrize("params, method", [
    ({}, "positional"),
    ({"windows_heap": {"allocator": "auto"}}, "windows_heap"),
    ({"go_heap": {"allocator": "auto"}}, "go_heap"),
    ({"scudo": {}}, "scudo"),
])
def test_the_runner_derives_an_explicit_record_from_its_params(params, method):
    from memdiver.app.pipeline.pipeline_runner import _method_record

    assert _method_record(params) == pm.explicit_method_record(method)


def test_the_runner_keeps_a_record_its_caller_resolved():
    from memdiver.app.pipeline.pipeline_runner import _method_record

    record = {"method_effective": "windows_heap", "method_source": "auto",
              "method_reason": "every dump is a Windows process slice",
              "method_reason_code": pm.REASON_WINDOWS_HEAP,
              "method_reason_params": {"heap_kinds": ["segment_heap"]}}
    assert _method_record({**record, "go_heap": {}}) == record


def test_run_pipeline_without_method_fields_records_the_params_method(tmp_path, go_runs):
    """A go_heap run straight through the runner: the record says explicit go_heap,
    and brute force verifies the reference's key out of the Go heap candidates."""
    import memdiver.app.pipeline.pipeline_runner as pr
    from tests.test_pipeline_runner_windows_heap import _FakeCtx

    inputs = _oracle_inputs(tmp_path, go_runs)
    params = {"artifact_dir": str(tmp_path / "artifacts"), "source_paths": go_runs,
              "oracle_path": inputs["oracle"],
              "brute_force": {"key_sizes": [32], "stride": 1, "jobs": 1},
              "go_heap": {"allocator": "auto"}, "escalate": False}
    result = pr.run_pipeline(params, _FakeCtx())
    summary = result["summary"]
    assert {k: summary[k] for k in pm.METHOD_FIELDS} == pm.explicit_method_record("go_heap")
    assert summary["method_reason_code"] == "method.requested"
    hits = json.loads((tmp_path / "artifacts" / "brute_force" / "hits.json").read_text())
    assert hits["verified_count"] >= 1


# -- the scudo rule ----------------------------------------------------------------------
#
# Android Scudo cohorts (synthetic native .msl, real allocator detection): every
# dump names a writable [anon:scudo:primary] mapping and is readable, and the
# reference heap is detected as Scudo -- the producer's own gate.

from tests.fixtures.generate_scudo_msl_fixtures import (  # noqa: E402
    write_android_scudo_run,
    write_android_scudo_runs,
    write_scudo_msl,
)

SCUDO_KEY = bytes(range(32))


@pytest.fixture(scope="module")
def scudo_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_android_scudo_runs(tmp_path_factory.mktemp("scudo"))]


@pytest.fixture(scope="module")
def unnamed_scudo_runs(tmp_path_factory) -> List[str]:
    """Scudo-shaped headers in an anonymous region the VAS map does not name."""
    return [str(p) for p in write_android_scudo_runs(tmp_path_factory.mktemp("unnamed"),
                                                     primary_name=None)]


@pytest.fixture(scope="module")
def encrypted_scudo_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_android_scudo_runs(tmp_path_factory.mktemp("enc"),
                                                     key=SCUDO_KEY)]


@pytest.fixture(scope="module")
def glibc_runs(tmp_path_factory) -> List[str]:
    """Linux glibc ``[heap]`` dumps: a ptmalloc2 heap, no Scudo mapping."""
    from memdiver.msl.enums import ArchType, OSType
    from tests.fixtures.generate_scudo_msl_fixtures import vas_entry
    from tests.fixtures.synth_heap import glibc_heap

    root = tmp_path_factory.mktemp("glibc")
    paths = []
    for run in range(2):
        heap = glibc_heap(0x5555_0000_0000 + run * 0x10_0000)
        path = write_scudo_msl(root / f"glibc_{run}.msl", [(heap.base_va, heap.data, {})],
                               vas_entries=[vas_entry(heap.base_va, len(heap.data), "[heap]")],
                               os_type=OSType.LINUX, arch_type=ArchType.X86_64)
        paths.append(str(path))
    return paths


def test_android_scudo_runs_resolve_to_scudo(scudo_runs):
    record = _auto(scudo_runs)
    assert record["method_effective"] == pm.METHOD_SCUDO
    assert record["method_source"] == pm.SOURCE_AUTO
    assert record["method_reason"] == (
        "every dump is a Scudo process slice (android, named [anon:scudo:primary] "
        "mapping, reference heap detected as Scudo); Scudo heaps of separate processes "
        "do not co-locate, so chunks are paired by signature")
    reference, *others = pm.detect_pipeline_method(scudo_runs)["dumps"]
    assert reference["probe"] == "full" and reference["detected_allocator"] == "scudo"
    assert all(d["scudo_primary"] and d["tag_status"] == "not_encrypted"
               for d in [reference, *others])
    assert all("detected_allocator" not in d for d in others)


def test_auto_detects_the_allocator_on_the_reference_only(scudo_runs, monkeypatch):
    from memdiver.heap import detect

    real, seen = detect.detect_allocator, []

    def counting(source, *a, **kw):
        seen.append(source)
        return real(source, *a, **kw)

    monkeypatch.setattr(detect, "detect_allocator", counting)
    assert pm.detect_pipeline_method(scudo_runs)["method"] == pm.METHOD_SCUDO
    assert len(seen) == 1


def test_a_reference_detected_as_another_allocator_is_positional(scudo_runs, monkeypatch):
    """The producer's gate (``_require_scudo``): auto never picks a run it would refuse."""
    from types import SimpleNamespace

    from memdiver.heap import detect
    from memdiver.heap.model import AllocatorKind

    monkeypatch.setattr(detect, "detect_allocator",
                        lambda source, *a, **kw: SimpleNamespace(best=AllocatorKind.PTMALLOC2))
    record = _auto(scudo_runs)
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == (
        "android_scudo_run_1.msl names a Scudo primary mapping but its heap was "
        "detected as ptmalloc2, not Scudo")


def test_a_scudo_cohort_with_an_unnamed_dump_is_positional(scudo_runs, unnamed_scudo_runs):
    record = _auto([scudo_runs[0], unnamed_scudo_runs[1], scudo_runs[2]])
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == (
        "not every dump is a readable Scudo process .msl with a named "
        "[anon:scudo:primary] mapping: android_scudo_run_2.msl")


def test_a_scudo_reference_with_a_raw_or_other_os_dump_is_positional(
    scudo_runs, raw_dumps, glibc_runs,
):
    record = _auto([scudo_runs[0], raw_dumps[0], glibc_runs[0]])
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"].endswith(": raw_0.bin, glibc_0.msl")


def test_an_unnamed_static_decoy_cohort_is_positional(unnamed_scudo_runs):
    """Scudo-shaped words without the kernel's mapping name never pick ``scudo``,
    though allocator detection alone would call the heap Scudo."""
    record = _auto(unnamed_scudo_runs)
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == (
        "android_scudo_run_1.msl is neither a Windows .msl with a parsed heap, a Go "
        "process with a validated heap nor a Scudo process with a named "
        "[anon:scudo:primary] mapping")


def test_glibc_runs_are_positional(glibc_runs):
    found = pm.detect_pipeline_method(glibc_runs)
    assert found["method"] == pm.METHOD_POSITIONAL
    assert "neither a Windows" in found["reason"]
    assert not any(d["scudo_primary"] for d in found["dumps"])


def test_encrypted_scudo_runs_are_positional(encrypted_scudo_runs):
    record = _auto(encrypted_scudo_runs)
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"] == (
        "android_scudo_run_1.msl is encrypted (missing_key) and auto cannot read it; "
        "give its key material (key_file / passphrase / kem_key_file) or name the "
        "method explicitly")


def test_an_encrypted_dump_beside_a_readable_reference_is_named(scudo_runs, tmp_path):
    locked = str(write_android_scudo_run(tmp_path / "locked.msl", 1, key=SCUDO_KEY))
    record = _auto([scudo_runs[0], locked])
    assert record["method_effective"] == pm.METHOD_POSITIONAL
    assert record["method_reason"].endswith(": locked.msl")


def test_a_go_cohort_that_also_names_scudo_stays_go_heap_with_a_note(go_runs, monkeypatch):
    """Go-on-Android: ``go_heap`` comes first, the reason points at ``scudo``."""
    from memdiver.heap.allocators import scudo

    monkeypatch.setattr(scudo, "has_primary_mapping", lambda ctx: True)
    record = _auto(go_runs)
    assert record["method_effective"] == pm.METHOD_GO_HEAP
    assert record["method_reason"].endswith(
        " (also a Scudo heap; `--method scudo` pairs Scudo chunks)")


def test_a_go_cohort_without_scudo_has_no_note(go_runs):
    assert "Scudo" not in _auto(go_runs)["method_reason"]


def test_windows_runs_never_resolve_to_scudo(win_runs, scudo_runs):
    assert _auto([win_runs[0], scudo_runs[0]])["method_effective"] == pm.METHOD_POSITIONAL
    assert _auto([scudo_runs[0], win_runs[0]])["method_effective"] == pm.METHOD_POSITIONAL


def test_suggest_pipeline_method_is_detect_for_scudo(scudo_runs):
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    assert suggest_pipeline_method(scudo_runs) == pm.detect_pipeline_method(scudo_runs)


# -- detect_heap_method (consensus-begin auto) --------------------------------------------


def test_detect_heap_method_moves_the_reference_to_the_front(scudo_runs, glibc_runs):
    found = pm.detect_heap_method(scudo_runs, scudo_runs[2])
    assert found["method"] == pm.METHOD_SCUDO
    assert [d["path"] for d in found["dumps"]] == [scudo_runs[2], scudo_runs[0],
                                                   scudo_runs[1]]
    assert found["dumps"][0]["probe"] == "full"
    mixed = pm.detect_heap_method([glibc_runs[0], scudo_runs[0]], scudo_runs[0])
    assert mixed["method"] == pm.METHOD_POSITIONAL
    assert mixed["reason"].endswith(": glibc_0.msl")


def test_detect_heap_method_equals_detect_for_the_first_dump(go_runs):
    assert pm.detect_heap_method(go_runs, go_runs[0]) == pm.detect_pipeline_method(go_runs)


def test_detect_heap_method_refuses_a_foreign_reference(scudo_runs, raw_dumps):
    with pytest.raises(CapabilityError) as exc_info:
        pm.detect_heap_method(scudo_runs, raw_dumps[0])
    assert exc_info.value.code == "pipeline.reference_not_in_dumps"
    assert exc_info.value.category is ErrorCategory.INVALID_INPUT


# -- the candidates.json method record ---------------------------------------------------


def test_explicit_and_auto_records_use_the_summary_vocabulary():
    assert pm.explicit_method_record("go_heap") == {
        "method_effective": "go_heap", "method_source": "explicit", "method_reason": "requested",
        "method_reason_code": "method.requested", "method_reason_params": {}}
    assert pm.auto_method_record({"method": "scudo", "reason": "why", "reason_code": "c",
                                  "reason_params": {"os": "android"}, "dumps": []}) == {
        "method_effective": "scudo", "method_source": "auto", "method_reason": "why",
        "method_reason_code": "c", "method_reason_params": {"os": "android"}}
    # A hand-made result without a code: the sentence stays, the code is None.
    assert pm.auto_method_record({"method": "scudo", "reason": "why"})[
        "method_reason_code"] is None
    assert tuple(pm.explicit_method_record("scudo")) == pm.METHOD_FIELDS


def test_with_method_record_is_additive_and_precedes_the_regions():
    payload = {"source": "s", "totals": {"regions": 1}, "regions": [{"offset": 0, "length": 8}]}
    out = pm.with_method_record(payload, pm.explicit_method_record("scudo"))
    assert list(out) == ["source", "totals", *pm.METHOD_FIELDS, "regions"]
    assert {k: out[k] for k in payload} == payload
    assert "method_effective" not in payload  # the input is not mutated


def test_with_method_record_replaces_stale_fields_and_skips_none():
    payload = {"method_effective": "old", "method_source": "auto", "regions": []}
    out = pm.with_method_record(payload, {"method_effective": "scudo", "method_source": None,
                                          "method_reason": "requested", "other": 1})
    assert out == {"method_source": "auto", "method_effective": "scudo",
                   "method_reason": "requested", "regions": []}


def test_with_method_record_without_regions_appends():
    out = pm.with_method_record({"a": 1}, pm.explicit_method_record("go_heap"))
    assert list(out) == ["a", *pm.METHOD_FIELDS]
