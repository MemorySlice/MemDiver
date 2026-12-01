"""The shared ``pipeline run`` setup (``app.pipeline.run_setup``) and its two callers.

The REST router (``api.routers.pipeline._prepare_run``) and the library / CLI /
MCP ``pipeline_run`` must prepare the same run from the same inputs: the
method, the heap-block refusals, escalation (only via ``resolve_escalate``)
and the N-sweep inheriting ``key_sizes`` / ``stride`` / ``exhaustive`` from the
brute force (the trap: a REST N-sweep without its own stride swept at stride 1
under a stride-8 brute force). Synthetic dumps only.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

import pytest

from memdiver.api.routers import pipeline as router
from memdiver.app import tools_pipeline_run as lib
from memdiver.app.pipeline.run_setup import (
    PreparedPipelineRun, nsweep_params, positional_only_options, prepare_pipeline_run,
)
from memdiver.app.vocabulary import DEFAULT_ESCALATE
from memdiver.core.service_errors import CapabilityError
from tests.test_api_pipeline import tmp_env  # noqa: F401 - fixture
from tests.test_api_pipeline_scudo import client, oracle_id, submitted  # noqa: F401 - fixtures
from tests.test_goheap_reduce import write_go_runs


class _Stop(Exception):
    pass


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("go"))


@pytest.fixture
def raw_dumps(tmp_path) -> List[str]:
    paths = []
    for index in range(2):
        path = tmp_path / f"raw_{index}.bin"
        path.write_bytes(bytes([index]) * 4096)
        paths.append(str(path))
    return paths


def _library_prepared(monkeypatch, tmp_path: Path, dumps: List[str],
                      **kwargs: Any) -> PreparedPipelineRun:
    """What ``pipeline_run`` prepares, stopped before any stage runs."""
    seen: Dict[str, Any] = {}
    real = lib.prepare_pipeline_run

    def spy(**kw):
        seen["prepared"] = real(**kw)
        return seen["prepared"]

    def stop(params, _ctx):
        seen["params"] = params
        raise _Stop

    monkeypatch.setattr(lib, "prepare_pipeline_run", spy)
    monkeypatch.setattr(lib, "_run", stop)
    pcap = tmp_path / "session.pcap"
    pcap.write_bytes(b"")
    with pytest.raises(_Stop):
        lib.pipeline_run(dump_paths=dumps, output_dir=str(tmp_path / "out"),
                         pcap_path=str(pcap), **kwargs)
    return seen["prepared"]


def _rest_prepared(dumps: List[str], **body: Any) -> PreparedPipelineRun:
    request = router.PipelineRunRequest(source_paths=dumps, pcap_path="/x.pcap", **body)
    return router._prepare_run(request)[1]


# Library ``emit=False`` declines the plugin as REST's unset ``emit`` does, so the
# two surfaces' runs compare field for field.
def _without_reduce(prepared: PreparedPipelineRun) -> PreparedPipelineRun:
    """The run with the N-sweep's inherited ``reduce_kwargs`` dropped.

    Each surface hands over its own run ``reduce_kwargs`` (REST: the full
    ``ReduceParams`` defaults, library: ``{}``), so only that key differs.
    """
    if prepared.nsweep is None:
        return prepared
    nsweep = {k: v for k, v in prepared.nsweep.items() if k != "reduce_kwargs"}
    return PreparedPipelineRun(prepared.method_record, prepared.heap_method,
                               prepared.escalate, prepared.emit, nsweep,
                               prepared.positional_options)


# -- the pure helpers -------------------------------------------------------------------


def test_positional_only_options_lists_plugin_first_then_the_shared_order():
    assert positional_only_options(plugin=True, nsweep=True, escalate=True,
                                   region_filter=True, reduce=True) == \
        ["plugin", "nsweep", "escalate", "region_filter", "reduce"]
    assert positional_only_options(plugin=False, nsweep=False, escalate=False,
                                   region_filter=True, reduce=False) == ["region_filter"]


def test_nsweep_inherits_the_brute_force_settings_and_the_run_reduce():
    brute_force = {"key_sizes": (16, 32), "stride": 8, "exhaustive": False, "jobs": 3}
    params = nsweep_params({"n_values": [2, 3]}, brute_force=brute_force,
                           reduce_kwargs={"alignment": 4})
    assert params == {"n_values": [2, 3], "key_sizes": [16, 32], "stride": 8,
                      "exhaustive": False, "reduce_kwargs": {"alignment": 4}}


def test_nsweep_own_values_win_and_none_counts_as_unset():
    brute_force = {"key_sizes": [32], "stride": 8, "exhaustive": True}
    params = nsweep_params({"n_values": [2], "stride": 4, "reduce_kwargs": None},
                           brute_force=brute_force, reduce_kwargs={"alignment": 4})
    assert params is not None
    assert params["stride"] == 4 and params["reduce_kwargs"] == {"alignment": 4}
    assert nsweep_params(None, brute_force=brute_force, reduce_kwargs={}) is None


def test_worker_fields_carry_escalate_method_and_nsweep():
    record = {"method_effective": "positional", "method_source": "explicit",
              "method_reason": "requested"}
    prepared = PreparedPipelineRun(record, None, True, False, {"n_values": [2]})
    assert prepared.worker_fields() == {"escalate": True, **record, "nsweep": {"n_values": [2]}}
    assert "nsweep" not in PreparedPipelineRun(record, None, False, False, None).worker_fields()


# -- router and library prepare the same run --------------------------------------------


def test_heap_auto_run_is_prepared_alike_and_escalates_off(monkeypatch, tmp_path, go_runs):
    library = _library_prepared(monkeypatch, tmp_path, go_runs)
    rest = _rest_prepared(go_runs)
    assert library == rest
    assert rest.heap_method == "go_heap"
    assert rest.escalate is False and rest.emit is False and rest.nsweep is None


def test_positional_run_escalates_by_default_on_both(monkeypatch, tmp_path, raw_dumps):
    library = _library_prepared(monkeypatch, tmp_path, raw_dumps, method="positional",
                                emit=True)
    rest = _rest_prepared(raw_dumps, method="positional", emit=True)
    assert library == rest
    assert rest.heap_method is None
    assert rest.escalate is DEFAULT_ESCALATE
    assert rest.emit is True and rest.positional_options == ("plugin",)


def test_unset_emit_keeps_each_surface_default(monkeypatch, tmp_path, raw_dumps):
    """Library: unset emit is a plugin; REST: unset emit is none (its documented default)."""
    library = _library_prepared(monkeypatch, tmp_path, raw_dumps, method="positional")
    rest = _rest_prepared(raw_dumps, method="positional")
    assert library.emit is True and rest.emit is False
    assert library.method_record == rest.method_record
    assert library.escalate == rest.escalate


def test_positional_only_options_pin_auto_alike(monkeypatch, tmp_path, go_runs):
    library = _library_prepared(monkeypatch, tmp_path, go_runs, escalate=True,
                                nsweep_n_values=[2], region_filter="heap", emit=False)
    rest = _rest_prepared(go_runs, escalate=True, nsweep={"n_values": [2]},
                          region_filter="heap")
    assert _without_reduce(library) == _without_reduce(rest)
    assert rest.heap_method is None
    assert rest.positional_options == ("nsweep", "escalate", "region_filter")
    assert rest.method_record["method_source"] == "auto"


def test_nsweep_inherits_stride_key_sizes_exhaustive_on_both(monkeypatch, tmp_path, raw_dumps):
    library = _library_prepared(monkeypatch, tmp_path, raw_dumps, method="positional",
                                key_sizes=(16, 32), stride=8, exhaustive=False,
                                nsweep_n_values=[2], emit=False)
    rest = _rest_prepared(raw_dumps, method="positional", nsweep={"n_values": [2]},
                          brute_force={"key_sizes": [16, 32], "stride": 8,
                                       "exhaustive": False})
    assert _without_reduce(library) == _without_reduce(rest)
    for prepared in (library, rest):
        assert prepared.nsweep is not None
        assert prepared.nsweep["stride"] == 8
        assert prepared.nsweep["key_sizes"] == [16, 32]
        assert prepared.nsweep["exhaustive"] is False


def test_rest_nsweep_own_stride_still_wins(raw_dumps):
    rest = _rest_prepared(raw_dumps, method="positional",
                          nsweep={"n_values": [2], "stride": 4},
                          brute_force={"stride": 8})
    assert rest.nsweep is not None and rest.nsweep["stride"] == 4


@pytest.mark.parametrize("library_kw,rest_body", [
    ({"escalate": True}, {"escalate": True}),
    ({"emit": True}, {"emit": True}),
])
def test_heap_method_refuses_alike(monkeypatch, tmp_path, go_runs, library_kw, rest_body):
    with pytest.raises(CapabilityError) as library_exc:
        _library_prepared(monkeypatch, tmp_path, go_runs, method="go_heap", **library_kw)
    with pytest.raises(CapabilityError) as rest_exc:
        _rest_prepared(go_runs, method="go_heap", **rest_body)
    assert library_exc.value.code == rest_exc.value.code
    assert str(library_exc.value) == str(rest_exc.value)


def test_shared_setup_rejects_explicit_escalate_for_a_heap_method(go_runs):
    with pytest.raises(CapabilityError):
        prepare_pipeline_run(
            sources=go_runs, method="go_heap", positional_options=["escalate"],
            escalate=True, emit=None, brute_force={"key_sizes": [32], "stride": 1,
                                                   "exhaustive": True},
            reduce_kwargs={}, nsweep=None, mixed_ok=False)


# -- the endpoint submits the prepared run ----------------------------------------------


def test_rest_endpoint_submits_the_inherited_nsweep(client, oracle_id, submitted,  # noqa: F811
                                                    raw_dumps):
    response = client.post("/api/pipeline/run", json={
        "source_paths": raw_dumps, "oracle_id": oracle_id, "method": "positional",
        "brute_force": {"stride": 8, "key_sizes": [16], "exhaustive": False},
        "nsweep": {"n_values": [2]}})
    assert response.status_code == 200, response.text
    nsweep = submitted["params"]["nsweep"]
    assert (nsweep["stride"], nsweep["key_sizes"], nsweep["exhaustive"]) == (8, [16], False)
    assert nsweep["reduce_kwargs"] == submitted["params"]["reduce_kwargs"]
    assert submitted["params"]["escalate"] is DEFAULT_ESCALATE
    assert "nsweep" in submitted["stage_names"]


# -- oracle_samples: one check for REST and the library (``checked_oracle_samples``) --------


def _home_sample(tmp_path: Path, monkeypatch) -> str:
    """A sample under a fake ``$HOME``, named ``~/...``."""
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "s.bin").write_bytes(b"sample")
    return "~/s.bin"


def test_checked_oracle_samples_expands_home(tmp_path, monkeypatch):
    from memdiver.app.pipeline.run_setup import checked_oracle_samples

    sample = _home_sample(tmp_path, monkeypatch)
    assert checked_oracle_samples([sample, None], ["a", "b"], "gocryptfs-gcm") == [
        str(tmp_path / "s.bin"), None]


def test_checked_oracle_samples_refuses_a_different_reference_sample(tmp_path, monkeypatch):
    from memdiver.app.pipeline.run_setup import checked_oracle_samples

    sample = _home_sample(tmp_path, monkeypatch)
    other = tmp_path / "other.bin"
    other.write_bytes(b"x")
    with pytest.raises(CapabilityError, match="name different samples"):
        checked_oracle_samples([sample, None], ["a", "b"], "gocryptfs-gcm", str(other))
    assert checked_oracle_samples([sample, None], ["a", "b"], "gocryptfs-gcm",
                                  str(tmp_path / "s.bin"))[0] == str(tmp_path / "s.bin")


def _format_oracle(monkeypatch):
    """Make the router see a first-party format oracle without arming one."""
    monkeypatch.setattr("memdiver.app.pipeline.emit_proven.first_party_format_kind",
                        lambda path, config: "gocryptfs-gcm")


def test_rest_oracle_samples_expand_home_like_the_library(tmp_path, monkeypatch):
    """Formerly REST checked ``Path("~/s.bin").exists()`` and refused a present sample."""
    _format_oracle(monkeypatch)
    sample = _home_sample(tmp_path, monkeypatch)
    request = router.PipelineRunRequest(source_paths=["a", "b"], oracle_id="o",
                                        oracle_samples=[sample, None])
    checked = router._checked_oracle_samples(request, Path("/o.py"), {})
    assert checked.oracle_samples == [str(tmp_path / "s.bin"), None]


@pytest.mark.parametrize("samples, message", [
    (["/x"], "one entry per dump"),
    (["/nowhere/s.bin", None], "not found"),
])
def test_rest_oracle_sample_refusals_are_400(tmp_path, monkeypatch, samples, message):
    from fastapi import HTTPException

    _format_oracle(monkeypatch)
    request = router.PipelineRunRequest(source_paths=["a", "b"], oracle_id="o",
                                        oracle_samples=samples)
    with pytest.raises(HTTPException) as caught:
        router._checked_oracle_samples(request, Path("/o.py"), {})
    assert caught.value.status_code == 400 and message in caught.value.detail


def test_rest_oracle_samples_need_a_first_party_format_oracle():
    from fastapi import HTTPException

    request = router.PipelineRunRequest(source_paths=["a", "b"], oracle_id="o",
                                        oracle_samples=[None, None])
    with pytest.raises(HTTPException, match="needs a format oracle"):
        router._checked_oracle_samples(request, Path("/o.py"), {})
