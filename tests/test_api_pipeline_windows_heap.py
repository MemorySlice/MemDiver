"""``POST /api/pipeline/run`` with the Windows heap method, and the method suggestion.

The Windows sibling of ``tests/test_api_pipeline_scudo.py``: the request either
runs the heap-block chain or is refused before a worker starts. An option that
only means something for the positional consensus is never dropped silently,
asking for a Volatility plugin says why that is not supported yet, and a
request naming both heap-block methods is a conflict. ``POST
/api/pipeline/method-suggestion`` proposes the method for a set of dumps.
"""

from __future__ import annotations

import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest
from fastapi.testclient import TestClient

from memdiver.api.config import get_settings
from memdiver.api.main import create_app
from memdiver.api.services.task_manager import TaskManager
from tests.fixtures.generate_scudo_msl_fixtures import write_scudo_msl_fixtures
from tests.fixtures.generate_winheap_msl_fixtures import (
    SECRET_SIZE,
    secret_value,
    write_winheap_msl_runs,
)

PLUGIN_MESSAGE_FRAGMENT = "Volatility 3 plugin generation is not supported yet"
OPTION_MESSAGE_FRAGMENT = (
    "the Windows heap method compares whole heap blocks and has no positional "
    "consensus, so these options do not apply: ")
BRUTE_FORCE = {"key_sizes": [SECRET_SIZE], "stride": 1, "jobs": 1}
#: The fixture's runs are 1-based: the first path is run 1, the reference.
REFERENCE_RUN = 1


@pytest.fixture
def client(tmp_path: Path, monkeypatch):
    for name, sub in (("MEMDIVER_ORACLE_DIR", "oracles"), ("MEMDIVER_TASK_ROOT", "tasks")):
        (tmp_path / sub).mkdir()
        monkeypatch.setenv(name, str(tmp_path / sub))
    monkeypatch.setenv("MEMDIVER_TASK_QUOTA_BYTES", "10485760")
    monkeypatch.setenv("MEMDIVER_PIPELINE_MAX_WORKERS", "1")
    get_settings.cache_clear()
    with TestClient(create_app()) as test_client:
        yield test_client
    get_settings.cache_clear()


@pytest.fixture
def winheap_runs(tmp_path: Path) -> List[str]:
    return [str(p) for p in write_winheap_msl_runs(tmp_path / "runs", 3)]


@pytest.fixture
def oracle_id(client: TestClient) -> str:
    source = (f"TARGET = bytes.fromhex({secret_value(REFERENCE_RUN).hex()!r})\n"
              "def verify(candidate):\n"
              "    return candidate == TARGET\n")
    uploaded = client.post(
        "/api/oracles/upload", files={"file": ("t.py", source.encode(), "text/x-python")})
    assert uploaded.status_code == 200, uploaded.text
    body = uploaded.json()
    armed = client.post(f"/api/oracles/{body['id']}/arm", json={"sha256": body["sha256"]})
    assert armed.status_code == 200, armed.text
    return body["id"]


@pytest.fixture
def submitted(monkeypatch) -> Dict[str, Any]:
    captured: Dict[str, Any] = {}

    def _fake_submit(_self, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(task_id="captured", status=SimpleNamespace(value="pending"))

    monkeypatch.setattr(TaskManager, "submit", _fake_submit)
    return captured


def _run(client: TestClient, paths: List[str], oracle: str, **body: Any):
    return client.post("/api/pipeline/run", json={
        "source_paths": paths, "oracle_id": oracle, "brute_force": BRUTE_FORCE,
        "windows_heap": {"allocator": "segment_heap"}, **body,
    })


def _wait_terminal(client: TestClient, task_id: str, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        record = client.get(f"/api/pipeline/runs/{task_id}").json()
        if record["status"] in ("succeeded", "failed", "cancelled"):
            return record
        time.sleep(0.1)
    raise AssertionError(f"task {task_id} never reached a terminal state")


# ---------------------------------------------------------------------------
# What reaches the worker
# ---------------------------------------------------------------------------


def test_a_windows_heap_run_skips_the_consensus_stage(
    client, winheap_runs, oracle_id, submitted,
):
    response = _run(client, winheap_runs, oracle_id)
    assert response.status_code == 200, response.text
    assert submitted["params"]["windows_heap"] == {"allocator": "segment_heap"}
    assert "scudo" not in submitted["params"]
    assert submitted["stage_names"] == ["search_reduce", "brute_force"]


def test_default_escalation_is_silently_off(client, winheap_runs, oracle_id, submitted):
    """No positional variance floor to escalate along: default-on becomes off."""
    assert _run(client, winheap_runs, oracle_id).status_code == 200
    assert submitted["params"]["escalate"] is False
    assert "escalate" not in submitted["stage_names"]


def test_auto_is_the_default_allocator(client, winheap_runs, oracle_id, submitted):
    assert _run(client, winheap_runs, oracle_id, windows_heap={}).status_code == 200
    assert submitted["params"]["windows_heap"] == {"allocator": "auto"}


def test_expected_keys_is_accepted(client, winheap_runs, oracle_id, submitted):
    assert _run(client, winheap_runs, oracle_id, expected_keys=2).status_code == 200
    assert submitted["params"]["expected_keys"] == 2


def test_an_explicit_positional_run_is_unchanged(client, winheap_runs, oracle_id, submitted):
    response = client.post("/api/pipeline/run", json={
        "source_paths": winheap_runs, "oracle_id": oracle_id, "escalate": False,
        "method": "positional",
    })
    assert response.status_code == 200, response.text
    assert "windows_heap" not in submitted["params"]
    assert submitted["stage_names"] == ["consensus", "search_reduce", "brute_force"]
    assert (submitted["params"]["method_effective"],
            submitted["params"]["method_source"]) == ("positional", "explicit")


def test_a_run_without_a_method_auto_picks_windows_heap(
    client, winheap_runs, oracle_id, submitted,
):
    response = client.post("/api/pipeline/run", json={
        "source_paths": winheap_runs, "oracle_id": oracle_id,
    })
    assert response.status_code == 200, response.text
    assert submitted["params"]["windows_heap"] == {"allocator": "auto"}
    assert (submitted["params"]["method_effective"],
            submitted["params"]["method_source"]) == ("windows_heap", "auto")
    assert submitted["stage_names"] == ["search_reduce", "brute_force"]


def test_auto_stays_positional_when_a_positional_option_is_set(
    client, winheap_runs, oracle_id, submitted,
):
    response = client.post("/api/pipeline/run", json={
        "source_paths": winheap_runs, "oracle_id": oracle_id,
        "reduce": {"min_variance": 0.0},
    })
    assert response.status_code == 200, response.text
    assert "windows_heap" not in submitted["params"]
    assert submitted["params"]["method_effective"] == "positional"
    assert submitted["params"]["method_source"] == "auto"
    assert "reduce" in submitted["params"]["method_reason"]


def test_a_method_naming_another_heap_method_than_its_params_is_refused(
    client, winheap_runs, oracle_id,
):
    response = client.post("/api/pipeline/run", json={
        "source_paths": winheap_runs, "oracle_id": oracle_id,
        "method": "go_heap", "windows_heap": {},
    })
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "pipeline.method_conflict"


# ---------------------------------------------------------------------------
# Refusals, before a worker starts
# ---------------------------------------------------------------------------


def test_a_plugin_request_says_it_is_not_supported_yet(
    client, winheap_runs, oracle_id, submitted,
):
    response = _run(client, winheap_runs, oracle_id, emit={"name": "plugin"})
    assert response.status_code == 400, response.text
    body = response.json()
    assert body["code"] == "winheap.plugin_unsupported"
    assert PLUGIN_MESSAGE_FRAGMENT in body["error"]
    assert not submitted


@pytest.mark.parametrize(("extra", "option"), [
    ({"nsweep": {"n_values": [2]}}, "nsweep"),
    ({"escalate": True}, "escalate"),
    ({"region_filter": "heap"}, "region_filter"),
    ({"reduce": {"min_variance": 1.0}}, "reduce"),
    ({"reduce": {"heap_policy": "mask"}}, "reduce"),
])
def test_a_positional_option_is_refused_by_name(
    client, winheap_runs, oracle_id, submitted, extra, option,
):
    response = _run(client, winheap_runs, oracle_id, **extra)
    assert response.status_code == 400, response.text
    body = response.json()
    assert body["code"] == "winheap.unsupported_option"
    assert body["error"].startswith(OPTION_MESSAGE_FRAGMENT)
    assert option in body["error"]
    assert not submitted


def test_an_explicit_escalate_false_is_not_an_option(
    client, winheap_runs, oracle_id, submitted,
):
    assert _run(client, winheap_runs, oracle_id, escalate=False).status_code == 200
    assert submitted


def test_an_empty_reduce_block_is_not_an_option(client, winheap_runs, oracle_id, submitted):
    assert _run(client, winheap_runs, oracle_id, reduce={}).status_code == 200
    assert submitted


def test_one_dump_is_refused(client, winheap_runs, oracle_id, submitted):
    response = _run(client, winheap_runs[:1], oracle_id)
    assert response.status_code == 400
    assert response.json()["code"] == "winheap.too_few_dumps"
    assert not submitted


def test_a_non_msl_dump_is_refused(client, winheap_runs, oracle_id, submitted, tmp_path):
    raw = tmp_path / "raw.bin"
    raw.write_bytes(b"\x00" * 64)
    response = _run(client, [*winheap_runs, str(raw)], oracle_id)
    assert response.status_code >= 400
    assert response.json()["code"] == "winheap.not_msl"
    assert not submitted


def test_a_dump_named_twice_is_refused(client, winheap_runs, oracle_id, submitted):
    response = _run(client, [*winheap_runs, winheap_runs[0]], oracle_id)
    assert response.status_code == 400
    assert response.json()["code"] == "winheap.duplicate_dumps"
    assert not submitted


def test_an_unknown_allocator_fails_validation(client, winheap_runs, oracle_id, submitted):
    response = _run(client, winheap_runs, oracle_id, windows_heap={"allocator": "scudo"})
    assert response.status_code == 422
    assert not submitted


def test_both_heap_block_methods_conflict(client, winheap_runs, oracle_id, submitted):
    response = _run(client, winheap_runs, oracle_id, scudo={"allocator": "auto"})
    assert response.status_code == 400, response.text
    assert response.json()["code"] == "pipeline.method_conflict"
    assert not submitted


# ---------------------------------------------------------------------------
# The whole loop, through a real worker
# ---------------------------------------------------------------------------


def test_a_real_worker_keeps_and_finds_the_reference_runs_secret(
    client, winheap_runs, oracle_id,
):
    response = _run(client, winheap_runs, oracle_id)
    assert response.status_code == 200, response.text
    task_id = response.json()["task_id"]

    record = _wait_terminal(client, task_id)

    assert record["status"] == "succeeded", record
    assert {a["name"] for a in record["artifacts"]} == {"candidates", "hits"}
    assert [s["name"] for s in record["stages"]] == ["search_reduce", "brute_force"]
    candidates = client.get(f"/api/pipeline/runs/{task_id}/artifacts/candidates").json()
    assert candidates["source"] == "search-reduce:winheap"
    assert len(candidates["regions"]) == 1
    hits = client.get(f"/api/pipeline/runs/{task_id}/artifacts/hits").json()
    assert [h["key_hex"] for h in hits["hits"]] == [secret_value(REFERENCE_RUN).hex()]
    assert hits["hits"][0]["offset"] == candidates["regions"][0]["offset"]


# ---------------------------------------------------------------------------
# POST /api/pipeline/method-suggestion
# ---------------------------------------------------------------------------


def test_windows_heap_is_suggested_for_windows_heap_dumps(client, winheap_runs):
    response = client.post("/api/pipeline/method-suggestion",
                           json={"dump_paths": winheap_runs})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["method"] == "windows_heap"
    assert body["reason"]
    assert [Path(d["path"]).name for d in body["dumps"]] == [
        Path(p).name for p in winheap_runs]


def test_positional_is_suggested_for_scudo_dumps(client, tmp_path):
    scudo = [str(p) for p in write_scudo_msl_fixtures(tmp_path / "scudo", 3)]
    response = client.post("/api/pipeline/method-suggestion", json={"dump_paths": scudo})
    assert response.status_code == 200, response.text
    assert response.json()["method"] == "positional"


def test_a_missing_dump_is_refused(client, tmp_path):
    response = client.post("/api/pipeline/method-suggestion",
                           json={"dump_paths": [str(tmp_path / "nope.msl")]})
    assert response.status_code == 400


def test_an_empty_dump_list_fails_validation(client):
    assert client.post("/api/pipeline/method-suggestion",
                       json={"dump_paths": []}).status_code == 422
