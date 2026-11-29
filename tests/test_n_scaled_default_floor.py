"""The default variance floor scales with the dump count N on every surface.

* ``default_floor_for_n`` interpolates the owner-decided table
  (N<=5 -> 0, 10 -> 500, 20 -> 1500, 30 -> 2000, 40 -> 2000, N>=50 -> 2500).
* "No explicit floor" (``None``) means "derive from N" on REST, MCP, CLI and the
  app producers; an explicit number always wins, and the resolved floor is
  reported with its source.
* Escalation's RECOVERED / FLOOR_WAS_TOO_HIGH split compares against the floor
  brute force ran at (explicit, else N-scaled), never a hardcoded 3000.
* ``recommended_floor`` never exceeds the N-table value. The measured cases
  (2026-11-28 floor measurement, minimum per-byte variance of a proven key per
  dataset; no key bytes) are reproduced as synthetic variance arrays.
"""

from __future__ import annotations

import inspect
from typing import Any, Dict

import numpy as np
import pytest

from memdiver.engine.auto_floor import (
    VERDICT_FLOOR_TOO_HIGH,
    VERDICT_RECOVERED,
    hit_tier,
    run_auto_floor,
)
from memdiver.engine.candidate_pipeline import (
    DEFAULT_FLOOR_BY_N,
    FLOOR_SOURCE_AUTO_N,
    FLOOR_SOURCE_CLASSES,
    FLOOR_SOURCE_EXPLICIT,
    FLOOR_SOURCE_ORDER,
    default_floor_for_n,
    reduce_search_space,
    resolve_min_variance,
)
from memdiver.engine.floor_policy import recommended_floor

# ----------------------------------------------------------------------------- table


@pytest.mark.parametrize("n, floor", [
    (1, 0.0), (3, 0.0), (5, 0.0), (10, 500.0), (20, 1500.0), (30, 2000.0),
    (40, 2000.0), (50, 2500.0), (100, 2500.0),
])
def test_the_table_points(n, floor):
    assert default_floor_for_n(n) == floor


@pytest.mark.parametrize("n, floor", [
    (6, 100.0), (15, 1000.0), (25, 1750.0), (35, 2000.0), (45, 2250.0), (49, 2450.0),
])
def test_linear_interpolation_between_points(n, floor):
    assert default_floor_for_n(n) == pytest.approx(floor)


def test_the_floor_never_decreases_with_n():
    floors = [default_floor_for_n(n) for n in range(0, 120)]
    assert floors == sorted(floors)
    assert DEFAULT_FLOOR_BY_N[0] == (5, 0.0) and DEFAULT_FLOOR_BY_N[-1] == (50, 2500.0)


#: The proven gocryptfs key at N=40 whose weakest byte varies by 2115: the old
#: 30->50 interpolation put the N=40 floor at 2250 and missed it.
GOCRYPTFS_N40_KEY_MIN_VARIANCE = 2115.0


def test_the_n40_floor_keeps_the_measured_gocryptfs_key():
    assert default_floor_for_n(40) <= GOCRYPTFS_N40_KEY_MIN_VARIANCE
    assert (40, 2000.0) in DEFAULT_FLOOR_BY_N


def test_reduce_at_n40_keeps_a_key_whose_weakest_byte_is_2115():
    variance, data = _flat_variance(value=GOCRYPTFS_N40_KEY_MIN_VARIANCE)
    result = reduce_search_space(variance, data, 40)
    assert result.thresholds["min_variance"] == 2000.0
    assert result.regions


# ----------------------------------------------------------------------------- resolution


@pytest.mark.parametrize("requested, kwargs, expected", [
    (None, {"num_dumps": 20}, (1500.0, FLOOR_SOURCE_AUTO_N)),
    (3000.0, {"num_dumps": 20}, (3000.0, FLOOR_SOURCE_EXPLICIT)),
    (0.0, {"num_dumps": 50}, (0.0, FLOOR_SOURCE_EXPLICIT)),     # an explicit 0 wins
    (None, {"num_dumps": 50, "classes": [1]}, (0.0, FLOOR_SOURCE_CLASSES)),
    (700.0, {"num_dumps": 50, "classes": [1]}, (700.0, FLOOR_SOURCE_EXPLICIT)),
    (3000.0, {"num_dumps": 50, "order": "variance"}, (0.0, FLOOR_SOURCE_ORDER)),
])
def test_resolve_min_variance(requested, kwargs, expected):
    assert resolve_min_variance(requested, **kwargs) == expected


def _flat_variance(size: int = 1024, value: float = 1000.0):
    rng = np.random.default_rng(7)
    data = rng.integers(0, 256, size, dtype=np.uint8).tobytes()
    return np.full(size, value, dtype=np.float64), data


@pytest.mark.parametrize("n, survives", [(10, True), (20, False)])
def test_reduce_applies_and_reports_the_n_scaled_floor(n, survives):
    variance, data = _flat_variance(value=1000.0)   # between floor(10)=500 and floor(20)=1500
    result = reduce_search_space(variance, data, n)
    assert result.thresholds["min_variance"] == default_floor_for_n(n)
    assert result.thresholds["min_variance_source"] == FLOOR_SOURCE_AUTO_N
    assert bool(result.regions) is survives


def test_an_explicit_floor_wins_over_the_n_scaled_one():
    variance, data = _flat_variance(value=1000.0)
    result = reduce_search_space(variance, data, 20, min_variance=900.0)
    assert (result.thresholds["min_variance"],
            result.thresholds["min_variance_source"]) == (900.0, FLOOR_SOURCE_EXPLICIT)
    assert result.regions


# ----------------------------------------------------------------------------- surfaces


def _mcp_tools() -> Dict[str, Any]:
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t.fn for t in create_server()._tool_manager.list_tools()}


def _default(fn, name: str) -> Any:
    return inspect.signature(fn).parameters[name].default


def test_every_surface_leaves_the_floor_unset_by_default():
    """``None`` everywhere: the engine derives the floor from N."""
    from memdiver.api.models import AnalysisCandidatesRequest
    from memdiver.api.routers.pipeline import AutoFloorRunRequest, NSweepParams, ReduceParams
    from memdiver.app import tools_candidates, tools_search_reduce
    from memdiver.cli import _build_parser
    from memdiver.cli.pipeline_run import pipeline_run_kwargs

    parser = _build_parser()
    mcp = _mcp_tools()
    run = parser.parse_args(["pipeline", "run", "a", "b", "--output-dir", "o",
                             "--oracle", "x.py"])
    defaults = {
        "rest.reduce": ReduceParams().min_variance,
        "rest.nsweep.reduce": NSweepParams(
            n_values=[3], reduce_kwargs=ReduceParams()).reduce_kwargs.min_variance,
        "rest.auto_floor.reduce": AutoFloorRunRequest(
            variance_path="v", reference_dump="r", oracle_id="o",
            num_dumps=2).reduce.min_variance,
        "rest.analyze_candidates": AnalysisCandidatesRequest(dump_paths=["a"]).min_variance,
        "mcp.search_reduce": _default(mcp["search_reduce"], "min_variance"),
        "mcp.analyze_candidates": _default(mcp["analyze_candidates"], "min_variance"),
        "cli.search_reduce": parser.parse_args(
            ["search-reduce", "--state", "s", "--reference-dump", "r", "-o", "c"]).min_variance,
        "cli.n_sweep": parser.parse_args(
            ["n-sweep", "--runs-dir", "d", "--oracle", "x.py", "--output-dir", "o"]).min_variance,
        "cli.analyze_candidates": parser.parse_args(
            ["analyze-candidates", "a", "b"]).min_variance,
        "cli.pipeline_run": (pipeline_run_kwargs(run, ["a", "b"])["reduce_kwargs"]
                             or {}).get("min_variance"),
        "app.search_reduce": _default(tools_search_reduce.search_reduce, "min_variance"),
        "app.analyze_candidates": _default(tools_candidates.analyze_candidates,
                                           "min_variance"),
        "engine.reduce_search_space": _default(reduce_search_space, "min_variance"),
    }
    assert set(defaults.values()) == {None}, defaults


def test_every_surface_still_accepts_an_explicit_floor():
    from memdiver.api.routers.pipeline import ReduceParams
    from memdiver.cli import _build_parser

    parser = _build_parser()
    assert ReduceParams(min_variance=1234.0).min_variance == 1234.0
    assert parser.parse_args(["search-reduce", "--state", "s", "--reference-dump", "r",
                              "--min-variance", "1234", "-o", "c"]).min_variance == 1234.0


def test_the_search_reduce_producer_reports_the_effective_floor(tmp_path):
    from memdiver.app import tools_search_reduce

    variance, data = _flat_variance(value=1000.0)
    np.save(tmp_path / "variance.npy", variance)
    (tmp_path / "ref.bin").write_bytes(data)
    common = dict(variance_path=str(tmp_path / "variance.npy"),
                  reference_path=str(tmp_path / "ref.bin"), num_dumps=10)
    auto = tools_search_reduce.search_reduce(output_dir=str(tmp_path / "a"), **common)
    explicit = tools_search_reduce.search_reduce(output_dir=str(tmp_path / "e"),
                                                 min_variance=3000.0, **common)
    assert (auto["min_variance_effective"], auto["min_variance_source"]) == (500.0, "auto_n")
    assert (explicit["min_variance_effective"],
            explicit["min_variance_source"]) == (3000.0, "explicit")
    assert auto["num_regions"] > 0 and explicit["num_regions"] == 0


# ----------------------------------------------------------------------------- escalation

SIZE = 200_000
KOFF = 8 * 1234
ESC_KWARGS = dict(alignment=8, block_size=32, density_threshold=0.5,
                  entropy_window=32, entropy_threshold=4.5, min_region=16)


def _planted(key_variance: float):
    rng = np.random.default_rng(0)
    ref = bytearray(rng.integers(0, 4, SIZE, dtype=np.uint8).tobytes())
    key = bytes(rng.integers(0, 256, 32, dtype=np.uint8).tolist())
    ref[KOFF:KOFF + 32] = key
    var = np.full(SIZE, 50.0, dtype=np.float32)
    var[KOFF:KOFF + 32] = key_variance
    return var, bytes(ref), (lambda cand: cand == key)


@pytest.mark.parametrize("key_variance, n, verdict", [
    (2300.0, 20, VERDICT_RECOVERED),        # 2300 >= floor(20)=1500: the old 3000 said TOO_HIGH
    (1200.0, 20, VERDICT_FLOOR_TOO_HIGH),   # 1200 <  1500
    (2300.0, 50, VERDICT_FLOOR_TOO_HIGH),   # 2300 <  floor(50)=2500
])
def test_escalation_compares_against_the_n_scaled_floor(key_variance, n, verdict):
    var, ref, oracle = _planted(key_variance)
    res = run_auto_floor(var, ref, n, oracle, reduce_kwargs=ESC_KWARGS, coverage=1.0)
    assert res.verdict == verdict and res.offset == KOFF
    assert (res.brute_force_floor, res.brute_force_floor_source) == (
        default_floor_for_n(n), FLOOR_SOURCE_AUTO_N)
    assert res.to_dict()["brute_force_floor"] == default_floor_for_n(n)
    assert (hit_tier(res) == "default") is (verdict == VERDICT_RECOVERED)


def test_escalation_compares_against_an_explicit_brute_force_floor():
    var, ref, oracle = _planted(2300.0)
    res = run_auto_floor(var, ref, 20, oracle, coverage=1.0,
                         reduce_kwargs=dict(ESC_KWARGS, min_variance=3000.0))
    assert res.verdict == VERDICT_FLOOR_TOO_HIGH
    assert (res.brute_force_floor, res.brute_force_floor_source) == (3000.0, "explicit")


def test_the_report_names_the_floor_the_verdict_used(tmp_path):
    from memdiver.presentation.reports import auto_floor_report_lines

    var, ref, oracle = _planted(1200.0)
    res = run_auto_floor(var, ref, 20, oracle, reduce_kwargs=ESC_KWARGS, coverage=1.0)
    text = "\n".join(auto_floor_report_lines(res))
    assert "default floor 1500 would have MISSED" in text


# ----------------------------------------------------------------------------- recommended_floor

#: (dataset, N, minimum per-byte variance of the proven key's best copy) from the
#: 2026-11-28 measurement. ``recommended_floor`` used to return up to 3000 here
#: (e.g. 3000 for gocryptfs N>=5, 2181 for GnuTLS N=3) and miss the key.
MEASURED_KEY_MIN_VARIANCE = (
    ("gocryptfs_n5", 5, 71.0),
    ("gocryptfs_n10", 10, 708.0),
    ("gocryptfs_n20", 20, 1998.0),
    ("tls_gnutls_n3", 3, 1.0),
    ("tls_gnutls_n10", 10, 1171.0),
    ("tls_gnutls_n20", 20, 2431.0),
    ("tls_openssl_n30", 30, 2775.0),
    ("gocryptfs_n40", 40, 2115.0),
    ("tls_gnutls_n50", 50, 3185.0),
)


def _variance_with_key(key_min_variance: float) -> np.ndarray:
    """A strong crypto band whose uncapped fit lands at the 3000 clamp, plus a
    32-byte key window whose weakest byte has the measured variance."""
    rng = np.random.default_rng(11)
    var = rng.uniform(20.0, 200.0, 60_000)
    var[10_000:14_000] = rng.uniform(5000.0, 5461.0, 4000)
    var[20_000:20_032] = 5000.0
    var[20_000] = key_min_variance
    return var


@pytest.mark.parametrize("name, n, key_min", MEASURED_KEY_MIN_VARIANCE,
                         ids=[m[0] for m in MEASURED_KEY_MIN_VARIANCE])
def test_recommended_floor_keeps_the_measured_key(name, n, key_min):
    rf = recommended_floor(_variance_with_key(key_min), n)
    assert rf <= default_floor_for_n(n)
    assert rf <= key_min or rf == 0.0, (name, rf, key_min)
