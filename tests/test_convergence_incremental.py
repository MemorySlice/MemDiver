"""Incremental convergence sweep (default) vs the exact two-pass path.

The default sweep grows one consensus over ascending N from exact integer
byte moments, reading every dump once; ``exact=True`` rebuilds the two-pass
``ConsensusVector`` per N. Variances may differ in the last float32 digits;
classifications on these fixtures must not.
"""

from pathlib import Path

import numpy as np
import pytest

from memdiver.core.variance import classify_variance
from memdiver.engine import convergence as conv
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.convergence import run_convergence_sweep


def _write_dumps(tmp: Path, num: int, size: int = 8192, seed: int = 3,
                 sizes: dict | None = None) -> tuple[list[Path], set[int]]:
    rng = np.random.default_rng(seed)
    base = rng.integers(0, 256, size, dtype=np.uint8)
    base[: size // 2] = (np.arange(size // 2) * 7 % 251).astype(np.uint8)
    truth = set(range(1024, 1056))
    paths = []
    for run in range(num):
        data = base.copy()
        data[1024:1056] = rng.integers(0, 256, 32, dtype=np.uint8)
        data[5000:5400] = rng.integers(0, 256, 400, dtype=np.uint8)
        data[6000:6100] = rng.integers(100, 140, 100, dtype=np.uint8)
        length = (sizes or {}).get(run, size)
        path = tmp / f"d{run:03d}.dump"
        path.write_bytes(data[:length].tobytes())
        paths.append(path)
    return paths, truth


def _fold_all(buffers: list[bytes], max_n: int) -> "conv._ByteMoments":
    moments = conv._ByteMoments(min(len(b) for b in buffers[:2]), max_n)
    for buf in buffers:
        moments.fold(buf, len(buf))
    return moments


# --------------------------------------------------------------------------
# _ByteMoments
# --------------------------------------------------------------------------


def test_moment_variance_is_correctly_rounded_population_variance():
    rng = np.random.default_rng(1)
    stack = rng.integers(0, 256, (37, 5000), dtype=np.uint8)
    moments = _fold_all([row.tobytes() for row in stack], 37)
    got = moments.variance_slab(0, 5000)
    want = np.var(stack.astype(np.float64), axis=0).astype(np.float32)
    assert got.dtype == np.float32
    np.testing.assert_array_equal(got, want)


def test_moment_variance_is_within_float32_noise_of_two_pass():
    rng = np.random.default_rng(2)
    stack = rng.integers(0, 256, (11, 20000), dtype=np.uint8)
    moments = _fold_all([row.tobytes() for row in stack], 11)
    two_pass = np.var(stack.astype(np.float32), axis=0)
    np.testing.assert_allclose(moments.variance_slab(0, 20000), two_pass,
                               rtol=1e-6, atol=1e-3)


def test_zero_variance_is_exact():
    same = bytes(range(256)) * 4
    moments = _fold_all([same] * 9, 9)
    assert not np.any(moments.variance_slab(0, len(same)))
    other = bytearray(same)
    other[17] ^= 1
    moments.fold(bytes(other), len(other))
    var = moments.variance_slab(0, len(same))
    assert np.flatnonzero(var).tolist() == [17]


def test_wide_sum_dtype_past_257_dumps_does_not_overflow():
    moments = conv._ByteMoments(64, 300)
    for _ in range(299):
        moments.fold(b"\xff" * 64, 64)
    moments.fold(b"\x00" * 64, 64)
    want = np.var(np.array([255.0] * 299 + [0.0]))
    np.testing.assert_allclose(moments.variance_slab(0, 64), want, rtol=1e-6)


def test_fold_shrinks_live_prefix_to_shortest_dump():
    moments = conv._ByteMoments(100, 4)
    moments.fold(b"\x01" * 100, 100)
    moments.fold(b"\x02" * 100, 100)
    moments.fold(b"\x03" * 60, 60)
    assert moments.live == 60
    assert moments.key_candidate_mask().shape == (60,)


def test_mask_matches_consensus_vector_classification(tmp_path):
    paths, _ = _write_dumps(tmp_path, 7)
    moments = _fold_all([p.read_bytes() for p in paths], 7)
    cm = ConsensusVector()
    cm.build(paths)
    want = np.asarray(cm.classifications) == 3
    np.testing.assert_array_equal(moments.key_candidate_mask(), want)
    np.testing.assert_allclose(moments.variance_slab(0, moments.live),
                               np.asarray(cm.variance), rtol=1e-6, atol=1e-3)
    np.testing.assert_array_equal(
        classify_variance(moments.variance_slab(0, moments.live)),
        np.asarray(cm.classifications))


# --------------------------------------------------------------------------
# run_convergence_sweep: incremental == exact
# --------------------------------------------------------------------------


@pytest.mark.parametrize("n_values", [None, [2], [2, 3, 5, 9], [9, 2, 5]])
def test_incremental_equals_exact(tmp_path, n_values):
    paths, truth = _write_dumps(tmp_path, 9, sizes={4: 8000, 7: 7990})
    kwargs = dict(ground_truth=truth, n_values=n_values, max_fp=2)
    assert run_convergence_sweep(paths, **kwargs) == \
        run_convergence_sweep(paths, exact=True, **kwargs)


def test_points_follow_caller_order_and_duplicates(tmp_path):
    paths, truth = _write_dumps(tmp_path, 6)
    result = run_convergence_sweep(paths, ground_truth=truth,
                                   n_values=[5, 2, 5, 3])
    assert [p.n for p in result.points] == [5, 2, 5, 3]
    assert result.points[0] == result.points[2]


def test_each_dump_is_read_once(tmp_path, monkeypatch):
    paths, truth = _write_dumps(tmp_path, 12)
    folded: list[Path] = []
    whole: list[Path] = []
    real_fold, real_read = conv._fold_file, Path.read_bytes

    def spy_fold(moments, path, size):
        folded.append(path)
        return real_fold(moments, path, size)

    def spy_read(self):
        whole.append(self)
        return real_read(self)

    monkeypatch.setattr(conv, "_fold_file", spy_fold)
    monkeypatch.setattr(Path, "read_bytes", spy_read)
    run_convergence_sweep(paths, ground_truth=truth, n_values=[2, 3, 5, 7, 10, 12])
    assert whole == [paths[0]]
    assert folded == paths[1:12]


def test_empty_dump_empties_every_later_n(tmp_path):
    paths, truth = _write_dumps(tmp_path, 5, sizes={2: 0})
    kwargs = dict(ground_truth=truth, n_values=[2, 3, 5])
    inc = run_convergence_sweep(paths, **kwargs)
    assert inc == run_convergence_sweep(paths, exact=True, **kwargs)
    assert [p.variance.candidates for p in inc.points][1:] == [0, 0]


def test_incremental_budget_refuses_and_force_proceeds(tmp_path):
    paths, truth = _write_dumps(tmp_path, 4)
    with pytest.raises(Exception) as exc:
        run_convergence_sweep(paths, ground_truth=truth, budget=1024)
    assert getattr(exc.value, "code", None) == "memory_budget_exceeded" or \
        "memory_budget_exceeded" in repr(exc.value)
    forced = run_convergence_sweep(paths, ground_truth=truth, budget=1024,
                                   force=True)
    assert forced == run_convergence_sweep(paths, ground_truth=truth, exact=True)


def test_incremental_estimate_covers_moments_and_sweep_masks():
    est = conv.incremental_sweep_estimate([1000, 900, 950], 3)
    assert est.breakdown["byte_moments"] == 6 * 900
    assert est.breakdown["first_dump"] == 1000
    assert est.peak_bytes == sum(est.breakdown.values())


def test_exact_boundary_variance_is_classified_by_its_true_value(tmp_path):
    """Bytes whose true variance is exactly 3000.0 (the KEY_CANDIDATE bound).

    The two-pass float32 estimator rounds this column to 3000.000244 and
    calls it KEY_CANDIDATE; the exact moments keep 3000.0 -> POINTER. This
    is the only kind of class change seen on real data (9 of 192 M positions
    across N=25/50/75 on the gocryptfs corpus, each one a true-boundary value
    the two-pass estimator misrounded); ``exact=True`` keeps the old answer.
    """
    column = [101, 105, 52, 64, 28, 77, 73, 135, 226]
    assert float(np.var(np.array(column, dtype=np.float32))) > 3000.0
    paths = []
    for run, value in enumerate(column):
        data = bytearray(64)
        data[10] = value
        path = tmp_path / f"b{run}.dump"
        path.write_bytes(bytes(data))
        paths.append(path)
    incremental = run_convergence_sweep(paths, n_values=[9])
    exact = run_convergence_sweep(paths, n_values=[9], exact=True)
    assert incremental.points[0].variance.candidates == 0
    assert exact.points[0].variance.candidates == 1
