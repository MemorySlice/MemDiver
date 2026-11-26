"""Measure agreement between two disjoint groups of captures.

This experimental measure compares mean byte variance in each
candidate window across the two groups. Small groups produce noisy
estimates. For a sample variance with *m* independent normal
observations, the relative standard error is about ``sqrt(2/(m-1))``.

The experiment compares this ranking with the variance-only ranking
for a known window. Other bytes that change in each capture can
score as highly as the known window.
"""
from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Optional, Tuple

import numpy as np


def window_means(values: np.ndarray, offsets: np.ndarray,
                 sizes: np.ndarray) -> np.ndarray:
    """Return the mean of each window given its offset and size.

    Clamp nonnegative window bounds to the end of the input. A window
    that starts at or beyond the end returns zero.
    """
    values = np.asarray(values, dtype=np.float64)
    csum = np.concatenate(([0.0], np.cumsum(values)))
    offs = np.asarray(offsets, dtype=np.intp)
    szs = np.asarray(sizes, dtype=np.intp)
    ends = np.minimum(offs + szs, values.size)
    offs = np.minimum(offs, values.size)
    widths = np.maximum(ends - offs, 1)
    return (csum[ends] - csum[offs]) / widths


def stability_score(
    var_a: np.ndarray, var_b: np.ndarray, offsets: np.ndarray, sizes: np.ndarray,
    *, eps: float = 1e-9,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Per-window half-variance agreement.

    Returns ``(wvar_a, wvar_b, rel_err, stability)`` where ``rel_err`` is the
    symmetric relative difference of the two half means and
    ``stability = 1/(1+rel_err) ∈ (0, 1]`` (1.0 ⇒ the two halves agree exactly).
    """
    a = window_means(var_a, offsets, sizes)
    b = window_means(var_b, offsets, sizes)
    rel_err = np.abs(a - b) / (0.5 * (a + b) + eps)
    stability = 1.0 / (1.0 + rel_err)
    return a, b, rel_err, stability


@dataclass
class SubsampleStabilityResult:
    key_index: int
    r_var: int                 # baseline: #candidates with wvar >= wvar(key)
    r_stable: int              # stability-aware: #candidates ranked >= key
    maximal: int
    key_stability: float       # 1/(1+rel_err) for the key window
    median_stability: float
    key_rel_err: float
    expected_rel_err: float    # sqrt(2/(m-1)) reference scale at this half size
    num_dumps_a: int
    num_dumps_b: int
    beats_variance: bool       # r_stable < r_var
    detail: str = ""

    def to_dict(self) -> dict:
        return {k: (v.item() if isinstance(v, np.generic) else v)
                for k, v in self.__dict__.items()}


def subsample_experiment(
    var_a: np.ndarray, var_b: np.ndarray, offsets: np.ndarray, sizes: np.ndarray,
    wvar: np.ndarray, key_index: int, num_a: int, num_b: int,
) -> SubsampleStabilityResult:
    """Compare the known window's variance rank with its stability rank.

    Multiply normalized window variance by cross-group stability for
    the stability ranking. Count ties at the known window's score in
    both rankings.
    """
    _, _, rel_err, stability = stability_score(var_a, var_b, offsets, sizes)
    wv = np.asarray(wvar, dtype=np.float64)
    wv_norm = wv / (float(wv.max()) + 1e-9) if wv.size else wv
    composite = wv_norm * stability
    r_stable = int((composite >= composite[key_index]).sum())
    r_var = int((wv >= wv[key_index]).sum())
    m = min(num_a, num_b)
    expected = math.sqrt(2.0 / (m - 1)) if m > 1 else float("inf")
    return SubsampleStabilityResult(
        key_index=int(key_index), r_var=r_var, r_stable=r_stable,
        maximal=int(offsets.size),
        key_stability=float(stability[key_index]),
        median_stability=float(np.median(stability)) if stability.size else 0.0,
        key_rel_err=float(rel_err[key_index]),
        expected_rel_err=float(expected),
        num_dumps_a=int(num_a), num_dumps_b=int(num_b),
        beats_variance=bool(r_stable < r_var),
        detail=("EXPERIMENTAL. Stability = cross-half variance agreement; the "
                "composite rewards stable high-variance windows. r_stable < r_var "
                "means stability demotes windows that are high-variance in only "
                "one half. On per-run-fresh-clutter targets stability cannot beat "
                "the oracle — this quantifies by how little it helps."),
    )


def load_halves(artifact_dir) -> Tuple[Optional[np.ndarray], Optional[np.ndarray],
                                       int, int]:
    """Load the two variance arrays and capture counts saved by ``--emit-halves``.

    If either array is absent, return two ``None`` values and two zero
    counts. Missing count metadata defaults to zero.
    """
    import json
    from pathlib import Path
    artifact_dir = Path(artifact_dir)
    pa, pb = artifact_dir / "variance_a.npy", artifact_dir / "variance_b.npy"
    if not (pa.exists() and pb.exists()):
        return None, None, 0, 0
    num_a = num_b = 0
    meta = artifact_dir / "meta.json"
    if meta.exists():
        m = json.loads(meta.read_text())
        num_a = int(m.get("num_dumps_a", 0))
        num_b = int(m.get("num_dumps_b", 0))
    return np.load(pa), np.load(pb), num_a, num_b
