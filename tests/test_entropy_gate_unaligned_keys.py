"""The search-reduce entropy gate must not depend on where its sampling grid falls.

The gate samples 32-byte window entropy every ``alignment`` (8) bytes. A key
that starts ``r`` bytes past a grid point was only ever measured diluted by
neighbour bytes, so its trailing (r = 1, 2) or leading (r = 7) bytes were
covered by no qualifying sample and the whole key never formed a region: on
the BoringSSL TLS 1.3 set two of three proven secrets (r = 1 and r = 2) were
lost at every variance floor, including 0. These tests pin the fix: the gate's
coverage of every wanted byte equals that of a step-1 gate.
"""

from __future__ import annotations

import math

import numpy as np
import pytest

from memdiver.core.entropy import compute_entropy_profile
from memdiver.core.variance import compute_variance
from memdiver.engine import candidate_pipeline as cp
from memdiver.engine.brute_force import iter_candidate_slices

SIZE = 8192
BASE = 4096


def _heap_like_background(seed: int = 7) -> np.ndarray:
    """Mostly zero with a small value every 8 bytes (low entropy, like a heap)."""
    background = np.zeros(SIZE, dtype=np.uint8)
    background[::8] = np.random.default_rng(seed).integers(0, 4, SIZE // 8)
    return background


def _dumps_with_key(offset: int, size: int, num_dumps: int, seed: int = 0) -> list:
    """N dumps sharing the background, each with its own all-distinct key bytes.

    All-distinct key bytes make the key's own window entropy maximal, so the
    outcome is decided by the gate's geometry alone, not by a lucky draw.
    """
    rng = np.random.default_rng(seed)
    dumps = []
    for _ in range(num_dumps):
        data = _heap_like_background()
        data[offset:offset + size] = rng.permutation(256)[:size].astype(np.uint8)
        dumps.append(bytes(data))
    return dumps


def _reduce(dumps: list, **kwargs):
    variance = compute_variance(dumps, SIZE)
    return cp.reduce_search_space(np.asarray(variance), dumps[0], len(dumps), **kwargs)


def _covers(result, offset: int, size: int) -> bool:
    return any(r.offset <= offset and offset + size <= r.offset + r.length
               for r in result.regions)


@pytest.mark.parametrize("size", [32, 48])
@pytest.mark.parametrize("misalignment", range(8))
def test_key_at_any_offset_survives_whole(size, misalignment):
    offset = BASE + misalignment
    result = _reduce(_dumps_with_key(offset, size, num_dumps=10))
    assert _covers(result, offset, size)


@pytest.mark.parametrize("misalignment", range(8))
def test_16_byte_key_survives_with_a_16_byte_window(misalignment):
    # A 16-byte key can never lift a 32-byte window to 4.5 bits in a zero
    # background (ceiling 3.0), whatever its offset: that is the window choice,
    # not the grid. With a matching window it must survive at every offset.
    offset = BASE + misalignment
    result = _reduce(_dumps_with_key(offset, 16, num_dumps=10),
                     entropy_window=16, entropy_threshold=3.5)
    assert _covers(result, offset, 16)


@pytest.mark.parametrize("misalignment", [1, 2, 7])
def test_grid_only_coverage_is_what_dropped_the_key(misalignment):
    """Pin the root cause: the grid samples alone leave key bytes uncovered."""
    offset = BASE + misalignment
    data = _dumps_with_key(offset, 32, num_dumps=1)[0]
    profile = cp._max_entropy_profile([data], SIZE, 32, 8)
    grid = cp._entropy_coverage_mask(profile, SIZE, 32, 8, 4.5)
    assert not grid[offset:offset + 32].all()
    wanted = np.ones(SIZE, dtype=bool) & ~grid
    refined = grid | cp._off_grid_entropy_coverage([data], profile, wanted, 32, 8, 4.5)
    assert refined[offset:offset + 32].all()


def _step1_coverage(datas, window, threshold):
    profile = np.maximum.reduce([
        compute_entropy_profile(d, window=window, step=1).as_arrays()[1].astype(np.float32)
        for d in datas])
    return cp._entropy_coverage_mask(profile, len(datas[0]), window, 1, threshold)


@pytest.mark.parametrize("step,window,threshold",
                         [(8, 32, 4.5), (4, 32, 4.0), (16, 32, 4.5), (8, 16, 3.5)])
@pytest.mark.parametrize("seed", range(3))
def test_refined_gate_equals_a_step1_gate_on_wanted_bytes(step, window, threshold, seed):
    rng = np.random.default_rng(seed)
    datas = []
    for _ in range(2):  # two members: exercises the per-window max profile
        data = (rng.integers(0, 3, 4096) * (rng.random(4096) < 0.4)).astype(np.uint8)
        for start in rng.integers(0, 4000, 30):
            length = int(rng.integers(8, 60))
            data[start:start + length] = rng.integers(0, 256, len(data[start:start + length]))
        datas.append(bytes(data))
    total = len(datas[0])
    wanted = rng.random(total) < 0.7
    profile = cp._max_entropy_profile(datas, total, window, step)
    grid = cp._entropy_coverage_mask(profile, total, window, step, threshold)
    refined = grid | cp._off_grid_entropy_coverage(
        datas, profile, wanted & ~grid, window, step, threshold)
    expected = _step1_coverage(datas, window, threshold)
    np.testing.assert_array_equal(refined & wanted, expected & wanted)


def test_refinement_only_ever_adds_coverage():
    data = _dumps_with_key(BASE + 3, 32, num_dumps=1)[0]
    profile = cp._max_entropy_profile([data], SIZE, 32, 8)
    grid = cp._entropy_coverage_mask(profile, SIZE, 32, 8, 4.5)
    nothing_wanted = np.zeros(SIZE, dtype=bool)
    assert not cp._off_grid_entropy_coverage(
        [data], profile, nothing_wanted, 32, 8, 4.5).any()
    assert not cp._off_grid_entropy_coverage(
        [data], profile, ~grid, 32, 1, 4.5).any()  # step 1 has no off-grid windows


@pytest.mark.parametrize("window", [2, 16, 32, 64])
def test_slide_bound_holds_for_every_one_byte_slide(window):
    bound = cp._entropy_slide_bound(window)
    rng = np.random.default_rng(window)
    data = np.concatenate([np.zeros(window, dtype=np.uint8),  # the worst case
                           rng.integers(0, 256, 4096).astype(np.uint8),
                           rng.integers(0, 3, 4096).astype(np.uint8)])
    values = compute_entropy_profile(bytes(data), window=window, step=1).as_arrays()[1]
    assert np.abs(np.diff(values)).max() <= bound + 1e-9
    worst = (window * math.log2(window) - (window - 1) * math.log2(window - 1)) / window
    assert bound == pytest.approx(worst)


@pytest.mark.parametrize("misalignment", [1, 2, 5])
def test_stride_1_brute_force_tries_the_true_offset(misalignment):
    offset = BASE + misalignment
    dumps = _dumps_with_key(offset, 32, num_dumps=10)
    regions = [{"offset": r.offset, "length": r.length}
               for r in _reduce(dumps).regions]
    tried = {(o, s) for _i, o, s, _b in iter_candidate_slices(regions, dumps[0], [32], 1)}
    assert (offset, 32) in tried
    # stride 8 walks multiples of 8 only, so an unaligned key is never tried
    # there, however the regions are cut (documented on --stride).
    tried8 = {(o, s) for _i, o, s, _b in iter_candidate_slices(regions, dumps[0], [32], 8)}
    assert (offset, 32) not in tried8


def test_entropy_from_all_members_also_covers_an_unaligned_key():
    offset = BASE + 1
    dumps = _dumps_with_key(offset, 32, num_dumps=5)
    result = _reduce(dumps, entropy_from="all", member_data=dumps)
    assert _covers(result, offset, 32)


@pytest.mark.parametrize("misalignment", range(8))
def test_key_survives_whole_at_floor_zero(misalignment):
    # Floor 0 (the N<=5 default) leaves the entropy gate as the only cut.
    offset = BASE + misalignment
    result = _reduce(_dumps_with_key(offset, 32, num_dumps=5), min_variance=0.0)
    assert _covers(result, offset, 32)
