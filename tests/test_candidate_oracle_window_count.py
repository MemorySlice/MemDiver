"""The arithmetic window count and the lazy residue windows match the walked grid."""

from __future__ import annotations

import random

import pytest

from memdiver.engine import candidate_oracle as co

STAGES = (co.STAGE_ALIGNED, co.STAGE_UNALIGNED, co.STAGE_RESIDUE, co.STAGE_COMPLETION)


def _reference_offsets(length, sizes, alignment, stage, va):
    """The list-building grid ``region_offsets`` had before it reused the shared grid."""
    first = (-va) % alignment
    if stage == co.STAGE_UNALIGNED:
        return [(o, s) for o in range(1, length) for s in sizes
                if o + s <= length and (o - first) % alignment]
    return [(o, s) for o in ([0] if first else []) + list(range(first, length, alignment))
            for s in sizes if o + s <= length]


def _random_case(rng):
    length = rng.randint(0, 300)
    sizes = tuple(sorted(rng.sample(range(1, 80), rng.randint(1, 4))))
    alignment = rng.choice((1, 2, 3, 4, 8, 16, 32))
    va = rng.randint(0, 1 << 20)
    return length, sizes, alignment, va


@pytest.mark.parametrize("stage", STAGES)
def test_region_offsets_and_count_match_the_walked_grid(stage):
    rng = random.Random(stage)
    for _ in range(600):
        length, sizes, alignment, va = _random_case(rng)
        walked = list(co.region_offsets(length, sizes, alignment, stage, va))
        assert walked == _reference_offsets(length, sizes, alignment, stage, va)
        assert co.region_window_count(length, sizes, alignment, stage, va) == len(walked)


def test_windows_count_sums_the_regions():
    rng = random.Random(7)
    regions = [co.Region(i, rng.randint(0, 200), rng.randint(0, 1 << 16)) for i in range(40)]
    sizes, alignment = (16, 32), 8
    for stage in STAGES:
        walked = sum(1 for r in regions
                     for _w in co.region_offsets(r.length, sizes, alignment, stage, r.va))
        assert co.windows_count(regions, sizes, alignment, stage) == walked


def test_lazy_unique_windows_match_the_materialised_dedupe():
    rng = random.Random(11)
    base = 0x400000
    # A low-entropy memory, so many windows repeat and the dedupe has work to do.
    data = bytes(rng.choice(b"\x00\x00\x00\x01\xff") for _ in range(1 << 13))

    def read(va, size):
        return data[va - base:va - base + size]

    regions = [co.Region(i, rng.randint(0, 400), base + rng.randint(0, (1 << 13) - 400))
               for i in range(60)]
    for alignment in (1, 4, 8):
        for stage in (co.STAGE_RESIDUE, co.STAGE_COMPLETION):
            expected = co.unique_windows(co.windows_of(regions, (16, 32), alignment, stage, read))
            lazy = list(co.iter_unique_windows(regions, (16, 32), alignment, stage, read))
            assert lazy == expected
