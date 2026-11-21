"""Deterministic inputs that make a REAL pipeline run end with each escalation verdict.

Shared by ``tests/test_pipeline_escalation_verdicts.py`` (backend, ``run_pipeline``
inline) and ``tests/e2e/fixtures/escalation/generate.py`` (the committed dumps the
``pipeline-escalation-verdicts`` Playwright spec runs through the web UI), so the
two can never drift apart. Built on ``tests/test_pipeline_runner._make_raw_dump``:
1 KiB raw dumps, the 32-byte key window at offset 256, dump 0 is the reference.

Every case opts into ``escalate`` and makes brute-force miss, so the escalation
stage runs and its verdict is the run's verdict:

* ``recovered``  -- the key window alternates ``KEY`` / ``KEY+128`` across the four
  dumps: per-byte variance exactly 64**2 = 4096 >= the shipped floor 3000, so the
  default floor's candidate set contains it. Brute-force reduces at
  ``min_variance=20000`` (above any byte's possible 4-dump variance), finds no
  candidate, and the floor-free escalation finds the key inside the default set.
* ``floor_too_high`` -- the existing diluted fixture: dumps 1..3 hold ``KEY+113``,
  per-byte variance 3*113**2/16 ~ 2394 < 3000; brute-force at the default floor
  misses it and the escalation finds it below the floor (tier ``phi0``).
* ``absent``     -- the usual random-key dumps and an oracle that rejects every
  candidate: the escalation sweeps the whole maximal set without a hit.
* ``inconclusive`` -- an oracle that accepts everything and a reduce that leaves
  brute-force no candidate: the escalation's oracle self-test sees random
  buffers accepted, so it refuses to call a no-hit ABSENT (reason ``oracle``).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

import numpy as np

from tests.test_pipeline_runner import DILUTED_DELTA, KEY_BYTES, _make_raw_dump

NUM_DUMPS = 4

ORACLE_MATCH = (
    "KEY = bytes(range(32))\n"
    "def verify(candidate):\n"
    "    return candidate == KEY\n"
)
ORACLE_NEVER = "def verify(candidate):\n    return False\n"
ORACLE_ALWAYS = "def verify(candidate):\n    return True\n"

#: Above any per-byte population variance four byte values can reach (127.5**2).
NO_CANDIDATE_FLOOR = 20000.0
DEFAULT_FLOOR = 3000.0


def reduce_kwargs(min_variance: float) -> Dict[str, Any]:
    return {
        "min_variance": min_variance, "entropy_window": 16, "entropy_threshold": 3.5,
        "min_region": 8, "alignment": 8, "block_size": 16,
    }


@dataclass(frozen=True)
class VerdictCase:
    name: str
    verdict: str
    keys: str            # "flip" | "diluted" | "random"
    oracle_source: str
    min_variance: float


VERDICT_CASES = (
    VerdictCase("recovered", "RECOVERED", "flip", ORACLE_MATCH, NO_CANDIDATE_FLOOR),
    VerdictCase("floor_too_high", "FLOOR_WAS_TOO_HIGH", "diluted", ORACLE_MATCH,
                DEFAULT_FLOOR),
    VerdictCase("absent", "ABSENT", "random", ORACLE_NEVER, DEFAULT_FLOOR),
    VerdictCase("inconclusive", "INCONCLUSIVE", "random", ORACLE_ALWAYS,
                NO_CANDIDATE_FLOOR),
)


def _shift(delta: int) -> bytes:
    return bytes((b + delta) & 0xFF for b in KEY_BYTES)


def _key_window(keys: str, index: int) -> bytes:
    if index == 0:
        return KEY_BYTES
    if keys == "flip":
        return KEY_BYTES if index % 2 == 0 else _shift(128)
    if keys == "diluted":
        return _shift(DILUTED_DELTA)
    return bytes(np.random.default_rng(1000 + index).integers(0, 256, 32, dtype=np.uint8))


def write_dumps(case: VerdictCase, directory: Path) -> List[str]:
    """Write the case's four raw dumps into *directory*; returns their paths."""
    directory.mkdir(parents=True, exist_ok=True)
    paths: List[str] = []
    for index in range(NUM_DUMPS):
        seed = 0 if index == 0 else 1000 + index
        path = directory / f"dump_{index}.bin"
        path.write_bytes(_make_raw_dump(seed=seed, key_bytes=_key_window(case.keys, index)))
        paths.append(str(path))
    return paths


def write_oracle(case: VerdictCase, directory: Path) -> Path:
    """Write the case's Shape-1 oracle (owner-only, as the loader requires)."""
    path = directory / "oracle.py"
    path.write_text(case.oracle_source)
    os.chmod(path, 0o600)
    return path
