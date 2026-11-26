"""Build deterministic inputs for the four pipeline escalation verdicts.

The backend and browser tests share 1 KiB raw dumps, with a 32-byte
key window at offset 256 in the reference. Each case enables escalation
and makes the initial verification miss.

* ``recovered`` uses a key-window variance of 4,096 with a deliberately
  restrictive initial reduction. Escalation reaches the default tier.
* ``floor_too_high`` uses a key-window variance below the default floor.
  Escalation recovers the key in the lower tier.
* ``absent`` uses an oracle that rejects every candidate.
* ``inconclusive`` uses an oracle that also accepts random controls,
  which prevents a reliable absence verdict.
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
