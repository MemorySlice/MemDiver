#!/usr/bin/env python3
"""Generate the committed escalation-verdict e2e fixture (four cases x four raw dumps).

The ``pipeline-escalation-verdicts`` Playwright spec runs each case through the
web UI and asserts the rendered verdict; the case definitions (dump keys, oracle,
reduce floor) live in ``tests/_escalation_verdict_fixtures.py`` so the backend
test ``tests/test_pipeline_escalation_verdicts.py`` proves the same verdicts from
the same bytes. Layout written here::

    <case>/dump_0.bin .. dump_3.bin   (1 KiB raw dumps; dump_0 is the reference)
    <case>/oracle.py                  (the Shape-1 oracle the spec uploads)

Deterministic + re-runnable (seeded). Run from the repo root:

    python tests/e2e/fixtures/escalation/generate.py
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
sys.path.insert(0, str(REPO_ROOT))

from tests._escalation_verdict_fixtures import (  # noqa: E402
    VERDICT_CASES,
    write_dumps,
    write_oracle,
)


def main() -> None:
    for case in VERDICT_CASES:
        out = HERE / case.name
        write_dumps(case, out)
        write_oracle(case, out)
        print(f"{case.name}: {case.verdict} -> {out}")


if __name__ == "__main__":
    main()
