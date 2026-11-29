#!/usr/bin/env python3
"""Generate the committed Windows segment-heap MSL runs for the windows_heap e2e spec.

Run from the repo root (or anywhere):

    python tests/e2e/fixtures/winheap_msl/generate.py

``expected.json`` names the secret of run 1 (``winheap_run_1.msl``), the
reference dump the spec reduces against.
"""

import json
import sys
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(OUT_DIR.parents[3]))

from tests.fixtures.generate_winheap_msl_fixtures import (  # noqa: E402
    SECRET_SIZE,
    secret_value,
    write_winheap_msl_runs,
)

N_RUNS = 3
REFERENCE_RUN = 1


def main() -> None:
    written = write_winheap_msl_runs(OUT_DIR, N_RUNS)
    expected = {"key_size": SECRET_SIZE,
                "secret_hex": secret_value(REFERENCE_RUN).hex()}
    (OUT_DIR / "expected.json").write_text(json.dumps(expected, indent=2) + "\n")
    print(f"wrote {len(written)} runs and expected.json to {OUT_DIR}")


if __name__ == "__main__":
    main()
