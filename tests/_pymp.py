"""Check that worker shutdown removes its multiprocessing socket directories.

Record the temporary directories before the test. Compare that
baseline with the directories that remain after shutdown so unrelated
manager processes do not affect the result. Poll until cleanup
finishes or the deadline expires.
"""

from __future__ import annotations

import os
import tempfile
import time
from glob import glob

# One deadline and one poll interval for every call site. These used to be
# copy-pasted per file and had already drifted to 5.0/10.0/10.0/20.0 seconds
# with three different clocks -- the shape that flakes one test on a loaded CI
# box while its three twins pass.
PYMP_SETTLE_TIMEOUT_S = 15.0
PYMP_POLL_S = 0.1


def pymp_dirs() -> set[str]:
    """Live ``pymp-*`` temp dirs -- one per multiprocessing Manager server."""
    return set(glob(os.path.join(tempfile.gettempdir(), "pymp-*")))


def assert_no_new_pymp_dirs(
    before: set[str], timeout: float = PYMP_SETTLE_TIMEOUT_S
) -> None:
    """Poll until no ``pymp-*`` dir exists that was absent in ``before``."""
    deadline = time.monotonic() + timeout
    leaked = pymp_dirs() - before
    while leaked and time.monotonic() < deadline:
        time.sleep(PYMP_POLL_S)
        leaked = pymp_dirs() - before
    assert not leaked, f"leaked Manager temp dirs: {sorted(leaked)}"
