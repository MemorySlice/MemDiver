#!/usr/bin/env python3
"""Old name of ``scripts/fetch_reference_corpus.py``, kept so existing commands work.

Runs and re-exports ``fetch_reference_corpus`` unchanged.
"""

import runpy
import sys
from pathlib import Path

_TARGET = Path(__file__).with_name("fetch_reference_corpus.py")
globals().update(
    {k: v for k, v in runpy.run_path(str(_TARGET), run_name="_fetch_reference_corpus").items()
     if not k.startswith("__")}
)

if __name__ == "__main__":
    sys.exit(main())  # noqa: F821 - defined by the re-export above
