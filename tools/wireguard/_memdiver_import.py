"""Make ``memdiver`` importable for the tools/wireguard/ wrapper script.

The wrappers always run the MemDiver of the checkout they ship in. An
editable install of this checkout is used as it is. Another MemDiver (an
older ``pip install memdiver``, another checkout) is not imported: a bare
checkout is not importable as ``memdiver`` (the repository root is the
package itself, and its folder name is not ``memdiver``), so the package is
loaded from the repository root. ``run()`` is the whole body of a wrapper
script.
"""

from __future__ import annotations

import importlib
import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def ensure_memdiver() -> None:
    """Import ``memdiver`` from this checkout, also when another MemDiver is installed."""
    if is_this_checkout(importlib.util.find_spec("memdiver")):
        importlib.import_module("memdiver")
        return
    _forget_other_memdiver()
    _load_from_checkout()


def is_this_checkout(spec) -> bool:
    """Does the import spec of ``memdiver`` point at the package of this checkout?"""
    origin = getattr(spec, "origin", None)
    return bool(origin) and Path(origin).resolve() == REPO_ROOT / "__init__.py"


def run(module_name: str) -> int:
    """Import ``memdiver``, then run ``main()`` of the ``memdiver`` module ``module_name``."""
    ensure_memdiver()
    return importlib.import_module(module_name).main()


def _forget_other_memdiver() -> None:
    """Drop an already imported MemDiver of another location."""
    for name in [name for name in sys.modules if name == "memdiver" or name.startswith("memdiver.")]:
        del sys.modules[name]


def _load_from_checkout() -> None:
    spec = importlib.util.spec_from_file_location(
        "memdiver", REPO_ROOT / "__init__.py", submodule_search_locations=[str(REPO_ROOT)])
    module = importlib.util.module_from_spec(spec)
    sys.modules["memdiver"] = module
    try:
        spec.loader.exec_module(module)
    except BaseException:
        del sys.modules["memdiver"]
        raise
