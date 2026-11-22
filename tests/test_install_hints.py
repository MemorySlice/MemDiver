"""``core.install_hints`` data, pinned against ``pyproject.toml``.

The module exists so the install contract "moves in one edit when
``pyproject.toml`` changes" -- which only holds while its data still matches
``pyproject.toml``. These tests make that drift visible instead of letting a
hint keep describing a package as part of the base install after it moved
into an extra (as happened to ``frida-tools`` / ``memslicer``).
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from memdiver.core import install_hints
from memdiver.core.install_hints import (
    CAPTURE_BACKEND_HINT,
    CAPTURE_INSTALL_COMMAND,
    NATIVE_RUNTIMES,
    NO_OP_EXTRAS,
    OPTIONAL_EXTRAS,
    native_runtime_message,
)

ROOT = Path(__file__).resolve().parent.parent


def _project() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]


_DISTRIBUTION_NAME = re.compile(r"[A-Za-z0-9_.-]+")


def _names(requirements: list) -> set:
    """Lower-cased distribution names of PEP 508 requirement strings."""
    names = set()
    for requirement in requirements:
        match = _DISTRIBUTION_NAME.match(requirement)
        assert match, requirement
        names.add(match.group(0).lower())
    return names


def _is_meta_alias(requirements: list) -> bool:
    """``all`` / ``full``: groups that only re-reference other memdiver extras."""
    return all(req.startswith("memdiver[") for req in requirements)


def test_no_op_extras_are_exactly_the_empty_pyproject_groups():
    extras = _project()["optional-dependencies"]
    assert NO_OP_EXTRAS == {name for name, reqs in extras.items() if not reqs}


def test_optional_extras_are_exactly_the_installing_pyproject_groups():
    extras = _project()["optional-dependencies"]
    installing = {name for name, reqs in extras.items()
                  if reqs and not _is_meta_alias(reqs)}
    assert OPTIONAL_EXTRAS == installing


def test_capture_backends_ship_in_the_capture_extra_not_the_base_install():
    project = _project()
    capture = _names(project["optional-dependencies"]["capture"])
    assert {"frida-tools", "memslicer"} <= capture
    assert not capture & _names(project["dependencies"])
    assert "capture" in OPTIONAL_EXTRAS
    for distribution in capture:
        assert distribution in install_hints.__doc__, distribution
    assert "memdiver[capture]" in CAPTURE_INSTALL_COMMAND
    assert CAPTURE_INSTALL_COMMAND in CAPTURE_BACKEND_HINT


def test_frida_native_runtime_hint_names_the_capture_extra():
    frida = NATIVE_RUNTIMES["frida"]
    assert "`capture` extra" in frida
    assert "not the base install" in frida
    assert native_runtime_message("frida", "attach failed") == f"attach failed: {frida}"


def test_class_three_frida_and_lldb_hints_carry_no_pip_command():
    """pip cannot provide an attachable target or an OS debugger (class 3)."""
    for component in ("frida", "lldb"):
        assert "pip install" not in NATIVE_RUNTIMES[component], component
