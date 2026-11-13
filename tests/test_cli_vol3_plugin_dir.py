"""``memdiver vol3 plugin-dir`` prints the bare path that ``vol -p "$(...)"`` needs.

Regression: the command used to print ``{"path": ...}`` JSON, so every documented
``vol -p "$(memdiver vol3 plugin-dir)"`` passed a JSON blob as ``-p`` and stock vol
silently listed zero MemDiver plugins.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from memdiver.app.tools_pipeline import vol3_plugin_dir

_BIN_DIR = Path(sys.executable).parent


def _cli(argv, capsys):
    from memdiver.cli import _build_parser, _cmd_vol3
    rc = _cmd_vol3(_build_parser().parse_args(["vol3", "plugin-dir", *argv]))
    return rc, capsys.readouterr().out


def _memdiver_argv() -> list:
    script = _BIN_DIR / "memdiver"
    return [str(script)] if script.exists() else [sys.executable, "-m", "memdiver.cli"]


def test_default_prints_exactly_the_bare_path(capsys):
    rc, out = _cli([], capsys)
    assert rc == 0
    assert out == vol3_plugin_dir()["path"] + "\n"
    path = Path(out.strip())
    assert path.is_absolute() and path.is_dir()
    assert (path / "linux" / "dmcrypt.py").is_file()


def test_json_flag_prints_the_library_payload(capsys):
    rc, out = _cli(["--json"], capsys)
    assert rc == 0 and json.loads(out) == vol3_plugin_dir()


def test_output_file_still_gets_the_json_payload(tmp_path, capsys):
    target = tmp_path / "pd.json"
    rc, out = _cli(["-o", str(target)], capsys)
    assert rc == 0 and json.loads(target.read_text()) == vol3_plugin_dir()


def test_library_payload_is_unchanged():
    assert set(vol3_plugin_dir()) == {"path"}


def test_vol_lists_memdiver_plugins_from_the_cli_output():
    vol = _BIN_DIR / "vol"
    if not vol.exists():
        pytest.skip("stock vol launcher not installed beside sys.executable")
    printed = subprocess.run(_memdiver_argv() + ["vol3", "plugin-dir"], capture_output=True,
                             text=True, timeout=120, check=True).stdout
    assert printed.count("\n") == 1 and not printed.lstrip().startswith("{")
    helped = subprocess.run([str(vol), "-p", printed.strip(), "-h"], capture_output=True,
                            text=True, timeout=300)
    listing = helped.stdout + helped.stderr
    assert "linux.dmcrypt" in listing and "memdiver.ssh" in listing
