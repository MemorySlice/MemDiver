"""Compare Volatility 3 plugin output with corpus ground truth.

Use a column specification to map plugin rows to claims in capture
sidecars. Report recall, unexplained rows, runtime, and exit status
per capture and launcher. REST and MCP use plugin names. Trusted
library or CLI callers can also select plugin files.
"""

from __future__ import annotations

import os
import re
import shutil
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from memdiver.core.service_errors import invalid_input, CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult
from memdiver.engine import vol3_subproc
from memdiver.engine.vol3_referee import (
    PluginTarget,
    RefereeInputError,
    RefereeSpec,
    Tree,
    lookup_builtin_spec,
    load_spec_file,
    parse_spec,
    referee_corpus,
    render_table,
)

DEFAULT_TIMEOUT_S = 900
STOCK_ENV = "MEMDIVER_VOL3_VOL"
ALT_ENV = "MEMDIVER_VOL3_ALT_VOL_PY"
_PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def _not_found(what: str, path: Any) -> CapabilityError:
    return CapabilityError(f"{what} not found: {path}", category=ErrorCategory.NOT_FOUND,
                           code="vol3.referee.not_found")


# -- plugin and spec ---------------------------------------------------------------


def _builtin_plugin_file(spec_raw: Optional[dict]) -> Optional[Path]:
    relative = (spec_raw or {}).get("plugin_file")
    return _PACKAGE_ROOT / relative if relative else None


def _plugin_file_target(path: Path, extra_dirs: Sequence[Path]) -> PluginTarget:
    if not path.is_file():
        raise _not_found("plugin file", path)
    try:
        name = _plugin_vol_name(path)
    except (OSError, ValueError) as exc:
        raise invalid_input(str(exc), "vol3.referee.bad_plugin") from exc
    return PluginTarget(name, (path.parent.resolve(), *extra_dirs))


_PLUGIN_CLASS = re.compile(r"^class\s+(\w+)\s*\([^)\n]*PluginInterface", re.M)


def _plugin_vol_name(path: Path) -> str:
    """Find the plugin interface class and return its qualified name.

    If no matching class declaration is found, use the generic
    plugin-name resolver.
    """
    match = _PLUGIN_CLASS.search(path.read_text())
    return f"{path.stem}.{match.group(1)}" if match else vol3_subproc.plugin_module_name(path)


def _resolve_target(plugin: str, plugin_dirs: Sequence[str], allow_files: bool) -> PluginTarget:
    """Resolve a plugin name or an explicitly allowed plugin file."""
    from memdiver.app.vol3_synth import vol3_plugin_dir

    if not plugin or not str(plugin).strip():
        raise invalid_input("plugin is required (a vol plugin name or a plugin file)",
                       "vol3.referee.plugin_required")
    memdiver_dir = Path(vol3_plugin_dir()["path"])
    extras = [Path(d).expanduser().resolve() for d in plugin_dirs or ()]
    as_path = Path(plugin).expanduser()
    if plugin.endswith(".py") or as_path.is_file():
        if not allow_files:
            raise invalid_input("a plugin FILE is imported and run by vol; this surface takes plugin "
                           "NAMES only (use the CLI for a file)", "vol3.referee.plugin_file")
        return _plugin_file_target(as_path, [memdiver_dir, *extras])
    builtin_file = _builtin_plugin_file(lookup_builtin_spec(plugin))
    if builtin_file is not None:
        return PluginTarget(plugin, (_plugin_file_target(builtin_file, [memdiver_dir]).plugin_dirs))
    return PluginTarget(plugin, (memdiver_dir, *extras))


def _spec_from_text(text: str) -> dict:
    """Read a built-in referee specification or load it from a file."""
    builtin = lookup_builtin_spec(text)
    if builtin is not None:
        return builtin
    path = Path(text).expanduser()
    if not path.is_file():
        raise _not_found("spec (neither a built-in plugin name nor a file)", text)
    return load_spec_file(path)


def _resolve_spec(spec: Any, target: PluginTarget, plugin: str) -> RefereeSpec:
    try:
        if spec is None:
            raw = lookup_builtin_spec(plugin) or lookup_builtin_spec(target.name)
            if raw is None:
                raise invalid_input(f"no built-in referee spec for {plugin!r}; pass a spec "
                               "(a column spec dict, a .json/.toml file, or a built-in name)",
                               "vol3.referee.no_spec")
        else:
            raw = spec if isinstance(spec, dict) else _spec_from_text(str(spec))
        return parse_spec(raw)
    except RefereeInputError as exc:
        raise invalid_input(str(exc), "vol3.referee.bad_spec") from exc


# -- vol trees ---------------------------------------------------------------------


def _launcher_for(item: Any, vol_python: Optional[str]) -> Any:
    """Resolve a launcher object or executable path."""
    if isinstance(item, vol3_subproc.Vol3Launcher):
        return item
    path = str(item)
    python = vol_python or os.environ.get(vol3_subproc.VOL3_PYTHON_ENV) or sys.executable
    return vol3_subproc.resolve_launcher(vol_bin=path, vol_python=python if path.endswith(".py") else vol_python)


def _stock_choice() -> Optional[str]:
    configured = os.environ.get(STOCK_ENV) or os.environ.get(vol3_subproc.VOL3_BIN_ENV)
    beside = Path(sys.executable).with_name("vol")
    return configured or (str(beside) if beside.is_file() else shutil.which("vol"))


def _stock_tree(vol_python: Optional[str]) -> Tuple[str, Any]:
    choice = _stock_choice()
    launcher = _launcher_for(choice, vol_python) if choice else None
    if launcher is None:
        raise CapabilityError(
            "referee needs a stock vol launcher: " + vol3_subproc.launcher_report(vol_python=vol_python),
            category=ErrorCategory.UNSUPPORTED, code="vol3.referee.no_launcher")
    return "stock", launcher


def _alt_tree(alt_vol: Optional[str], vol_python: Optional[str]) -> Optional[Tuple[str, Any]]:
    """Resolve the optional alternative launcher.

    An explicit launcher must resolve. Ignore an unavailable environment
    default.
    """
    chosen = alt_vol or os.environ.get(ALT_ENV, "")
    if not chosen or (not alt_vol and not Path(chosen).is_file()):
        return None
    launcher = _launcher_for(chosen, vol_python)
    if launcher is None:
        raise _not_found("alternative vol tree", chosen)
    return "alt", launcher


def _explicit_trees(vol_trees: Sequence[Any], vol_python: Optional[str]) -> List[Tuple[str, Any]]:
    names = ["stock", "alt"]
    trees: List[Tuple[str, Any]] = []
    for index, item in enumerate(vol_trees):
        launcher = _launcher_for(item, vol_python)
        if launcher is None:
            raise _not_found("vol tree", item)
        trees.append((names[index] if index < len(names) else f"tree{index + 1}", launcher))
    return trees


def _resolve_trees(vol_trees: Optional[Sequence[Any]], alt_vol: Optional[str],
                   vol_python: Optional[str]) -> List[Tree]:
    pairs = _explicit_trees(vol_trees, vol_python) if vol_trees else [_stock_tree(vol_python)]
    alt = None if vol_trees and not alt_vol else _alt_tree(alt_vol, vol_python)
    if alt is not None:
        pairs = [p for p in pairs if p[0] != "alt"] + [alt]
    return [Tree(name, launcher) for name, launcher in pairs]


# -- producer ----------------------------------------------------------------------


def referee_result(plugin: str, corpus: str, spec: Any = None,
                   vol_trees: Optional[Sequence[Any]] = None,
                   pid_filter: Optional[Sequence[int]] = None, timeout: float = DEFAULT_TIMEOUT_S,
                   *, capture_filter: Optional[Sequence[str]] = None,
                   max_captures: Optional[int] = None, plugin_dirs: Optional[Sequence[str]] = None,
                   alt_vol: Optional[str] = None, vol_python: Optional[str] = None,
                   allow_plugin_files: bool = False,
                   workers: Optional[int] = None) -> ServiceResult:
    """Score a plugin on selected corpus captures and launchers.

    Supply a built-in specification, a specification file, or a mapping.
    Use capture and PID filters to select the inputs. The timeout applies
    to each plugin run. Set *max_captures* and *workers* to limit the
    capture count and concurrent runs.

    Return per-capture comparison rows, per-launcher summaries, skipped
    captures, and a text table. Plugin failures and timeouts appear in
    the results. Invalid setup raises a capability error.
    """
    if timeout is None or timeout <= 0:
        raise invalid_input("timeout must be positive", "vol3.referee.timeout")
    target = _resolve_target(plugin, plugin_dirs or (), allow_plugin_files)
    resolved = _resolve_spec(spec, target, plugin)
    trees = _resolve_trees(vol_trees, alt_vol, vol_python)
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory(prefix="memdiver_referee_") as work:
            payload = referee_corpus(
                target, resolved, Path(corpus).expanduser(), trees, Path(work),
                pid_filter=list(pid_filter or ()), capture_filter=list(capture_filter or ()),
                timeout=timeout, max_captures=max_captures, workers=workers)
    except RefereeInputError as exc:
        raise invalid_input(str(exc), "vol3.referee.bad_request") from exc
    payload.update(
        ok=all(r["ok"] for r in payload["captures"]), claims=[c.name for c in resolved.claims],
        launchers={t.name: t.launcher.describe() for t in trees},
        table="\n".join(render_table(payload)), elapsed_s=round(time.monotonic() - started, 3))
    return ServiceResult.ok(payload)
