"""Run a Volatility 3 plugin by name on the image behind a ``.mdview``.

A kernel or process view names a memory image and the ISF profile it was
opened with. :func:`vol3_exec_view_result` turns that into one stock ``vol``
run: it reads the descriptor, re-checks the image and ISF against the read
sandbox (a descriptor may point anywhere), lays the ISF out in a server-owned
``vol -s`` directory under ``<memdiver home>/cache/isf/symdirs/``, adds the
view's ``--pid`` when the plugin takes one, and delegates to
:func:`memdiver.app.tools_vol3_dev.vol3_exec_result` (which keeps the global
option refusal, the compressed-capture refusal and the automatic
``-p memdiver/vol3plugins``).

:func:`vol3_plugin_catalog_result` lists what such a run can start: the stock
Volatility plugins (run in-process by ``vol3 run``) plus the MemDiver and case
plugins (run as a ``vol`` subprocess). The MemDiver and case plugins are read
as syntax trees and never imported.

A run without ``out_dir`` gets its own export directory
(:mod:`memdiver.app.vol3_exports`); the payload's ``exports`` lists the files it wrote.

Refusals (``CapabilityError`` codes): ``vol3.exec_view.not_a_view`` (400),
``vol3.exec_view.no_profile`` (400), ``vol3.exec.ambiguous_plugin`` (400), ``image_not_found`` (404),
``isf_not_found`` (404) and the shared ``path.outside_sandbox`` (403).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, cast

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult

from memdiver.engine.vol3_plugin_scan import PID_ARGUMENTS, ScannedPlugin

from . import view_admission, vol3_exports
from .tools_vol3_dev import DEFAULT_EXEC_MAX_ROWS, DEFAULT_EXEC_TIMEOUT_S, vol3_exec_result

_PID_FLAGS = tuple(f"--{name}" for name in PID_ARGUMENTS)
NOT_A_VIEW = "vol3.exec_view.not_a_view"
NO_PROFILE = "vol3.exec_view.no_profile"
AMBIGUOUS_PLUGIN = "vol3.exec.ambiguous_plugin"
#: The codes sibling image routes already use for the same two failures.
IMAGE_NOT_FOUND = view_admission.IMAGE_NOT_FOUND
ISF_NOT_FOUND = view_admission.ISF_NOT_FOUND
#: ``symbol_source`` values: the server laid the view's ISF out, or the caller gave ``-s``.
SYMBOLS_FROM_VIEW = "view_profile"
SYMBOLS_FROM_OVERRIDE = "override"
RUNNER_INPROCESS = "inprocess"
RUNNER_SUBPROCESS = "subprocess"


@dataclass(frozen=True)
class ViewTarget:
    """What a ``.mdview`` resolves to for a ``vol`` run."""

    view_path: Path
    image: Path
    isf: Path
    os_family: Optional[str]
    pid: Optional[int]


def _refusal(message: str, code: str, category: ErrorCategory,
             status: Optional[int] = None) -> CapabilityError:
    return CapabilityError(message, category=category, code=code, status=status)


def _read_view(view_path: str, roots: Sequence[Path] = ()) -> "tuple[Path, Any]":
    """``(path, descriptor)``; a file without the view magic line is ``not_a_view``.

    A non-empty *roots* admits *view_path* itself first, so a path outside them is
    refused the same way whether or not it exists.
    """
    from memdiver.core.image.view_descriptor import (MAGIC_BYTES, is_view_descriptor,
                                                     read_view_descriptor)
    from memdiver.core.service_errors import require_file

    if roots:
        view_path = str(_sandbox_admitter(roots)(Path(view_path), "view descriptor"))
    path = require_file(view_path, param="view_path", label="view descriptor",
                        code="view_not_found")
    with open(path, "rb") as handle:  # never read a multi-GB image as text
        header = handle.read(len(MAGIC_BYTES))
    if not is_view_descriptor(header):
        raise _refusal(f"{path} is not a .mdview view descriptor", NOT_A_VIEW,
                       ErrorCategory.INVALID_INPUT)
    try:
        return read_view_descriptor(str(path))
    except CapabilityError as exc:
        if exc.code != "invalid_view_descriptor":
            raise
        raise _refusal(exc.message, NOT_A_VIEW, ErrorCategory.INVALID_INPUT) from exc


def _sandbox_admitter(roots: Sequence[Path]) -> view_admission.LabelledAdmitter:
    """Admit a view's file under *roots* (empty: no sandbox), naming which file a refusal is about."""
    from memdiver.core.path_sandbox import admit, path_denial

    def admit_file(path: Path, what: str) -> Path:
        try:
            return admit(path.resolve(), list(roots))
        except CapabilityError as exc:  # the shared 403 ``path.outside_sandbox``, told which file
            raise path_denial(f"the view's {what}: {exc.message}") from None
    return admit_file


def _resolve_view_target(view_path: str, read_roots: Optional[Sequence[Path]] = None) -> ViewTarget:
    """The image, ISF, OS family and pid of a view, each checked before use.

    *read_roots* are the caller's admitted read roots (empty or ``None``: no
    sandbox). The sandbox check runs before the existence check, so a refusal
    never tells whether a file outside the roots exists.
    """
    from memdiver.core.image.isf_os import isf_os_family

    path, descriptor = _read_view(view_path, list(read_roots or ()))
    if descriptor.isf_path(path) is None:
        raise _refusal(f"{path} has no ISF profile; reopen the view with a profile "
                       "(memdiver image open / image profile)", NO_PROFILE,
                       ErrorCategory.INVALID_INPUT)
    image, isf = view_admission.admit_view_target(
        path, descriptor, _sandbox_admitter(list(read_roots or ())))
    profile = cast(Path, isf)  # a view without a profile was refused above
    return ViewTarget(path.resolve(), image, profile, isf_os_family(profile), descriptor.pid)


def _view_symbol_dir(isf: Path, os_family: Optional[str]) -> Path:
    """A server-owned ``vol -s`` directory holding a link to *isf* (idempotent).

    ``<memdiver home>/cache/isf/symdirs/<sha256 of path + mtime>/``: a changed
    ISF gets a new directory. A Windows ISF uses vol's PDB lookup layout.
    """
    from memdiver.core.constants import memdiver_home
    from memdiver.core.image.isf_os import isf_symbol_dir_for

    key = hashlib.sha256(f"{isf}\0{isf.stat().st_mtime_ns}".encode("utf-8")).hexdigest()
    work = memdiver_home() / "cache" / "isf" / "symdirs" / key
    try:
        return isf_symbol_dir_for(isf, work, os_family)
    except ValueError as exc:
        raise _refusal(str(exc), NO_PROFILE, ErrorCategory.INVALID_INPUT) from exc


def _bundled_plugin_dir() -> Path:
    from .vol3_synth import vol3_plugin_dir

    return Path(vol3_plugin_dir()["path"])


def _plugin_pool(plugin_dirs: Sequence[Any]) -> List[ScannedPlugin]:
    """Every MemDiver / case plugin of the bundled tree and *plugin_dirs* (syntax only, read once)."""
    from memdiver.engine.vol3_plugin_scan import scan_plugin_dir

    return [p for directory in [_bundled_plugin_dir(), *(Path(d) for d in plugin_dirs)]
            for p in scan_plugin_dir(directory)]


def _stock_pid_argument(plugin: str, os_family: Optional[str]) -> Optional[str]:
    """The pid argument of a stock Volatility plugin, else ``None`` (also when unknown)."""
    from memdiver.app.tools_vol3 import _pid_argument
    from memdiver.engine import vol3_runner

    try:
        return _pid_argument(vol3_runner.resolve_plugin(plugin, os_family or "linux"))
    except (CapabilityError, ImportError):
        return None


def _plugin_pid_argument(plugin: str, pool: Sequence[ScannedPlugin],
                         os_family: Optional[str] = None) -> Optional[str]:
    """The ``--pid``-style list argument *plugin* declares, else ``None``.

    MemDiver and case plugins (*pool*) were read as syntax trees; a stock plugin is
    looked up in the in-process Volatility catalogue. An unknown plugin gets ``None``.
    """
    from memdiver.engine.vol3_plugin_scan import find_plugin

    match = find_plugin(plugin, pool)
    return match.pid_argument if match is not None else _stock_pid_argument(plugin, os_family)


def _scoped_args(target: ViewTarget, plugin: str, args: Sequence[Any],
                 pool: Sequence[ScannedPlugin]) -> "tuple[List[str], Optional[str]]":
    """*args* plus ``--<pid argument> <pid>`` for a process view, and the flag added.

    Nothing is added for a kernel view, when *args* already filter by pid, or
    when the plugin declares no pid list argument (vol would reject the flag).
    """
    from memdiver.engine.vol3_subproc import has_flag

    values = [str(a) for a in args or ()]
    if target.pid is None or has_flag(values, _PID_FLAGS):
        return values, None
    argument = _plugin_pid_argument(plugin, pool, target.os_family)
    if argument is None:
        return values, None
    flag = f"--{argument}"
    return [*values, flag, str(target.pid)], flag


def _view_facts(target: ViewTarget, symbol_source: str, pid_flag: Optional[str]) -> Dict[str, Any]:
    return {"view_path": str(target.view_path), "image_path": str(target.image),
            "isf": str(target.isf), "os_family": target.os_family,
            "symbol_source": symbol_source, "pid": target.pid, "pid_flag": pid_flag}


def _checked_plugin_dirs(plugin_dirs: Sequence[Any]) -> List[Path]:
    """The caller's ``-p`` directories, refused (missing, ``;``, history) BEFORE any scan."""
    from .tools_vol3_dev import _exec_dirs

    return _exec_dirs(list(plugin_dirs or ()), "plugin directory", plugin_dirs=True)


def _check_plugin_unambiguous(plugin: str, pool: Sequence[ScannedPlugin]) -> None:
    """Refuse a name that matches several MemDiver / case plugins of *pool*, as ``vol`` would."""
    from memdiver.core.service_errors import invalid_input
    from memdiver.engine.vol3_plugin_scan import matching_plugins

    names = sorted({p.name for p in matching_plugins(plugin, pool)})
    if len(names) > 1:
        raise invalid_input(f"plugin {plugin!r} matches several plugins ({', '.join(names)}); "
                            "use the full name, e.g. " + names[0], AMBIGUOUS_PLUGIN)


def _check_plugin_name(plugin: str) -> None:
    from memdiver.core.service_errors import invalid_input
    from memdiver.engine.vol3_subproc import is_plugin_name

    if not is_plugin_name(plugin):
        raise invalid_input(f"not a vol plugin name: {plugin!r} (e.g. linux.dmcrypt)",
                            "vol3.exec.plugin_required")


@dataclass(frozen=True)
class _ValidatedRun:
    """The inputs both :func:`preflight_exec_view` and the run itself check first."""

    target: ViewTarget
    plugin_dirs: List[Path]
    pool: List[ScannedPlugin]


def _validated_run(plugin: str, view_path: str, plugin_dirs: Sequence[str],
                   case_dir: Optional[str], read_roots: Optional[Sequence[Path]],
                   check_target: Optional[Callable[[ViewTarget], None]] = None) -> _ValidatedRun:
    """The refusals every run shares, in order: plugin name, view, ``-p`` dirs, ambiguity.

    *check_target* runs right after the view resolves (a refusal that needs the image).
    The plugin directories are scanned once, here, and the scan travels with the result.
    """
    _check_plugin_name(plugin)
    target = _resolve_view_target(view_path, read_roots)
    if check_target is not None:
        check_target(target)
    dirs = _with_case_plugins(_checked_plugin_dirs(plugin_dirs), case_dir)
    pool = _plugin_pool(dirs)
    _check_plugin_unambiguous(plugin, pool)
    return _ValidatedRun(target, dirs, pool)


def _refuse_compressed(target: ViewTarget) -> None:
    from .composition import refuse_compressed_capture

    refuse_compressed_capture(target.image, "vol3.exec.compressed_capture")


def preflight_exec_view(plugin: str, view_path: str, *, args: Sequence[Any] = (),
                        symbol_dirs: Sequence[str] = (), plugin_dirs: Sequence[str] = (),
                        vol_bin: Optional[str] = None, vol_python: Optional[str] = None,
                        read_roots: Optional[Sequence[Path]] = None,
                        case_dir: Optional[str] = None) -> None:
    """Raise the refusals of :func:`vol3_exec_view_result` that need no ``vol`` run.

    A surface that submits the run as a background job calls this first, so a
    malformed plugin name, a bad view, a missing image or ISF, a compressed
    capture, a bad ``-p`` / ``-s`` directory, a *case_dir* that is not a case, a vol
    global option in *args* or a missing launcher is answered at once instead of as
    a failed job.
    """
    from memdiver.engine.vol3_subproc import refuse_global_options

    from .tools_vol3_dev import _exec_dirs, require_launcher

    _validated_run(plugin, view_path, plugin_dirs, case_dir, read_roots, _refuse_compressed)
    _exec_dirs(list(symbol_dirs or ()), "symbol directory", plugin_dirs=False)
    try:
        refuse_global_options([str(a) for a in args or ()])
    except ValueError as exc:
        raise CapabilityError(str(exc), category=ErrorCategory.INVALID_INPUT,
                              code="vol3.exec.global_option") from exc
    require_launcher(vol_bin, vol_python, purpose="vol3 exec", code="vol3.exec.no_launcher")


def vol3_exec_view_result(plugin: str, view_path: str, *, args: Optional[List[str]] = None,
                          symbol_dirs: Sequence[str] = (), plugin_dirs: Sequence[str] = (),
                          timeout_s: int = DEFAULT_EXEC_TIMEOUT_S,
                          max_rows: int = DEFAULT_EXEC_MAX_ROWS,
                          vol_bin: Optional[str] = None, vol_python: Optional[str] = None,
                          out_dir: Optional[str] = None,
                          include_memdiver_plugins: bool = True,
                          read_roots: Optional[Sequence[Path]] = None,
                          case_dir: Optional[str] = None) -> ServiceResult:
    """Run *plugin* under stock ``vol`` on the image of the ``.mdview`` at *view_path*.

    The view's ISF becomes the ``-s`` directory unless *symbol_dirs* overrides
    it. A process view adds ``--pid <pid>`` when the plugin declares a pid
    list argument and *args* hold no pid filter. *read_roots* are the caller's
    read-sandbox roots for the image and ISF the descriptor names (REST and MCP
    pass theirs; ``None``: no sandbox). *case_dir* adds the case's registered
    plugins (the catalogue's ``case`` group) to ``-p``. The payload is
    :func:`~memdiver.app.tools_vol3_dev.vol3_exec_result`'s plus ``view``:
    ``{view_path, image_path, isf, os_family, symbol_source, pid, pid_flag}``.
    """
    checked = _validated_run(plugin, view_path, plugin_dirs, case_dir, read_roots)
    target, dirs = checked.target, checked.plugin_dirs
    override = [str(d) for d in symbol_dirs or ()]
    symbols = override or [str(_view_symbol_dir(target.isf, target.os_family))]
    final_args, pid_flag = _scoped_args(target, plugin, args or [], checked.pool)
    run_id, run_dir = (None, None) if out_dir else vol3_exports.new_export_run()
    try:
        result = vol3_exec_result(
            plugin, str(target.image), resolved_image=target.image, plugin_dirs=dirs,
            symbol_dirs=symbols, args=final_args,
            include_memdiver_plugins=include_memdiver_plugins, timeout_s=timeout_s,
            max_rows=max_rows, vol_bin=vol_bin, vol_python=vol_python,
            out_dir=out_dir or str(run_dir))
    except BaseException:
        if run_dir is not None:
            vol3_exports.finish_export_run(run_dir)
            vol3_exports.discard_if_empty(run_dir)
        raise
    source = SYMBOLS_FROM_OVERRIDE if override else SYMBOLS_FROM_VIEW
    exports = _run_exports(run_id, run_dir)
    payload = {**result.payload, "exports": exports, "view": _view_facts(target, source, pid_flag)}
    if run_dir is not None and not exports:
        payload["out_dir"] = None  # the empty server-owned directory is gone
    return ServiceResult.ok(payload)


def _run_exports(run_id: Optional[str], run_dir: Optional[Path]) -> List[Dict[str, Any]]:
    """The downloadable files of a server-owned export directory (none for a caller's ``out_dir``)."""
    if run_dir is None or run_id is None:
        return []
    vol3_exports.finish_export_run(run_dir)
    exports = vol3_exports.list_exports(run_id, run_dir)
    vol3_exports.discard_if_empty(run_dir)
    return exports


# -- catalogue: what a view can run ------------------------------------------------

def _catalog_target(view_path: Optional[str], os_family: str,
                    roots: Sequence[Path]) -> "tuple[str, bool]":
    """``(os family, is .msl)`` of the listing's target (its ISF admitted before it is read)."""
    if not view_path:
        return os_family, False
    if str(view_path).lower().endswith(".msl"):
        return os_family, True
    from memdiver.core.image.isf_os import isf_os_family

    path, descriptor = _read_view(view_path, roots)
    isf = descriptor.isf_path(path)
    if isf is None:
        return os_family, False
    isf = _sandbox_admitter(roots)(isf, "ISF profile")
    family = isf_os_family(isf) if isf.is_file() else None
    return family or os_family, False


def _scanned_entries(directory: Optional[Path], source: str, family: str,
                     is_msl: bool) -> List[Dict[str, Any]]:
    from memdiver.engine.vol3_plugin_scan import scan_plugin_dir

    if directory is None:
        return []
    wanted = "msl" if is_msl else family
    return [{**p.to_dict(), "runner": RUNNER_SUBPROCESS, "source": source}
            for p in scan_plugin_dir(directory) if wanted in p.os_families]


def _with_case_plugins(dirs: List[Path], case_dir: Optional[str]) -> List[Path]:
    """*dirs* plus the case's registered-plugin directory (server-owned), when the case has one."""
    found = _case_plugin_dir(case_dir) if case_dir else None
    return dirs if found is None or found in dirs else [*dirs, found]


def _case_plugin_dir(case_dir: Optional[str]) -> Optional[Path]:
    from memdiver.analysis.case import existing_case_dir

    from .tools_vol3_sources import _synthesized_plugin_dir

    case = existing_case_dir(case_dir)
    found = _synthesized_plugin_dir(case) if case else None
    return Path(found) if found else None


def vol3_plugin_catalog_result(os_family: str = "linux", *, view_path: Optional[str] = None,
                               case_dir: Optional[str] = None,
                               read_roots: Optional[Sequence[Path]] = None) -> ServiceResult:
    """Every plugin a target can run, each with ``runner`` and ``source``.

    ``source`` is ``volatility3`` (stock, ``runner: inprocess``), ``memdiver``
    (the bundled ``vol3plugins``) or ``case`` (``<case>/vol3/plugins``), both
    ``runner: subprocess``. With *view_path* the OS family comes from the view's
    ISF; ``msl.*`` plugins are listed only for an ``.msl`` target. MemDiver and
    case plugins are read as syntax trees and never imported.
    """
    from .tools_vol3 import vol3_plugins_result

    family, is_msl = _catalog_target(view_path, os_family, list(read_roots or ()))
    stock = [{**p, "runner": RUNNER_INPROCESS, "source": "volatility3"}
             for p in vol3_plugins_result(family).payload["plugins"]]
    plugins = (stock + _scanned_entries(_bundled_plugin_dir(), "memdiver", family, is_msl)
               + _scanned_entries(_case_plugin_dir(case_dir), "case", family, is_msl))
    return ServiceResult.ok({"os_family": family, "target": "msl" if is_msl else "image",
                             "plugins": plugins, "count": len(plugins)})


__all__ = ["IMAGE_NOT_FOUND", "ISF_NOT_FOUND", "NOT_A_VIEW", "NO_PROFILE",
           "ViewTarget", "preflight_exec_view", "vol3_exec_view_result",
           "vol3_plugin_catalog_result"]
