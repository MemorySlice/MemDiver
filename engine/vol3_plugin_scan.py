"""List Volatility 3 plugins in a ``vol -p`` directory without importing them.

vol imports every ``.py`` file beneath a ``-p`` directory, so loading a plugin
module runs its code. The server must never do that for the bundled
``memdiver/vol3plugins`` tree or a case's plugin folder. This module reads the
files as Python syntax trees instead and reports, per plugin class:

* ``name``: the vol CLI name (``<module path>.<Class>``, e.g. ``memdiver.ssh.SSHKeys``),
* ``description``: the first line of the class docstring,
* ``pid_argument``: ``"pid"`` / ``"pids"`` when ``get_requirements`` declares a
  ``ListRequirement`` of that name, directly or through a module-level helper
  (``process_scope.target_requirements``) found anywhere in the same tree,
* ``os_families``: the inputs the plugin reads (see :func:`plugin_os_families`).

A plugin class is a class with a base whose source text ends in ``PluginInterface``.
"""

from __future__ import annotations

import ast
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Sequence, Tuple

#: Names of a plugin's process-filter list argument (as in ``app.tools_vol3``).
PID_ARGUMENTS = ("pid", "pids")
#: Bounds of one scan: files read and the size of one file.
MAX_SCAN_FILES = 2000
MAX_SCAN_FILE_BYTES = 4 * 1024 * 1024
#: Directory names never scanned (caches, archived plugin versions, hidden dirs).
_SKIPPED_DIRS = frozenset({"__pycache__", "history", "figures"})
#: OS family of a plugin by the first part of its CLI name.
_FAMILY_BY_PREFIX = {"msl": ("msl",), "linux": ("linux",), "windows": ("windows",),
                     "mac": ("mac",)}
#: Process plugins outside those prefixes read Linux, Windows and ``.msl`` inputs.
_PROCESS_FAMILIES = ("linux", "windows", "msl")


@dataclass(frozen=True)
class ScannedPlugin:
    """One plugin class found in a plugin directory."""

    name: str
    description: str
    pid_argument: Optional[str]
    os_families: Tuple[str, ...]
    path: str = field(compare=False)

    def to_dict(self) -> Dict[str, object]:
        return {"name": self.name, "description": self.description,
                "pid_argument": self.pid_argument, "os_families": list(self.os_families)}


@dataclass(frozen=True)
class _Module:
    dotted: str
    path: Path
    tree: ast.Module
    text: str


def _python_files(root: Path) -> Iterator[Path]:
    count = 0
    for directory, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in _SKIPPED_DIRS and not d.startswith("."))
        for name in sorted(files):
            if not name.endswith(".py"):
                continue
            count += 1
            if count > MAX_SCAN_FILES:
                return
            yield Path(directory) / name


def _dotted(root: Path, path: Path) -> str:
    parts = list(path.relative_to(root).with_suffix("").parts)
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def _parse(root: Path, path: Path) -> Optional[_Module]:
    try:
        if path.stat().st_size > MAX_SCAN_FILE_BYTES:
            return None
        text = path.read_text(encoding="utf-8", errors="replace")
        return _Module(_dotted(root, path), path, ast.parse(text, filename=str(path)), text)
    except (OSError, SyntaxError, ValueError):
        return None


def _call_name(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Attribute):
        return func.attr
    return func.id if isinstance(func, ast.Name) else ""


def _declared_pid(call: ast.Call) -> Optional[str]:
    """The pid argument name a ``ListRequirement(name="pid")`` call declares."""
    if not _call_name(call).endswith("ListRequirement"):
        return None
    for keyword in call.keywords:
        value = keyword.value
        if (keyword.arg == "name" and isinstance(value, ast.Constant)
                and value.value in PID_ARGUMENTS):
            return str(value.value)
    return None


def _pid_in(node: ast.AST, helpers: Dict[str, str]) -> Optional[str]:
    for call in (n for n in ast.walk(node) if isinstance(n, ast.Call)):
        declared = _declared_pid(call) or helpers.get(_call_name(call))
        if declared:
            return declared
    return None


def _pid_helpers(modules: Sequence[_Module]) -> Dict[str, str]:
    """Module-level functions whose body declares a pid list requirement."""
    helpers: Dict[str, str] = {}
    for module in modules:
        for node in module.tree.body:
            if isinstance(node, ast.FunctionDef):
                declared = _pid_in(node, {})
                if declared:
                    helpers[node.name] = declared
    return helpers


def _is_plugin_class(node: ast.ClassDef) -> bool:
    return not node.name.startswith("_") and any(
        ast.unparse(base).endswith("PluginInterface") for base in node.bases)


def _requirements_method(node: ast.ClassDef) -> Optional[ast.FunctionDef]:
    return next((item for item in node.body if isinstance(item, ast.FunctionDef)
                 and item.name == "get_requirements"), None)


def plugin_os_families(name: str, module_text: str) -> Tuple[str, ...]:
    """The inputs a plugin reads, from its CLI name and module source.

    ``msl.*`` reads ``.msl`` slices, ``linux.*`` / ``windows.*`` / ``mac.*``
    that kernel. Any other plugin is a process plugin for Linux, Windows and
    ``.msl``, except one that calls ``non_linux_refusal`` (it refuses a
    non-Linux kernel by name) without a Windows branch (``is_windows_image``):
    that one reads Linux only.
    """
    prefix = name.split(".", 1)[0]
    if prefix in _FAMILY_BY_PREFIX:
        return _FAMILY_BY_PREFIX[prefix]
    if "non_linux_refusal(" in module_text and "is_windows_image" not in module_text:
        return ("linux",)
    return _PROCESS_FAMILIES


def _module_plugins(module: _Module, helpers: Dict[str, str]) -> Iterator[ScannedPlugin]:
    for node in module.tree.body:
        if not isinstance(node, ast.ClassDef) or not _is_plugin_class(node):
            continue
        name = f"{module.dotted}.{node.name}" if module.dotted else node.name
        method = _requirements_method(node)
        doc = (ast.get_docstring(node) or "").strip()
        yield ScannedPlugin(
            name=name, description=doc.splitlines()[0].strip() if doc else "",
            pid_argument=_pid_in(method, helpers) if method is not None else None,
            os_families=plugin_os_families(name, module.text), path=str(module.path))


#: Scans kept per directory, keyed by the tree's (file, mtime, size) fingerprint.
_SCAN_CACHE: Dict[Path, Tuple[Tuple[Tuple[str, int, int], ...], List[ScannedPlugin]]] = {}
_SCAN_CACHE_MAX = 16


def _fingerprint(files: Sequence[Path]) -> Tuple[Tuple[str, int, int], ...]:
    stamps = []
    for path in files:
        try:
            stat = path.stat()
        except OSError:
            continue
        stamps.append((str(path), stat.st_mtime_ns, stat.st_size))
    return tuple(stamps)


def _scan(base: Path, files: Sequence[Path]) -> List[ScannedPlugin]:
    modules = [m for m in (_parse(base, p) for p in files) if m is not None]
    helpers = _pid_helpers(modules)
    found = [plugin for module in modules for plugin in _module_plugins(module, helpers)]
    return sorted(found, key=lambda plugin: plugin.name)


def scan_plugin_dir(root: Path) -> List[ScannedPlugin]:
    """Every plugin class beneath *root*, sorted by name (no module is imported).

    A tree whose files (names, mtimes, sizes) are unchanged since the last scan
    is answered from a small in-process cache instead of being parsed again.
    """
    base = Path(root).resolve()
    if not base.is_dir():
        return []
    files = list(_python_files(base))
    stamp = _fingerprint(files)
    cached = _SCAN_CACHE.get(base)
    if cached is not None and cached[0] == stamp:
        return list(cached[1])
    found = _scan(base, files)
    if len(_SCAN_CACHE) >= _SCAN_CACHE_MAX:
        _SCAN_CACHE.pop(next(iter(_SCAN_CACHE)))
    _SCAN_CACHE[base] = (stamp, found)
    return list(found)


def matching_plugins(name: str, plugins: Sequence[ScannedPlugin]) -> List[ScannedPlugin]:
    """The plugins vol would match for *name*.

    vol's own rule (``volatility3/cli/volargparse.py``): *name* is matched as a
    substring of each full ``module.Class`` name, with no preference for an exact
    name. A full class path normally matches one plugin; a short name such as
    ``memdiver.ssh`` also matches ``memdiver.ssh_hostkeys.SSHHostKeys``.
    """
    wanted = (name or "").strip()
    return [p for p in plugins if wanted and wanted in p.name]


def find_plugin(name: str, plugins: Sequence[ScannedPlugin]) -> Optional[ScannedPlugin]:
    """The one plugin vol would run for *name*, else ``None`` (no match or ambiguous)."""
    matches = matching_plugins(name, plugins)
    return matches[0] if len(matches) == 1 else None


__all__ = ["PID_ARGUMENTS", "ScannedPlugin", "find_plugin", "matching_plugins", "plugin_os_families",
           "scan_plugin_dir"]
