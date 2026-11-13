"""C-IMP1: every vol3plugins/ module must be import-safe inside Volatility 3.

Module-level imports may only be stdlib (Python 3.8 set), ``volatility3`` or
sibling modules of ``vol3plugins/``. Lazy imports inside functions are free.
"""
import ast
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
PLUGINS_DIR = REPO / "vol3plugins"
FORBIDDEN = ("memdiver", "cryptography", "numpy", "yara", "Crypto")
# FIXED Python 3.8 stdlib allow-list (not sys.stdlib_module_names, which would
# admit 3.9+ modules that break a plugin on an older Volatility host).
PY38_STDLIB_ALLOWED = frozenset({
    "abc", "array", "ast", "base64", "binascii", "bisect", "codecs", "collections",
    "contextlib", "copy", "ctypes", "dataclasses", "datetime", "enum", "errno",
    "functools", "hashlib", "heapq", "hmac", "importlib", "inspect", "io",
    "itertools", "json", "linecache", "logging", "math", "mmap", "operator", "os",
    "pathlib", "re", "secrets", "string", "struct", "sys", "textwrap", "types",
    "typing", "warnings", "zlib", "__future__",
    "argparse", "bz2", "fnmatch", "glob", "gzip", "lzma", "numbers", "pkgutil",
    "platform", "pprint", "queue", "random", "shutil", "socket", "stat",
    "statistics", "tempfile", "threading", "time", "traceback", "urllib", "uuid",
    "weakref", "zipfile",
})
ALLOWED_ROOTS = PY38_STDLIB_ALLOWED | {"volatility3"}


def _plugin_files():
    return sorted(PLUGINS_DIR.rglob("*.py"))


def _module_level_imports(node):
    """Imports executed at import time: not inside function or class bodies."""
    for child in ast.iter_child_nodes(node):
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        if isinstance(child, ast.Import):
            for alias in child.names:
                yield child, alias.name
        elif isinstance(child, ast.ImportFrom):
            yield child, child.module or ""
        yield from _module_level_imports(child)


def import_violations(source, path=None):
    """Return human-readable violations for module-level imports in ``source``."""
    path = path or PLUGINS_DIR / "_synthetic.py"
    problems = []
    for node, name in _module_level_imports(ast.parse(source)):
        level = getattr(node, "level", 0)
        if level:
            depth = len(path.parent.relative_to(PLUGINS_DIR).parts)
            if level - 1 > depth:
                problems.append("line %d: relative import escapes vol3plugins/" % node.lineno)
            continue
        top = name.split(".")[0]
        if top in FORBIDDEN or top not in ALLOWED_ROOTS:
            problems.append("line %d: module-level import of %r" % (node.lineno, name))
    return problems


def test_discovers_plugin_files():
    names = {p.name for p in _plugin_files()}
    assert {"msl_layer.py", "memdiver_stackers.py"} <= names


@pytest.mark.parametrize("path", _plugin_files(), ids=lambda p: str(p.relative_to(PLUGINS_DIR)))
def test_module_level_imports_are_stdlib_volatility_or_sibling(path):
    problems = import_violations(path.read_text(encoding="utf-8"), path)
    assert problems == [], "%s: %s" % (path.relative_to(REPO), problems)


def test_checker_flags_module_level_memdiver_and_accepts_lazy():
    assert import_violations("import memdiver\n")
    assert import_violations("try:\n    from memdiver.core import x\nexcept ImportError:\n    pass\n")
    assert import_violations("if True:\n    import numpy\n")
    for banned in ("cryptography", "yara", "Crypto.Cipher", "requests"):
        assert import_violations("import %s\n" % banned)
    assert import_violations("import memdiver.core\n")
    assert import_violations("import zoneinfo\n")  # 3.9+ stdlib
    assert import_violations("from .. import x\n")  # escapes vol3plugins/ from the root
    assert import_violations("def f():\n    import memdiver\n") == []
    assert import_violations("class C:\n    def m(self):\n        import cryptography\n") == []
    assert import_violations("import struct\nfrom volatility3.framework import interfaces\nfrom . import sib\n") == []


_VOL = shutil.which("vol")
_DRIVER = """
import sys
import volatility3.plugins
import volatility3.framework as fw
from volatility3 import framework
plugins_dir = sys.argv[1]
volatility3.plugins.__path__ = [plugins_dir] + list(volatility3.plugins.__path__)
fw.import_files(volatility3.plugins, True)
print([m for m in sys.modules if m.split('.')[0] == 'memdiver'])
"""


@pytest.mark.skipif(_VOL is None, reason="`vol` (volatility3) is not on PATH")
def test_vol_help_with_plugin_dir_is_fast():
    times = []
    for _ in range(3):
        start = time.perf_counter()
        proc = subprocess.run([_VOL, "-p", str(PLUGINS_DIR), "-h"], capture_output=True,
                              text=True, timeout=120)
        times.append(time.perf_counter() - start)
        assert proc.returncode == 0, proc.stderr[-2000:]
    assert min(times) < 1.5, "vol -p vol3plugins -h best-of-3 %.2fs (all: %s)" % (min(times), times)


def test_importing_plugins_the_vol_way_does_not_import_memdiver():
    pytest.importorskip("volatility3")
    proc = subprocess.run([sys.executable, "-I", "-c", _DRIVER, str(PLUGINS_DIR)],
                          capture_output=True, text=True, timeout=300, cwd="/")
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert proc.stdout.strip().splitlines()[-1] == "[]", proc.stdout[-2000:]


# --- Python 3.8 syntax / runtime-API guard (vol3plugins/** and oracles/**) ---
ORACLES_DIR = REPO / "oracles"
_PY38_ROOTS = (PLUGINS_DIR, ORACLES_DIR)
_GENERIC_BUILTINS = frozenset({"list", "dict", "tuple", "set", "frozenset", "type"})
_PY39_METHODS = frozenset({"removeprefix", "removesuffix"})


def _py38_files():
    return sorted(p for root in _PY38_ROOTS for p in root.rglob("*.py"))


def _has_future_annotations(tree):
    return any(
        isinstance(n, ast.ImportFrom) and n.module == "__future__"
        and any(a.name == "annotations" for a in n.names)
        for n in tree.body
    )


def _annotation_nodes(tree):
    """Annotation expressions (args, returns, AnnAssign targets' annotations)."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            args = node.args
            every = args.posonlyargs + args.args + args.kwonlyargs
            every += [a for a in (args.vararg, args.kwarg) if a]
            for arg in every:
                if arg.annotation is not None:
                    yield arg.annotation
            if node.returns is not None:
                yield node.returns
        elif isinstance(node, ast.AnnAssign):
            yield node.annotation


def _is_pep585_or_604(node):
    if isinstance(node, ast.Subscript):
        return isinstance(node.value, ast.Name) and node.value.id in _GENERIC_BUILTINS
    return isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr)


def py38_violations(source):
    """Return Python-3.8 incompatibilities found in ``source``.

    Grammar via ``feature_version=(3, 8)``; runtime-evaluated PEP 585/604
    generics (annotations only when the module lacks ``from __future__ import
    annotations``, everywhere else always); name-level 3.9+ API heuristics.
    """
    try:
        tree = ast.parse(source, feature_version=(3, 8))
    except SyntaxError as exc:
        return ["line %s: syntax not valid in 3.8: %s" % (exc.lineno, exc.msg)]
    problems = []
    deferred = _has_future_annotations(tree)
    annotation_ids = set()
    for ann in _annotation_nodes(tree):
        for sub in ast.walk(ann):
            annotation_ids.add(id(sub))
            if not deferred and _is_pep585_or_604(sub):
                problems.append("line %d: runtime-evaluated PEP 585/604 annotation "
                                "(needs `from __future__ import annotations`)" % sub.lineno)
    for node in ast.walk(tree):
        if id(node) in annotation_ids:
            continue
        if _is_pep585_or_604(node) and _non_annotation_generic(node):
            problems.append("line %d: PEP 585/604 expression evaluated at runtime" % node.lineno)
        elif isinstance(node, ast.With) and _parenthesized_multi_with(node):
            problems.append("line %d: parenthesized context managers are 3.9+" % node.lineno)
        elif isinstance(node, ast.Attribute) and node.attr in _PY39_METHODS:
            problems.append("line %d: str.%s is 3.9+" % (node.lineno, node.attr))
        elif isinstance(node, ast.Attribute) and node.attr == "cache" and _is_functools(node.value):
            problems.append("line %d: functools.cache is 3.9+" % node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.module == "functools" \
                and any(a.name == "cache" for a in node.names):
            problems.append("line %d: functools.cache is 3.9+" % node.lineno)
    return problems


def _parenthesized_multi_with(node):
    """``with (a as x, b as y):`` parses under feature_version 3.8, so detect it by position."""
    first = node.items[0].context_expr
    return (len(node.items) > 1 and first.lineno == node.lineno
            and first.col_offset > node.col_offset + len("with "))


def _is_functools(node):
    return isinstance(node, ast.Name) and node.id == "functools"


def _non_annotation_generic(node):
    """BinOp(|) is only a hazard on type-ish operands; ints/sets use ``|`` legitimately."""
    if isinstance(node, ast.Subscript):
        return True
    return any(
        isinstance(side, (ast.Name, ast.Subscript)) and _names_a_type(side)
        for side in (node.left, node.right)
    )


def _names_a_type(side):
    if isinstance(side, ast.Subscript):
        return _is_pep585_or_604(side)
    return side.id in _GENERIC_BUILTINS | {"int", "str", "bytes", "float", "bool", "None"}


@pytest.mark.parametrize("path", _py38_files(), ids=lambda p: str(p.relative_to(REPO)))
def test_vol3plugins_and_oracles_are_python38_compatible(path):
    problems = py38_violations(path.read_text(encoding="utf-8"))
    assert problems == [], "%s: %s" % (path.relative_to(REPO), problems)


def test_py38_guard_discovers_both_trees():
    roots = {p.relative_to(REPO).parts[0] for p in _py38_files()}
    assert roots == {"vol3plugins", "oracles"}


def test_py38_guard_flags_newer_grammar(tmp_path):
    match_src = "def f(x):\n    match x:\n        case 1:\n            return 1\n"
    paren_with = "with (open('a') as a, open('b') as b):\n    pass\n"
    for name, src in (("m.py", match_src), ("w.py", paren_with)):
        f = tmp_path / name
        f.write_text(src, encoding="utf-8")
        assert py38_violations(f.read_text(encoding="utf-8")), name


def test_py38_guard_flags_runtime_generics_and_39_apis(tmp_path):
    bad = {
        "ann.py": "def f(x: list[int]) -> dict[str, int]:\n    return {}\n",
        "union.py": "def f(x: int | str):\n    return x\n",
        "var.py": "x: dict = dict[str, int]\n",
        "isinst.py": "def f(x):\n    return isinstance(x, int | str)\n",
        "prefix.py": "def f(s):\n    return s.removeprefix('a')\n",
        "cache.py": "import functools\n@functools.cache\ndef f():\n    pass\n",
        "cache2.py": "from functools import cache\n",
    }
    for name, src in bad.items():
        f = tmp_path / name
        f.write_text(src, encoding="utf-8")
        assert py38_violations(f.read_text(encoding="utf-8")), name


def test_py38_guard_accepts_safe_code():
    deferred = "from __future__ import annotations\ndef f(x: list[int] | None) -> dict[str, int]:\n    return {}\n"
    assert py38_violations(deferred) == []
    assert py38_violations("from typing import List\ndef f(x: List[int]):\n    return 1 | 2\n") == []
    assert py38_violations("def f(a, b):\n    return a | b\n") == []
    assert py38_violations("x = (y := 3)\n") == []
