"""Check shared service boundaries and presentation across MemDiver.

Use static checks to enforce import direction and error handling in
service layers. Verify that capability registry entries resolve and
that the CLI, web API, and MCP expose the expected parameters.

The encrypted-capture tests check the shared key-status result and
the different ways library, CLI, API, and MCP callers receive it.
"""

from __future__ import annotations

import ast
import os
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from memdiver.core.service_result import KeyStatus  # noqa: E402
from memdiver.msl.enums import TagStatus  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# Shared AST helpers
# ---------------------------------------------------------------------------


def _py_files(*dirs: str):
    for d in dirs:
        base = ROOT / d
        if base.is_file():
            yield base
            continue
        if not base.exists():
            continue
        yield from base.rglob("*.py")


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(), filename=str(path))


def _name_or_attr_usages(dirs, target_name: str):
    """Find source lines that reference the name directly or as an attribute in the syntax tree."""
    hits = []
    for path in _py_files(*dirs):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id == target_name:
                hits.append((path, node.lineno))
            elif isinstance(node, ast.Attribute) and node.attr == target_name:
                hits.append((path, node.lineno))
    return hits


# ---------------------------------------------------------------------------
# Invariant 1 (flagship) — report_key_status never PASSED at a production
# call site. It is allowed to remain as a deprecated no-op *parameter* on the
# legacy functions in app/tools_inspect.py.
# ---------------------------------------------------------------------------

_PRODUCTION_SURFACE_FILES = [
    *sorted((ROOT / "cli").rglob("*.py")),
    ROOT / "mcp_server" / "server.py",
    *sorted((ROOT / "mcp_server" / "tool_families").rglob("*.py")),
    ROOT / "mcp_server" / "presenters.py",
    ROOT / "api" / "main.py",
    *sorted((ROOT / "api" / "routers").rglob("*.py")),
]

_CALL_SITE_PATTERN = re.compile(r"report_key_status\s*=")


def test_report_key_status_never_passed_in_production_surfaces():
    """Check that production adapters omit the deprecated report_key_status argument."""
    offenders = []
    for path in _PRODUCTION_SURFACE_FILES:
        for lineno, line in enumerate(path.read_text().splitlines(), start=1):
            if _CALL_SITE_PATTERN.search(line):
                offenders.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()}")
    assert offenders == [], (
        "report_key_status passed as an argument at a production call site:\n"
        + "\n".join(offenders)
    )


def test_report_key_status_kept_only_as_deprecated_param_in_app_layer():
    """Every function still carrying ``report_key_status`` as a parameter
    lives in app/tools_inspect_legacy.py and is explicitly marked deprecated."""
    tree = _parse(ROOT / "app" / "tools_inspect_legacy.py")
    carriers = []
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef):
            param_names = {a.arg for a in node.args.args + node.args.kwonlyargs}
            if "report_key_status" in param_names:
                carriers.append(node)
    assert carriers, "expected at least one legacy function retaining report_key_status"
    for node in carriers:
        docstring = ast.get_docstring(node) or ""
        assert "deprecated" in docstring.lower(), (
            f"{node.name} carries report_key_status but its docstring has no "
            "deprecation notice"
        )


# ---------------------------------------------------------------------------
# Invariant 2 (single funnel) — core/engine/app raise only CapabilityError;
# no HTTPException, no real print(), no legacy {"error"} dict reachable from
# a production surface.
# ---------------------------------------------------------------------------


def test_no_httpexception_in_service_layers():
    """Check that service-layer code does not reference the HTTP exception type."""
    hits = _name_or_attr_usages(
        ["core", "engine", "app", str(Path("api") / "services")], "HTTPException"
    )
    assert hits == [], "HTTPException referenced in a service layer: " + ", ".join(
        f"{p.relative_to(ROOT)}:{ln}" for p, ln in hits
    )


def test_no_real_print_calls_in_service_layers():
    """Check the syntax tree for print calls in core, engine, and app."""
    hits = []
    for path in _py_files("core", "engine", "app"):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "print"
            ):
                hits.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert hits == [], "real print() call found in a service layer: " + ", ".join(hits)


def test_no_error_dict_return_in_app_tools_pipeline():
    """``app/tools_pipeline.py`` never returns the legacy ``{"error": ...}``
    magic dict — pipeline failures are typed ``CapabilityError`` raises."""
    path = ROOT / "app" / "tools_pipeline.py"
    assert path.exists()
    assert 'return {"error"' not in path.read_text()


def test_app_layer_never_imports_up_into_api():
    """Check that the application layer has no imports from the HTTP API.

    The API adapters call application producers. Check imports inside
    functions as well as imports at module level.
    """
    offenders = []
    for path in _py_files("app"):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.Import):
                targets = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                # Absolute ``from memdiver.api...`` / ``from api...`` (level 0)
                # and relative ``from ..api...`` (level > 0) both count as upward.
                mod = node.module or ""
                if node.level and node.level > 0:
                    mod = ("." * node.level) + mod
                targets = [mod]
            for t in targets:
                if (
                    t == "memdiver.api"
                    or t.startswith("memdiver.api.")
                    or t == "api"
                    or t.startswith("api.")
                    or ".api." in t
                    or t.endswith(".api")
                ):
                    offenders.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: imports {t}"
                    )
    assert not offenders, (
        "app/ must not import UP into api/. Move the shared code DOWN into app/ "
        "and leave a re-export shim in api/. Offending imports:\n"
        + "\n".join(offenders)
    )


def test_engine_layer_never_imports_up_into_presentation():
    """Check that the engine has no imports from presentation."""
    offenders = []
    for path in _py_files("engine"):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.Import):
                targets = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if node.level and node.level > 0:
                    mod = ("." * node.level) + mod
                targets = [mod]
            for t in targets:
                if (
                    t == "memdiver.presentation"
                    or t.startswith("memdiver.presentation.")
                    or t == "presentation"
                    or t.startswith("presentation.")
                    or ".presentation." in t
                    or t.endswith(".presentation")
                ):
                    offenders.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: imports {t}"
                    )
    assert not offenders, (
        "engine/ must not import UP into presentation/. Engine returns pure data; "
        "render in the app-layer writers (app/reports.py) instead. Offending "
        "imports:\n" + "\n".join(offenders)
    )


def test_engine_layer_never_imports_up_into_app():
    """Check that the engine has no imports from the application layer."""
    offenders = []
    for path in _py_files("engine"):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            targets = []
            if isinstance(node, ast.Import):
                targets = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                if node.level and node.level > 0:
                    mod = ("." * node.level) + mod
                targets = [mod]
            for t in targets:
                if (
                    t == "memdiver.app"
                    or t.startswith("memdiver.app.")
                    or t == "app"
                    or t.startswith("app.")
                    or ".app." in t
                    or t.endswith(".app")
                ):
                    offenders.append(
                        f"{path.relative_to(ROOT)}:{node.lineno}: imports {t}"
                    )
    assert not offenders, (
        "engine/ must not import UP into app/. Engine returns pure data; the "
        "orchestration that calls app producers lives in app/pipeline/. Offending "
        "imports:\n" + "\n".join(offenders)
    )


# ---------------------------------------------------------------------------
# Invariant — core/ (the domain layer) never imports up into app/. Relative
# imports are resolved against the file's package, and ``from memdiver import
# app`` counts, so neither spelling slips past the ratchet.
# ---------------------------------------------------------------------------


def _import_candidates(node: ast.AST, package: list[str]) -> list[str]:
    """Absolute module names an import statement in *package* can bind."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    assert isinstance(node, ast.ImportFrom)
    if node.level:
        base = package[:len(package) - node.level + 1]
        module = ".".join([*base, node.module] if node.module else base)
    else:
        module = node.module or ""
    return [module, *(f"{module}.{alias.name}" for alias in node.names)]


def _is_in_layer(module: str, layer: str) -> bool:
    return any(module == top or module.startswith(top + ".")
               for top in (f"memdiver.{layer}", layer))


def _upward_imports(source: str, package: list[str], layer: str) -> list[str]:
    """``"<line>: imports <module>"`` for each import of *layer* in *source*."""
    offenders = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            hits = [name for name in _import_candidates(node, package)
                    if _is_in_layer(name, layer)]
            if hits:
                offenders.append(f"{node.lineno}: imports {hits[0]}")
    return offenders


_CORE_IMAGE_PACKAGE = ["memdiver", "core", "image"]


@pytest.mark.parametrize("source", [
    # The pre-fix line in core/image/ram_map.py.
    "from memdiver.app.tools_image import _context_for, _read_descriptor, invalid_input\n",
    "import memdiver.app.tools_image\n",
    "from memdiver import app\n",
    "from ...app.tools_image import _context_for\n",
    "from ... import app\n",
    "def build():\n    from memdiver.app import tools_image\n",
])
def test_core_layering_scanner_flags_upward_imports(source):
    assert _upward_imports(source, _CORE_IMAGE_PACKAGE, "app")


@pytest.mark.parametrize("source", [
    "from memdiver.core.image.context import image_context_for as _context_for\n",
    "from ..service_errors import invalid_input\n",
    "from . import ram_map\n",
    "import application_helpers\n",
    "# from memdiver.app.tools_image import _context_for\n",
    '"""See :mod:`memdiver.app.pipeline.analysis_buffer`."""\n',
])
def test_core_layering_scanner_ignores_downward_imports_and_mentions(source):
    assert _upward_imports(source, _CORE_IMAGE_PACKAGE, "app") == []


def test_core_layer_never_imports_up_into_app():
    """Check that the domain layer (core/) has no imports from the app layer."""
    offenders = []
    for path in _py_files("core"):
        package = ["memdiver", *path.relative_to(ROOT).parent.parts]
        try:
            hits = _upward_imports(path.read_text(), package, "app")
        except SyntaxError:
            continue
        offenders += [f"{path.relative_to(ROOT)}:{hit}" for hit in hits]
    assert not offenders, (
        "core/ must not import UP into app/. Move the shared helper DOWN into "
        "core/ and leave a re-export in app/. Offending imports:\n"
        + "\n".join(offenders)
    )


def test_legacy_error_dict_functions_unreachable_from_production():
    """Check that production adapters use the result producers for dump inspection."""
    legacy_names = [
        "read_hex", "_read_hex_raw", "_resolve_va", "search_bytes",
        "get_session_info", "get_page_states", "get_processes",
        "get_modules", "get_handles",
    ]
    production_files = [
        *sorted((ROOT / "cli").rglob("*.py")),
        ROOT / "mcp_server" / "server.py",
        *sorted((ROOT / "mcp_server" / "tool_families").rglob("*.py")),
        ROOT / "mcp_server" / "presenters.py",
        *sorted((ROOT / "api" / "routers").rglob("*.py")),
    ]
    call_patterns = {
        name: re.compile(rf"tools_inspect\.{re.escape(name)}\(") for name in legacy_names
    }
    offenders = []
    for path in production_files:
        text = path.read_text()
        for name, pattern in call_patterns.items():
            if pattern.search(text):
                offenders.append(f"{path.relative_to(ROOT)} calls tools_inspect.{name}(")
    assert offenders == [], offenders


# ---------------------------------------------------------------------------
# Invariant 4 (envelope) — the legacy _tag_status_error shim delegates to
# KeyStatus.from_source rather than maintaining its own duplicate hint text.
# ---------------------------------------------------------------------------


class _StubSource:
    """Minimal stand-in exposing a ``tag_status`` attribute."""

    def __init__(self, tag_status: TagStatus):
        self.tag_status = tag_status


def test_tag_status_error_delegates_to_key_status_from_source():
    from memdiver.mcp_server import tools_inspect

    for tag_status in (TagStatus.MISSING_KEY, TagStatus.CORRUPTED):
        stub = _StubSource(tag_status)
        legacy = tools_inspect._tag_status_error(stub)
        key = KeyStatus.from_source(stub)
        assert legacy == {"error": key.hint, "tag_status": key.tag_status.value}
        assert key.hint is not None

    for tag_status in (TagStatus.VALID, TagStatus.NOT_ENCRYPTED):
        assert tools_inspect._tag_status_error(_StubSource(tag_status)) is None


# ---------------------------------------------------------------------------
# Invariant 5 — end-to-end: ONE core producer call on a real encrypted .msl
# opened WITHOUT a key, fed through all three inspect presenters plus read
# directly off the ServiceResult, per the plan's Verification section.
# ---------------------------------------------------------------------------


def _write_encrypted_msl(path: Path, key: bytes, *, data=b"\xCD" * 4096):
    from memdiver.msl.writer import MslEncryptionConfig, MslWriter

    cfg = MslEncryptionConfig(raw_key=key)
    w = MslWriter(str(path), pid=7, encryption=cfg)
    w.add_memory_region(0x1000, data)
    w.add_end_of_capture()
    w.write()


@pytest.fixture
def encrypted_msl(tmp_path):
    from memdiver.msl import crypto
    from memdiver.msl.enums import EncAlgo

    if not crypto.cipher_is_available(EncAlgo.AES_256_GCM):
        pytest.skip("AES-256-GCM backend not installed")
    key = os.urandom(32)
    keyfile = tmp_path / "cek.bin"
    keyfile.write_bytes(key)
    msl = tmp_path / "enc.msl"
    _write_encrypted_msl(msl, key)
    return str(msl), str(keyfile)


def test_end_to_end_missing_key_four_surface_behaviors(encrypted_msl):
    """One core producer, no key supplied -> four correct surface behaviors.

    (a) present_inspect_http -> payload only, region_count == 0, no
        tag_status/error/status leakage (the API's empty-means-locked
        contract, byte-for-byte).
    (b) present_inspect_cli -> (payload, exit_code, stderr_msg) with exit 1
        and the inline {"error", "tag_status": "missing_key"} dict.
    (c) present_inspect_mcp -> the same inline {"error", "tag_status"} dict.
    (d) the producer's own ServiceResult.status.key.tag_status == MISSING_KEY.

    No ``report_key_status`` argument appears anywhere in this call chain —
    the producer always carries the key state in ``result.status``.
    """
    from memdiver.api.routers.inspect import present_inspect_http
    from memdiver.cli import present_inspect_cli
    from memdiver.core.service_result import Resolution
    from memdiver.mcp_server.presenters import present_inspect_mcp
    from memdiver.mcp_server.session import ToolSession
    from memdiver.mcp_server.tools_inspect import session_info_result

    msl_path, _keyfile = encrypted_msl
    session = ToolSession()

    # ONE core producer call.
    result = session_info_result(session, msl_path)

    # (d) the producer's own status.
    assert result.status.key.tag_status == TagStatus.MISSING_KEY
    assert result.status.key.decrypted is False
    assert result.status.resolution == Resolution.UNRESOLVED
    hint = result.status.key.hint
    assert hint is not None

    # (a) API surface: payload only, locked reads back empty (region_count=0).
    http_payload = present_inspect_http(result)
    assert http_payload["region_count"] == 0
    for leaked_key in ("tag_status", "error", "_status", "status", "decrypted", "hint"):
        assert leaked_key not in http_payload

    # core hint is neutral — no surface-specific remedy leaks in.
    assert "--" not in hint
    assert "key_file" not in hint

    # (b) CLI surface: inline diagnostic, exit 1, augmented with the CLI flags.
    from memdiver.cli import _KEY_FLAGS_HINT
    from memdiver.mcp_server.presenters import _KEY_PARAMS_HINT

    cli_payload, exit_code, stderr_msg = present_inspect_cli(result)
    cli_expected = f"{hint}; {_KEY_FLAGS_HINT}"
    assert exit_code == 1
    assert cli_payload == {"error": cli_expected, "tag_status": "missing_key"}
    assert stderr_msg == cli_expected
    assert "--key-file" in cli_payload["error"]  # CLI flags sourced from cli.py

    # (c) MCP surface: same shape, but augmented with the MCP PARAMETER names.
    mcp_payload = present_inspect_mcp(result)
    mcp_expected = f"{hint}; {_KEY_PARAMS_HINT}"
    assert mcp_payload == {"error": mcp_expected, "tag_status": "missing_key"}
    # The CLI dash-flags never appear on the MCP surface, and vice versa.
    assert "--key-file" not in mcp_payload["error"]
    assert "key_file" in mcp_payload["error"]


def test_end_to_end_valid_key_four_surface_behaviors(encrypted_msl):
    """Symmetry check: with the correct key supplied, all three presenters
    pass the payload straight through with no diagnostic and the producer's
    own status reports OK/decrypted."""
    from memdiver.api.routers.inspect import present_inspect_http
    from memdiver.cli import present_inspect_cli
    from memdiver.core.service_result import Resolution
    from memdiver.mcp_server.presenters import present_inspect_mcp
    from memdiver.mcp_server.session import ToolSession
    from memdiver.mcp_server.tools_inspect import session_info_result

    msl_path, keyfile = encrypted_msl
    session = ToolSession()

    result = session_info_result(session, msl_path, key_file=keyfile)

    assert result.status.key.decrypted is True
    assert result.status.resolution == Resolution.OK
    assert result.payload["region_count"] == 1

    assert present_inspect_http(result) is result.payload
    cli_payload, exit_code, stderr_msg = present_inspect_cli(result)
    assert cli_payload is result.payload
    assert exit_code == 0
    assert stderr_msg is None
    assert present_inspect_mcp(result) is result.payload


# ===========================================================================
# STRUCTURAL invariants (added by the presentation-separation follow-up).
#
# The guards above are a denylist pinned to today's known offenders. The guards
# below are structural: they discover offenders instead of hardcoding them, so a
# NEW leak (a new surface, a new error-dict function, an aliased HTTPException)
# fails immediately. Where the codebase still has known residue, it is tracked
# in an explicit *ratchet baseline* that may only SHRINK — a fixed offender left
# in the baseline is flagged stale, so the list cannot rot.
# ===========================================================================


# ---------------------------------------------------------------------------
# Invariant 6 (ratchet) — no NEW presentation-shaped ``return {"error": ...}``
# from a non-deprecated function anywhere in app/. Remaining offenders are the
# G2 residue; each is removed from the baseline as its phase migrates it to a
# ServiceResult/CapabilityError.
# ---------------------------------------------------------------------------

_ERROR_DICT_FIRST_KEYS = {"error"}


def _app_error_dict_returns():
    """Discover ``(relpath, funcname)`` for every ``return {"error": ...}``
    inside a *non-deprecated* function under ``app/``. Innermost enclosing
    function wins; deprecated functions (docstring says so) are the sanctioned
    backward-compat carve-out and are excluded."""
    found = set()
    for path in sorted((ROOT / "app").rglob("*.py")):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        func_of = {}
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                deprecated = "deprecated" in (ast.get_docstring(node) or "").lower()
                for child in ast.walk(node):
                    if hasattr(child, "lineno"):
                        func_of[child.lineno] = (node.name, deprecated)
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Return)
                and isinstance(node.value, ast.Dict)
                and node.value.keys
            ):
                first = node.value.keys[0]
                if isinstance(first, ast.Constant) and first.value in _ERROR_DICT_FIRST_KEYS:
                    fn, deprecated = func_of.get(node.lineno, ("<module>", False))
                    if not deprecated:
                        found.add((path.relative_to(ROOT).as_posix(), fn))
    return found


# The G2 residue as of the follow-up audit. Phase 1 migrated every entry to a
# ServiceResult/CapabilityError, so the baseline is now empty and the guard is
# fully structural: any NEW presentation ``{"error": ...}`` return in app/ fails
# ``test_no_new_error_dict_leaks_in_app_layer`` immediately.
_KNOWN_APP_ERROR_DICT_LEAKS = frozenset()


def test_no_new_error_dict_leaks_in_app_layer():
    """No presentation-shaped ``{"error": ...}`` return outside the tracked
    baseline. New leaks must instead raise ``CapabilityError`` / return a
    ``ServiceResult``."""
    new = _app_error_dict_returns() - _KNOWN_APP_ERROR_DICT_LEAKS
    assert not new, (
        'NEW presentation {"error": ...} return(s) in app/ — route through a '
        "ServiceResult/CapabilityError instead:\n"
        + "\n".join(f"  {p}::{fn}" for p, fn in sorted(new))
    )


def test_known_error_dict_leak_baseline_is_not_stale():
    """The ratchet only tightens: once a baseline function stops leaking, it
    must be removed from ``_KNOWN_APP_ERROR_DICT_LEAKS``."""
    stale = _KNOWN_APP_ERROR_DICT_LEAKS - _app_error_dict_returns()
    assert not stale, (
        "These baseline entries no longer leak (good!) — delete them from "
        "_KNOWN_APP_ERROR_DICT_LEAKS so the ratchet keeps tightening:\n"
        + "\n".join(f"  {p}::{fn}" for p, fn in sorted(stale))
    )


# ---------------------------------------------------------------------------
# Invariant 7 — legacy dict functions unreachable from production, INCLUDING
# bare-import call sites (the old ``tools_inspect.<name>(`` regex gave zero
# coverage of cli.py, which imports the names bare).
# ---------------------------------------------------------------------------

_LEGACY_DICT_FUNCS = {
    "read_hex", "_read_hex_raw", "_resolve_va", "search_bytes",
    "get_session_info", "get_page_states", "get_processes",
    "get_modules", "get_handles",
}


def _production_surface_files():
    return [
        *sorted((ROOT / "cli").rglob("*.py")),
        ROOT / "mcp_server" / "server.py",
        *sorted((ROOT / "mcp_server" / "tool_families").rglob("*.py")),
        ROOT / "mcp_server" / "presenters.py",
        ROOT / "api" / "main.py",
        *sorted((ROOT / "api" / "routers").rglob("*.py")),
    ]


def test_legacy_error_dict_functions_unreachable_including_bare_imports():
    """Stronger sibling of ``test_legacy_error_dict_functions_unreachable_from_production``:
    catches both ``tools_inspect.<name>(`` attribute calls AND bare-name calls of
    a name imported ``from ...tools_inspect import <name>`` (with or without an
    alias) — the form the CLI actually uses."""
    offenders = []
    for path in _production_surface_files():
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        # bare-name aliases: from <...tools_inspect> import <legacy> [as alias]
        aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and node.module.endswith(
                "tools_inspect"
            ):
                for a in node.names:
                    if a.name in _LEGACY_DICT_FUNCS:
                        aliases[a.asname or a.name] = a.name
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            f = node.func
            if (
                isinstance(f, ast.Attribute)
                and f.attr in _LEGACY_DICT_FUNCS
                and isinstance(f.value, ast.Name)
                and f.value.id.endswith("tools_inspect")
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} tools_inspect.{f.attr}(")
            elif isinstance(f, ast.Name) and f.id in aliases:
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} {aliases[f.id]}( [bare]")
    assert offenders == [], "legacy dict function reachable from production:\n" + "\n".join(
        offenders
    )


# ---------------------------------------------------------------------------
# Invariant 8 — HTTPException never in a service layer, ALIAS-aware
# (``from fastapi import HTTPException as HExc``).
# ---------------------------------------------------------------------------

_SERVICE_DIRS = ["core", "engine", "app", str(Path("api") / "services")]


def test_no_aliased_httpexception_in_service_layers():
    """Complements ``test_no_httpexception_in_service_layers``: an aliased import
    (``from fastapi import HTTPException as X``) would evade the name/attr check,
    so flag any local alias of ``HTTPException`` used in a service layer."""
    offenders = []
    for path in _py_files(*_SERVICE_DIRS):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        alias_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module and "fastapi" in node.module:
                for a in node.names:
                    if a.name == "HTTPException" and a.asname:
                        alias_names.add(a.asname)
        if not alias_names:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and node.id in alias_names:
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} (alias {node.id})")
    assert offenders == [], "aliased HTTPException in a service layer:\n" + "\n".join(offenders)


# ---------------------------------------------------------------------------
# Invariant 9 — no direct user-facing stream writes in service layers
# (``sys.stdout/stderr.write``, ``click.echo``) — the attribute-form output the
# bare-``print`` guard misses.
# ---------------------------------------------------------------------------


def test_no_stream_writes_in_service_layers():
    offenders = []
    for path in _py_files("core", "engine", "app"):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            func = node.func
            if (
                func.attr == "write"
                and isinstance(func.value, ast.Attribute)
                and func.value.attr in {"stdout", "stderr"}
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} <stream>.write(")
            elif (
                func.attr == "echo"
                and isinstance(func.value, ast.Name)
                and func.value.id == "click"
            ):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} click.echo(")
    assert offenders == [], "direct stream write in a service layer:\n" + "\n".join(offenders)


# ---------------------------------------------------------------------------
# Invariant 10 — report_key_status not referenced BY NAME in production (catches
# keyword args and dict-unpack that the ``report_key_status =`` textual guard
# misses). Docstring prose is a single large Constant, so mentions there do not
# trip this exact-value match.
# ---------------------------------------------------------------------------


def test_report_key_status_not_referenced_by_name_in_production():
    offenders = []
    for path in _production_surface_files():
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.keyword) and node.arg == "report_key_status":
                lineno = getattr(node.value, "lineno", "?")
                offenders.append(f"{path.relative_to(ROOT)}:{lineno} keyword report_key_status=")
            elif isinstance(node, ast.Constant) and node.value == "report_key_status":
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno} literal 'report_key_status'")
    assert offenders == [], "report_key_status referenced by name in production:\n" + "\n".join(
        offenders
    )


# ---------------------------------------------------------------------------
# Invariant 11 — the one-producer -> multi-surface presenter split, WITHOUT the
# crypto backend. The flagship E2E tests skip when AES-256-GCM is absent; this
# builds a MISSING_KEY ServiceResult by hand so the presenter split is proven on
# every CI image.
# ---------------------------------------------------------------------------


def test_presenter_split_runs_without_crypto():
    from memdiver.api.routers.inspect import present_inspect_http
    from memdiver.cli import present_inspect_cli
    from memdiver.core.service_result import KeyStatus, ServiceResult
    from memdiver.mcp_server.presenters import present_inspect_mcp

    key = KeyStatus.from_source(_StubSource(TagStatus.MISSING_KEY))
    payload = {"region_count": 0}
    result = ServiceResult.ok(payload).with_key(key)

    # API drops the diagnostic — payload passes straight through, no status leak.
    http_payload = present_inspect_http(result)
    assert http_payload is payload
    for leaked in ("tag_status", "error", "status", "decrypted", "hint"):
        assert leaked not in http_payload

    # CLI + MCP inline the lock signal, each augmenting the neutral core hint
    # with its own surface-specific remedy (flags vs. parameters).
    from memdiver.cli import _KEY_FLAGS_HINT
    from memdiver.mcp_server.presenters import _KEY_PARAMS_HINT

    cli_payload, exit_code, stderr_msg = present_inspect_cli(result)
    cli_expected = f"{key.hint}; {_KEY_FLAGS_HINT}"
    assert exit_code == 1
    assert cli_payload == {"error": cli_expected, "tag_status": "missing_key"}
    assert stderr_msg == cli_expected
    assert present_inspect_mcp(result) == {
        "error": f"{key.hint}; {_KEY_PARAMS_HINT}",
        "tag_status": "missing_key",
    }
    # Flag text lives in the surfaces, not core.
    assert "--" not in key.hint


# ---------------------------------------------------------------------------
# Invariant 11b (G1) — no CLI flag / presentation text in core. The status
# envelope carries only neutral, surface-agnostic hints; each surface presenter
# renders its own remedy (CLI flags, MCP parameters). This scans every string
# literal under core/ for a CLI-flag token so presentation wording can never
# re-enter core.
# ---------------------------------------------------------------------------

_CLI_FLAG_RE = re.compile(r"--[a-z][a-z-]*")
_EXPLICIT_FLAG_TOKENS = ("--key-file", "--passphrase", "--kem-key-file")

# ``core/install_hints.py`` is the one core module whose whole job is to print
# shell commands the USER must run — `pip install --force-reinstall memdiver`,
# `xcode-select --install`, `apt install lldb`. Those are third-party command
# lines, not MemDiver surface wording, so the generic ``--flag`` heuristic
# would flag them for exactly the thing the module exists to do. The explicit
# MemDiver-flag tokens below are still enforced there, which is the part of the
# invariant that actually guards against presentation text leaking into core.
# ``core/capture_target.py`` is the same case for the dump backends: it builds
# memslicer's / fridump's own argv (``--max-region-size`` is memslicer's flag).
_CLI_FLAG_EXEMPT_MODULES = frozenset({"core/install_hints.py",
                                      "core/capture_target.py"})


def test_no_cli_flag_strings_in_core():
    offenders = []
    for path in sorted((ROOT / "core").rglob("*.py")):
        try:
            tree = _parse(path)
        except SyntaxError:
            continue
        rel = path.relative_to(ROOT).as_posix()
        exempt = rel in _CLI_FLAG_EXEMPT_MODULES
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
                continue
            text = node.value
            hit = any(tok in text for tok in _EXPLICIT_FLAG_TOKENS) or (
                not exempt and _CLI_FLAG_RE.search(text)
            )
            if hit:
                offenders.append(f"{rel}:{node.lineno} {text!r}")
    assert offenders == [], (
        "CLI flag / presentation text found in core/ — move surface wording into "
        "the CLI/MCP presenters:\n" + "\n".join(offenders)
    )


# ---------------------------------------------------------------------------
# Invariant 12 (parity) — every capability is reachable on every in-scope
# surface, all routed to the same producer. Consumes the capability registry
# introduced in Phase 5; skipped until it lands so the intent is tracked.
# ---------------------------------------------------------------------------


def _import_producer(dotted: str):
    """Import ``pkg.mod.func`` and return the ``func`` object."""
    import importlib

    module_path, _, attr = dotted.rpartition(".")
    module = importlib.import_module(module_path)
    return getattr(module, attr)


def test_capability_registry_producers_import_and_are_callable():
    """Every ``Capability.producer`` dotted path must resolve to a callable.

    A registry entry pointing at a renamed/removed producer is a silent lie
    about the wiring; this catches it at test time."""
    from memdiver.app.capabilities import CAPABILITIES

    broken = []
    for cap in CAPABILITIES:
        try:
            producer = _import_producer(cap.producer)
        except (ImportError, AttributeError) as exc:
            broken.append(f"{cap.name} -> {cap.producer}: {exc}")
            continue
        if not callable(producer):
            broken.append(f"{cap.name} -> {cap.producer}: not callable")
    assert broken == [], "capability producer(s) do not import/are not callable:\n" + "\n".join(
        broken
    )


def test_cross_surface_capability_parity():
    """Check that the registry wiring gaps match the documented baseline.

    A new gap fails the test. A resolved gap must be removed from
    the baseline.
    """
    from memdiver.app.capabilities import (
        IN_SCOPE_SURFACES,
        KNOWN_PARITY_GAPS,
        missing_wirings,
    )

    missing = missing_wirings()

    new_gaps = missing - KNOWN_PARITY_GAPS
    assert not new_gaps, (
        "NEW cross-surface parity gap(s) — wire the capability on the surface, "
        "or add it to KNOWN_PARITY_GAPS with justification:\n"
        + "\n".join(f"  {name} missing on {surface}" for name, surface in sorted(new_gaps))
    )

    stale_gaps = KNOWN_PARITY_GAPS - missing
    assert not stale_gaps, (
        "STALE parity gap(s) — these are now wired; delete them from "
        "KNOWN_PARITY_GAPS so the ratchet keeps tightening:\n"
        + "\n".join(f"  {name} on {surface}" for name, surface in sorted(stale_gaps))
    )

    # Guard the baseline against typos: every documented gap names a real
    # capability and an in-scope surface.
    cap_names = {c.name for c in __import__(
        "memdiver.app.capabilities", fromlist=["CAPABILITIES"]).CAPABILITIES}
    for name, surface in KNOWN_PARITY_GAPS:
        assert name in cap_names, f"KNOWN_PARITY_GAPS names unknown capability {name!r}"
        assert surface in IN_SCOPE_SURFACES, (
            f"KNOWN_PARITY_GAPS names out-of-scope surface {surface!r}"
        )


# ---------------------------------------------------------------------------
# Invariant 13 (G9) — the SEVEN pipeline producers that open a keyed container
# must SURFACE a locked (missing/wrong-key) dump rather than silently losing
# the key state and misreporting it as a genuine empty/negative result. Each
# is expected to raise EncryptedDumpLockedError. Crypto-fixture-gated like the
# flagship E2E tests (skips when AES-256-GCM is absent).
#
# The two key-location producers (B1/B3) matter most of the seven: a locked
# container reads back EMPTY rather than raising, so without the guard
# ``locate_key`` would report a confident ABSENCE in every locked dump, and
# ``export_key_pattern`` would emit a 100 %-static pattern over bytes nobody
# decrypted.
# ---------------------------------------------------------------------------


def test_g9_producers_surface_locked_dump(encrypted_msl, tmp_path):
    import numpy as np

    from memdiver.app import tools_pipeline
    from memdiver.core.service_errors import EncryptedDumpLockedError

    # A second encrypted .msl so the >=2-dump producers have a valid pair; both
    # are opened WITHOUT a key below, so both read back empty (locked).
    msl_path, _keyfile = encrypted_msl
    second = tmp_path / "second.msl"
    _write_encrypted_msl(second, os.urandom(32))
    pair = [msl_path, str(second)]

    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.consensus(dump_paths=pair, output_dir=str(tmp_path / "c"))

    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.export_pattern(dump_paths=pair, output_dir=str(tmp_path / "e"))

    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.n_sweep(
            source_paths=pair,
            oracle_path=str(tmp_path / "unused_oracle.py"),
            output_dir=str(tmp_path / "n"),
            n_values=[2],
        )

    variance_path = tmp_path / "variance.npy"
    np.save(variance_path, np.zeros(64, dtype=np.float32))
    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.auto_floor(
            variance_path=str(variance_path),
            reference_path=msl_path,
            oracle_path=str(tmp_path / "unused_oracle.py"),
            output_dir=str(tmp_path / "a"),
            num_dumps=2,
        )

    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.locate_key(dump_paths=pair, key_hex="deadbeef")

    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.export_key_pattern(dump_paths=pair, key_hex="deadbeef")

    # D1's YARA scanner, and it belongs here as much as the two above: a locked
    # container reads back EMPTY rather than failing, so without the guard every
    # locked dump would come back as a perfectly ordinary zero-match scan —
    # ``verdict: "clean"``, no diagnostic, nothing to audit afterwards. The rule
    # below is intentionally trivial and never gets to run.
    with pytest.raises(EncryptedDumpLockedError):
        tools_pipeline.scan_yara_rule(
            dump_paths=pair,
            rule_source='rule locked_probe { strings: $a = { de ad be ef } '
                        'condition: $a }',
        )

    # D3's plugin verifier, and it belongs here TWICE over: BOTH of its
    # runtimes read a locked container as EMPTY rather than failing, so without
    # the guard an in-process run would report a confident zero over bytes
    # nobody decrypted and a subprocess run would hand `vol` a container it
    # cannot address at all. The guard fires before the plugin is even parsed,
    # which is why the source below is a bare stub that never has to be
    # runnable -- and note the assertion is mode-independent by construction:
    # ``open_dump_source`` + ``_raise_if_locked`` run ahead of the per-row mode
    # split, so neither mode can regress on its own.
    for locked_mode in ("auto", "in_process", "subprocess"):
        with pytest.raises(EncryptedDumpLockedError):
            tools_pipeline.verify_vol3_plugin(
                dump_paths=pair,
                plugin_source="class NotAPlugin(object):\n    pass\n",
                mode=locked_mode,
            )


# ---------------------------------------------------------------------------
# Cross-surface SIGNATURE parity (not just capability presence)
# ---------------------------------------------------------------------------
#: MCP pipeline tool -> backing app producer. The presence ratchet
#: (CAPABILITIES) proves each tool is *wired*; this proves each tool forwards
#: every *parameter* of its producer, catching the drift class where the MCP
#: brute_force tool silently lacked variance_threshold / key-material params.
_MCP_TOOL_PRODUCERS = {
    "search_reduce": "search_reduce",
    "brute_force": "brute_force",
    "n_sweep": "n_sweep",
    "emit_plugin": "emit_plugin",
    "consensus": "consensus",
    "auto_floor": "auto_floor",
    "export_pattern": "export_pattern",
    # P2.3's manual complement. Mirrors its producer 1:1 (every param but the
    # resolved key_material dict), so it needs no _MCP_ALLOWED_OMISSIONS entry.
    "manual_export_pattern": "manual_export_pattern",
    # P2.4's per-offset investigation view. The first INSPECT producer in this
    # map (see the producer_modules lookup below); it mirrors its producer 1:1
    # apart from the ToolSession the surface owns, so it needs no
    # _MCP_ALLOWED_OMISSIONS entry.
    "analyze_region": "analyze_region_result",
    "export_keylog": "keylog_result",
    "verify": "verify_key_result",
    "experiment": "experiment_result",
    # The pcap arm/validate step. Wired on all four surfaces since Phase 1 but
    # left out of this map, so its MCP signature parity went unguarded; adding
    # it is a pure tightening (it needs no _MCP_ALLOWED_OMISSIONS entry).
    "inspect_pcap": "inspect_pcap",
    # A4's exploratory producer. Added with the tool, and likewise needing no
    # _MCP_ALLOWED_OMISSIONS entry: the tool mirrors the producer 1:1.
    "analyze_candidates": "analyze_candidates",
    # B1/B3 — the key-location spine. Both mirror their producer 1:1 and so
    # need no _MCP_ALLOWED_OMISSIONS entry either.
    "locate_key": "locate_key",
    "export_key_pattern": "export_key_pattern",
    # C3's paired field search. Mirrors its producer 1:1 (every param but the
    # resolved key_material dict and the on_source hook, both in
    # _INTERNAL_PRODUCER_PARAMS), so it needs no _MCP_ALLOWED_OMISSIONS entry.
    "locate_field_across_pairs": "locate_field_across_pairs",
    # D1's rule scanner. Mirrors its producer 1:1 (every param but the resolved
    # key_material dict and the on_source hook, both in
    # _INTERNAL_PRODUCER_PARAMS), so it needs no _MCP_ALLOWED_OMISSIONS entry.
    "scan_yara_rule": "scan_yara_rule",
    # D2's scorer. Mirrors its producer 1:1 -- and has NO key-material or
    # on_source params to omit, because it opens no dump: both sides of the
    # comparison arrive as data.
    "score_detector_matches": "score_detector_matches",
    # D3's plugin verifier. Mirrors its producer 1:1 (every param but the
    # resolved key_material dict and the on_source hook, both in
    # _INTERNAL_PRODUCER_PARAMS), so it needs no _MCP_ALLOWED_OMISSIONS entry.
    "verify_vol3_plugin": "verify_vol3_plugin",
    # T3's plugin synthesis. Mirrors its producer 1:1 (every param but the
    # resolved key_material dict and the on_source hook), so it needs no
    # _MCP_ALLOWED_OMISSIONS entry.
    "synthesize_vol3_plugin": "synthesize_vol3_plugin",
    # The N-dump aligned window. NOT a pipeline producer (it lives in
    # app.tools_consensus -- see the producer_modules map below), but it is
    # held to the same signature parity for the same reason: a window whose
    # MCP surface silently lacks `slab_offset` or `classify` is a window an
    # agent can only ask half the questions of.
    "aligned_window": "aligned_window_result",
    # The window's complement: every occurrence of a class, paginated and
    # jumpable. A consensus producer like ``aligned_window`` (see the
    # producer_modules lookup below); it mirrors its producer 1:1 apart from
    # the ToolSession the surface owns, so it needs no _MCP_ALLOWED_OMISSIONS
    # entry. Guarded here so a new page/filter parameter cannot reach the web
    # and CLI surfaces while the agent surface silently keeps the old question.
    "consensus_regions": "class_regions_result",
    # R3's in-image sibling differential. Mirrors its producer 1:1.
    "image_sibling_diff": "sibling_diff_result",
    # J4's blind run. Mirrors its producer 1:1 (minus on_progress / is_cancelled).
    "vol3_discover": "discover_keys_result",
    # L2's one-call pipeline. Mirrors its producer 1:1 (minus on_progress / is_cancelled).
    "pipeline_run": "pipeline_run",
    # The Windows heap-block reduction and the method suggestion. Both mirror
    # their producer 1:1 (minus the hooks / resolved key material).
    "search_reduce_windows_heap": "search_reduce_windows_heap",
    "suggest_pipeline_method": "suggest_pipeline_method",
    # Its Go heap-slot twin (pipeline.search_reduce_go_heap), same 1:1 mirror.
    "search_reduce_go_heap": "search_reduce_go_heap",
    # Its Android Scudo chunk twin (pipeline.search_reduce_android), same 1:1
    # mirror under the method's name.
    "search_reduce_scudo": "search_reduce_android",
    # The Scudo run's own plugin (pipeline.emit_plugin_scudo). Mirrors its
    # producer 1:1 (minus the hooks), so it needs no _MCP_ALLOWED_OMISSIONS entry.
    "emit_plugin_scudo": "emit_plugin_scudo",
    # The capture-adapter pair (pcap.protocols / pcap.verify_candidate). Both
    # live in app.tools_pcap_capture (see producer_modules below) and mirror
    # their producer 1:1, so they need no _MCP_ALLOWED_OMISSIONS entry.
    "inspect_pcap_protocols": "capture_protocols_result",
    "verify_pcap_candidate": "capture_verify_result",
}
#: Producer params that are orchestration internals, never surfaced on any tool.
#: ``key_material`` is the resolved dict a surface *builds* from the individual
#: key_file/passphrase/kem_key_file args, so it is never a direct tool param;
#: ``session`` is the ToolSession the surface owns (the MCP server closes over
#: its own ``_session``), so an inspect producer's leading parameter is likewise
#: never a tool param. ``method_record`` is the ``auto`` resolution a pipeline
#: run / collect session hands a heap-block producer; a stand-alone tool call
#: is the explicit method, which the producer records by default.
_INTERNAL_PRODUCER_PARAMS = {
    "on_progress", "on_source", "is_cancelled", "key_material", "session",
    "method_record",
}
#: Real MCP-surface gaps the parity guard discovered — a shrink-only baseline
#: (same philosophy as capabilities.KNOWN_PARITY_GAPS). Each entry is a producer
#: parameter the MCP tool does not yet forward; close them as encrypted-reference
#: / feature support is intentionally added to that tool (brute_force already
#: closed its key-material gap). This dict may only shrink.
_MCP_ALLOWED_OMISSIONS: dict = {
    # Feature-design params not (yet) surfaced on MCP — a judgment call about the
    # tool's surface, not an encrypted-support bug. Close when intentionally added.
    "emit_plugin": {"min_static_ratio", "write_fields"},
    "consensus": {"persist_welford"},
}

#: Producer param -> the name the MCP tool surfaces it under. ``force`` is the
#: memory-budget override; on the agent surface it is spelled ``force_memory``
#: (as on CLI/REST) so it cannot be mistaken for a generic "force" flag. Applied
#: to the producer params before comparing, so parity is still enforced under
#: the surface name.
_MCP_PARAM_RENAMES = {"force": "force_memory"}


def test_mcp_pipeline_tools_expose_all_producer_params():
    """Signature parity: every MCP pipeline tool forwards every parameter of its
    backing app producer (minus internal orchestration hooks), so a producer
    gaining a parameter cannot silently leave the MCP surface behind."""
    import inspect

    pytest.importorskip("mcp")
    from memdiver.app import (
        experiment_orchestration,
        goheap_reduce,
        tools_consensus,
        tools_inspect,
        tools_pipeline,
        tools_discover,
        tools_emit_scudo,
        tools_pcap_capture,
        tools_pipeline_android,
        tools_pipeline_run,
        tools_pipeline_windows,
        tools_sibling_diff,
    )
    from memdiver.mcp_server.server import create_server

    server = create_server()
    tools = {t.name: t for t in server._tool_manager.list_tools()}

    # experiment_result was extracted to its own module (P3.1) and
    # analyze_region_result is an inspect producer (P2.4); everything else
    # still lives in tools_pipeline.
    producer_modules = {
        "experiment_result": experiment_orchestration,
        "analyze_region_result": tools_inspect,
        "aligned_window_result": tools_consensus,
        "class_regions_result": tools_consensus,
        "sibling_diff_result": tools_sibling_diff,
        "discover_keys_result": tools_discover,
        "pipeline_run": tools_pipeline_run,
        "search_reduce_windows_heap": tools_pipeline_windows,
        "suggest_pipeline_method": tools_pipeline_windows,
        "search_reduce_go_heap": goheap_reduce,
        "search_reduce_android": tools_pipeline_android,
        "capture_protocols_result": tools_pcap_capture,
        "capture_verify_result": tools_pcap_capture,
        "emit_plugin_scudo": tools_emit_scudo,
    }

    # CLI and job callers select whether a coded synthesis refusal retains discovery.
    internal_by_producer = {"discover_keys_result": {"report_synthesis_failure"}}
    problems = []
    for tool_name, producer_attr in _MCP_TOOL_PRODUCERS.items():
        assert tool_name in tools, f"MCP tool {tool_name!r} is not registered"
        source = producer_modules.get(producer_attr, tools_pipeline)
        producer = getattr(source, producer_attr)
        tool_params = set(inspect.signature(tools[tool_name].fn).parameters)
        producer_params = {
            _MCP_PARAM_RENAMES.get(name, name)
            for name, p in inspect.signature(producer).parameters.items()
            if p.kind not in (p.VAR_KEYWORD, p.VAR_POSITIONAL)
        }
        expected = (producer_params - _INTERNAL_PRODUCER_PARAMS
                    - internal_by_producer.get(producer_attr, set())
                    - _MCP_ALLOWED_OMISSIONS.get(tool_name, set()))
        missing = expected - tool_params
        if missing:
            problems.append(f"  {tool_name}: MCP tool omits producer params {sorted(missing)}")
    assert not problems, "MCP signature-parity drift:\n" + "\n".join(problems)
