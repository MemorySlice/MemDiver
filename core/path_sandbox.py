"""Check server paths against configured read and write roots.

``api/path_policy.py`` (REST) and ``mcp_server/path_guard.py`` (MCP) both apply
the policy described there; this module owns the parts that need no web
framework: which argument names carry server paths, how to walk an argument
tree for them, which roots are admitted implicitly, and the one denial message.

The argument checks are inactive when the caller passes no roots.
Explicit write containment always requires an allowed root.
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Any, Iterable, Iterator, Optional

from memdiver.core.service_errors import CapabilityError, ErrorCategory

#: Argument names (query params / JSON keys / MCP tool parameters, at any depth)
#: that carry a filesystem path the server will READ.
READ_PATH_KEYS = frozenset({
    "path", "paths", "dump_path", "dump_paths", "msl_path", "anchor_path",
    "additional_paths", "source_paths", "selected_dump_paths", "pcap_path",
    "root", "library_dir", "library_dirs", "input_path", "dataset_root",
    "variance_path", "plugin_path", "rule_paths", "case_dir",
    "image_path", "view_path", "isf",
    "isf_path", "against_isf", "ground_truth", "type_hints_isf",
    "capture_id", "keylog_path", "per_dump",
    "model_path", "needles", "related", "key_material_by_path",
    "key_file", "kem_key_file", "maps_path", "oracle_config_path",
    "oracle_path", "hits_path", "candidates_path", "raw_path",
    # reference_path (MCP search_reduce/brute_force/emit_plugin/auto_floor) and
    # reference_dump (REST /api/pipeline/auto-floor) are opened server-side;
    # ``dumps`` (aligned-window / consensus) holds paths (ints are indices and
    # are skipped); ``state_path`` is the brute-force Welford state read.
    "reference_path", "reference_dump", "dumps", "state_path",
    # synthesize_vol3_plugin / vol3_exec (T3): oracle evidence, the full image
    # and its own evidence are opened; plugin_dirs are IMPORTED by ``vol -p``
    # and symbol_dirs read by ``vol -s``.
    "oracle_sample_path", "sample_path", "full_image", "full_image_sample", "symbol_dirs",
    "plugin_dirs",
    # synthesize_vol3_plugin held-out mode: the plugin is run on these captures.
    "prove_paths",
    # pipeline_run / POST /api/pipeline/run: one oracle sample (or null) per dump.
    "oracle_samples",
    # The ``vol`` launcher and its interpreter are EXECUTED (verify-plugin,
    # synthesize, vol3 exec): a sandboxed deployment confines them like reads.
    "vol_bin", "vol_python",
    # vol3_referee: the corpus directory of captures + ground-truth sidecars is read.
    "corpus",
    # RAM map (REST /api/image/ram-map/compare|finding|findings): the other
    # capture's / the finding's view descriptor and its image are opened.
    "after_view_path", "before_view_path", "source_view_path",
    # Capture folders: ``captures`` lists the memory images extracted by
    # /api/image/extract-folder; the saved CaptureFolderSession carries the
    # kernel profile and each capture's extracted ``.msl``.
    "captures", "profile_path", "extraction_path",
})

#: Argument names that carry a filesystem path the server will WRITE. REST
#: confines these itself (upload dir / case roots); the MCP guard confines them
#: to the sandbox roots when the sandbox is ON (policy OFF: unrestricted).
WRITE_PATH_KEYS = frozenset({
    "out_path", "output_path", "out_dir", "output_dir", "candidates_out",
    "output",  # MCP capture_dump / REST CaptureRequest: the dump file to create
})

#: Parameters holding a case NAME or path that creates the case (``case_init``):
#: a bare name files under the cases root; a path-shaped value is a WRITE path.
CASE_NAME_KEYS = frozenset({"case"})

#: Keys whose value is a mapping ``{path: path}``: BOTH keys and values are paths.
PATH_MAPPING_KEYS = frozenset({"per_dump"})

#: Keys whose value is a mapping whose KEYS (at the given nesting depth) are
#: paths and whose values are not: ``needles`` = ``{dump_path: hex}``,
#: ``related`` = ``{name: {dump_path: hex}}`` (depth 2), ``key_material_by_path``
#: = ``{dump_path: {key_file, ...}}`` (the inner ``key_file`` is its own key).
PATH_KEYED_MAPPINGS = {"needles": 1, "related": 2, "key_material_by_path": 1}

#: Keys whose value is usually NOT a path (a bare case name / a sha256): admitted
#: as is; only a path-shaped value goes through the sandbox.
NAME_OR_PATH_KEYS = frozenset({"case_dir", "capture_id"}) | CASE_NAME_KEYS

ADMIT_HOW_TO = (
    "add its directory to MEMDIVER_ALLOWED_ROOTS (os.pathsep-separated), or add it "
    "as a favourite in the file browser"
)

#: The machine-readable code of EVERY path-rule denial (read sandbox, write
#: containment). Clients key their hint text off it (``errorCodes.path.outside_sandbox``).
OUTSIDE_SANDBOX = "path.outside_sandbox"

#: Where the server process was started; captured ONCE at import (the sandbox
#: admits it so a relative path typed in the launch directory keeps working).
STARTUP_CWD = os.getcwd()


def temp_roots() -> list[str]:
    """The system temp dir (plus ``$TMPDIR``); resolution adds macOS ``/private/...``."""
    roots = [tempfile.gettempdir()]
    if os.environ.get("TMPDIR"):
        roots.append(os.environ["TMPDIR"])
    return roots


def implicit_roots() -> list[str]:
    """Roots admitted whenever the sandbox is on: startup cwd + temp dirs."""
    return [STARTUP_CWD, *temp_roots()]


def resolve_roots(raw_roots: Iterable[str]) -> list[Path]:
    """Resolve and de-duplicate *raw_roots* (order preserved)."""
    roots: list[Path] = []
    for raw in raw_roots:
        resolved = Path(raw).expanduser().resolve(strict=False)
        if resolved not in roots:
            roots.append(resolved)
    return roots


def within(candidate: Path, roots: Iterable[Path]) -> bool:
    return any(candidate == root or candidate.is_relative_to(root) for root in roots)


def denial_message(path: str | Path, roots: Iterable[Path]) -> str:
    """The actionable text of a read-sandbox denial."""
    listed = ", ".join(str(r) for r in roots) or "(none)"
    return (
        f"read path {str(path)!r} is outside the read sandbox "
        f"(MEMDIVER_ALLOWED_ROOTS is set). Admitted roots: {listed}. "
        f"To admit it, {ADMIT_HOW_TO}."
    )


def path_denial(message: str, status: int = 403) -> CapabilityError:
    """Build a precondition error with code ``path.outside_sandbox``.

    Every refusal (read or write, REST or MCP) is built here, so they all carry
    the same ``code``/``category``; *status* is 403 except where a route has
    always answered 400 for an upload-directory escape.
    """
    return CapabilityError(message, category=ErrorCategory.PRECONDITION,
                           status=status, code=OUTSIDE_SANDBOX)


def admit(path: str | Path, roots: list[Path]) -> Path:
    """Return *path* resolved, or raise a 403 ``CapabilityError`` if outside *roots*.

    An empty *roots* (sandbox off) passes the path through unresolved.
    """
    candidate = Path(path).expanduser()
    if not roots:
        return candidate
    resolved = candidate.resolve(strict=False)
    if not within(resolved, roots):
        raise path_denial(denial_message(path, roots))
    return resolved


def is_bare_case_name(name: "str | Path") -> bool:
    """Return true when *name* is a bare case NAME (filed under the cases root), not a path.

    The ONE rule every surface shares (REST routers, the MCP guard,
    ``analysis.case.case_path``): non-blank, no ``/`` or ``\\`` separator (either
    platform's), and not starting with ``.`` (``.``, ``..``, hidden) or ``~``.
    """
    text = str(name)
    return (bool(text.strip()) and "/" not in text and "\\" not in text
            and not text.startswith((".", "~")))


def is_path_shaped(key: str, value: str) -> bool:
    """Return true when *value* under *key* must be sandbox-checked."""
    if key not in NAME_OR_PATH_KEYS:
        return True
    return bool(value.strip()) and not is_bare_case_name(value)


def write_denial_detail(field: str, candidate: str | Path, roots: Iterable[Path],
                        example_name: str = "output", where: str = "") -> str:
    """Actionable text for a refused WRITE path: the path, the allowed write
    locations (resolved) and a concrete example under the first of them."""
    resolved = [Path(r).resolve() for r in roots]
    listed = ", ".join(str(r) for r in resolved) or "(none configured)"
    example = f"{resolved[0] / example_name}" if resolved else example_name
    return (
        f"{field} {str(candidate)!r} escapes the locations the server may write to. "
        f"Allowed write locations{f' ({where})' if where else ''}: {listed}. Example of an accepted path: {example}"
    )


def write_denial(field: str, candidate: str | Path, roots: Iterable[Path],
                 example_name: str = "output", where: str = "", *,
                 status: int = 403) -> CapabilityError:
    """The coded refusal of a WRITE path outside *roots* (text: :func:`write_denial_detail`).

    For a router that has already decided (e.g. via ``ensure_within``) that the
    path escapes; :func:`contain_write_target` raises the same error itself.
    """
    return path_denial(
        write_denial_detail(field, candidate, roots, example_name, where), status)


def contain_write_target(value: str | Path, roots: Iterable[Path], *,
                         field: str = "output path", example_name: str = "out/result",
                         where: str = "") -> str:
    """Return *value* resolved, or raise a 403 ``CapabilityError`` outside *roots*.

    The ONE write-target containment check (REST routers and the MCP guard).
    ``~`` is expanded and symlinks / ``..`` are resolved before the comparison;
    an empty *roots* admits nothing. *field*, *example_name* and *where* only
    shape the denial text (:func:`write_denial_detail`).
    """
    admitted = [Path(r).resolve() for r in roots]
    resolved = Path(value).expanduser().resolve(strict=False)
    if not within(resolved, admitted):
        raise write_denial(field, value, admitted, example_name, where)
    return str(resolved)


def _mapping_keys(value: Any, depth: int) -> Iterator[str]:
    """The dict keys *depth* levels down (1 = this dict's own keys)."""
    if not isinstance(value, dict):
        return
    for key, child in value.items():
        if depth <= 1:
            if isinstance(key, str) and key.strip():
                yield key
        else:
            yield from _mapping_keys(child, depth - 1)


def iter_path_values(value: Any, key_matches: "bool | str") -> Iterator[str]:
    """Walk arguments and yield values and mapping keys that name read paths."""
    if isinstance(value, dict) and key_matches in PATH_MAPPING_KEYS:
        for key, child in value.items():
            yield from iter_path_values(key, key_matches)
            yield from iter_path_values(child, key_matches)
    elif isinstance(value, dict) and key_matches in PATH_KEYED_MAPPINGS:
        yield from _mapping_keys(value, PATH_KEYED_MAPPINGS[str(key_matches)])
        if key_matches == "key_material_by_path":
            yield from iter_path_values(value, False)
    elif key_matches in PATH_KEYED_MAPPINGS:
        return  # a path-keyed mapping field holding a non-mapping: nothing to check
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from iter_path_values(child, key if key in READ_PATH_KEYS else False)
    elif isinstance(value, list):
        for child in value:
            yield from iter_path_values(child, key_matches)
    elif key_matches and isinstance(value, str) and value.strip():
        if is_path_shaped(str(key_matches), value):
            yield value


def iter_write_values(value: Any) -> Iterator[str]:
    """Walk nested arguments and yield nonblank write-path fields."""
    if isinstance(value, dict):
        for key, child in value.items():
            if key in WRITE_PATH_KEYS and isinstance(child, str) and child.strip():
                yield child
            else:
                yield from iter_write_values(child)
    elif isinstance(value, list):
        for child in value:
            yield from iter_write_values(child)


def check_write_arguments(arguments: Optional[dict], roots: list[Path]) -> None:
    """Admit every write path named in an argument mapping under *roots*."""
    if not roots or not arguments:
        return
    for value in iter_write_values(arguments):
        admit(value, roots)


def check_arguments(arguments: Optional[dict], roots: list[Path]) -> None:
    """Admit every read path named in an argument mapping; raise on the first denial."""
    if not roots or not arguments:
        return
    for value in iter_path_values(arguments, False):
        admit(value, roots)
