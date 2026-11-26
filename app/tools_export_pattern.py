"""Export a pattern from dump bytes.

Select the region automatically or supply its offset and length.
The same producers serve the command line, HTTP, and MCP.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from memdiver.core.service_errors import (
    CapabilityError,
    ErrorCategory,
    FileNotFoundServiceError,
)
from memdiver.core.service_result import Diagnostic, Severity

from .key_material import key_material_kwargs
from ._pipeline_common import PATTERN_OVER_SCAN_LIMIT_CODE, _ensure_dir


# ----------------------------------------------------------------------
# export-pattern  (YARA / JSON / Volatility3 from a consensus auto-region)
# ----------------------------------------------------------------------


def export_pattern(
    *,
    dump_paths: List[str],
    output_dir: Optional[str] = None,
    fmt: str = "volatility3",
    name: str = "memdiver_pattern",
    align: bool = True,
    context: int = 32,
    min_static_ratio: float = 0.3,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Find a volatile region across the dumps and export a pattern.

    Choose YARA, JSON, or Volatility 3 format. The response includes
    the rendered content. Supply *output_dir* to write it to disk.

    For encrypted MSL inputs, supply decoded *key_material* or pass
    the key file, passphrase, or KEM key file arguments. Setting
    *force* bypasses the consensus memory budget check.
    """
    # AnalysisServiceError (raised by auto_export_pattern) is already a
    # CapabilityError subclass carrying its own accurate category/status
    # (e.g. DumpsNotFoundError -> NOT_FOUND/404, EmptyRegionError ->
    # INTERNAL/500) -- it is allowed to propagate unmodified so the MCP
    # funnel and any HTTP translator see the real category instead of a
    # blanket INVALID_INPUT.
    from memdiver.app.export_service import auto_export_pattern

    paths = [Path(p) for p in dump_paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")
    if len(paths) < 2:
        raise CapabilityError(
            f"Need at least 2 dumps, got {len(paths)}",
            category=ErrorCategory.PRECONDITION,
        )

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    result = auto_export_pattern(
        paths, fmt=fmt, name=name, align=align, context=context,
        min_static_ratio=min_static_ratio, key_material=km, force=force,
    )
    # Checked BEFORE the caller sees it (and before ``output_dir`` writes it):
    # an emitted pattern wider than libyara will verify matches nothing at all,
    # and a signature on disk outlives the session that made it. No ``context``
    # to name here -- these two producers size their window from a region.
    return _attach_scan_limit_diagnostic(
        _export_payload(result, name=name, output_dir=output_dir))


def manual_export_pattern(
    *,
    dump_paths: List[str],
    offset: int,
    length: int,
    output_dir: Optional[str] = None,
    fmt: str = "volatility3",
    name: str = "memdiver_pattern",
    min_static_ratio: float = 0.3,
    key_file: Optional[str] = None,
    passphrase: Optional[str] = None,
    kem_key_file: Optional[str] = None,
    key_material: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Export a pattern from the specified offset and length.

    Read the region through each dump's memory projection. MSL offsets
    are relative to that projection. Encrypted MSL inputs require key
    material as for :func:`export_pattern`. The response uses the same
    format and can include a written pattern path.
    """
    # AnalysisServiceError (raised by the compute) is already a CapabilityError
    # subclass with its own accurate category/status; it is allowed to
    # propagate unmodified for the same reasons documented on export_pattern.
    from memdiver.app.export_service import (
        manual_export_pattern as _manual_export,
    )

    paths = [Path(p) for p in dump_paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise FileNotFoundServiceError(f"File not found: {', '.join(missing)}")
    if len(paths) < 2:
        raise CapabilityError(
            f"Need at least 2 dumps, got {len(paths)}",
            category=ErrorCategory.PRECONDITION,
        )

    km = _resolve_key_material(key_material, key_file, passphrase, kem_key_file)
    result = _manual_export(
        paths, offset=offset, length=length, fmt=fmt, name=name,
        min_static_ratio=min_static_ratio, key_material=km,
    )
    # Checked BEFORE the caller sees it (and before ``output_dir`` writes it):
    # an emitted pattern wider than libyara will verify matches nothing at all,
    # and a signature on disk outlives the session that made it. No ``context``
    # to name here -- these two producers size their window from a region.
    return _attach_scan_limit_diagnostic(
        _export_payload(result, name=name, output_dir=output_dir))


def _resolve_key_material(
    key_material: Optional[Dict[str, Any]],
    key_file: Optional[str],
    passphrase: Optional[str],
    kem_key_file: Optional[str],
) -> Dict[str, Any]:
    """Return ``open_dump`` key kwargs from either idiom.

    A pre-decoded ``key_material`` dict (web / CLI, already read + decoded by
    that surface) is used as-is; otherwise the file-path params (MCP) are read
    from disk via :func:`key_material_kwargs`.
    """
    if key_material is not None:
        return key_material
    return key_material_kwargs(key_file, passphrase, kem_key_file)


def _scan_limit_diagnostic(
    pattern: Dict[str, Any], *, context: Optional[int] = None,
) -> Optional[Diagnostic]:
    """Warn when *pattern* is too wide for libyara to verify, else ``None``.

    Consulted by every producer that WRITES a pattern, before the artifact is
    handed back or written to disk. ``context`` is named in the message when
    the caller has one (:func:`export_key_pattern`), because the context is the
    knob that caused the width and the reader needs to know which number to
    turn down; the auto/manual exports size their window from a region instead
    and pass ``None``.

    ``None`` is returned for a pattern with NO wildcard, and that exemption is
    measured rather than assumed: a hex string without ``??`` compiles to a
    literal, not a regexp, and libyara matches an 8 KiB literal without
    complaint. Only the regexp path is clamped.
    """
    from memdiver.engine.yara_scan import (
        measure_hex_string_widths,
        pattern_exceeds_scan_limit,
        regexp_scan_limit,
    )

    wildcard_pattern = pattern.get("wildcard_pattern")
    if not isinstance(wildcard_pattern, str) or "?" not in wildcard_pattern:
        return None
    # Prefer the emitter's own measured length; fall back to counting the
    # tokens actually in the string, so a pattern dict with a missing or
    # unparseable ``length`` still gets checked instead of skipped.
    declared = pattern.get("length")
    width: Optional[int] = declared if isinstance(declared, int) and declared > 0 else None
    if width is None:
        measured, _ = measure_hex_string_widths("= {" + wildcard_pattern + "}")
        width = max(measured) if measured else None
    if not pattern_exceeds_scan_limit(width):
        return None
    limit = regexp_scan_limit()
    if context is not None and limit is not None:
        # ``width == 2 * context + key_span``, so the key span falls out of the
        # two numbers we have. Deriving it beats reading ``key_length`` off the
        # pattern dict, which does NOT carry it (``YaraExporter.export`` takes
        # it as a separate argument) -- that gave a key span of 0 and advised
        # exactly the ``--context`` that had just produced a dead rule.
        key_span = max(0, width - 2 * context)
        safe_context = max(0, (limit - key_span) // 2)
        context_clause = (
            f"--context {context} produced it; re-emit with --context "
            f"{safe_context} or less, which keeps the window "
            f"({2 * safe_context + key_span} bytes for this "
            f"{key_span}-byte key span) inside the limit. "
        )
    else:
        context_clause = (
            f"Narrow the exported region until the pattern is at most "
            f"{limit} bytes wide. "
        )
    return Diagnostic(
        code=PATTERN_OVER_SCAN_LIMIT_CODE,
        message=(
            f"This pattern is {width} bytes wide, over the {limit} bytes the "
            f"installed libyara will verify, so the rule being emitted matches "
            f"NOTHING — not even the dump its own bytes were read from. "
            f"libyara compiles a hex string containing '??' to a regexp and "
            f"verifies it outward from one chosen atom, clamped to "
            f"YR_RE_SCAN_LIMIT (yara-python 4.5.3/4.5.4 regressed that "
            f"constant from 4096 to 1024), reporting no match on overrun with "
            f"no error of any kind. " + context_clause +
            f"A wider window is NOT available by upgrading: the upstream "
            f"revert is unreleased, so 4.5.4 is the newest wheel published."
        ),
        severity=Severity.WARNING,
        details={"pattern_length": width, "scan_limit": limit,
                 "context_requested": context},
    )


def _attach_scan_limit_diagnostic(
    payload: Dict[str, Any], *, context: Optional[int] = None,
) -> Dict[str, Any]:
    """Append :func:`_scan_limit_diagnostic` to *payload*, in place.

    The key is created ONLY when there is something to report, so an export of
    a normally-sized pattern keeps the exact payload shape it has always had
    (the auto/manual export bodies carry no ``diagnostics`` list otherwise, and
    the web ``/auto-export`` response body is asserted against that shape).
    """
    diagnostic = _scan_limit_diagnostic(payload.get("pattern") or {},
                                        context=context)
    if diagnostic is not None:
        payload.setdefault("diagnostics", []).append(diagnostic.to_dict())
    return payload


def _require_bare_name(name: str) -> None:
    """Require a bare filename stem for the pattern name.

    Raise an invalid-input error for a name with path components.
    """
    if (not name or name in (".", "..") or "/" in name or "\\" in name
            or "\x00" in name):
        raise CapabilityError(
            f"Invalid input: pattern name {name!r} must be a bare filename",
            category=ErrorCategory.INVALID_INPUT,
        )


def _export_payload(
    result: Dict[str, Any], *, name: str, output_dir: Optional[str],
) -> Dict[str, Any]:
    """Return the pattern data and rendered content.

    Include the written path when the export service saved a file.
    """
    payload: Dict[str, Any] = {
        "format": result["format"],
        "content": result["content"],
        "pattern": result["pattern"],
        "region": result["region"],
    }
    if output_dir:
        ext = {"yara": "yar", "json": "json", "volatility3": "py"}.get(
            result["format"], "txt")
        _require_bare_name(name)
        out = _ensure_dir(Path(output_dir))
        pattern_path = out / f"{name}.{ext}"
        pattern_path.write_text(result["content"])
        payload["pattern_path"] = str(pattern_path)
    return payload
