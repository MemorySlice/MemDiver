"""Export byte patterns from two or more memory dumps.

The CLI, HTTP API, and MCP export tool share this implementation. The
automatic path builds a consensus from open dump sources. Its offsets
refer to the consensus projection. Use the manual path for a shared
source offset or the located path for windows with different offsets.
Close the sources before rendering the pattern."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from memdiver.app.composition import open_dump, raise_if_locked
from memdiver.core.service_errors import (
    CapabilityError,
    EncryptedDumpLockedError,
    ErrorCategory,
)
from memdiver.core.service_result import KeyStatus
from memdiver.engine.consensus import ConsensusVector

logger = logging.getLogger("memdiver.app.export_service")


class AnalysisServiceError(CapabilityError, ValueError):
    """Report an export error with a category and an HTTP status hint.

    The ValueError base preserves the public exception contract for callers
    that catch invalid inputs as ValueError."""

    def __init__(
        self,
        message: str,
        status: int = 400,
        *,
        category: ErrorCategory = ErrorCategory.INVALID_INPUT,
        code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(
            message,
            category=category,
            status=status,
            code=code,
            details=details,
        )


class DumpsNotFoundError(AnalysisServiceError):
    def __init__(self, missing: List[str]) -> None:
        super().__init__(
            f"Files not found: {missing[:3]}",
            status=404,
            category=ErrorCategory.NOT_FOUND,
        )
        self.missing = missing


class TooFewDumpsError(AnalysisServiceError):
    def __init__(self) -> None:
        super().__init__(
            "Need at least 2 dumps",
            status=400,
            category=ErrorCategory.PRECONDITION,
        )


class NoVolatileRegionsError(AnalysisServiceError):
    def __init__(self) -> None:
        super().__init__(
            "No KEY_CANDIDATE regions found",
            status=404,
            category=ErrorCategory.NOT_FOUND,
        )


class KeyNotFoundError(AnalysisServiceError):
    """Report that key location returned no match.

    Use the verdict to distinguish a completed search from a search with
    insufficient readable coverage. A verdict of ``not_searched`` leaves
    the presence of the key unknown."""

    def __init__(
        self,
        message: str = "Key bytes not found in any searched dump",
        *,
        verdict: Optional[str] = None,
    ) -> None:
        super().__init__(
            message,
            status=404,
            category=ErrorCategory.NOT_FOUND,
        )
        self.verdict = verdict


class EmptyRegionError(AnalysisServiceError):
    def __init__(self) -> None:
        super().__init__(
            "Failed to read region",
            status=500,
            category=ErrorCategory.INTERNAL,
        )


class InsufficientStaticError(AnalysisServiceError):
    def __init__(self, ratio: float, required: float) -> None:
        msg = (
            f"Insufficient static bytes for pattern "
            f"({ratio * 100:.1f}% static, need {required * 100:.1f}%)"
        )
        super().__init__(msg, status=400, category=ErrorCategory.PRECONDITION)
        self.ratio = ratio
        self.required = required


class UnknownFormatError(AnalysisServiceError):
    def __init__(self, fmt: str) -> None:
        super().__init__(
            f"Unknown format: {fmt}",
            status=400,
            category=ErrorCategory.UNSUPPORTED,
        )
        self.format = fmt


SUPPORTED_FORMATS = ("yara", "json", "volatility3", "vol3")


def auto_export_pattern(
    dump_paths: List[Union[str, Path]],
    *,
    fmt: str = "volatility3",
    name: str = "memdiver_pattern",
    align: bool = True,
    context: int = 32,
    min_static_ratio: float = 0.3,
    key_material: Dict[str, Any] | None = None,
    force: bool = False,
) -> Dict[str, Any]:
    """Export a pattern around the largest volatile region.

    Open at least two dumps and build a consensus. With ``align=True``,
    select from the aligned candidate list. Otherwise, select from volatile
    regions at least 16 bytes long. Pad the selected region by ``context``
    bytes on each side within the consensus bounds. Treat zero-variance
    bytes as static and enforce ``min_static_ratio``.

    Set ``key_material`` to the decryption arguments for ``open_dump``.
    Set ``force`` to bypass the consensus memory-budget check.

    Return ``format``, ``content``, ``pattern``, and ``region``. The
    region contains ``offset``, ``length``, ``key_start``, and the
    exclusive ``key_end`` in the consensus projection."""
    from memdiver.architect.pattern_generator import PatternGenerator

    paths = [Path(p) for p in dump_paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise DumpsNotFoundError(missing)
    if len(paths) < 2:
        raise TooFewDumpsError()

    fmt_lower = fmt.lower()
    if fmt_lower not in SUPPORTED_FORMATS:
        raise UnknownFormatError(fmt)

    # Open every source through a proper context manager so the underlying
    # readers (and mmaps) are released on normal exit AND on error.
    # Nested `with` via an exit stack so every opened source is paired.
    from contextlib import ExitStack

    with ExitStack() as stack:
        sources = [stack.enter_context(open_dump(p, **(key_material or {})))
                   for p in paths]

        # A locked (missing/wrong-key) encrypted .msl reads back empty, which
        # the consensus below would misattribute as "no KEY_CANDIDATE regions".
        # Surface the lock explicitly before that empty-region handling; a
        # decrypted-but-empty dump still falls through to NoVolatileRegionsError.
        # One shared guard (``app.composition.raise_if_locked``) — this used to
        # be an inline copy of the same three lines.
        for source in sources:
            raise_if_locked(source)

        cm = ConsensusVector()
        cm.build_from_sources(sources, force=force)

    # Sources are closed once the consensus is built; reference_bytes
    # and variance are copies held on `cm` and outlive the sources.

    if cm.size == 0:
        raise NoVolatileRegionsError()

    if align:
        volatile = cm.get_aligned_candidates()
    else:
        volatile = cm.get_volatile_regions(min_length=16)

    if not volatile:
        raise NoVolatileRegionsError()

    best = max(volatile, key=lambda r: r.end - r.start)
    offset = max(0, best.start - context)
    end = min(cm.size, best.end + context)
    length = end - offset
    if length <= 0:
        raise EmptyRegionError()

    reference = cm.reference_bytes[offset:end]
    if not reference:
        raise EmptyRegionError()

    # Static mask derived directly from the consensus variance: a byte is
    # static across all aligned inputs iff its variance is exactly zero.
    # This replaces StaticChecker.check(), which re-read file bytes at
    # absolute file offsets — valid for the flat-file consensus path but
    # semantically wrong for the ASLR-aligned consensus path (the aligned
    # offsets don't map back to a single file offset per dump).
    import numpy as np

    var_slice = cm.variance[offset:end]
    if isinstance(var_slice, np.ndarray):
        static_mask = (var_slice == 0.0).tolist()
    else:
        static_mask = [v == 0.0 for v in var_slice]

    pattern = PatternGenerator.generate(
        reference, static_mask, name, min_static_ratio,
    )
    if pattern is None:
        ratio = (sum(static_mask) / len(static_mask)) if static_mask else 0.0
        raise InsufficientStaticError(ratio, min_static_ratio)

    content = _render_content(
        pattern, fmt_lower,
        key_offset=best.start - offset,
        key_length=best.end - best.start,
    )

    return {
        "format": fmt_lower,
        "content": content,
        "pattern": pattern,
        "region": {
            "offset": offset,
            "length": length,
            "key_start": best.start,
            "key_end": best.end,
        },
    }


def manual_export_pattern(
    dump_paths: List[Union[str, Path]],
    offset: int,
    length: int,
    *,
    fmt: str = "volatility3",
    name: str = "memdiver_pattern",
    min_static_ratio: float = 0.3,
    key_material: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    """Export a pattern from the same byte range in each dump.

    Read the requested range using each source's default view. For MSL,
    the default is the flattened memory projection. For raw dumps, it
    is the file byte stream. Supply decryption arguments in
    ``key_material`` for encrypted MSL inputs.

    Compare the windows byte by byte and require ``min_static_ratio``.
    The returned region treats its entire requested length as the key span.
    Use :func:`located_export_pattern` to specify a key span within
    a window or give each dump a different start offset."""
    from memdiver.architect.pattern_generator import PatternGenerator
    from memdiver.architect.static_checker import StaticChecker

    paths = [Path(p) for p in dump_paths]
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        raise DumpsNotFoundError(missing)
    if len(paths) < 2:
        raise TooFewDumpsError()
    if length <= 0:
        raise EmptyRegionError()

    fmt_lower = fmt.lower()
    if fmt_lower not in SUPPORTED_FORMATS:
        raise UnknownFormatError(fmt)

    # Read the requested region from each dump through its memory projection
    # so .msl offsets are memory-relative and encrypted containers decrypt.
    from contextlib import ExitStack

    with ExitStack() as stack:
        sources = [stack.enter_context(open_dump(p, **(key_material or {})))
                   for p in paths]
        # The auto path above has guarded this since it was written; this path
        # did NOT, and the consequence was a misattribution: a locked encrypted
        # .msl reads back EMPTY rather than raising, so ``check_regions`` got
        # empty regions and the caller saw ``EmptyRegionError`` (500/INTERNAL,
        # "Failed to read region") instead of ``EncryptedDumpLockedError`` and
        # its "supply a key" hint. Same guard, same reason, same place.
        for source in sources:
            raise_if_locked(source)
        regions = [s.read_range(offset, length) for s in sources]

    static_mask, reference = StaticChecker.check_regions(regions)
    if not reference:
        raise EmptyRegionError()

    pattern = PatternGenerator.generate(
        reference, static_mask, name, min_static_ratio,
    )
    if pattern is None:
        ratio = (sum(static_mask) / len(static_mask)) if static_mask else 0.0
        raise InsufficientStaticError(ratio, min_static_ratio)

    # key_start == offset on this path, so the key begins at pattern offset 0.
    content = _render_content(
        pattern, fmt_lower, key_offset=0, key_length=length,
    )

    return {
        "format": fmt_lower,
        "content": content,
        "pattern": pattern,
        "region": {
            "offset": offset,
            "length": length,
            "key_start": offset,
            "key_end": offset + length,
        },
    }


def located_export_pattern(
    windows: Sequence[Tuple[Union[str, Path], int]],
    length: int,
    *,
    key_offset: int,
    key_length: int,
    fmt: str = "volatility3",
    name: str = "memdiver_key_pattern",
    min_static_ratio: float = 0.3,
    key_material: Optional[Dict[str, Any]] = None,
    view: Optional[str] = None,
    return_regions: bool = False,
) -> Dict[str, Any]:
    """Export a pattern from windows around an already-located key.

    Give at least two ``(dump_path, window_start)`` pairs. Put the
    reference dump first. Read ``length`` bytes from each start and
    compare bytes at equal positions within the windows. The key span
    starts at ``key_offset`` and has a length of ``key_length``.
    Keep the span within the window.

    Supply decryption arguments in ``key_material``. Set ``view`` to
    override the sources' default byte views. Format the pattern as
    ``fmt`` and require ``min_static_ratio`` static bytes.

    Return the format, rendered content, pattern, and reference region.
    The result also includes the static mask. Set ``return_regions``
    to include the read windows in input order."""
    from memdiver.architect.pattern_generator import PatternGenerator
    from memdiver.architect.static_checker import StaticChecker

    pairs = [(Path(p), int(start)) for p, start in windows]
    missing = [str(p) for p, _ in pairs if not p.exists()]
    if missing:
        raise DumpsNotFoundError(missing)
    if len(pairs) < 2:
        raise TooFewDumpsError()
    if length <= 0:
        raise EmptyRegionError()
    # A key span outside the window would emit a YARA meta pointing at bytes the
    # rule does not contain. That is a writer bug in the offset arithmetic, and
    # it is cheaper to reject here than to debug from the exported rule.
    if key_length <= 0 or key_offset < 0 or key_offset + key_length > length:
        raise AnalysisServiceError(
            f"Key span [{key_offset}, {key_offset + key_length}) falls outside "
            f"the {length}-byte window",
            status=400,
            category=ErrorCategory.PRECONDITION,
        )

    fmt_lower = fmt.lower()
    if fmt_lower not in SUPPORTED_FORMATS:
        raise UnknownFormatError(fmt)

    # Read each dump's OWN window through its memory projection so .msl offsets
    # are memory-relative and encrypted containers decrypt.
    from contextlib import ExitStack

    view_kwargs: Dict[str, Any] = {} if view is None else {"view": view}
    with ExitStack() as stack:
        sources = [
            stack.enter_context(open_dump(p, **(key_material or {})))
            for p, _ in pairs
        ]
        # Same guard as the other two paths. It matters MORE here: this path is
        # reached only after a key has already been located, so an empty read
        # would surface as "the static mask is 100% static" — a perfect-looking
        # pattern derived from N locked containers.
        for source in sources:
            raise_if_locked(source)
        regions = [
            s.read_range(start, length, **view_kwargs)
            for s, (_, start) in zip(sources, pairs)
        ]

    # check_regions(), NOT check(): check() re-reads RAW FILE bytes at absolute
    # file offsets, which is wrong for a .msl memory projection (and for any
    # encrypted container). We already hold the projected bytes.
    static_mask, reference = StaticChecker.check_regions(regions)
    if not reference:
        raise EmptyRegionError()

    pattern = PatternGenerator.generate(
        reference, static_mask, name, min_static_ratio,
    )
    if pattern is None:
        ratio = (sum(static_mask) / len(static_mask)) if static_mask else 0.0
        raise InsufficientStaticError(ratio, min_static_ratio)

    content = _render_content(
        pattern, fmt_lower, key_offset=key_offset, key_length=key_length,
    )

    reference_start = pairs[0][1]
    result: Dict[str, Any] = {
        "format": fmt_lower,
        "content": content,
        "pattern": pattern,
        "region": {
            "offset": reference_start,
            "length": length,
            "key_start": reference_start + key_offset,
            "key_end": reference_start + key_offset + key_length,
        },
        "static_mask": static_mask,
    }
    if return_regions:
        result["regions"] = regions
    return result


def _render_content(
    pattern: Dict[str, Any],
    fmt: str,
    key_offset: int | None = None,
    key_length: int | None = None,
) -> str:
    """Render a pattern as YARA, JSON, or a Volatility 3 plugin.

    The YARA and Volatility renderers receive the key offset and length
    within the pattern. For a manual export, the key offset is zero."""
    if fmt == "yara":
        from memdiver.architect.yara_exporter import YaraExporter

        return YaraExporter.export(
            pattern, key_offset=key_offset, key_length=key_length,
        )
    if fmt == "json":
        from memdiver.architect.json_exporter import JsonExporter

        sig = JsonExporter.export(pattern)
        return JsonExporter.to_string(sig)
    if fmt in ("volatility3", "vol3"):
        return _render_vol3_plugin(pattern, key_offset, key_length)
    # Should be unreachable because of the earlier format check, but keep
    # the safety net here so the dispatch is self-contained.
    raise UnknownFormatError(fmt)


def _render_vol3_plugin(pattern: Dict[str, Any], key_offset: Optional[int],
                        key_length: Optional[int]) -> str:
    """Render a Volatility 3 plugin from a version 2 pattern recipe.

    Use the supplied key span for the recipe decoder. Without an
    explicit span, use the pattern locator if available, or use the
    entire pattern. Report recipe validation errors as
    :class:`AnalysisServiceError`."""
    from memdiver.architect import vol3_recipe

    try:
        recipe = vol3_recipe.recipe_from_pattern(
            pattern, name=vol3_recipe.recipe_name_for(pattern.get("name")),
            key_offset=key_offset, key_length=key_length,
            provenance={"generator": "memdiver.app.export_service"})
        return vol3_recipe.render(recipe)
    except vol3_recipe.RecipeError as exc:
        raise AnalysisServiceError(str(exc), code="export.vol3_recipe") from exc
