"""Check static bytes and generate or export scanning patterns."""

from __future__ import annotations

import logging
from contextlib import ExitStack
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from pydantic import BaseModel

from memdiver.api.models import KeyMaterialFields
from memdiver.api.services.key_material import decode_key_material
from memdiver.app.composition import open_dump, raise_if_locked
from memdiver.architect.json_exporter import JsonExporter
from memdiver.architect.pattern_generator import PatternGenerator
from memdiver.architect.static_checker import StaticChecker
from memdiver.architect import vol3_recipe
from memdiver.architect.yara_exporter import (
    YaraExporter,
    key_locator_from_pattern,
)
from memdiver.core.service_errors import (
    CapabilityError,
    EncryptedDumpLockedError,
    ErrorCategory,
    FileNotFoundServiceError,
    UnsupportedFormatError,
)
from memdiver.core.service_result import KeyStatus

logger = logging.getLogger("memdiver.api.routers.architect")

router = APIRouter()


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------


class CheckStaticRequest(KeyMaterialFields):
    """Select a byte range across at least two dumps.

    The offset addresses packed captured memory for Memory Slice inputs
    and file bytes for raw inputs. Supply key material for encrypted
    captures.
    """

    dump_paths: list[str]
    offset: int
    length: int


class GeneratePatternRequest(BaseModel):
    """Request body for wildcard pattern generation."""

    reference_hex: str
    static_mask: list[bool]
    name: str = "unnamed"
    min_static_ratio: float = 0.3


class ExportRequest(BaseModel):
    """Select a pattern and its export format."""

    pattern: dict
    format: str = "yara"
    rule_name: Optional[str] = None
    description: Optional[str] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


def _read_static_regions(
    paths: List[Path],
    offset: int,
    length: int,
    key_material: Dict[str, Any],
) -> List[bytes]:
    """Read the same range from each capture's default memory view.

    An encrypted capture that cannot be opened raises
    ``EncryptedDumpLockedError``.
    """
    with ExitStack() as stack:
        regions = []
        for path in paths:
            source = stack.enter_context(open_dump(path, **key_material))
            # The ONE shared guard (``app.composition.raise_if_locked``). This
            # used to be a local copy precisely because the only spelling of it
            # was another module's private ``_raise_if_locked``; promoting it to
            # a public app-layer helper removed that reason.
            raise_if_locked(source)
            regions.append(source.read_range(offset, length))
    return regions


@router.post("/check-static")
def check_static(req: CheckStaticRequest):
    """Compare a range across dumps and report static bytes and anchors.

    Return the static mask, reference bytes, and static-byte ratio.
    """
    paths = []
    for p in req.dump_paths:
        path = Path(p)
        if not path.is_file():
            raise FileNotFoundServiceError(f"File not found: {p}")
        paths.append(path)

    if len(paths) < 2:
        raise CapabilityError(
            "Need at least 2 dump paths",
            category=ErrorCategory.INVALID_INPUT,
        )

    km = decode_key_material(req.passphrase, req.key_hex, req.kem_key_hex) or {}
    # No local translation: an ``EncryptedDumpLockedError`` (or any other
    # ``CapabilityError``) from the read propagates to the app's single global
    # handler (``api.main._capability_error_handler``), which renders it with
    # ``exc.status`` and the structured ``exc.to_dict()`` envelope. The router's
    # OWN failures above and below now raise the same transport-agnostic type,
    # so the whole router speaks one error contract instead of splitting between
    # FastAPI's ``{"detail": ...}`` and the funnel's ``{"error", "code",
    # "category"}``. Statuses are unchanged (NOT_FOUND -> 404, INVALID_INPUT /
    # PRECONDITION / UNSUPPORTED -> 400).
    regions = _read_static_regions(paths, req.offset, req.length, km)

    static_mask, reference = StaticChecker.check_regions(regions)
    ratio = StaticChecker.static_ratio(static_mask)
    anchors = PatternGenerator.find_anchors(static_mask)

    return {
        "static_mask": static_mask,
        "reference_hex": reference.hex(),
        "static_ratio": round(ratio, 4),
        "anchors": [{"start": s, "length": l} for s, l in anchors],
    }


@router.post("/generate-pattern")
def generate_pattern(req: GeneratePatternRequest):
    """Generate a wildcard byte pattern from reference bytes and mask."""
    try:
        reference = bytes.fromhex(req.reference_hex)
    except ValueError as exc:
        raise CapabilityError(
            f"Invalid hex: {exc}",
            category=ErrorCategory.INVALID_INPUT,
        ) from exc

    pattern = PatternGenerator.generate(
        reference, req.static_mask, req.name, req.min_static_ratio,
    )
    if pattern is None:
        # PRECONDITION, not INVALID_INPUT: the request itself is well-formed;
        # it is the DATA (too few static bytes for ``min_static_ratio``) that
        # cannot yield a usable pattern. Both categories render 400, so the
        # wire status is identical either way.
        raise CapabilityError(
            "Insufficient static bytes for pattern generation",
            category=ErrorCategory.PRECONDITION,
        )
    return pattern


@router.post("/export")
def export_pattern(req: ExportRequest):
    """Render the posted pattern as YARA, JSON, or a Volatility 3 plugin."""
    fmt = req.format.lower()

    # The key locator is whatever the *posted pattern* already carries: this
    # endpoint receives a finished pattern dict, never the hit or the
    # consensus slab it came from, so there is nothing else here from which
    # the key's position could be derived. A pattern produced by
    # ``emit-plugin`` / the experiment orchestrator carries
    # ``key_offset``/``key_length``; one straight out of
    # ``/architect/generate-pattern`` does not, and then the metas are
    # correctly omitted rather than invented.
    key_offset, key_length = key_locator_from_pattern(req.pattern)

    # ``req.pattern`` is a free-form client-supplied dict, so a malformed
    # ``wildcard_pattern`` is a BAD REQUEST, not a server fault. Before the
    # exporter validated its byte string, a pattern using the wrong key names
    # silently produced ``$key = {  }`` -- a rule that returned HTTP 200 and
    # then failed to compile on the analyst's machine. Mirrors the 400 that
    # ``/generate-pattern`` raises for an unusable pattern.
    #
    # ``_render_export``'s own unknown-format failure is already a
    # ``CapabilityError`` and is NOT a ``ValueError``, so it passes through this
    # handler untouched and reaches the global funnel directly.
    try:
        return _render_export(req, fmt, key_offset, key_length)
    except ValueError as exc:
        raise CapabilityError(
            str(exc), category=ErrorCategory.INVALID_INPUT,
        ) from exc


def _render_export(req: "ExportRequest", fmt: str,
                   key_offset, key_length) -> Dict[str, Any]:
    """Render the pattern in the selected format or raise an unsupported-format error."""
    if fmt == "yara":
        content = YaraExporter.export(
            req.pattern, rule_name=req.rule_name, description=req.description,
            key_offset=key_offset, key_length=key_length,
        )
    elif fmt == "json":
        sig = JsonExporter.export(
            req.pattern, description=req.description or "",
        )
        content = JsonExporter.to_string(sig)
    elif fmt in ("volatility3", "vol3"):
        # Recipe-v2 plugin; a RecipeError is a ValueError (-> INVALID_INPUT).
        content = vol3_recipe.render(vol3_recipe.recipe_from_pattern(
            req.pattern, name=vol3_recipe.recipe_name_for(req.pattern.get("name")),
            class_name=req.rule_name, description=req.description,
            key_offset=key_offset, key_length=key_length,
            provenance={"generator": "memdiver.api.routers.architect"}))
    else:
        raise UnsupportedFormatError(
            f"Unknown format: {req.format}. Use 'yara', 'json', or 'volatility3'.",
        )

    return {"format": fmt, "content": content}
