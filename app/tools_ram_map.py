"""Resolve RAM-map inputs and compare captures for the web RAM-map view.

The domain work (index build, viewport, projection, navigation, evidence)
lives in ``core/image/ram_map*``. This module holds the orchestration the
REST router used to inline: admitting a view and choosing its writable case
workspace, and the cross-capture byte comparison. Path policy is injected
by the caller so this layer never imports the HTTP API. Invalid input raises
:class:`CapabilityError`; Volatility 3 is imported only when comparing.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple, Type, Union

from memdiver.core.constants import memdiver_home
from memdiver.core.image import ram_map
from memdiver.core.image import ram_map_compare as comparison
from memdiver.core.image.adapters import PhysicalAdapter
from memdiver.core.image.context import get_image_context
from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind, read_view_descriptor
from memdiver.core.service_errors import CapabilityError, invalid_input, require_file

#: Admit a path for reading under the caller's policy (returns the admitted path).
ReadAdmitter = Callable[[Union[str, Path]], Path]
#: Contain a case directory within the caller's write roots (returns it as a string).
CaseContainer = Callable[[str], str]
#: Map a user view path to ``(admitted view path, writable case dir)``.
InputsResolver = Callable[[str], Tuple[str, Path]]
#: Read exactly ``length`` captured bytes at a physical address, or ``None``.
ByteReader = Callable[[int, int], Optional[bytes]]


def _admit_view_files(view_path: str,
                     admit_read: ReadAdmitter) -> Tuple[Path, ViewDescriptor]:
    """Read a view descriptor and admit its image (and ISF), which must still exist.

    A moved or unmounted image raises ``NOT_FOUND`` (``image_not_found``), a
    missing profile ``isf_not_found``, instead of failing later while hashing.
    """
    path, descriptor = read_view_descriptor(str(admit_read(view_path)))
    require_file(str(admit_read(descriptor.image_path(path))), param="image_path",
                 label="memory image", code="image_not_found")
    isf = descriptor.isf_path(path)
    if isf:
        require_file(str(admit_read(isf)), param="isf", label="ISF profile",
                     code="isf_not_found")
    return path, descriptor


def ram_map_inputs(view_path: str, admit_read: ReadAdmitter,
                   contain_case: CaseContainer) -> Tuple[str, Path]:
    """Admit a view (and its image/ISF) and pick the case that holds its RAM-map index.

    A view filed under ``<case>/views/`` (or ``<case>/ram-map/views/``) of a real
    case uses that case when it is writable; anything else falls back to the
    shared ``<memdiver_home>/cases/ram-map`` case.
    """
    path, _ = _admit_view_files(view_path, admit_read)
    case = _source_case(path)
    if case is not None:
        try:
            return str(path), _writable_case(case, contain_case)
        except CapabilityError:
            pass
    return str(path), _writable_case(memdiver_home() / "cases" / "ram-map", contain_case)


def _annotation_case(view_path: str, index_case: Path, admit_read: ReadAdmitter) -> Path:
    """The case whose analysis record holds this view's annotations.

    That is the view's own case whenever it is readable, even when it is not
    writable (the RAM-map index then lives in the fallback ``index_case``).
    """
    case = _source_case(Path(view_path))
    if case is None:
        return index_case
    try:
        return Path(admit_read(case))
    except CapabilityError:
        return index_case


def _source_case(path: Path) -> Optional[Path]:
    """The real case a view is filed under (``<case>/[ram-map/]views/``), if any."""
    case = path.parent.parent
    if case.name == "ram-map":
        case = case.parent
    if path.parent.name == "views" and (case / "case.json").is_file():
        return case
    return None


def _writable_case(candidate: Path, contain_case: CaseContainer) -> Path:
    """The contained case root, refusing a ``ram-map`` workspace redirected elsewhere."""
    root = Path(contain_case(str(candidate)))
    workspace = root / "ram-map"
    if Path(contain_case(str(workspace))) != workspace:
        raise invalid_input("The RAM map workspace is redirected.", "ram_map_workspace")
    return root


@dataclass(frozen=True)
class _CaptureEvidence:
    """One side of a comparison: its view, captured spans, reader and attribution."""

    descriptor: ViewDescriptor
    spans: List[comparison.Fragment]
    read: ByteReader
    mapped: Optional[Set[int]]
    partial: bool


def compare_captures(*, view_path: str, after_view_path: str, before_address: str,
                     length: int, confirmed_alignment: bool, mode: str = "physical",
                     before_view_path: Optional[str] = None,
                     after_address: Optional[str] = None,
                     resolve_inputs: InputsResolver) -> Dict[str, Any]:
    """Compare an aligned address range across two captures.

    ``mode`` is ``physical`` (same address in both images), ``virtual`` (two
    process views) or ``artifact`` (independent addresses). Only bytes captured
    on both sides are compared; one-sided coverage is reported as such.
    """
    unreadable = _invalid_address_error()
    before, after = _comparison_addresses(mode, before_address, after_address, length,
                                          confirmed_alignment)
    anchor_view, _ = resolve_inputs(view_path)
    _, anchor = read_view_descriptor(anchor_view)
    source_a = (before_view_path or view_path) if mode == "virtual" else view_path
    left = _capture_evidence(source_a, before, length, mode, resolve_inputs, unreadable)
    if left.descriptor.capture_id != anchor.capture_id:
        raise invalid_input("The process view for capture A belongs to another image.",
                            "ram_map_image_mismatch")
    right = _capture_evidence(after_view_path, after, length, mode, resolve_inputs, unreadable)
    if left.descriptor.capture_id == right.descriptor.capture_id:
        raise invalid_input("Select two different captures.", "ram_map_same_capture")
    result = comparison.compare_fragments(length, left.spans, right.spans, left.read, right.read,
                                          left.mapped, right.mapped)
    return {**result, "before_capture": left.descriptor.capture_id,
            "after_capture": right.descriptor.capture_id,
            "partial_attribution": left.partial or right.partial,
            "before_address": hex(before), "after_address": hex(after)}


def _invalid_address_error() -> Type[Exception]:
    """Volatility 3's unreadable-address error (lazy: the ``memdiver[image]`` extra)."""
    from volatility3.framework.exceptions import InvalidAddressException

    return InvalidAddressException


def _comparison_addresses(mode: str, before_address: str, after_address: Optional[str],
                          length: int, confirmed_alignment: bool) -> Tuple[int, int]:
    """Validate the alignment confirmation and parse both hexadecimal start addresses."""
    if not confirmed_alignment:
        raise invalid_input("Confirm the capture and coordinate alignment.",
                            "ram_map_alignment_required")
    if mode != "physical" and after_address is None:
        raise invalid_input("Specify the address in capture B.", "invalid_ram_map_range")
    try:
        before = int(before_address, 16)
        after = int(after_address or before_address, 16)
    except ValueError:
        raise invalid_input("Use hexadecimal comparison addresses.",
                            "invalid_ram_map_range") from None
    if any(not 0 <= address <= 2**64 - length for address in (before, after)):
        raise invalid_input("Invalid address range.", "invalid_ram_map_range")
    if mode == "physical" and before != after:
        raise invalid_input("Physical comparison requires the same address in both images.",
                            "ram_map_alignment_required")
    return before, after


def _capture_evidence(view_path: str, address: int, length: int, mode: str,
                      resolve_inputs: InputsResolver,
                      unreadable: Type[Exception]) -> _CaptureEvidence:
    """Captured spans of one side, plus index attribution when its index is built."""
    view, case = resolve_inputs(view_path)
    path, descriptor, index = ram_map.index_path(view, case)
    adapter = PhysicalAdapter(get_image_context(descriptor.image_path(path),
                                                descriptor.image_sha256))
    read = _physical_reader(adapter, unreadable)
    if mode != "virtual":
        spans = comparison.physical_fragments(adapter.runs(), address, length)
        if not index.is_file():
            return _CaptureEvidence(descriptor, spans, read, None, True)
    with ram_map.open_index(view, case) as db:
        if mode == "virtual":
            spans = _virtual_spans(db, descriptor, address, length)
            mapped = _spanned_frames(spans)
        else:
            mapped = comparison.observed_frames(db, address, length)
        partial = bool(db.execute(
            "SELECT 1 FROM spaces WHERE state = 'partial' LIMIT 1").fetchone())
    return _CaptureEvidence(descriptor, spans, read, mapped, partial)


def _physical_reader(adapter: PhysicalAdapter, unreadable: Type[Exception]) -> ByteReader:
    """A reader that yields ``None`` for unreadable or short physical reads."""
    def read(physical: int, length: int) -> Optional[bytes]:
        try:
            content = adapter.read(physical, length)
        except unreadable:
            return None
        return content if len(content) == length else None

    return read


def _virtual_spans(db: Any, descriptor: ViewDescriptor, address: int,
                   length: int) -> List[comparison.Fragment]:
    """Unambiguous physical fragments of a process virtual range."""
    if descriptor.view is not ViewKind.PROCESS:
        raise invalid_input("Virtual comparison requires two process views.",
                            "ram_map_process_views_required")
    return comparison.fragments(ram_map.project(db, descriptor.pid, address, length),
                                address, "virtual")


def _spanned_frames(spans: List[comparison.Fragment]) -> Set[int]:
    """Every page frame number a list of physical fragments touches."""
    return {pfn for item in spans
            for pfn in range(item.physical // ram_map.PAGE,
                             (item.physical + item.length - 1) // ram_map.PAGE + 1)}


__all__ = ["ram_map_inputs", "compare_captures"]
