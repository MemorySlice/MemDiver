"""Describe the memory regions of an image view for the import wizard.

A view descriptor identifies an image and an address space. Open the process
view to read its virtual memory areas. Classify them with the same rules
that :func:`memdiver.msl.import_preview.region_infos` uses for imports.
Kernel and physical views have no process region list.
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from memdiver.core.image.adapters import UNRESOLVED_NAME
from memdiver.core.image.isf_os import isf_os_family
from memdiver.core.image.run_index import RunState
from memdiver.app.key_material import open_dump_source
from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind
from memdiver.msl.enums import Protection, RegionType
from memdiver.msl.import_preview import ImportPreview, LAYOUT_NATIVE, region_infos
from memdiver.msl.region_select import RegionSelection

#: ``ImportPreview.format`` of an image view (the source's ``format_name``).
IMAGE_VIEW_FORMAT = "image_view"

_PROTECTION_BITS = (("r", Protection.READ), ("w", Protection.WRITE),
                    ("x", Protection.EXECUTE))

_RawRegion = Tuple[int, int, int, int, int, Optional[str]]


def _protection(text: str) -> int:
    """Protection flags of a vol3-style ``"rwx"`` string (``"r-x"``, ``"RW"``...)."""
    letters = text.lower()
    return int(sum(bit for ch, bit in _PROTECTION_BITS if ch in letters))


def _region_type(vma: Any, protection: int) -> int:
    if vma.is_heap:
        return int(RegionType.HEAP)
    if vma.name.startswith("[stack"):
        return int(RegionType.STACK)
    if vma.file_backed and vma.name.startswith("/"):
        executable = protection & Protection.EXECUTE
        return int(RegionType.IMAGE if executable else RegionType.MAPPED_FILE)
    return int(RegionType.ANONYMOUS)


def _captured_bytes(start: int, end: int, captured: Sequence[Tuple[int, int]]) -> int:
    return sum(max(0, min(end, hi) - max(start, lo)) for lo, hi in captured)


def _vma_regions(vmas: Sequence[Any], layer_runs: Sequence[Any]) -> List[_RawRegion]:
    captured = [(r.start, r.end) for r in layer_runs if r.state is RunState.CAPTURED]
    regions: List[_RawRegion] = []
    for vma in vmas:
        protection = _protection(vma.protection)
        path = vma.name if vma.name.startswith("/") else None
        regions.append((vma.start, vma.end - vma.start, protection,
                        _region_type(vma, protection),
                        _captured_bytes(vma.start, vma.end, captured), path))
    return regions


def _profile_block(descriptor: ViewDescriptor) -> Optional[Dict[str, Any]]:
    """The profile's origin, sha256 and ISF FILE NAME (never its full path)."""
    ref = descriptor.profile
    if ref is None:
        return None
    return {"origin": ref.origin, "sha256": ref.sha256, "isf_name": Path(ref.isf).name}


def _paging_block(descriptor: ViewDescriptor) -> Optional[Dict[str, Any]]:
    spec = descriptor.paging
    if spec is None:
        return None
    return {"pgd_phys": spec.pgd_phys, "arch": spec.arch,
            "va_bits": spec.va_bits, "page_size": spec.page_size}


def _os_family(descriptor: ViewDescriptor, path: "str | Path") -> Optional[str]:
    """``linux`` / ``windows`` / ``mac`` from the view's ISF metadata, else None (no/unreadable ISF)."""
    isf = descriptor.isf_path(Path(path))
    return None if isf is None else isf_os_family(isf)


def view_block(descriptor: ViewDescriptor, path: "str | Path") -> Dict[str, Any]:
    """Return the active view and the evidence needed to identify it.

    Include the view kind, PID, capture ID, and descriptor path. Report
    the resolved image path and digest. If a profile is present, include
    its origin, digest, and ISF file name. Include the paging configuration
    when present, and the profile's OS family (``None`` without a readable ISF).
    """
    return {"kind": descriptor.view.value, "pid": descriptor.pid,
            "capture_id": descriptor.capture_id, "view_path": str(path),
            "has_profile": descriptor.profile is not None,
            "profile": _profile_block(descriptor),
            "paging": _paging_block(descriptor),
            "os_family": _os_family(descriptor, path),
            "image_path": str(descriptor.image_path(Path(path))),
            "image_sha256": descriptor.image_sha256}


def _payload(kind: ViewKind, regions: List[Any],
             selection: Optional[RegionSelection]) -> Dict[str, Any]:
    preview = ImportPreview(format=IMAGE_VIEW_FORMAT, is_msl=False, regions=regions,
                            layout=LAYOUT_NATIVE, platform="linux",
                            platform_source="format")
    return {**preview.to_dict(selection), "view_kind": kind.value,
            # Nothing filters a Vol3LayerSource (open_dump only filters .msl), so the
            # selection is never applied to an image view; a process view still shows
            # its mappings by kind. Region choice happens on extraction to .msl.
            "selection_applicable": False}


def image_view_preview(path: "str | Path",
                       selection: Optional[RegionSelection]) -> Dict[str, Any]:
    """Return the import preview and descriptor metadata for an image view.

    A process preview opens the view to list its mappings and captured bytes.
    A kernel or physical preview reads only the descriptor and returns an
    empty region list. Every preview sets ``selection_applicable`` to false
    because region selection applies when extracting to Memory Slice.
    """
    descriptor = ViewDescriptor.read(Path(path))
    kind = descriptor.view
    if kind is not ViewKind.PROCESS:
        return {**_payload(kind, [], selection), "view": view_block(descriptor, path)}
    with open_dump_source(str(path), {}) as source:
        vmas = source.vmas()
        raw = _vma_regions(vmas, source.layer_runs())
    regions = [replace(region, name=vma.name)
               if vma.name and vma.name != UNRESOLVED_NAME else region
               for region, vma in zip(region_infos(raw, ()), vmas, strict=True)]
    return {**_payload(kind, regions, selection),
            "view": view_block(descriptor, path)}


def is_image_view_path(path: "str | Path") -> bool:
    """Check the path suffix for ``.mdview`` without opening the file."""
    return Path(path).suffix == ".mdview"
