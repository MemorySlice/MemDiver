"""Filter stored ``.msl`` regions during analysis. The source file stays intact.

The filter uses :class:`~memdiver.msl.region_select.RegionSelection` and
the same rules as the import preview. Classification uses the stored
region type, protection flags, owning module path, and trusted virtual
address map names. A capture imported from raw bytes remains unclassified.
Stack classification requires a stored stack type or a stack mapping name.

Raw, ELF core, and regioned raw sources ignore this filter.
The saved form is a ``regions=...`` note, and the input can also be a
selection such as ``heap,stack``.
"""

from __future__ import annotations

import bisect
from typing import List, Optional, Sequence, Union

from memdiver.msl.region_select import (
    RegionInfo,
    RegionSelection,
    parse_selection,
)

RegionFilterLike = Union[None, str, RegionSelection]


def is_active(region_filter: Optional[RegionSelection]) -> bool:
    """Return true if the selection limits analysis to fewer than all categories."""
    return region_filter is not None and not region_filter.is_all


def coerce_region_filter(value: RegionFilterLike) -> Optional[RegionSelection]:
    """Parse a region selection, a saved note, or a selection string.

    Return ``None`` for an empty string or ``None`` input. Raise
    ``ValueError`` for an invalid type or an unknown category name.
    """
    if value is None or isinstance(value, RegionSelection):
        return value
    if not isinstance(value, str):
        raise ValueError(f"region_filter must be a string, got {type(value).__name__}")
    text = value.strip()
    if not text:
        return None
    if text.startswith("regions="):
        return RegionSelection.from_note(text)
    return parse_selection(text)


def region_filter_note(value: RegionFilterLike) -> Optional[str]:
    """Return the saved note for an active region selection, or ``None``."""
    selection = coerce_region_filter(value)
    if not is_active(selection):
        return None
    return selection.to_note()


def _module_lookup(reader):
    modules = sorted(
        (int(m.base_addr), int(m.base_addr) + int(m.module_size), m.path)
        for m in reader.collect_modules()
    )
    return [m[0] for m in modules], modules


def _owning_module_path(base: int, starts, modules) -> Optional[str]:
    idx = bisect.bisect_right(starts, base) - 1
    if idx >= 0 and modules[idx][0] <= base < modules[idx][1]:
        return modules[idx][2] or None
    return None


def stored_region_infos(reader, regions: Optional[Sequence] = None
                        ) -> List[RegionInfo]:
    """Classify *regions* in input order. If omitted, use the reader's regions."""
    from memdiver.msl.import_preview import (msl_classification_context,
                                             msl_region_infos)
    from memdiver.msl.page_map import count_captured_pages

    if regions is None:
        regions = reader.collect_regions()
    starts, modules = _module_lookup(reader)
    raw = []
    for r in regions:
        pages = r.page_intervals or r.page_states
        raw.append((
            int(r.base_addr), int(r.region_size), int(r.protection),
            int(r.region_type), count_captured_pages(pages) * int(r.page_size),
            _owning_module_path(int(r.base_addr), starts, modules),
        ))
    source_format, names, _ = msl_classification_context(reader)
    return msl_region_infos(raw, source_format, names)


def region_filter_mask(reader, region_filter: Optional[RegionSelection],
                       regions: Optional[Sequence] = None
                       ) -> Optional[List[bool]]:
    """Return inclusion flags in region order, or ``None`` for an inactive filter.

    If *regions* is omitted, use the reader's regions.
    """
    if not is_active(region_filter):
        return None
    infos = stored_region_infos(reader, regions)
    return [region_filter.includes(info) for info in infos]
