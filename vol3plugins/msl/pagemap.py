"""``msl.pagemap``: the page-state runs of a ``.msl`` capture, one row per run of pages.

Section 7 (Table 35) of the MSL specification defines four page states.
Captured pages hold stored bytes. Failed pages were mapped but could not be
read. Unmapped pages were absent when the producer tried to read them.
NotResident pages represent zero-filled memory and have no stored bytes.
For imported captures, the ``Basis`` column shows when the source states are
inferred (the PAGE_STATES_INFERRED header bit).

When the capture carries MemDiver's share-class block (``memdiver.shareclass/1``, a
producer-defined Structural block in a verified extension segment, see ``msl_shareclass``),
each run is split further by frame share class and three columns follow: ``ShareClass``,
``FirstPFN`` (the run's PFNs are consecutive from it) and ``ShareFlags``. Without the block
the table is unchanged.
"""

import logging
from typing import Any, Iterator, List, Optional, Tuple

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from .. import msl_shareclass, msl_slim
from .info import blake3_module, msl_reader_or_report

vollog = logging.getLogger(__name__)

STATE_LABELS = {int(msl_slim.PageState.CAPTURED): "Captured",
                int(msl_slim.PageState.FAILED): "Failed",
                int(msl_slim.PageState.UNMAPPED): "Unmapped",
                int(msl_slim.PageState.NOT_RESIDENT): "NotResident"}
STATE_CONTENT = {"Captured": "stored", "Failed": "none (unreadable)",
                 "Unmapped": "none (absent at read time)",
                 "NotResident": "none (content is zero)"}


def select_regions(regions: List[Any], wanted: Optional[str]) -> List[Tuple[int, Any]]:
    """Return indexed regions that match the optional filter.

    A valid decimal file index takes precedence over UUID prefix matching.
    """
    pairs = list(enumerate(regions))
    if not wanted:
        return pairs
    selector = wanted.strip().lower()
    if selector.isdecimal():
        try:
            index = int(selector)
        except ValueError:
            index = len(pairs)
        if index < len(pairs):
            return [pairs[index]]
    text = selector.replace("-", "")
    return [pair for pair in pairs
            if str(pair[1].block_header.block_uuid).replace("-", "").startswith(text)]


def page_runs(region: Any) -> Iterator[Tuple[str, int, int, int]]:
    """``(state label, start VA, end VA, pages)`` for each run of the region's pages."""
    page_size = int(region.page_size)
    for interval in region.page_intervals:
        start = int(region.base_addr) + interval.start_page * page_size
        yield (STATE_LABELS[int(interval.state)], start,
               start + interval.count * page_size, int(interval.count))


SHARE_COLUMNS = [("ShareClass", str), ("FirstPFN", format_hints.Hex), ("ShareFlags", str)]


def share_runs_by_region(share_map: Any) -> dict:
    """Region block UUID -> its :class:`msl_shareclass.RegionShareClasses`."""
    return {str(region.region_uuid): region for region in share_map.regions}


def split_by_share_class(start: int, end: int, region: Any, page_size: int
                         ) -> Iterator[Tuple[int, int, Any, Optional[int]]]:
    """``(lo, hi, share run, first PFN of [lo, hi))`` pieces of ``[start, end)``."""
    va = int(region.base_addr)
    for run in region.runs:
        run_end = va + run.page_count * page_size
        lo, hi = max(start, va), min(end, run_end)
        if lo < hi:
            pfn = None if run.first_pfn is None else run.first_pfn + (lo - va) // page_size
            yield lo, hi, run, pfn
        va = run_end


def share_cells(run: Any, pfn: Optional[int]) -> Tuple[Any, Any, str]:
    first = renderers.NotAvailableValue() if pfn is None else format_hints.Hex(pfn)
    return run.share_class, first, ",".join(run.flags) or "-"


class PageMap(interfaces.plugins.PluginInterface):
    """Lists the page-state runs (Captured/Failed/Unmapped/NotResident) of a MemDiver .msl."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(
                name="primary", description="Memory layer of the .msl capture"),
            requirements.StringRequirement(
                name="region", optional=True,
                description="Region filter: valid zero-based index first, then block UUID prefix"),
        ]

    def _generator(self, reader: Any, share_map: Any = None) -> Iterator[Tuple[int, Tuple]]:
        header = reader.file_header
        basis = "inferred on import" if header.page_states_inferred else "observed"
        pairs = select_regions(reader.collect_regions(), self.config.get("region"))
        if not pairs:
            vollog.error("msl.pagemap: no region matches %r", self.config.get("region"))
        shares = share_runs_by_region(share_map) if share_map is not None else None
        for index, region in pairs:
            page_size = int(region.page_size)
            uuid = str(region.block_header.block_uuid)
            for state, start, end, _pages in page_runs(region):
                if shares is None:
                    yield 0, self._row(index, uuid, start, end, state, page_size, basis)
                    continue
                yield from self._share_rows(index, uuid, start, end, state, page_size, basis,
                                            shares.get(uuid))

    @staticmethod
    def _row(index: int, uuid: str, start: int, end: int, state: str, page_size: int,
             basis: str) -> Tuple:
        pages = (end - start) // page_size
        return (index, uuid, format_hints.Hex(start), format_hints.Hex(end), state, pages,
                pages * page_size, STATE_CONTENT[state], basis)

    def _share_rows(self, index: int, uuid: str, start: int, end: int, state: str,
                    page_size: int, basis: str, region: Any) -> Iterator[Tuple[int, Tuple]]:
        pieces = list(split_by_share_class(start, end, region, page_size)) if region else []
        if not pieces:  # a region the block does not describe
            unknown = (msl_shareclass.UNCLASSIFIED, renderers.NotAvailableValue(), "-")
            yield 0, self._row(index, uuid, start, end, state, page_size, basis) + unknown
            return
        for lo, hi, run, pfn in pieces:
            yield 0, (self._row(index, uuid, lo, hi, state, page_size, basis)
                      + share_cells(run, pfn))

    def run(self) -> renderers.TreeGrid:
        columns = [("Region", int), ("UUID", str), ("Start(V)", format_hints.Hex),
                   ("End(V)", format_hints.Hex), ("State", str), ("Pages", int),
                   ("Bytes", int), ("Content", str), ("Basis", str)]
        reader = msl_reader_or_report(self.context, self.config["primary"], "msl.pagemap")
        share_map = (msl_shareclass.share_class_map_of(reader, blake3_module())
                     if reader is not None else None)
        if share_map is not None:
            columns += SHARE_COLUMNS
        return renderers.TreeGrid(columns, self._generator(reader, share_map)
                                  if reader is not None else iter(()))
