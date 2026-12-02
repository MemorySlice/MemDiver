"""Translate a virtual range of an image view to physical addresses and file offsets.

No new page-table walker lives here. Each view kind reuses the translation its
reader already uses:

* process / kernel (with a profile) — the view's Volatility 3 paging layer
  (``LinuxIntel32e`` or the LA57 :class:`~memdiver.core.image.paging.LinuxIntel5Level`).
  ``_translate`` reports the physical address AND the size of the page that
  holds it (4 KiB, 2 MiB, 1 GiB). Non-present entries are labelled by
  :func:`memdiver.core.image.adapters._absent_entry`, as the view's runs are.
* kernel without a profile — the pakunoda leaf table of
  :class:`~memdiver.core.image.pakunoda_view.NoIsfKernelAdapter`.
* physical — the identity.

The physical address then goes down the image's layer stack (LiME / ELF
segments over the file) to a byte offset in the image file, the same way the
physical view reads it. A compressed segment has no file offset (``None``).
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Hashable, Iterator, List, Optional

from memdiver.core.image.adapters import PhysicalAdapter, _absent_entry
from memdiver.core.image.context import ImageContext
from memdiver.core.image.pakunoda_view import NoIsfKernelAdapter
from memdiver.core.image.run_index import RunIndex, RunState
from memdiver.core.service_errors import invalid_input

#: Largest range one translation covers (a hex selection, not a whole VMA).
MAX_TRANSLATE_LENGTH = 1 << 20
#: Largest address of a 64-bit address space, plus one.
ADDRESS_LIMIT = 1 << 64
#: Why a stretch has no translation (see ``adapters._absent_entry``).
_ABSENT_REASON = {RunState.NOT_RESIDENT: "empty_entry", RunState.FAILED: "non_present_entry"}


@dataclass(frozen=True)
class Fragment:
    """One contiguous stretch of the range: one page, cut at capture boundaries."""

    va: int
    size: int
    present: bool                    # the page tables translate it
    pa: Optional[int] = None
    page_size: Optional[int] = None  # None: the view's walker does not report it
    image_offset: Optional[int] = None
    captured: bool = False           # the physical bytes are in the image
    reason: Optional[str] = None     # why it is not present

    def to_dict(self) -> Dict[str, Any]:
        return {"va": hex(self.va), "pa": _hex(self.pa), "image_offset": _hex(self.image_offset),
                "size": self.size, "page_size": self.page_size, "present": self.present,
                "captured": self.captured, "reason": self.reason}


def _hex(value: Optional[int]) -> Optional[str]:
    return None if value is None else hex(value)


def check_range(va: int, length: int) -> None:
    """Refuse a range outside 64 bits or longer than :data:`MAX_TRANSLATE_LENGTH`."""
    if not 1 <= length <= MAX_TRANSLATE_LENGTH:
        raise invalid_input(f"length must be 1..{MAX_TRANSLATE_LENGTH} bytes, got {length}",
                            "translate_length_out_of_range")
    if not 0 <= va < ADDRESS_LIMIT or va + length > ADDRESS_LIMIT:
        raise invalid_input(f"address range {va:#x}+{length} is outside 64 bits",
                            "invalid_translate_address")


#: Hex-view coordinates a translation can start from (the views of ``Vol3LayerSource``):
#: ``"va"`` = offset from the view's first mapped address, ``"vas"`` = packed captured stream.
VIEW_COORDINATES = ("va", "vas")


def view_range_to_address(adapter: Any, coordinate: str, offset: int,
                          length: int, index: Optional[RunIndex] = None) -> "tuple[int, int]":
    """``(va, length)`` of a hex-view range, mapped with the run index the hex view reads.

    The client sends the coordinate it has (W1: it never applies one itself). A
    ``"vas"`` range is cut at the end of its captured run, where the packed
    stream jumps to the next mapping.
    """
    if coordinate not in VIEW_COORDINATES:
        raise invalid_input(f"coordinate must be one of {', '.join(VIEW_COORDINATES)}, got {coordinate!r}",
                            "invalid_translate_coordinate")
    index = index if index is not None else RunIndex(adapter.runs())
    if coordinate == "va":
        if not 0 <= offset < index.span_size:
            raise invalid_input(f"offset {offset:#x} is outside the view", "translate_offset_out_of_range")
        return index.span_start + offset, length
    piece = next(index.vas_pieces(offset, length), None) if offset >= 0 else None
    if piece is None:
        raise invalid_input(f"offset {offset:#x} is outside the captured stream",
                            "translate_offset_out_of_range")
    return piece


@dataclass
class TranslationTarget:
    """A view's layer adapter and (lazily) its run index, kept for repeated translations.

    Building the adapter walks the task list; the run index classifies every
    page of every mapping. A cursor-driven UI asks again on every move.
    """

    image_ctx: ImageContext
    adapter: Any
    _index: Optional[RunIndex] = field(default=None, repr=False)
    _lock: Any = field(default_factory=threading.Lock, repr=False)

    @property
    def index(self) -> RunIndex:
        with self._lock:
            if self._index is None:
                self._index = RunIndex(self.adapter.runs())
            return self._index


#: Most views whose :class:`TranslationTarget` stays warm (oldest dropped first).
TARGET_CACHE_SIZE = 8
_targets: "OrderedDict[Hashable, TranslationTarget]" = OrderedDict()
_targets_lock = threading.Lock()


def translation_target(view_path: Path, image_ctx: ImageContext, descriptor: Any) -> TranslationTarget:
    """The cached target of a view file, rebuilt when the file or its image context changes.

    The key carries the descriptor file's size and mtime; a hit also needs the
    very same :class:`ImageContext` (an evicted or rebuilt context means the
    adapter points at a stale one).
    """
    from memdiver.core.image.adapters import adapter_for_view
    stat = Path(view_path).stat()
    key = (str(view_path), stat.st_size, stat.st_mtime_ns)
    with _targets_lock:
        hit = _targets.get(key)
        if hit is not None and hit.image_ctx is image_ctx:
            _targets.move_to_end(key)
            return hit
    built = TranslationTarget(image_ctx, adapter_for_view(image_ctx, descriptor))
    with _targets_lock:
        _targets[key] = built
        while len(_targets) > TARGET_CACHE_SIZE:
            _targets.popitem(last=False)
    return built


def clear_translation_targets() -> None:
    with _targets_lock:
        _targets.clear()


def translate_view_range(image_ctx: ImageContext, adapter: Any, va: int,
                         length: int) -> List[Fragment]:
    """Fragments covering ``[va, va + length)`` of the view behind *adapter*."""
    check_range(va, length)
    if isinstance(adapter, NoIsfKernelAdapter):
        adapter.runs()   # walk the leaves BEFORE the context lock: the walk takes it itself
    with image_ctx.lock:
        if isinstance(adapter, PhysicalAdapter):
            pieces = _physical_fragments(image_ctx, va, length)
        elif isinstance(adapter, NoIsfKernelAdapter):
            pieces = _leaf_fragments(image_ctx, adapter, va, length)
        else:
            pieces = _paged_fragments(image_ctx, adapter.translation_layer, va, length)
        return list(pieces)


def unmapped_stretches(fragments: List[Fragment]) -> List[Dict[str, Any]]:
    """Merge adjacent non-present fragments that share a reason."""
    out: List[Dict[str, Any]] = []
    for frag in fragments:
        if frag.present:
            continue
        last = out[-1] if out else None
        if last and last["_end"] == frag.va and last["reason"] == frag.reason:
            last["size"] += frag.size
            last["_end"] += frag.size
        else:
            out.append({"va": hex(frag.va), "size": frag.size, "reason": frag.reason,
                        "_end": frag.va + frag.size})
    for item in out:
        del item["_end"]
    return out


# -- physical address -> image file offset ------------------------------------

def physical_to_file(ctx: Any, layer_name: str, address: int,
                     size: int) -> Iterator[tuple]:
    """``(address, size, file_offset | None, captured)`` pieces of a physical range.

    Walks the layer stack down to the file layer (the one without ``mapping``).
    A stretch no segment covers is not captured; a chunk of a non-linear
    (compressed: AVML, QEMU, ...) layer is captured but has no file offset.
    """
    layer = ctx.layers[layer_name]
    stop = address + size
    if not hasattr(layer, "mapping"):
        end = max(address, min(stop, layer.maximum_address + 1))
        if end > address:
            yield address, end - address, address, True
        if stop > end:
            yield end, stop - end, None, False
        return
    cursor = address
    for offset, length, mapped, mapped_size, below in layer.mapping(address, size,
                                                                    ignore_errors=True):
        if offset > cursor:
            yield cursor, offset - cursor, None, False
        if length == mapped_size and _maps_linearly(layer):
            for lo, n, file_offset, captured in physical_to_file(ctx, below, mapped, length):
                yield offset + (lo - mapped), n, file_offset, captured
        else:
            yield offset, length, None, True
        cursor = offset + length
    if stop > cursor:
        yield cursor, stop - cursor, None, False


def _maps_linearly(layer: Any) -> bool:
    """True unless *layer* is a non-linear segmented (compressed) layer.

    vol3's ``SegmentedLayer`` (LiME, ELF) is non-linear by base class but
    linear by mixin; a bare ``NonLinearlySegmentedLayer`` maps to compressed
    bytes whose offset is not a byte offset of the uncompressed data.
    """
    from volatility3.framework.layers import linear, segmented
    return (not isinstance(layer, segmented.NonLinearlySegmentedLayer)
            or isinstance(layer, linear.LinearlyMappedLayer))


def _present_fragments(image_ctx: ImageContext, va: int, pa: int, size: int,
                       page_size: Optional[int]) -> Iterator[Fragment]:
    """Cut one translated stretch at the image's capture boundaries."""
    for lo, n, file_offset, captured in physical_to_file(image_ctx.context,
                                                         image_ctx.physical_layer, pa, size):
        yield Fragment(va + (lo - pa), n, True, lo, page_size, file_offset, captured)


# -- per view kind ------------------------------------------------------------

def _physical_fragments(image_ctx: ImageContext, va: int, length: int) -> Iterator[Fragment]:
    return _present_fragments(image_ctx, va, va, length, None)


@dataclass(frozen=True)
class _Page:
    """One translated page of a paged walk: ``size`` bytes of ``va`` at ``pa``."""

    va: int
    pa: int
    size: int
    page_size: int


def _paged_fragments(image_ctx: ImageContext, layer: Any, va: int,
                     length: int) -> Iterator[Fragment]:
    """Walk a vol3 paging layer page by page (large pages in one step).

    Physically contiguous present pages go down the layer stack in ONE
    :func:`physical_to_file` call; the result is cut back at the page edges, so
    the fragments are the ones a page-by-page walk yields.
    """
    from volatility3.framework import exceptions
    cursor, end = va, va + length
    run: List[_Page] = []
    while cursor < end:
        try:
            pa, page_size, _below = layer._translate(cursor)
        except exceptions.InvalidAddressException:
            yield from _present_run(image_ctx, run)
            run = []
            state, block_end = _absent_entry(layer, cursor)
            stop = min(block_end, end)
            yield Fragment(cursor, stop - cursor, False, reason=_ABSENT_REASON[state])
            cursor = stop
            continue
        stop = min((cursor // page_size + 1) * page_size, end)
        if run and run[-1].pa + run[-1].size != pa:
            yield from _present_run(image_ctx, run)
            run = []
        run.append(_Page(cursor, pa, stop - cursor, page_size))
        cursor = stop
    yield from _present_run(image_ctx, run)


def _present_run(image_ctx: ImageContext, run: List[_Page]) -> Iterator[Fragment]:
    """Fragments of physically contiguous *run* pages, cut at capture and page boundaries."""
    if not run:
        return
    start_pa = run[0].pa
    total = sum(page.size for page in run)
    pages = iter(run)
    page, used = next(pages), 0          # bytes of *page* already emitted
    for lo, n, file_offset, captured in physical_to_file(image_ctx.context,
                                                         image_ctx.physical_layer, start_pa, total):
        while n > 0:
            take = min(n, page.size - used)
            yield Fragment(page.va + used, take, True, lo, page.page_size,
                           file_offset, captured)
            lo, n, used = lo + take, n - take, used + take
            file_offset = None if file_offset is None else file_offset + take
            if used == page.size:
                page, used = next(pages, page), 0


def _leaf_fragments(image_ctx: ImageContext, adapter: NoIsfKernelAdapter, va: int,
                    length: int) -> Iterator[Fragment]:
    """Walk the recorded pakunoda leaves of a kernel view without a profile."""
    cursor, end = va, va + length
    while cursor < end:
        leaf, next_start = adapter.leaf_at(cursor)
        if leaf is None:
            stop = min(next_start if next_start is not None else end, end)
            yield Fragment(cursor, stop - cursor, False, reason="no_translation")
            cursor = stop
            continue
        stop = min(leaf.va + leaf.size, end)
        if leaf.phys is None:
            yield Fragment(cursor, stop - cursor, False, reason="table_not_captured")
        else:
            yield from _present_fragments(image_ctx, cursor, leaf.phys + (cursor - leaf.va),
                                          stop - cursor, None)
        cursor = stop
