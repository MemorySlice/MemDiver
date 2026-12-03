"""DumpSource implementations and auto-detect factory."""

import bisect
import itertools
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Literal,
    Optional,
    Protocol,
    Tuple,
    runtime_checkable,
)

from .dump_io import DumpReader, find_all_offsets, find_first_offset

if TYPE_CHECKING:  # pragma: no cover - typing only
    from memdiver.msl.reader import CapturedRunIndex

logger = logging.getLogger("memdiver.core.dump_source")

ViewMode = Literal["raw", "vas", "va"]

#: Window size for the ``"va"`` byte search, in bytes.
#:
#: Module-global rather than a default argument so a test can shrink it with
#: ``monkeypatch.setattr`` and exercise the cross-window stitching that a
#: realistic 8 MiB window would never reach. Read INSIDE the search, never
#: bound at import time.
_VA_SEARCH_CHUNK = 8 * 1024 * 1024


@runtime_checkable
class DumpSource(Protocol):
    """Define the read and metadata operations a dump source provides.

    The runtime check verifies that members exist. Use type checking to
    verify the signatures. Use :meth:`iter_ranges` or :meth:`read_range`
    for bounded reads.

    Built-in sources also provide ``read_all(view)`` to load an entire
    view. It defaults to raw bytes for flat sources and packed capture
    bytes for Memory Slice and other mapped sources. This operation is
    optional for registered readers. Check that a reader supports it
    before using a caller that requires a whole-view read.
    """

    # -- Identity / metadata ------------------------------------------------
    @property
    def path(self) -> Path:
        """Filesystem path of the backing dump file."""
        ...

    @property
    def name(self) -> str:
        """Basename of the backing dump file."""
        ...

    @property
    def format_name(self) -> str:
        """Short format identifier (e.g. ``"raw"``, ``"msl"``, ``"gcore"``)."""
        ...

    @property
    def size(self) -> int:
        """Default size in bytes (the format's canonical view for scanners)."""
        ...

    def size_for(self, view: str = ...) -> int:
        """Size in bytes of the requested byte *view* (``"raw"``/``"vas"``…)."""
        ...

    # -- Lifecycle / context manager ---------------------------------------
    def open(self) -> None:
        """Acquire underlying resources (mmap, reader, region tables)."""
        ...

    def close(self) -> None:
        """Release resources acquired by :meth:`open`."""
        ...

    def __enter__(self) -> "DumpSource":
        ...

    def __exit__(self, *exc: Any) -> Any:
        ...

    # -- Data access --------------------------------------------------------
    def read_range(self, offset: int, length: int, view: str = ...) -> bytes:
        """Read ``length`` bytes starting at ``offset`` within *view*."""
        ...

    def find_all(self, needle: bytes, view: str = ...) -> List[int]:
        """Return all offsets of ``needle`` within *view* (may overlap)."""
        ...

    # NOTE: ``find_first`` is deliberately NOT a member of this Protocol.
    # This Protocol is ``runtime_checkable``, and such a check verifies method
    # PRESENCE, so adding a member here would instantly make every existing
    # duck-typed or third-party source registered via
    # :func:`register_dump_source` fail ``isinstance(obj, DumpSource)``. (A
    # default body would not help: Protocol defaults are only inherited by
    # explicit subclasses, and the isinstance check still only looks at
    # attribute presence.) Every built-in source implements ``find_first``
    # anyway; callers must go through the tolerant module-level helper
    # :func:`find_first_in`, which falls back to ``find_all`` for sources that
    # predate it.

    # NOTE: ``read_range_valid`` is deliberately NOT a member of this Protocol
    # either, and for exactly the same reason as ``find_first`` above: this
    # Protocol is ``runtime_checkable``, so adding the member would break
    # ``isinstance(obj, DumpSource)`` for every duck-typed source registered
    # via :func:`register_dump_source`. Only :class:`MslDumpSource` needs it
    # (its ``view="va"`` projection is the one view that PADS rather than
    # returning short, so ``len(data)`` there is not a presence claim).
    # Callers must go through the tolerant module-level helper
    # :func:`read_range_with_validity`, which falls back to ``read_range`` and
    # claims full coverage for every source whose views return short.

    # NOTE: ``iter_range_views`` is deliberately NOT a member of this Protocol
    # either, for the same ``runtime_checkable`` reason. :class:`MslDumpSource`
    # and :class:`RawDumpSource` implement it; callers must go through the
    # tolerant module-level helper :func:`iter_range_views`, which falls back
    # to ``iter_ranges`` data for every other source.

    def iter_ranges(self, *args: Any, **kwargs: Any) -> Iterator[Tuple[int, int, Any]]:
        """Iterate captured ranges.

        The third tuple element varies by source (inline ``bytes`` for MSL, a
        file offset ``int`` for the region-table sources); callers that need
        uniform bytes should use :meth:`read_range`.
        """
        ...

    def metadata(self) -> Dict[str, Any]:
        """Return a JSON-serialisable descriptor of the dump."""
        ...


def _find_all_in_bytes(
    data: bytes, needle: bytes, limit: int = 0,
) -> List[int]:
    """Overlapping-aware byte search over *data* (delegates to the shared
    :func:`core.dump_io.find_all_offsets` helper used by ``DumpReader``)."""
    return find_all_offsets(data, needle, limit)


def _find_first_in_bytes(data: bytes, needle: bytes) -> Optional[int]:
    """Presence-only byte search over *data* (delegates to the shared
    :func:`core.dump_io.find_first_offset` helper used by ``DumpReader``)."""
    return find_first_offset(data, needle)


def _append_merged_run(
    runs: List[Tuple[int, int]], start: int, length: int,
) -> None:
    """Append ``(start, length)`` to *runs*, coalescing it with the previous
    run when the two abut.

    Runs are produced in ascending order, so only the last one can ever touch
    the new one. Merging keeps the run list canonical: whether two captured
    bytes arrived from one region or from two that happen to be adjacent is an
    artifact of the dump's chunking, not something a caller should have to
    normalise away.
    """
    if length <= 0:
        return
    if runs and runs[-1][0] + runs[-1][1] == start:
        prev_start, prev_len = runs[-1]
        runs[-1] = (prev_start, prev_len + length)
    else:
        runs.append((start, length))


def supported_views(source: Any) -> Tuple[str, ...]:
    """List the byte views a reader can serve.

    Inspect the reader's ``SUPPORTED_VIEWS`` declaration. Readers without
    one use the legacy defaults ``raw`` and ``vas``.
    """
    declared = getattr(source, "SUPPORTED_VIEWS", None)
    return tuple(declared) if declared else ("raw", "vas")


def distinct_views(source: Any) -> Tuple[str, ...]:
    """List the views that expose distinct byte streams.

    Use the source's ``DISTINCT_VIEWS`` when provided. Otherwise return
    its supported views. For a flat dump, present the raw view once
    even though the reader accepts aliases.
    """
    declared = getattr(source, "DISTINCT_VIEWS", None)
    return tuple(declared) if declared else supported_views(source)


def find_first_in(
    source: Any, needle: bytes, view: "str | None" = None,
) -> Optional[int]:
    """Find the first match in the selected view, or return ``None``.

    Use the source's default view if *view* is omitted. Prefer its
    ``find_first`` method. Older readers use the first result from
    ``find_all``.
    """
    kwargs = {} if view is None else {"view": view}
    finder = getattr(source, "find_first", None)
    if callable(finder):
        return finder(needle, **kwargs)
    hits = source.find_all(needle, **kwargs)
    return hits[0] if hits else None


def find_all_in(
    source: Any, needle: bytes, view: "str | None" = None, limit: int = 0,
) -> List[int]:
    """Find matching offsets with an optional result limit.

    Pass *limit* through to readers that support it. A legacy reader
    can return its full match list. Omit *view* to use the reader's
    default.
    """
    kwargs: Dict[str, Any] = {} if view is None else {"view": view}
    if limit:
        try:
            return source.find_all(needle, limit=limit, **kwargs)
        except TypeError:
            pass  # older//third-party source: no `limit` parameter
    return source.find_all(needle, **kwargs)


def read_range_with_validity(
    source: Any, offset: int, length: int, view: "str | None" = None,
) -> Tuple[bytes, List[Tuple[int, int]]]:
    """Read bytes and identify the captured ranges within the result.

    Return ``(data, runs)``. Each run gives a start index in *data* and a
    length in bytes. Bytes outside those runs are padding. Use the runs
    to distinguish a captured zero from padding in a sparse address view.

    Use the reader's ``read_range_valid`` method when present. Otherwise,
    treat the bytes returned by ``read_range`` as captured. A custom
    reader that pads gaps must provide ``read_range_valid`` to report
    them. Omitting *view* uses the reader's default.
    """
    kwargs = {} if view is None else {"view": view}
    reader = getattr(source, "read_range_valid", None)
    if callable(reader):
        return reader(offset, length, **kwargs)
    data = source.read_range(offset, length, **kwargs)
    return (data, [(0, len(data))] if data else [])


def iter_range_views(source: Any) -> Iterator[Tuple[int, Any]]:
    """Yield ``(va, data)`` per captured range of an OPEN *source*.

    Use the source's own ``iter_range_views`` method when present (a Memory
    Slice source yields zero-copy ``memoryview`` objects over its reader).
    Otherwise yield the bytes of each ``iter_ranges`` range (read from the
    file offset for region-table sources that yield an ``int`` there).

    Lifetime contract: a yielded ``memoryview`` is valid only while *source*
    stays open. The caller must ``release()`` every view (or drop every
    reference to it) BEFORE closing the source, since an mmap refuses to
    close while a view is exported, and must copy (``bytes(view)``) anything
    that has to outlive the source. ``bytes`` data carries no such limit.
    """
    views = getattr(source, "iter_range_views", None)
    if callable(views):
        yield from views()
        return
    for va, second, data in source.iter_ranges():
        if isinstance(data, int):
            # Region-table sources (gcore, regioned raw) yield
            # ``(start_va, end_va, file_offset)``: read the bytes there.
            data = source.read_range(data, int(second) - int(va), view="raw")
        yield int(va), data


class RawDumpSource:
    """Read a flat binary capture without mapping metadata.

    The raw, packed, and virtual view names all address the same
    file bytes. Use the reader as a context manager to obtain size
    metadata and release its file mapping after use.
    """

    #: A flat dump has no region table, so all three views coincide —
    #: ``_check_view`` already accepts ``"va"`` as an alias of ``"raw"``.
    #: Views this source can serve. Read through
    #: :func:`core.dump_source.supported_views`, never off the Protocol —
    #: the Protocol is ``runtime_checkable`` and must not grow members.
    SUPPORTED_VIEWS = ("raw", "vas", "va")
    #: ...and they all alias the same bytes, so only one is worth offering.
    #: Read through :func:`core.dump_source.distinct_views`.
    DISTINCT_VIEWS = ("raw",)

    def __init__(self, path: Path):
        self._path = path
        self._reader = DumpReader(path)

    @property
    def path(self) -> Path:
        """Return the path to the capture file."""
        return self._path

    @property
    def name(self) -> str:
        """Return the capture file name."""
        return self._path.name

    @property
    def format_name(self) -> str:
        """Return the raw format identifier."""
        return "raw"

    @property
    def size(self) -> int:
        """Return the mapped byte length, or zero before opening."""
        return self._reader.size

    @staticmethod
    def _check_view(view: ViewMode) -> None:
        """Accept raw, VAS, and VA as names for the same flat file bytes.

        Raise ``ValueError`` for any other view name.
        """
        if view not in ("raw", "vas", "va"):
            raise ValueError(
                f"Unknown view: {view!r} (expected 'raw'; 'vas'/'va' are "
                "accepted as aliases because a flat dump's views coincide)"
            )

    def size_for(self, view: ViewMode = "raw") -> int:
        """Return the mapped byte length for a supported view or alias."""
        self._check_view(view)
        return self._reader.size

    def open(self) -> None:
        """Open and map the capture file for reading."""
        self._reader.open()

    def close(self) -> None:
        """Release the file and its mapping."""
        self._reader.close()

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *args):
        self.close()

    def _ensure_open(self) -> None:
        if self._reader._mmap is None:
            self._reader.open()

    def read_all(self, view: ViewMode = "raw") -> bytes:
        """Read the entire capture into memory, opening the file if needed."""
        self._check_view(view)
        self._ensure_open()
        return self._reader.read_all()

    def read_range(self, offset: int, length: int, view: ViewMode = "raw") -> bytes:
        """Read up to *length* bytes from the given file offset."""
        self._check_view(view)
        self._ensure_open()
        return self._reader.read_range(offset, length)

    def find_all(
        self, needle: bytes, view: ViewMode = "raw", limit: int = 0,
    ) -> List[int]:
        """List overlapping matches, with an optional cap on their count."""
        self._check_view(view)
        self._ensure_open()
        return self._reader.find_all(needle, limit)

    def find_first(self, needle: bytes, view: ViewMode = "raw") -> Optional[int]:
        """Return the first matching file offset, or None."""
        self._check_view(view)
        self._ensure_open()
        return self._reader.find_first(needle)

    def iter_ranges(self) -> Iterator[Tuple[int, int, bytes]]:
        """Yield the nonempty file as one range beginning at offset zero."""
        data = self.read_all()
        if data:
            yield (0, len(data), data)

    def iter_range_views(self) -> Iterator[Tuple[int, bytes]]:
        """Yield ``(va, data)`` per :meth:`iter_ranges` range.

        The data is ``bytes`` (a raw file has no zero-copy run views), so it
        stays valid after :meth:`close`. See :func:`iter_range_views`.
        """
        for va, _length, data in self.iter_ranges():
            yield int(va), data

    def metadata(self) -> Dict[str, Any]:
        """Return the raw format identifier and the backing file path."""
        return {"format": "raw", "path": str(self._path)}


class MslDumpSource:
    """Read container bytes or captured memory from a Memory Slice file.

    The ``raw`` view contains the file bytes. The default ``vas`` view
    places captured runs end to end. The ``va`` view serves windows
    at offsets from the start of the mapped virtual span.

    Sparse virtual reads fill unavailable bytes with zeros. Use
    :meth:`read_range_valid` to identify the bytes actually captured.
    Searches in this view examine captured bytes and can cross
    adjacent captured regions. Packed-view searches examine each run
    separately.

    A region filter rebuilds packed offsets from the selected regions.
    It keeps the sparse virtual span stable and leaves excluded ranges
    unavailable. The raw file view and underlying reader stay accessible
    for container inspection.
    """

    #: Views this source can serve. Read through
    #: :func:`core.dump_source.supported_views`, never off the Protocol —
    #: the Protocol is ``runtime_checkable`` and must not grow members.
    SUPPORTED_VIEWS = ("raw", "vas", "va")

    def __init__(self, path: Path, *,
                 key: "bytes | None" = None,
                 passphrase: "bytes | None" = None,
                 kem_private_key: "bytes | None" = None,
                 region_filter: Any = None):
        self._path = path
        self._reader = None
        self._size: int = -1
        # Cached (span_start, span_size) for the sparse "va" view; None until
        # first computed. Derived from region base addresses, which are fixed
        # for a reader's lifetime.
        self._va_span_cache: "Tuple[int, int] | None" = None
        # close() is a no-op when True; reader lifetime is owned by the
        # caller (see borrow_reader).
        self._borrowed: bool = False
        self._raw_reader: "DumpReader | None" = None
        # Key material for encrypted .msl files (spec §10); None for plaintext.
        self._key = key
        self._passphrase = passphrase
        self._kem_private_key = kem_private_key
        self._region_filter = None
        # (reader index identity, filtered index) — see _run_index.
        self._filtered_index_cache: "Tuple[Any, CapturedRunIndex] | None" = None
        # (pre-normalisation index identity, dense index) — see _dense_index.
        self._dense_index_cache: "Tuple[Any, CapturedRunIndex] | None" = None
        self.set_region_filter(region_filter)

    @property
    def region_filter(self):
        """Active view filter (``RegionSelection``) or ``None`` (see class doc)."""
        return self._region_filter

    def set_region_filter(self, region_filter: Any) -> None:
        """Set (or clear with ``None``) the analysis-time view filter.

        Accepts a ``RegionSelection``, a spec (``"heap,stack"``) or a
        ``to_note()`` string. An all-category selection is stored as ``None``.
        """
        from .region_view_filter import coerce_region_filter, is_active
        selection = coerce_region_filter(region_filter)
        self._region_filter = selection if is_active(selection) else None
        self._filtered_index_cache = None
        self._size = -1

    def included_regions(self) -> list:
        """The reader's regions that the view filter includes (all if none).

        Requires an open reader. Order is ``reader.collect_regions()`` order.
        """
        from .region_view_filter import region_filter_mask
        regions = self.get_reader().collect_regions()
        mask = region_filter_mask(self._reader, self._region_filter, regions)
        if mask is None:
            return list(regions)
        return [r for r, keep in zip(regions, mask) if keep]

    @classmethod
    def borrow_reader(cls, path: Path, reader) -> "MslDumpSource":
        """Wrap an open reader without taking ownership of it.

        Closing the returned source detaches the reader. The caller
        remains responsible for closing the borrowed reader.
        """
        source = cls(Path(path))
        source._reader = reader
        source._size = -1
        source._borrowed = True
        return source

    @property
    def path(self) -> Path:
        """Return the path to the Memory Slice container."""
        return self._path

    @property
    def name(self) -> str:
        """Return the container file name."""
        return self._path.name

    @property
    def format_name(self) -> str:
        """Return the Memory Slice format identifier."""
        return "msl"

    @property
    def size(self) -> int:
        # VAS size preserved as the default for scanner back-compat;
        # UI callers use size_for("raw") for the container size.
        """Return the number of available bytes in the packed view."""
        return self.size_for("vas")

    def size_for(self, view: ViewMode = "vas") -> int:
        """Return the byte length of the selected view.

        Use the file size for raw, the virtual span for va, and the
        available captured bytes for vas. Memory view sizes require
        an open reader. The raw size can be read directly from the file.
        """
        if view == "raw":
            try:
                return self._path.stat().st_size
            except OSError:
                return 0
        if view == "va":
            # Full virtual-address span (sparse); served on demand, never
            # materialized. Zero when there is no open reader / no regions.
            return self._va_span()[1]
        if self._reader is None:
            return 0
        if self._size < 0:
            # The "vas" stream is the flattened concatenation of CAPTURED
            # page runs only (see read_range/iter_ranges), so its size is the
            # sum of captured-run lengths — NOT the sum of region_size, which
            # over-counts FAILED/UNMAPPED pages that contribute zero bytes.
            # (For all-CAPTURED imports the two are equal.) Summed over the
            # reader's cached run index, so asking for the size never reads a
            # byte of page data — it used to cost a whole-container copy.
            index = self._run_index()
            self._size = 0 if index is None else sum(r.avail for r in index.runs)
        return self._size

    def _run_index(self) -> "Optional[CapturedRunIndex]":
        """This container's captured-run index, or ``None`` with no reader.

        Lives on the READER, which the dump-source pool keeps alive across
        requests, rather than on this source — ``__init__`` / ``borrow_reader``
        hand out a fresh view per request, so a cache parked here would be cold
        every time (see :func:`app.reader_cache.cached_dump_source`).
        """
        if self._reader is None:
            return None
        index = self._reader.captured_run_index()
        if self._region_filter is None:
            return self._dense_index(index)
        cached = self._filtered_index_cache
        if cached is not None and cached[0] is index:
            return self._dense_index(cached[1])
        filtered = self._filter_run_index(index)
        self._filtered_index_cache = (index, filtered)
        return self._dense_index(filtered)

    def _dense_index(self, index: "CapturedRunIndex") -> "CapturedRunIndex":
        """*index* with ``vas_offset`` counting the bytes each run really holds.

        The reader numbers the flat ``"vas"`` stream by each run's NOMINAL
        ``length``. :meth:`iter_ranges`, :meth:`read_all` and :meth:`find_all`
        all produce ``run.avail`` bytes per run, so on a container truncated
        mid-payload the stream they describe is shorter than the nominal one
        and every offset after the truncated run disagrees with
        :meth:`read_range` (a hit at ``h`` did not read back as the needle).
        Re-numbering by ``avail`` makes the one stream every method describes.
        A container with no truncated run (``avail == length`` everywhere) gets
        the SAME index object back, so the common case costs one identity check.
        """
        cached = self._dense_index_cache
        if cached is not None and cached[0] is index:
            return cached[1]
        dense = index
        if any(run.avail != run.length for run in index.runs):
            offset = 0
            runs = []
            for run in index.runs:
                runs.append(run._replace(vas_offset=offset))
                offset += run.avail
            from memdiver.msl.reader import CapturedRunIndex
            by_va = tuple(sorted(runs, key=lambda run: run.va_start))
            dense = CapturedRunIndex(
                runs=tuple(runs),
                by_va=by_va,
                va_starts=tuple(run.va_start for run in by_va),
                vas_starts=tuple(run.vas_offset for run in runs),
            )
        self._dense_index_cache = (index, dense)
        return dense

    def _filter_run_index(self, index: "CapturedRunIndex") -> "CapturedRunIndex":
        """Keep only included regions' runs, re-numbering ``vas_offset``.

        Relies on :meth:`MslReader.captured_run_index` emitting runs region by
        region in stable base-address order, ``_captured_page_runs(region)``
        runs each — the same walk is replayed here to attribute every run to
        its region exactly (no VA-overlap guessing).
        """
        from memdiver.msl.reader import CapturedRunIndex, _captured_page_runs
        from .region_view_filter import region_filter_mask

        regions = self._reader.collect_regions()
        mask = region_filter_mask(self._reader, self._region_filter, regions)
        order = sorted(range(len(regions)), key=lambda i: regions[i].base_addr)
        kept = []
        pos = 0
        vas_offset = 0
        for i in order:
            count = len(_captured_page_runs(regions[i]))
            if mask[i]:
                for run in index.runs[pos:pos + count]:
                    kept.append(run._replace(vas_offset=vas_offset))
                    vas_offset += run.length
            pos += count
        if pos != len(index.runs):
            raise RuntimeError(
                f"region view filter: run attribution mismatch for "
                f"{self._path} ({pos} != {len(index.runs)} runs)")
        by_va = tuple(sorted(kept, key=lambda run: run.va_start))
        return CapturedRunIndex(
            runs=tuple(kept),
            by_va=by_va,
            va_starts=tuple(run.va_start for run in by_va),
            vas_starts=tuple(run.vas_offset for run in kept),
        )

    def captured_runs(self) -> Tuple[Tuple[int, int, int], ...]:
        """List each captured run's virtual start, available length, and packed offset.

        The returned table accounts for the region filter and can be
        used without reading the run bytes.
        """
        index = self._run_index()
        if index is None:
            return ()
        return tuple(
            (run.va_start, run.avail, run.vas_offset)
            for run in index.runs if run.avail > 0
        )

    def va_span_start(self) -> Optional[int]:
        """Return the virtual base used by the sparse view.

        Return ``None`` if the reader is closed, or zero if the open
        reader has no mapped regions.
        """
        if self._reader is None:
            return None
        return self._va_span()[0]

    def _va_span(self) -> Tuple[int, int]:
        """Return the cached ``(span_start, span_size)`` of the "va" view.

        ``span_start = min(region.base_addr)`` and
        ``span_end = max(region.base_addr + region.region_size)`` over all
        regions; the span is ``span_end - span_start``. This can be huge
        (the process VA range) and is intentionally NOT materialized —
        :meth:`_read_range_va` serves slices on demand.
        """
        if self._va_span_cache is None:
            if self._reader is None:
                return (0, 0)
            regions = self._reader.collect_regions()
            if not regions:
                self._va_span_cache = (0, 0)
            else:
                start = min(r.base_addr for r in regions)
                end = max(r.base_addr + r.region_size for r in regions)
                self._va_span_cache = (start, max(0, end - start))
        return self._va_span_cache

    def _ensure_raw_reader(self) -> DumpReader:
        """Lazily open a DumpReader over the raw .msl container bytes."""
        if self._raw_reader is None:
            self._raw_reader = DumpReader(self._path)
        if self._raw_reader._mmap is None:
            self._raw_reader.open()
        return self._raw_reader

    @staticmethod
    def _require_vas(view: ViewMode) -> None:
        """Defensive guard for the else-branch of view dispatch.

        The public API is typed `ViewMode = Literal["raw", "vas", "va"]`,
        and "raw"/"va" are dispatched by the callers before they reach
        here, so anything left is a genuinely bad value from a dynamic
        caller. Rather than silently executing the VAS branch for
        `view="garbage"`, surface the error.

        Stays a `ValueError` on purpose: this is a programming error, not
        a capability gap. A view a source simply cannot serve is reported
        by `app.tools_inspect._require_supported_view` as a clean 400.
        """
        if view != "vas":
            raise ValueError(
                f"Unknown view: {view!r} (expected 'raw', 'vas' or 'va')")

    def open(self) -> None:
        """Open the container reader with the supplied key material."""
        from memdiver.msl.reader import MslReader
        self._reader = MslReader(
            self._path, key=self._key, passphrase=self._passphrase,
            kem_private_key=self._kem_private_key,
        )
        self._reader.open()
        self._size = -1
        self._va_span_cache = None
        self._filtered_index_cache = None
        self._dense_index_cache = None

    @property
    def backend_hint(self) -> Optional[str]:
        return getattr(self._reader, "backend_hint", None)

    @property
    def tag_status(self):
        """AEAD tag-verification status of the underlying reader (spec §10).
        TagStatus.NOT_ENCRYPTED for plaintext files."""
        from memdiver.msl.enums import TagStatus
        return self._reader.tag_status if self._reader is not None else TagStatus.NOT_ENCRYPTED

    def close(self) -> None:
        """Release owned resources and detach any borrowed reader."""
        if self._raw_reader is not None:
            self._raw_reader.close()
            self._raw_reader = None
        if self._borrowed:
            # Reader ownership stays with the external holder; just detach.
            self._reader = None
            self._size = -1
            self._va_span_cache = None
            return
        if self._reader:
            self._reader.close()
            self._reader = None
        self._size = -1
        self._va_span_cache = None

    def get_reader(self):
        """Return the underlying MslReader (must be opened first)."""
        if self._reader is None:
            raise RuntimeError("MslDumpSource not opened; use context manager")
        return self._reader

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *args):
        self.close()

    def read_all(self, view: ViewMode = "vas") -> bytes:
        """Read the entire raw or packed view as bytes.

        The packed view includes only selected captured runs.
        Request bounded windows with :meth:`read_range` for sparse
        virtual memory.
        """
        if view == "raw":
            return self._ensure_raw_reader().read_all()
        self._require_vas(view)
        return b"".join(chunk for _, _, chunk in self.iter_ranges())

    def read_range(self, offset: int, length: int, view: ViewMode = "vas") -> bytes:
        """Read a bounded window in raw, packed, or sparse coordinates.

        Offsets are relative to the selected view. The sparse view can
        return padding. Use :meth:`read_range_valid` for coverage.
        """
        if view == "raw":
            return self._ensure_raw_reader().read_range(offset, length)
        if view == "va":
            return self._read_range_va(offset, length)
        self._require_vas(view)
        index = self._run_index()
        if index is None or length <= 0:
            return b""
        # The "vas" stream is dense, so the run whose vas_offset is the last
        # one at or below `offset` is the first that can overlap — bisect
        # straight to it instead of copying every run before it.
        end = offset + length
        first = max(0, bisect.bisect_right(index.vas_starts, offset) - 1)
        result = bytearray()
        for run in index.runs[first:]:
            if run.vas_offset >= end:
                break
            begin = max(0, offset - run.vas_offset)
            stop = min(run.avail, end - run.vas_offset)
            if stop > begin:
                result.extend(
                    self._reader.run_view(run, begin, stop - begin),
                )
        return bytes(result)

    def read_range_valid(
        self, offset: int, length: int, view: ViewMode = "vas",
    ) -> Tuple[bytes, List[Tuple[int, int]]]:
        """Return bytes and the captured ranges within the result.

        A captured range is a start index and a byte length relative
        to the returned buffer. Sparse virtual reads can include
        zero-filled gaps. The runs mark only the bytes copied from
        the capture. Adjacent runs merge. Raw and packed reads
        can return short buffers and mark the returned bytes valid.
        """
        if view != "va":
            data = self.read_range(offset, length, view)
            return (data, [(0, len(data))] if data else [])
        index = self._run_index()
        if length <= 0 or index is None:
            return (b"", [])
        span_start, _span_size = self._va_span()
        req_start = span_start + offset
        req_end = req_start + length
        buf = bytearray(length)
        runs: List[Tuple[int, int]] = []
        # Bisect to the first run that can overlap, then walk forward. Walking
        # from run 0 instead cost a full copy of every region before the
        # target — 846 MB to deliver 16 KiB at the far end of the span.
        first = max(0, bisect.bisect_right(index.va_starts, req_start) - 1)
        while first > 0 and index.va_starts[first - 1] == index.va_starts[first]:
            first -= 1
        for run in index.by_va[first:]:
            c_end = run.va_start + run.length
            if c_end <= req_start:
                continue
            if run.va_start >= req_end:
                break  # by_va is ascending — nothing further overlaps
            ov_start = max(run.va_start, req_start)
            ov_end = min(c_end, req_end)
            begin = ov_start - run.va_start
            stop = min(ov_end - run.va_start, run.avail)
            # The reported run must cover the bytes actually COPIED, never the
            # full overlap. ``stop`` is clamped by ``run.avail`` — the bytes the
            # container really holds for this run — so a truncated run
            # (``avail < length``) leaves a zero-filled tail inside the overlap.
            # Reporting ``ov_end - ov_start`` here would mark that filler
            # CAPTURED: the same false presence, from the same zero bytes, that
            # this method replaced ``len(data)`` to prevent.
            copied = stop - begin
            if copied > 0:
                dst = ov_start - req_start
                buf[dst:dst + copied] = \
                    self._reader.run_view(run, begin, copied)
                _append_merged_run(runs, dst, copied)
        return (bytes(buf), runs)

    def _read_range_va(self, offset: int, length: int) -> bytes:
        """Serve the sparse full-VA view on demand (see class docstring).

        ``offset`` is relative to the VA span start (``_va_span()[0]``), so
        the requested VA window is ``[span_start + offset, +length)``. Returns
        a zero-filled buffer of ``length`` bytes with CAPTURED pages copied in
        at their VA-relative positions; FAILED/UNMAPPED/gap positions stay
        ``0x00``. Callers rely on ``/page-states`` — not the byte values — to
        tell real captured bytes from filler. The full span is never
        materialized; only the overlapping captured runs are copied.

        :meth:`read_range_valid` is the machine-readable form of that caveat:
        it returns these same bytes alongside the result-relative runs that are
        genuinely captured, so a caller need not reach for ``/page-states`` (or,
        worse, trust ``len(data)``) to tell data from filler.
        """
        return self.read_range_valid(offset, length, view="va")[0]

    def _captured_va_segments(self) -> List[Tuple[int, int]]:
        """Return contiguous captured runs as sparse-view offset and byte length.

        The ``"va"`` view is sparse and synthesized: :meth:`_read_range_va`
        zero-fills and copies only the captured runs in, so gaps, FAILED and
        UNMAPPED pages and truncated run tails are all manufactured ``0x00``.
        A search that scanned that projection would report hits in bytes the
        dump never captured — a fabricated finding, and the worst answer a
        forensics tool can give. This is the index that confines the scan.

        Clamped by ``run.avail``, NOT ``run.length``, for the same reason
        :meth:`read_range_valid` clamps there: ``avail`` is what the container
        really holds, so a truncated run's tail is filler like any other.

        Runs that ABUT or overlap are merged, because in VA space those bytes
        genuinely are contiguous — a secret straddling two adjacent captured
        heap pages is a real secret, and refusing to join them would lose it.
        Runs separated by a GAP are never merged, because that joint would be
        two unrelated byte ranges spliced together, i.e. a match that does not
        exist in the process. That predicate is the whole distinction.
        """
        index = self._run_index()
        if index is None:
            return []
        span_start, _span_size = self._va_span()
        segments: List[Tuple[int, int]] = []
        seg_start = -1
        seg_end = -1
        for run in index.by_va:  # ascending by va_start
            if run.avail <= 0:
                continue
            run_end = run.va_start + run.avail
            if seg_start < 0:
                seg_start, seg_end = run.va_start, run_end
            elif run.va_start <= seg_end:
                # Abutting or overlapping: extend. `max` matters because
                # duplicate/overlapping VA regions are possible and a shorter
                # later run must not shrink the segment.
                seg_end = max(seg_end, run_end)
            else:
                segments.append((seg_start - span_start, seg_end - seg_start))
                seg_start, seg_end = run.va_start, run_end
        if seg_start >= 0:
            segments.append((seg_start - span_start, seg_end - seg_start))
        return segments

    def _iter_va_captured_windows(
        self, needle_len: int,
    ) -> Iterator[Tuple[int, bytes]]:
        """Yield ``(va_view_offset, data)`` for every CAPTURED window.

        Walks :meth:`_captured_va_segments` in bounded windows and re-reads
        each through :meth:`read_range_valid`, yielding only the byte runs it
        reports as captured. Going back through ``read_range_valid`` rather
        than trusting the segment list makes "never match padding" STRUCTURAL:
        the one function that decides which bytes are captured is the same one
        that decides which bytes get searched, so the two cannot drift apart.

        Consecutive windows overlap by ``needle_len - 1`` bytes so a needle
        straddling a window boundary is still found, and the window is never
        smaller than ``2 * needle_len`` so the walk always advances.
        """
        chunk = max(_VA_SEARCH_CHUNK, 2 * needle_len)
        step = chunk - (needle_len - 1)
        for seg_offset, seg_length in self._captured_va_segments():
            pos = 0
            while pos < seg_length:
                take = min(chunk, seg_length - pos)
                base = seg_offset + pos
                data, runs = self.read_range_valid(base, take, view="va")
                for rel, rlen in runs:
                    if rlen >= needle_len:
                        yield (base + rel, bytes(data[rel:rel + rlen]))
                if take < chunk:
                    break
                pos += step

    def _find_all_va(self, needle: bytes, limit: int = 0) -> List[int]:
        """Find needle offsets within captured bytes of the sparse VA view.

        Add ``va_span_start`` to an offset to obtain its virtual address.
        A positive limit caps the result count. The invariant is
        ``read_range(o, len(needle), view="va") == needle`` for every ``o``.
        """
        if not needle or self._reader is None:
            return []
        out: List[int] = []
        for window_offset, data in self._iter_va_captured_windows(len(needle)):
            for idx in find_all_offsets(data, needle):
                offset = window_offset + idx
                # Windows overlap by `len(needle) - 1`, so a match cannot be
                # produced twice — it would not have fit in the earlier one.
                # Kept as belt and braces, and to absorb any future overlap
                # between two captured runs reported in the same read.
                if not out or offset > out[-1]:
                    out.append(offset)
                    if limit and len(out) >= limit:
                        return out
        return out

    def _find_first_va(self, needle: bytes) -> Optional[int]:
        """:meth:`_find_all_va` with an early exit (presence query)."""
        if not needle or self._reader is None:
            return None
        for window_offset, data in self._iter_va_captured_windows(len(needle)):
            idx = find_first_offset(data, needle)
            if idx is not None:
                return window_offset + idx
        return None

    def find_all(
        self, needle: bytes, view: ViewMode = "vas", limit: int = 0,
    ) -> List[int]:
        """List matching offsets in the selected view.

        See :meth:`find_first` for captured-run boundary rules.
        A positive *limit* caps the number of results.
        """
        if view == "raw":
            return self._ensure_raw_reader().find_all(needle, limit)
        if view == "va":
            return self._find_all_va(needle, limit)
        self._require_vas(view)
        if self._reader is None:
            return []
        offsets: List[int] = []
        for flat_offset, _hit in self._iter_vas_hits(needle):
            offsets.append(flat_offset)
            if limit and len(offsets) >= limit:
                return offsets
        return offsets

    def find_first(self, needle: bytes, view: ViewMode = "vas") -> Optional[int]:
        """Find the first match in *view*, or return ``None``.

        Packed-view matches stay within one captured run. Sparse
        virtual-view matches can cross adjacent captured runs but
        never include filler. Return offsets relative to the view.
        """
        if view == "raw":
            return self._ensure_raw_reader().find_first(needle)
        if view == "va":
            return self._find_first_va(needle)
        self._require_vas(view)
        if self._reader is None:
            return None
        for flat_offset, _hit in self._iter_vas_hits(needle):
            return flat_offset
        return None

    def _iter_vas_search_spans(self) -> Iterator[Tuple[int, Any]]:
        """``(flat_offset, run)`` per captured run, in VAS order.

        ``flat_offset`` accumulates :meth:`MslReader.run_span` — the byte
        count :meth:`iter_ranges` hands back for each run (``run.avail``,
        clamped as ``read_view`` clamps) — which are the coordinates the
        copying ``"vas"`` search always used, so a hit offset is unchanged by
        searching in place.
        """
        index = self._run_index()
        if index is None:
            return
        run_span = self._reader.run_span
        flat_offset = 0
        for run in index.runs:
            yield flat_offset, run
            flat_offset += run_span(run)

    def _iter_vas_hits(self, needle: bytes) -> Iterator[Tuple[int, int]]:
        """``(flat_vas_offset, run_relative_offset)`` of every ``"vas"`` match.

        Each captured run is searched ON ITS OWN and IN PLACE
        (:meth:`MslReader.iter_find_run`): an mmap-backed run with bounded
        ``mmap.find`` calls, an encrypted one in bounded decrypted windows,
        a compressed one inside its (one-at-a-time cached) decompressed
        block — so no run is ever copied whole. Per-run semantics are kept on
        purpose: a needle straddling two runs is not a match in ``"vas"``
        (see :meth:`find_first`).
        """
        if not needle:
            return
        find = self._reader.iter_find_run
        for flat_offset, run in self._iter_vas_search_spans():
            for rel in find(run, needle):
                yield flat_offset + rel, rel

    def va_to_vas_offset(self, va: int) -> "int | None":
        """Translate a virtual address to a flat VAS offset.

        Returns the offset into the ``view="vas"`` byte stream where the
        captured bytes for ``va`` live, or ``None`` if ``va`` falls
        outside any captured page.
        """
        index = self._run_index()
        if index is None:
            return None
        i = bisect.bisect_right(index.va_starts, va) - 1
        if i < 0:
            return None
        run = index.by_va[i]
        if va >= run.va_start + run.avail:
            return None
        return run.vas_offset + (va - run.va_start)

    def va_to_file_offset(self, va: int) -> "int | None":
        """Translate a virtual address to a file offset in the .msl container.

        Returns the file offset of the MEMORY_REGION or MODULE_ENTRY
        block header whose address range contains ``va``. Landing on
        the block header (rather than the middle of a payload) gives
        a useful forensic anchor in raw view.
        """
        if self._reader is None:
            return None
        for region in self._reader.collect_regions():
            if region.base_addr <= va < region.base_addr + region.region_size:
                return region.block_header.file_offset
        for mod in self._reader.collect_modules():
            if mod.base_addr <= va < mod.base_addr + mod.module_size:
                return mod.block_header.file_offset
        return None

    def iter_ranges(self) -> Iterator[Tuple[int, int, bytes]]:
        """Yield included captured runs in packed order.

        Each tuple contains the virtual start, nominal run length,
        and the bytes available in the capture. A truncated run can
        contain fewer bytes than its nominal length.
        """
        index = self._run_index()
        if index is None:
            return
        run_view = self._reader.run_view
        for run in index.runs:
            yield (run.va_start, run.length,
                   bytes(run_view(run, 0, run.avail)))

    def iter_range_views(self) -> Iterator[Tuple[int, memoryview]]:
        """Yield ``(va, view)`` per included captured run, zero-copy.

        Same runs and order as :meth:`iter_ranges`, without its per-run
        ``bytes`` copy: each view is the reader's run view (an mmap slice
        for uncompressed runs). A view is valid only while this source is
        open; release every view before :meth:`close` (an mmap refuses to
        close while a view is exported) and copy anything that must outlive
        it. See :func:`iter_range_views`.
        """
        index = self._run_index()
        if index is None:
            return
        run_view = self._reader.run_view
        for run in index.runs:
            yield int(run.va_start), run_view(run, 0, run.avail)

    def metadata(self) -> Dict[str, Any]:
        """Describe the container and add capture metadata when the reader is open."""
        if self._reader is None:
            return {
                "format": "msl",
                "path": str(self._path),
                "raw_size": self.size_for("raw"),
            }
        hdr = self._reader.file_header
        return {
            "format": "msl",
            "path": str(self._path),
            "dump_uuid": str(hdr.dump_uuid),
            "pid": hdr.pid,
            "os_type": hdr.os_type,
            "arch_type": hdr.arch_type,
            "version": f"{hdr.version_major}.{hdr.version_minor}",
            "raw_size": self.size_for("raw"),
            "vas_size": self.size_for("vas"),
            # Sparse full virtual-address view (Phase 2). va_size is the total
            # span (span_end - span_start); va_span_start is the base VA so a
            # UI can map a "va" offset back to an absolute virtual address.
            "va_size": self.size_for("va"),
            "va_span_start": self._va_span()[0],
            "region_filter": (self._region_filter.to_note()
                              if self._region_filter is not None else None),
        }

    def _get_region_page_data(self, region) -> bytes:
        from .msl_helpers import get_region_page_data
        return get_region_page_data(self._reader, region)

# ---------------------------------------------------------------------------
# Detector registry
# ---------------------------------------------------------------------------
#
# ``open_dump`` used to be a hand-maintained if/elif chain. The registry
# replaces that chain with an ordered, extensible list so new dump formats can
# be supported without editing ``open_dump``. Each entry pairs a *detector*
# (does this file look like my format?) with a *factory* (build the source).
#
# A detector is ``detector(path, header_bytes) -> bool``; ``header_bytes`` is
# the first :data:`_HEADER_PROBE_LEN` bytes of the file (empty on read error).
#
# A factory is ``factory(path, **key_material) -> DumpSource``. It is always
# called with the ``key`` / ``passphrase`` / ``kem_private_key`` keyword
# arguments ``open_dump`` received; factories that do not use key material
# simply accept and ignore ``**_`` (see the built-in wrappers below).
#
# Entries are tried in descending ``priority``; ties break by registration
# order (stable). The built-ins reserve high priorities to preserve the exact
# legacy precedence (MSL > ELF core > gdb suffix > lldb suffix > raw). A custom
# source registered with the default ``priority=0`` therefore slots in *after*
# every built-in specific detector but *before* the always-matching raw
# fallback — the intended "add a new format" position.

DetectorFn = Callable[[Path, bytes], bool]
DumpSourceFactory = Callable[..., DumpSource]  # called as factory(path, **key_material)

_HEADER_PROBE_LEN = 18

# Priority tiers for the built-in sources (see module comment above).
_PRIORITY_IMAGE_VIEW = 110  # .mdview descriptor (core/image), plan D2
_PRIORITY_MSL = 100
_PRIORITY_ELF_CORE = 90
_PRIORITY_GDB_RAW = 80
_PRIORITY_LLDB_RAW = 70
_PRIORITY_RAW_FALLBACK = -1_000_000  # always-matching catch-all; stays last


@dataclass(frozen=True)
class _DumpSourceEntry:
    """One (detector, factory) registration with its dispatch priority."""

    priority: int
    order: int  # registration sequence; stable tie-breaker within a priority
    detector: DetectorFn
    factory: DumpSourceFactory


_DUMP_SOURCE_REGISTRY: List[_DumpSourceEntry] = []
_registration_counter = itertools.count()


def register_dump_source(
    detector: DetectorFn,
    factory: DumpSourceFactory,
    *,
    priority: int = 0,
) -> None:
    """Register a detector and reader factory for :func:`open_dump`.

    The detector receives a path and up to the first header-probe
    bytes. Its Boolean result selects the factory, which receives
    the path and the key, passphrase, and KEM private key keywords.
    Factories can accept unused keywords.

    Higher priority runs first. Equal priority uses registration
    order. The default priority follows the specific built-in
    detectors and precedes the raw fallback.
    """
    entry = _DumpSourceEntry(
        priority=priority,
        order=next(_registration_counter),
        detector=detector,
        factory=factory,
    )
    _DUMP_SOURCE_REGISTRY.append(entry)
    # Keep the list ready-sorted so open_dump can iterate directly.
    _DUMP_SOURCE_REGISTRY.sort(key=lambda e: (-e.priority, e.order))


# -- Built-in detectors ------------------------------------------------------


def _detect_image_view(path: Path, header: bytes) -> bool:
    from memdiver.core.image.view_descriptor import is_view_descriptor
    return is_view_descriptor(header)


def _detect_msl(path: Path, header: bytes) -> bool:
    from memdiver.msl.enums import FILE_MAGIC
    return header[:8] == FILE_MAGIC


def _detect_elf_core(path: Path, header: bytes) -> bool:
    # ELF core dump: \x7fELF magic + e_type == ET_CORE (4) at offset 16.
    # e_type's byte order follows EI_DATA (header[5]): 1=ELFDATA2LSB
    # (little-endian), 2=ELFDATA2MSB (big-endian). Reading it unconditionally
    # little-endian would misdetect big-endian cores.
    if header[:4] == b"\x7fELF" and len(header) >= 18:
        byteorder = "big" if header[5] == 2 else "little"
        return int.from_bytes(header[16:18], byteorder) == 4  # ET_CORE
    return False


def _detect_gdb_raw(path: Path, header: bytes) -> bool:
    name = path.name
    return name.endswith("gdb_raw.bin") and not name.endswith("lldb_raw.bin")


def _detect_lldb_raw(path: Path, header: bytes) -> bool:
    return path.name.endswith("lldb_raw.bin")


def _detect_raw_fallback(path: Path, header: bytes) -> bool:
    return True  # opaque catch-all; always matches, registered lowest priority


# -- Built-in factories ------------------------------------------------------
#
# All accept ``**key_material`` for a uniform call site; only the MSL factory
# consumes it (encrypted .msl containers, spec §10).


def _make_image_view(path: Path, **_: Any) -> DumpSource:
    from memdiver.core.image.sources import Vol3LayerSource
    return Vol3LayerSource(path)


def _make_msl(path: Path, **key_material: Any) -> DumpSource:
    return MslDumpSource(
        path,
        key=key_material.get("key"),
        passphrase=key_material.get("passphrase"),
        kem_private_key=key_material.get("kem_private_key"),
    )


def _make_gcore(path: Path, **_: Any) -> DumpSource:
    from memdiver.core.dump_sources.gcore import GCoreDumpSource
    return GCoreDumpSource(path)


def _make_gdb_raw(path: Path, **_: Any) -> DumpSource:
    from memdiver.core.dump_sources.gdb_raw import GdbRawDumpSource
    return GdbRawDumpSource(path)


def _make_lldb_raw(path: Path, **_: Any) -> DumpSource:
    from memdiver.core.dump_sources.lldb_raw import LldbRawDumpSource
    return LldbRawDumpSource(path)


def _make_raw(path: Path, **_: Any) -> DumpSource:
    return RawDumpSource(path)


def _register_builtin_sources() -> None:
    """Register the built-in sources, preserving the legacy dispatch order."""
    register_dump_source(_detect_image_view, _make_image_view, priority=_PRIORITY_IMAGE_VIEW)
    register_dump_source(_detect_msl, _make_msl, priority=_PRIORITY_MSL)
    register_dump_source(_detect_elf_core, _make_gcore, priority=_PRIORITY_ELF_CORE)
    register_dump_source(_detect_gdb_raw, _make_gdb_raw, priority=_PRIORITY_GDB_RAW)
    register_dump_source(_detect_lldb_raw, _make_lldb_raw, priority=_PRIORITY_LLDB_RAW)
    register_dump_source(_detect_raw_fallback, _make_raw, priority=_PRIORITY_RAW_FALLBACK)


#: Entry-point group under which out-of-tree packages advertise dump sources.
#: Each advertised entry point is a module (imported for its
#: ``register_dump_source`` side effects) or a callable (invoked to
#: self-register). See ``docs/contributing/adding_dump_source.md``.
DUMP_SOURCE_ENTRY_POINT_GROUP = "memdiver.dump_sources"

#: Guards one-time out-of-tree discovery so it runs at most once, adding zero
#: overhead to normal :func:`open_dump` calls.
_ENTRY_POINTS_LOADED = False


def _load_entry_point_sources_once() -> None:
    """Load out-of-tree dump sources exactly once, after the built-ins.

    Additive and failure-isolated: a silent no-op when nothing is installed.
    """
    global _ENTRY_POINTS_LOADED  # noqa: PLW0603
    if _ENTRY_POINTS_LOADED:
        return
    _ENTRY_POINTS_LOADED = True
    from memdiver.core.plugin_discovery import load_entry_point_registrations
    load_entry_point_registrations(DUMP_SOURCE_ENTRY_POINT_GROUP)


_register_builtin_sources()
_load_entry_point_sources_once()


def _apply_region_filter(source: Any, region_filter: Any) -> Any:
    """Hand *region_filter* to sources that support one; others ignore it."""
    if region_filter is not None:
        setter = getattr(source, "set_region_filter", None)
        if callable(setter):
            setter(region_filter)
        else:
            logger.debug("%s ignores the region view filter",
                         type(source).__name__)
    return source


_GZIP_MAGIC = b"\x1f\x8b"


def _is_gzipped_msl(path: Path, header: bytes) -> bool:
    """Return true when *path* is a gzip stream whose payload starts with the MSL magic.

    Any failure to decompress (truncated / corrupt gzip) answers ``False`` so
    the file keeps today's opaque-raw behaviour.
    """
    if header[:2] != _GZIP_MAGIC:
        return False
    import gzip

    from memdiver.msl.enums import FILE_MAGIC
    try:
        with gzip.open(path, "rb") as handle:
            return handle.read(len(FILE_MAGIC)) == FILE_MAGIC
    except (OSError, EOFError, ValueError):
        return False


def _refuse_compressed_msl(path: Path, header: bytes) -> None:
    """Raise a coded INVALID_INPUT error for a gzip-compressed MSL capture.

    Without this the gzip bytes fall through to :class:`RawDumpSource`, so a
    byte search or hex view silently answers about the compressed stream (a
    wrong answer, not an error). A gzip that does not wrap an MSL is left alone.
    """
    if not _is_gzipped_msl(path, header):
        return
    from .service_errors import CapabilityError, ErrorCategory
    raise CapabilityError(
        f"compressed MSL capture: decompress first, e.g. gunzip -k {path}",
        category=ErrorCategory.INVALID_INPUT, code="dump.compressed_capture")


def open_dump(path: Path, *,
              key: "bytes | None" = None,
              passphrase: "bytes | None" = None,
              kem_private_key: "bytes | None" = None,
              region_filter: Any = None) -> "RawDumpSource | MslDumpSource | GdbRawDumpSource | LldbRawDumpSource | GCoreDumpSource | DumpSource":  # noqa: F821
    """Select and return a reader for the dump at *path*.

    Detection reads a file header and checks the registered detectors
    in priority order. Use the returned reader as a context manager
    to open and close its resources.

    Built-in readers handle image view descriptors, Memory Slice,
    ELF cores, and regioned GDB and LLDB captures. A raw reader is
    the fallback. Supply key material for an encrypted Memory Slice
    file. *region_filter* can restrict the Memory Slice view. An
    invalid filter is rejected before detection.
    """
    from .region_view_filter import coerce_region_filter
    region_filter = coerce_region_filter(region_filter)
    path = Path(path)
    name = path.name

    # Convenience: user pointed at the .maps sidecar — redirect to its .bin.
    if name.endswith("gdb_raw.maps") or name.endswith("lldb_raw.maps"):
        bin_candidate = path.with_suffix(".bin")
        if bin_candidate.exists():
            path = bin_candidate

    try:
        with open(path, "rb") as f:
            header = f.read(_HEADER_PROBE_LEN)
    except OSError:
        header = b""
    _refuse_compressed_msl(path, header)

    for entry in _DUMP_SOURCE_REGISTRY:
        # Isolate a faulty (e.g. third-party) detector: log and skip it rather
        # than aborting dispatch for every file. Mirrors the failure-isolation
        # policy in core/plugin_discovery.py.
        try:
            matched = entry.detector(path, header)
        except Exception:  # noqa: BLE001 - a bad detector must not break open_dump
            logger.warning(
                "dump-source detector %r raised; skipping it",
                getattr(entry.detector, "__name__", entry.detector),
                exc_info=True,
            )
            continue
        if matched:
            source = entry.factory(
                path, key=key, passphrase=passphrase,
                kem_private_key=kem_private_key,
            )
            return _apply_region_filter(source, region_filter)

    # The raw fallback always matches, so this is unreachable in practice; kept
    # for defensive parity with the pre-registry behaviour.
    return RawDumpSource(path)
