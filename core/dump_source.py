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
    """Structural contract shared by every dump-format source.

    Historically each concrete source (:class:`RawDumpSource`,
    :class:`MslDumpSource`, :class:`core.dump_sources.gcore.GCoreDumpSource`
    and the ``_RegionedRawSource`` subclasses) re-implemented this contract
    independently, documented only in prose. This Protocol makes it explicit
    so callers can type against ``DumpSource`` and new sources have a checklist
    to satisfy.

    It is ``runtime_checkable``: ``isinstance(obj, DumpSource)`` succeeds for
    any object exposing the members below (presence only — the check does not
    inspect signatures). All built-in sources satisfy it.

    Note on ``read_all``: every built-in source provides a ``read_all(view)``
    convenience that materialises the whole view into ``bytes`` (its default
    view: ``"raw"`` for :class:`RawDumpSource`, ``"vas"`` for
    :class:`MslDumpSource`, gcore and the regioned-raw sources; the latter two
    gained it for single-dump analysis, see
    :mod:`memdiver.app.pipeline.analysis_buffer`). Views can be multi-GB, so
    streaming via :meth:`iter_ranges` / slicing via :meth:`read_range` remains
    preferred, and ``read_all`` is still NOT part of this universal structural
    contract: duck-typed sources registered via :func:`register_dump_source`
    may omit it, so general callers must feature-test with ``hasattr``.

    Caveat — some engine paths still assume ``read_all``: the raw (non-MSL)
    branch of the consensus builder (:func:`app.pipeline.pipeline_runner._build_consensus`)
    calls ``read_all()`` on every source. A source lacking it therefore cannot
    currently be fed into that raw-consensus path. This is a pre-existing engine
    assumption, not a guarantee of this Protocol; migrating that path onto
    :meth:`iter_ranges` is a tracked follow-up.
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
    """Which views *source* can actually serve, tolerant of older sources.

    Reads the source's ``SUPPORTED_VIEWS`` class attribute when it has one and
    falls back to ``("raw", "vas")`` — the two views every source has always
    served — when it does not.

    This is a module-level helper for the same reason :func:`find_first_in` is:
    the :class:`DumpSource` Protocol is ``runtime_checkable``, so adding a
    member to it would instantly break ``isinstance(obj, DumpSource)`` for
    every duck-typed source registered via :func:`register_dump_source`. The
    ``getattr`` fallback keeps those sources working and still lets a caller
    ask the question before it hands a view to a source that cannot serve it —
    the difference between a 400 that names the problem and a bare
    ``ValueError`` escaping as a 500.
    """
    declared = getattr(source, "SUPPORTED_VIEWS", None)
    return tuple(declared) if declared else ("raw", "vas")


def distinct_views(source: Any) -> Tuple[str, ...]:
    """The views of *source* that show DIFFERENT bytes — what a UI should offer.

    :func:`supported_views` answers "may I ask for this view?"; a flat
    :class:`RawDumpSource` says yes to all three because they alias one byte
    stream. A view switch over aliases is noise, so a source whose views all
    coincide declares ``DISTINCT_VIEWS`` (``("raw",)``); every other source
    falls back to :func:`supported_views`. Read via ``getattr`` for the same
    ``runtime_checkable`` Protocol reason as :func:`supported_views`.
    """
    declared = getattr(source, "DISTINCT_VIEWS", None)
    return tuple(declared) if declared else supported_views(source)


def find_first_in(
    source: Any, needle: bytes, view: "str | None" = None,
) -> Optional[int]:
    """Presence-only search over a dump *source*, tolerant of older sources.

    Returns the first offset of ``needle`` in the requested *view*, or ``None``
    when it does not occur. Uses the source's own ``find_first`` when it has
    one (a single ``.find()`` with an early exit — the cheap path a
    corpus-scale "is this secret present?" sweep needs); otherwise falls back
    to the first element of ``find_all``, so a custom source registered via
    :func:`register_dump_source` keeps working without implementing a new
    method.

    This fallback is the reason ``find_first`` is NOT part of the
    :class:`DumpSource` Protocol: that Protocol is ``runtime_checkable``, so
    widening it would break ``isinstance(obj, DumpSource)`` for every existing
    duck-typed source. Prefer this helper over calling the method directly.

    ``view`` is forwarded only when the caller supplies it, so each
    implementation keeps its own default view (``"raw"`` for
    :class:`RawDumpSource` and the region-table sources, ``"vas"`` for
    :class:`MslDumpSource`).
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
    """:meth:`DumpSource.find_all`, with an optional collection cap.

    ``limit`` bounds how many offsets are collected, so a caller that only
    needs one page cannot be made to build a list of every hit first. That
    matters most for a SHORT needle: a one-byte pattern over a multi-gigabyte
    dump has hundreds of millions of matches, and the page cap has always been
    applied by slicing a list that was already fully materialised.

    Tolerant for the same reason :func:`find_first_in` is: the
    :class:`DumpSource` Protocol is ``runtime_checkable``, so ``limit`` cannot
    be added to it without breaking ``isinstance`` for every duck-typed source
    registered via :func:`register_dump_source`. A source that does not accept
    the argument is called without it and returns everything — correct, just
    not bounded.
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
    """Read bytes from a dump *source* together with which of them are real.

    Returns ``(data, runs)``. ``data`` is exactly what
    :meth:`~DumpSource.read_range` would have returned; ``runs`` is a list of
    ``(start_in_result, run_length)`` pairs — **result-relative**, i.e. indices
    into ``data`` itself — covering precisely the bytes the dump actually
    captured. Anything in ``data`` outside every run is filler the source
    invented to keep the buffer ``length`` bytes long, so a caller can no
    longer mistake a padded ``0x00`` for a captured ``0x00``.

    Uses the source's own ``read_range_valid`` when it has one (today only
    :class:`MslDumpSource`, whose sparse ``view="va"`` projection is the one
    view that pads); otherwise falls back to ``read_range`` and claims
    ``[(0, len(data))]``. That fallback is CORRECT rather than merely
    tolerant: every other view returns short rather than padding, so the
    bytes handed back are captured bytes by construction.

    This fallback is the reason ``read_range_valid`` is NOT part of the
    :class:`DumpSource` Protocol: that Protocol is ``runtime_checkable``, so
    widening it would break ``isinstance(obj, DumpSource)`` for every existing
    duck-typed source. Prefer this helper over calling the method directly.

    ``view`` is forwarded only when the caller supplies it, so each
    implementation keeps its own default view (``"raw"`` for
    :class:`RawDumpSource` and the region-table sources, ``"vas"`` for
    :class:`MslDumpSource`) — the same rule :func:`find_first_in` follows.
    """
    kwargs = {} if view is None else {"view": view}
    reader = getattr(source, "read_range_valid", None)
    if callable(reader):
        return reader(offset, length, **kwargs)
    data = source.read_range(offset, length, **kwargs)
    return (data, [(0, len(data))] if data else [])


class RawDumpSource:
    """DumpSource for raw binary .dump files."""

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
        return self._path

    @property
    def name(self) -> str:
        return self._path.name

    @property
    def format_name(self) -> str:
        return "raw"

    @property
    def size(self) -> int:
        return self._reader.size

    @staticmethod
    def _check_view(view: ViewMode) -> None:
        """Reject an unknown view, as every other source already does.

        A flat dump has no region table, so its raw and virtual views coincide
        and ``"vas"``/``"va"`` are accepted as aliases of ``"raw"``. What is NOT
        acceptable is silently treating a TYPO as the default: this class backs
        every plain ``.dump``/``.bin`` in the corpus, so a caller that passed
        ``view="vsa"`` used to get raw-view results here while the very same
        typo is a loud ``ValueError`` on MSL, gcore and the regioned sources.
        A corpus sweep that mixes formats would then get silently
        format-dependent behaviour from one argument.
        """
        if view not in ("raw", "vas", "va"):
            raise ValueError(
                f"Unknown view: {view!r} (expected 'raw'; 'vas'/'va' are "
                "accepted as aliases because a flat dump's views coincide)"
            )

    def size_for(self, view: ViewMode = "raw") -> int:
        self._check_view(view)
        return self._reader.size

    def open(self) -> None:
        self._reader.open()

    def close(self) -> None:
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
        self._check_view(view)
        self._ensure_open()
        return self._reader.read_all()

    def read_range(self, offset: int, length: int, view: ViewMode = "raw") -> bytes:
        self._check_view(view)
        self._ensure_open()
        return self._reader.read_range(offset, length)

    def find_all(
        self, needle: bytes, view: ViewMode = "raw", limit: int = 0,
    ) -> List[int]:
        self._check_view(view)
        self._ensure_open()
        return self._reader.find_all(needle, limit)

    def find_first(self, needle: bytes, view: ViewMode = "raw") -> Optional[int]:
        self._check_view(view)
        self._ensure_open()
        return self._reader.find_first(needle)

    def iter_ranges(self) -> Iterator[Tuple[int, int, bytes]]:
        data = self.read_all()
        if data:
            yield (0, len(data), data)

    def metadata(self) -> Dict[str, Any]:
        return {"format": "raw", "path": str(self._path)}


class MslDumpSource:
    """DumpSource for Memory Slice (.msl) files.

    Exposes three byte views of the same file: ``view="raw"`` reads the
    .msl container bytes directly (file/block headers, payloads, hash
    chain), ``view="vas"`` reads a flattened projection of captured
    memory regions ordered by base address, and ``view="va"`` serves the
    sparse full virtual-address span on demand. Scanners default to VAS;
    UI endpoints pass ``view="raw"`` to inspect the container.

    SEARCHING THE ``"va"`` VIEW. That view is PADDED — gaps, FAILED and
    UNMAPPED pages and truncated run tails are all synthesized ``0x00``
    (see :meth:`_read_range_va`) — and its span can be terabytes wide, so
    it is neither materialized nor scanned directly. :meth:`find_all` and
    :meth:`find_first` confine themselves to
    :meth:`_captured_va_segments` and match only bytes the dump really
    captured, so a search for a run of zeroes can never come back with
    padding offsets dressed up as findings. Offsets are VA-span-relative,
    not absolute VAs.

    REGION VIEW FILTER. ``region_filter`` (a
    :class:`memdiver.msl.region_select.RegionSelection`, or a spec / note
    string) makes the source behave as if only the included region
    categories existed — non-destructively, the file is never rewritten.
    Classification is :func:`memdiver.core.region_view_filter.
    stored_region_infos`. With a filter active:

    * ``"vas"`` (``read_all``, ``read_range``, ``iter_ranges``, ``find_*``,
      ``size_for``, ``captured_runs``, ``va_to_vas_offset``) is the
      CONCATENATION OF THE INCLUDED CAPTURED RUNS ONLY, in the usual
      base-address order. Flat offsets are therefore re-numbered densely:
      an offset in a filtered stream is NOT the same byte as that offset in
      the unfiltered stream of the same file.
    * ``"va"`` keeps its span (derived from every region, so VA-relative
      offsets stay stable), but excluded regions read as uncaptured ``0x00``
      filler and are never searched.
    * ``"raw"`` (container bytes) and :meth:`get_reader` are unfiltered;
      :meth:`included_regions` is the filtered region listing.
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
        """Construct an MslDumpSource around an already-open MslReader.

        The resulting source borrows the reader; close() is a no-op and the
        reader's lifecycle stays with the caller. Used by the reader cache
        service to hand out DumpSource handles backed by pooled readers
        without double-opening the file.
        """
        source = cls(Path(path))
        source._reader = reader
        source._size = -1
        source._borrowed = True
        return source

    @property
    def path(self) -> Path:
        return self._path

    @property
    def name(self) -> str:
        return self._path.name

    @property
    def format_name(self) -> str:
        return "msl"

    @property
    def size(self) -> int:
        # VAS size preserved as the default for scanner back-compat;
        # UI callers use size_for("raw") for the container size.
        return self.size_for("vas")

    def size_for(self, view: ViewMode = "vas") -> int:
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
        """``(va_start, run_length, vas_offset)`` for every captured run.

        The run table WITHOUT the bytes. Callers that only need to know where
        the captured runs are — VA <-> VAS translation, window planning — used
        to derive it by walking :meth:`iter_ranges` and throwing every chunk
        away, which copied the whole container to learn 107 triples.
        """
        index = self._run_index()
        if index is None:
            return ()
        return tuple(
            (run.va_start, run.avail, run.vas_offset)
            for run in index.runs if run.avail > 0
        )

    def va_span_start(self) -> Optional[int]:
        """Base VA of the ``"va"`` view — ``metadata()["va_span_start"]``.

        The narrow accessor for the one metadata key window code actually
        asks for. ``metadata()`` also computes ``vas_size``, and building the
        whole dict to read one key off it is how a 0.0004 ms question became a
        15 ms answer. ``None`` (not ``0``) when there is no open reader, which
        is exactly what ``metadata()`` omitting the key means.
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
    def tag_status(self):
        """AEAD tag-verification status of the underlying reader (spec §10).
        TagStatus.NOT_ENCRYPTED for plaintext files."""
        from memdiver.msl.enums import TagStatus
        return self._reader.tag_status if self._reader is not None else TagStatus.NOT_ENCRYPTED

    def close(self) -> None:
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
        """Whole *view*. With a view filter, ``"vas"`` is the concatenation of
        the included captured runs only (see class docstring)."""
        if view == "raw":
            return self._ensure_raw_reader().read_all()
        self._require_vas(view)
        return b"".join(chunk for _, _, chunk in self.iter_ranges())

    def read_range(self, offset: int, length: int, view: ViewMode = "vas") -> bytes:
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
        """Read a range and report WHICH of the returned bytes are captured.

        Returns ``(data, runs)``. ``data`` is byte-for-byte what
        :meth:`read_range` returns for the same arguments. ``runs`` is a list
        of ``(start_in_result, run_length)`` pairs covering exactly the
        CAPTURED bytes; every position in ``data`` outside every run is filler.

        The runs are **result-relative** — offsets into ``data``, not virtual
        addresses and not view offsets. A caller that has just been handed a
        window of bytes wants to know which of *those* bytes to trust, and
        making it re-derive that from ``offset`` (whose meaning already differs
        per view: a VA-span-relative delta for ``"va"``, a flat projection
        offset for ``"vas"``, a file offset for ``"raw"``) is exactly the
        arithmetic this method exists to remove.

        ``view="va"`` is the only view that can report partial coverage: it
        pads the result to ``length`` so a window keeps its VA alignment, and
        FAILED/UNMAPPED/gap positions stay ``0x00`` (see
        :meth:`_read_range_va`). ``"vas"`` and ``"raw"`` return SHORT rather
        than padding, so every byte they hand back is a real byte and the run
        list is simply full coverage.

        Adjacent captured runs are merged: two captured regions that happen to
        abut in VA yield one run, not two, so the run list is a canonical
        description of the result rather than an artifact of how the dump
        happened to be chunked.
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
        """Maximal ``(va_start, length)`` runs of genuinely CAPTURED VA space.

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
        """Every ``"va"`` view offset of *needle*, in CAPTURED bytes only.

        Offsets are VA-span-relative (the ``"va"`` view's own coordinate),
        never absolute virtual addresses: the viewer renders a hit as
        ``va_span_start + offset``, so returning a VA here would scroll it to
        the wrong row. The invariant is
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
        """First offset of ``needle`` in *view*, or ``None`` (presence query).

        Mirrors :meth:`find_all` exactly, view for view. The only difference
        is the early exit - iteration stops at the first hit, so a present
        secret costs one partial pass rather than a full projection.

        The per-captured-run caveat applies to ``"vas"`` ONLY: that view
        searches each ``iter_ranges`` chunk on its own, so a needle straddling
        the boundary between two captured runs is reported by neither method.
        ``"va"`` deliberately does NOT share that limitation — it joins runs
        that are adjacent in VA (see :meth:`_captured_va_segments`), because
        there those bytes really are contiguous. So ``"va"`` can legitimately
        report MORE hits than ``"vas"``; the two are not a re-coordinate of
        each other.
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
        """Yield ``(va_start, run_length, bytes)`` per captured run, in VAS order.

        Driven by the reader's cached run index, so the region table is walked
        (and its PageStateMaps expanded) ONCE per reader rather than once per
        call, and each run's bytes are copied exactly once — the old path read
        a region's whole page data and then copied the slice out of it again.

        Honours the view filter: excluded regions' runs are not yielded.
        """
        index = self._run_index()
        if index is None:
            return
        run_view = self._reader.run_view
        for run in index.runs:
            yield (run.va_start, run.length,
                   bytes(run_view(run, 0, run.avail)))

    def metadata(self) -> Dict[str, Any]:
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
    """Register a dump-source detector/factory pair for :func:`open_dump`.

    ``detector(path, header_bytes) -> bool`` decides whether *path* is this
    format; ``header_bytes`` holds the file's first
    :data:`_HEADER_PROBE_LEN` bytes. ``factory(path, **key_material)`` builds
    the source and is invoked with the ``key`` / ``passphrase`` /
    ``kem_private_key`` keywords ``open_dump`` received (accept ``**_`` to
    ignore them).

    ``priority`` orders detection: higher is tried first, ties break by
    registration order. The default (``0``) places a custom source after all
    built-in specific detectors but ahead of the always-matching raw fallback,
    which is the correct slot for a genuinely new format. Pass a higher value
    to pre-empt a built-in detector.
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
    """True when *path* is a gzip stream whose payload starts with the MSL magic.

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
    """Auto-detect dump format and return appropriate DumpSource.

    Detection runs through the extensible detector registry (see
    :func:`register_dump_source`), which preserves the legacy dispatch order:
      1. MSL container (magic bytes).
      2. ELF core dump (``\\x7fELF`` with ``e_type == ET_CORE``) — handled
         by :class:`core.dump_sources.gcore.GCoreDumpSource`. Checked
         before filename-based regioned-raw detection so an unusually
         named ELF core still takes the correct branch.
      3. Regioned raw flavours by filename suffix (``.gdb_raw.bin`` /
         ``.lldb_raw.bin``), optionally resolved from a ``.maps`` path.
      4. Fallback: opaque :class:`RawDumpSource`.

    Custom sources registered via :func:`register_dump_source` are consulted
    according to their priority (default: after the built-in specific
    detectors, before the raw fallback).

    Key material (key / passphrase / kem_private_key) is forwarded to
    encrypted .msl containers (spec §10); it is ignored for other formats.

    ``region_filter`` (``RegionSelection`` / spec / note string, see
    :mod:`memdiver.core.region_view_filter`) is applied to any source that
    exposes ``set_region_filter`` — today only :class:`MslDumpSource`. Raw,
    ELF-core and regioned-raw sources carry no stored region classification
    and IGNORE it (their full bytes are served). Invalid specs raise
    ``ValueError`` before any file is opened.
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
