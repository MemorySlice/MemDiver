"""Open capture sources and build a consensus vector.

The vector retains variance and reference bytes after the sources
close. Opening a missing capture raises ``FileNotFoundServiceError``.
"""

from __future__ import annotations

import logging
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, List, Mapping, Optional, Sequence, Union

from memdiver.core.dump_source import DumpSource, open_dump
from memdiver.core.image.private_frames import validate_frames_choice
from memdiver.core.service_errors import FileNotFoundServiceError
from memdiver.engine.heap_hits import validate_allocator
from memdiver.engine.consensus import (
    ALIGNMENT_AUTO,
    ConsensusVector,
    validate_alignment_choice,
)

__all__ = ["open_consensus_sources", "build_consensus", "ALLOCATOR_OFF"]

PathLike = Union[str, Path]

logger = logging.getLogger("memdiver.engine.consensus_service")

#: ``allocator`` value that skips heap annotation (``cm.heap`` stays None).
ALLOCATOR_OFF = "off"


@contextmanager
def open_consensus_sources(
    paths: Sequence[PathLike],
    key_material: Optional[Mapping[str, Any]] = None,
    region_filter: Any = None,
) -> Iterator[List[DumpSource]]:
    """Open the requested dumps in input order and close them on exit.

    Pass *key_material* as keyword arguments for :func:`open_dump`.
    Without key material, an encrypted Memory Slice source can remain
    locked. *region_filter* restricts Memory Slice views when supported.
    A missing file raises :class:`FileNotFoundServiceError`.
    """
    km = key_material or {}
    with ExitStack() as stack:
        try:
            sources: List[DumpSource] = [
                stack.enter_context(
                    open_dump(Path(p), region_filter=region_filter, **km))
                for p in paths
            ]
        except FileNotFoundError as exc:
            # ``core.dump_io.DumpReader.open`` raises the bare builtin, which is
            # not a CapabilityError and so never reaches the API's global
            # handler. Translate it here — the canonical idiom, matching
            # ``app.tools_pipeline`` — so every surface reports a missing dump
            # as NOT_FOUND (404 / a clean CLI message) naming the path.
            raise FileNotFoundServiceError(
                f"File not found: {exc.filename or exc}"
            ) from exc
        yield sources


def capture_versions(paths: Sequence[PathLike]) -> tuple[tuple[int, ...], ...]:
    """Return file identity tuples in input order.

    Each tuple contains the device, inode, size, modification time, and
    change time. Times are in nanoseconds. A missing file raises
    :class:`FileNotFoundServiceError`.
    """
    versions = []
    for path in paths:
        try:
            st = Path(path).stat()
        except FileNotFoundError as exc:
            raise FileNotFoundServiceError(f"File not found: {path}") from exc
        versions.append((st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns))
    return tuple(versions)


def build_consensus(
    dump_paths: Sequence[PathLike],
    *,
    normalize: bool = False,
    key_material: Optional[Mapping[str, Any]] = None,
    on_source: Optional[Callable[[DumpSource], None]] = None,
    region_filter: Any = None,
    force: bool = False,
    budget: Any = None,
    allocator: str = "auto",
    alignment: str = ALIGNMENT_AUTO,
    frames: str = "all",
    propagate: bool = False,
    drop_heap_keys: Optional[bool] = None,
    member_slabs: bool = False,
) -> ConsensusVector:
    """Build a consensus vector from the requested capture files.

    Open the sources together. If given, call *on_source* for each open
    source in input order before analysis. The result retains its
    variance and reference bytes after the sources close.

    Set *alignment* to ``auto`` or a method the sources support. The
    vector records the selected method and comparison coverage.
    *normalize* remains accepted for compatibility. Alignment is
    selected through *alignment* and the available capture metadata.
    See :meth:`ConsensusVector.build_from_sources` for frame selection
    and pointer propagation. Pass *key_material* and *region_filter*
    as described in :func:`open_consensus_sources`.

    The builder checks estimated peak memory against *budget*. An
    integer budget is in bytes. Set *force* to bypass the check.
    Invalid allocator, alignment, and frame choices are rejected
    before any source opens.

    Set *allocator* to ``off`` to skip heap annotations. Otherwise,
    the selected parser annotates the vector, and parser failures
    appear in the heap report. Set *member_slabs* to include aligned
    bytes from every member for entropy analysis. This increases memory
    use because the result retains those bytes.
    """
    validate_allocator(allocator)
    validate_alignment_choice(alignment)
    validate_frames_choice(frames)
    versions = capture_versions(dump_paths) if propagate else None
    with open_consensus_sources(
        dump_paths, key_material=key_material, region_filter=region_filter,
    ) as sources:
        if on_source is not None:
            for src in sources:
                on_source(src)
        cm = ConsensusVector()
        cm.build_from_sources(sources, normalize=normalize,
                              force=force, budget=budget, alignment=alignment,
                              frames=frames, propagate=propagate,
                              drop_heap_keys=drop_heap_keys)
        if propagate:
            cm.reference_capture_versions = versions
            cm.reference_build_options = (
                normalize, alignment, frames, drop_heap_keys, allocator, cm.region_filter,
            )
        if member_slabs:
            from memdiver.engine.member_slab import member_slab_bytes
            cm.member_slabs = member_slab_bytes(cm, sources)
        if allocator != ALLOCATOR_OFF:
            cm.heap = _annotate_heap(cm, sources, allocator)
    return cm


def _annotate_heap(cm: ConsensusVector, sources: Sequence[DumpSource],
                   allocator: str) -> Any:
    """Annotate heap roles while sources are open. Record failures in the heap report."""
    from memdiver.engine.consensus_heap import (
        STATUS_ERROR, ConsensusHeap, compute_consensus_heap,
    )

    try:
        return compute_consensus_heap(cm, sources, allocator)
    except Exception as exc:  # noqa: BLE001 — annotation must never break consensus
        logger.warning("Consensus heap annotation failed", exc_info=True)
        return ConsensusHeap.unavailable(STATUS_ERROR, allocator=allocator,
                                         error=f"{type(exc).__name__}: {exc}")
