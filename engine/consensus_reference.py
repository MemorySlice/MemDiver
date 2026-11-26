"""Compare one declared reference across allocator-backed consensus rows."""

from dataclasses import dataclass
from typing import Any, Literal, Sequence

import numpy as np

from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.consensus import ConsensusVector
from memdiver.engine.go_span_pairing import EXTENT_GO_SPAN
from memdiver.engine.pointer_alignment import EXTENT_ALLOCATOR, POINTER_DTYPE, WORD, MemoryReader


ReferenceStatus = Literal[
    "same_target_and_offset",
    "different_offset",
    "points_elsewhere",
    "null",
    "unobserved",
    "expected_target_offset_unavailable",
]


@dataclass(frozen=True)
class ReferenceRow:
    """Describe an aligned object row and its address and length in each member."""
    slab_offset: int
    length: int
    label: str
    state: str
    vas: tuple[int, ...]
    lengths: tuple[int, ...]


def require_reference_propagation(enabled: bool) -> None:
    """Raise a capability error when the consensus lacks propagation."""
    if not enabled:
        raise CapabilityError(
            "Reference checks require a propagation-enabled consensus",
            category=ErrorCategory.UNSUPPORTED,
            code="consensus.reference_unavailable",
        )


#: Extents an allocator chunk or a Go span bounds -- the only rows whose
#: interior offsets mean the same thing in every member.
HEAP_BOUNDED_EXTENTS = frozenset({EXTENT_ALLOCATOR, EXTENT_GO_SPAN})
#: Reason code: the build propagated rows, but none of them is heap-bounded.
NO_HEAP_BOUNDED_ROWS = "consensus.reference_no_heap_bounded_rows"


def eligible_rows(consensus: ConsensusVector) -> dict[int, ReferenceRow]:
    """List the heap-bounded object rows that have matching layout entries.

    Return a dictionary keyed by slab offset. A non-propagated build
    raises a capability error.
    """
    require_reference_propagation(consensus.alignment_report.propagation is not None)
    return {
        row.slab_offset: ReferenceRow(
            row.slab_offset, row.length, row.path, row.state, vas,
            row.member_lengths or (row.length,) * consensus.num_dumps,
        )
        for row in consensus.object_rows
        if row.extent_source in HEAP_BOUNDED_EXTENTS
        and (vas := _row_vas(consensus, row.slab_offset)) is not None
    }


def _row_vas(consensus: ConsensusVector, slab_offset: int) -> tuple[int, ...] | None:
    """Return member addresses for the layout row starting at *slab_offset*.

    Return ``None`` if no row starts at that offset.
    """
    index = consensus._layout_row_for_slab(slab_offset)
    if index < 0:
        return None
    row_slab, _length, vas = (consensus.msl_layout or [])[index]
    return tuple(int(va) for va in vas) if int(row_slab) == slab_offset else None


def empty_reason(
    consensus: ConsensusVector, rows: dict[int, ReferenceRow],
) -> dict[str, Any] | None:
    """Explain an empty reference list when all propagated rows lack heap bounds.

    A fixed comparison window can align bytes without establishing
    an object's full extent. This diagnostic reports such rows
    separately from eligible allocator- or Go-span-bounded rows.
    """
    object_rows = consensus.object_rows
    if rows or not object_rows or any(
            row.extent_source in HEAP_BOUNDED_EXTENTS for row in object_rows):
        return None
    window_rows = len(object_rows)
    return {
        "code": NO_HEAP_BOUNDED_ROWS,
        "message": (
            f"All {window_rows} propagated rows are window-bounded: no allocator "
            "chunk or Go span bounds their objects, so they are not "
            "reference-checked. Windows minidump heap rows are window-bounded."
        ),
        "details": {"window_rows": window_rows},
    }


def select_reference(
    rows: dict[int, ReferenceRow], source_row: int, byte_offset: int, target_row: int,
) -> tuple[ReferenceRow, ReferenceRow]:
    """Resolve source and target rows by slab offset.

    Require enough bytes in the source row for an entire pointer at
    *byte_offset*. Raise a capability error for an invalid selection.
    """
    if source_row not in rows or target_row not in rows:
        raise CapabilityError(
            "Select source and target slab offsets from this build's reference rows",
            code="consensus.reference_invalid_row",
        )
    source, target = rows[source_row], rows[target_row]
    if not 0 <= byte_offset <= source.length - WORD:
        raise CapabilityError(
            f"The entire {WORD}-byte field must fit inside the source row",
            code="consensus.reference_invalid_offset",
        )
    return source, target


def compare_reference(
    source: ReferenceRow, byte_offset: int, target: ReferenceRow,
    readers: Sequence[MemoryReader],
) -> list[tuple[ReferenceStatus, int | None]]:
    """Read a reference in each source and compare its target offset.

    If the first member points inside its target, use that offset as
    the comparison value. Report an unavailable comparison value when
    the first member supplies none. Null values, unreadable fields,
    and pointers outside the target have separate statuses.
    """
    reference = None
    results: list[tuple[ReferenceStatus, int | None]] = []
    for index, reader in enumerate(readers):
        data = reader.read(source.vas[index] + byte_offset, WORD)
        if data is None or len(data) != WORD:
            results.append(("unobserved", None))
            continue
        pointer = int(np.frombuffer(data, dtype=POINTER_DTYPE, count=1)[0])
        if pointer == 0:
            results.append(("null", None))
            continue
        delta = pointer - target.vas[index]
        if not 0 <= delta < target.lengths[index]:
            results.append(("points_elsewhere", None))
            continue
        if index == 0:
            reference = delta
        status: ReferenceStatus
        if reference is None:
            status = "expected_target_offset_unavailable"
        elif delta == reference:
            status = "same_target_and_offset"
        else:
            status = "different_offset"
        results.append((status, delta))
    return results
