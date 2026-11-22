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
    slab_offset: int
    length: int
    label: str
    state: str
    vas: tuple[int, ...]
    lengths: tuple[int, ...]


def require_reference_propagation(enabled: bool) -> None:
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
    """The member VAs of the layout row that STARTS at *slab_offset*, else ``None``.

    Keyed on the slab offset, never on position: a layout row appended after
    the object rows, or an object row filtered out, must not shift every VA
    onto its neighbour's row.
    """
    index = consensus._layout_row_for_slab(slab_offset)
    if index < 0:
        return None
    row_slab, _length, vas = (consensus.msl_layout or [])[index]
    return tuple(int(va) for va in vas) if int(row_slab) == slab_offset else None


def empty_reason(
    consensus: ConsensusVector, rows: dict[int, ReferenceRow],
) -> dict[str, Any] | None:
    """Why a propagated build offers no reference rows, when the answer is known.

    A Windows minidump pairs its heap by a fixed window (no NT / segment heap
    block bounds the objects), so every propagated row is window-bounded and
    none is reference-checked. An empty list with no reason would read as "no
    objects were paired", which is not what happened.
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
    """Return each member's status and interior offset, if observed in the target."""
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
