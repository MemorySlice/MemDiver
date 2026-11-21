"""Compare one declared reference across allocator-backed consensus rows."""

from dataclasses import dataclass
from typing import Literal, Sequence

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


def eligible_rows(consensus: ConsensusVector) -> dict[int, ReferenceRow]:
    require_reference_propagation(consensus.alignment_report.propagation is not None)
    if not consensus.object_rows:
        return {}
    # Propagation appends its object rows after the positional slab.
    layout = (consensus.msl_layout or [])[-len(consensus.object_rows):]
    return {
        row.slab_offset: ReferenceRow(
            row.slab_offset, row.length, row.path, row.state, tuple(vas),
            row.member_lengths or (row.length,) * consensus.num_dumps,
        )
        for row, (_, _, vas) in zip(consensus.object_rows, layout)
        if row.extent_source in {EXTENT_ALLOCATOR, EXTENT_GO_SPAN}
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
