"""Read each capture in the coordinate order of its consensus layout.

The reference member supplies the default entropy input. Reading
every member lets the reducer compare windows at corresponding
locations even when addresses differ. This operation retains one
byte buffer per member.
"""

from __future__ import annotations

from typing import Any, List, Sequence

__all__ = ["read_member_slab", "member_slab_bytes"]


def _read_layout_rows(cm: Any, source: Any, index: int) -> bytes:
    """Member *index*'s bytes of every layout row; unreadable rows stay zero."""
    from memdiver.heap.memory import VaMemory
    memory = VaMemory(source)
    out = bytearray(int(cm.size))
    for slab, length, vas in cm.msl_layout:
        data = memory.read(int(vas[index]), int(length))
        if data is not None:
            out[int(slab):int(slab) + int(length)] = data
    return bytes(out)


def read_member_slab(cm: Any, source: Any, index: int) -> bytes:
    """Read the aligned byte buffer for the member at *index*.

    For a mapped layout, read each row at this member's virtual
    address. Unreadable rows remain zero-filled. For file-offset
    alignment, read the prefix of the flat view.
    """
    if cm.msl_layout:
        return _read_layout_rows(cm, source, index)
    from memdiver.core.slab_variance import as_slab_reader
    return bytes(as_slab_reader(source).read_prefix(int(cm.size)))


def member_slab_bytes(cm: Any, sources: Sequence[Any]) -> List[bytes]:
    """Return each member's aligned bytes in build order.

    The first buffer is the consensus reference. The remaining
    sources must be open and in the same order as the build.
    """
    rest = [read_member_slab(cm, src, i) for i, src in enumerate(sources) if i]
    return [bytes(cm.reference_bytes)] + rest
