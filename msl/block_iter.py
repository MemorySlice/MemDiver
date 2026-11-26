"""Block iteration helpers including continuation merging."""

import logging
from typing import Iterator, Tuple

from .enums import BlockFlag
from .types import MslBlockHeader

logger = logging.getLogger("memdiver.msl.block_iter")


def merge_continuations(
    blocks: Iterator[Tuple[MslBlockHeader, bytes]],
) -> Iterator[Tuple[MslBlockHeader, bytes]]:
    """Join each continuation payload to its parent's payload.

    A parent with ``HAS_CHILDREN`` stays pending until the end of the stream.
    Unrelated blocks can pass through while the parent waits. A repeated
    parent UUID emits the prior pending parent. An orphan continuation
    passes through after a warning.

    Pending parents retain their arrival order when emitted at the end.
    The returned header is the original parent header.
    """
    pending = {}  # parent_uuid -> (parent_hdr, [payloads])

    for hdr, payload in blocks:
        is_continuation = bool(hdr.flags & BlockFlag.CONTINUATION)
        has_children = bool(hdr.flags & BlockFlag.HAS_CHILDREN)

        if is_continuation:
            key = hdr.parent_uuid
            if key in pending:
                pending[key][1].append(payload)
            else:
                logger.warning(
                    "Orphaned continuation block at 0x%X (parent %s)",
                    hdr.file_offset, hdr.parent_uuid,
                )
                yield hdr, payload
        elif has_children:
            # A parent re-using a still-pending uuid finalizes the prior one.
            if hdr.block_uuid in pending:
                prev_hdr, prev_payloads = pending.pop(hdr.block_uuid)
                yield prev_hdr, b"".join(prev_payloads)
            pending[hdr.block_uuid] = (hdr, [payload])
        else:
            # Unrelated leaf blocks pass through immediately, but pending
            # parents are NOT dropped here: their continuations may still
            # arrive after this block (non-contiguous producers).
            yield hdr, payload

    # Yield any remaining pending blocks at end of stream, in arrival order.
    for parent_hdr, payloads in pending.values():
        yield parent_hdr, b"".join(payloads)
