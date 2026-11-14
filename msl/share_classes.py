"""MemDiver facade of the ``.msl`` share-class block (``memdiver.shareclass/1``).

The codec itself lives in :mod:`memdiver.vol3plugins.msl_shareclass` (standard library only)
so that the ``msl.pagemap`` plugin decodes the block with the same code under a stock
Volatility that has no MemDiver. See that module for the payload layout and why the block
sits in an extension segment (MSL spec v1.1.0, sections 4.3 and 4.6).
"""

from typing import Any, NamedTuple, Sequence, Tuple

from memdiver.vol3plugins.msl_shareclass import (  # noqa: F401 - re-exported API
    BLOCK_TYPE,
    CLASS_CODES,
    FLAG_BITS,
    NO_PFN,
    TAG,
    UNCLASSIFIED,
    PageClass,
    RegionShareClasses,
    ShareClassFormatError,
    ShareClassMap,
    ShareRun,
    class_spans,
    decode_blocks,
    decode_payload,
    encode_payload,
    expand_pages,
    is_share_class_payload,
    runs_from_pages,
)

#: End-of-Extension ``Producer`` of the segment that carries the block.
SEGMENT_PRODUCER = "memdiver-shareclass/1"


class MemberFrameClasses(NamedTuple):
    """The classified frames of one process within its member set (extractor input).

    ``pages`` are ``frames.ClassifiedPage`` records of that pid (any order); ``member_pids``
    is the set they were classified relative to (the pid itself included).
    """

    member_pids: Tuple[int, ...]
    pages: Sequence[Any] = ()
