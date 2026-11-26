"""Search byte buffers that can be bytes or memory mappings.

Use :func:`contains_bytes` for subsequence membership. Buffer types
differ in how their membership operator interprets a byte string.
"""

from __future__ import annotations

from typing import Any


def contains_bytes(buffer: Any, needle: bytes) -> bool:
    """Return True iff *needle* occurs in *buffer* (``bytes`` or ``mmap``).

    Same semantics as ``needle in buffer`` for ``bytes`` (an empty needle is
    always contained), and correct for ``mmap``/``bytearray``. A buffer type
    without ``find`` (e.g. ``memoryview``) is converted to ``bytes`` first.
    """
    finder = getattr(buffer, "find", None)
    if finder is None:
        return bytes(buffer).find(needle) != -1
    return finder(needle) != -1
