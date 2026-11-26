"""Read and search dump files through a memory mapping."""

import logging
import mmap
import re
from pathlib import Path
from typing import List, Optional, Tuple

logger = logging.getLogger("memdiver.dump_io")


def find_all_offsets(buf, needle: bytes, limit: int = 0) -> List[int]:
    """Return matching offsets in order, including overlaps.

    With a positive *limit*, stop at that many matches. A result at
    the limit can have more matches after it. Zero leaves the search
    uncapped. An empty needle returns no matches.
    """
    if not needle:
        return []
    offsets: List[int] = []
    start = 0
    while True:
        idx = buf.find(needle, start)
        if idx == -1:
            break
        offsets.append(idx)
        if limit and len(offsets) >= limit:
            break
        start = idx + 1
    return offsets


def find_first_offset(buf, needle: bytes) -> Optional[int]:
    """Search from offset zero and return the first match.

    Return ``None`` for an empty needle or a search with no match.
    """
    if not needle:
        return None
    # The explicit start is REQUIRED, not stylistic. ``mmap.find(sub)`` defaults
    # its start to the mmap's CURRENT FILE POSITION, not 0 -- unlike
    # ``bytes.find``, which has no position. So after anything that advances the
    # mapping (``read_all()`` is the common one) a bare ``buf.find(needle)``
    # searches only the tail and returns -1 for a needle that IS present, which
    # this function then reports as "absent". Verified on a real corpus dump: a
    # secret at offset 585148 was found by ``find_all`` and reported missing by
    # ``find_first`` once ``read_all()`` had run. ``find_all_offsets`` was never
    # exposed to it because it always passes ``start``.
    idx = buf.find(needle, 0)
    return None if idx == -1 else idx


class DumpReader:
    """Read a capture file through a read-only memory mapping."""

    def __init__(self, path: Path):
        self.path = path
        self._mmap: Optional[mmap.mmap] = None
        self._file = None

    def open(self) -> None:
        """Memory-map the dump file for reading."""
        self._file = open(self.path, "rb")
        size = self.path.stat().st_size
        if size == 0:
            logger.warning("Empty dump file: %s", self.path)
            self._mmap = None
            return
        self._mmap = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        logger.debug("Mapped %d bytes from %s", size, self.path.name)

    def close(self) -> None:
        """Close the mapping and its file handle."""
        if self._mmap:
            self._mmap.close()
            self._mmap = None
        if self._file:
            self._file.close()
            self._file = None

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *args):
        self.close()

    @property
    def data(self) -> Optional[mmap.mmap]:
        """The underlying mmap object (or None if empty/closed)."""
        return self._mmap

    @property
    def size(self) -> int:
        """Size of the mapped file in bytes."""
        return len(self._mmap) if self._mmap else 0

    def read_all(self) -> bytes:
        """Read the entire file into memory as bytes."""
        if self._mmap is None:
            return b""
        self._mmap.seek(0)
        return self._mmap.read()

    def read_range(self, offset: int, length: int) -> bytes:
        """Read a byte range clipped to the mapped file.

        Return empty bytes if there is no mapping, the offset is negative,
        or the length is not positive.
        """
        if self._mmap is None:
            return b""
        # Reject negative offset/length: a negative offset would otherwise
        # index from the file tail (Python negative slicing) and return
        # wrong-region bytes for adversarial inputs. Mirrors the guard in
        # ElfCoreReader.read_at / GCoreDumpSource.read_at.
        if offset < 0 or length <= 0:
            return b""
        end = min(offset + length, len(self._mmap))
        return self._mmap[offset:end]

    def find_all(self, needle: bytes, limit: int = 0) -> List[int]:
        """Find matching offsets, including overlaps, up to the supplied limit."""
        if self._mmap is None:
            return []
        return find_all_offsets(self._mmap, needle, limit)

    def find_first(self, needle: bytes) -> Optional[int]:
        """Return the first matching offset, or ``None`` if no match exists."""
        if self._mmap is None:
            return None
        return find_first_offset(self._mmap, needle)

    def regex_scan(self, pattern: bytes, max_matches: int = 0) -> List[Tuple[int, int, bytes]]:
        """Return offset, length, and bytes for each regular expression match.

        Accept a byte pattern or a compiled byte expression. A zero match
        limit returns all matches.
        """
        if self._mmap is None:
            return []
        compiled = re.compile(pattern) if isinstance(pattern, bytes) else pattern
        results = []
        for m in compiled.finditer(self._mmap):
            results.append((m.start(), m.end() - m.start(), m.group()))
            if max_matches and len(results) >= max_matches:
                break
        return results
