"""``memdiver.page_sharing --patched-code``: in-place code patches against the page cache.

A file-backed ``r-x`` mapping normally maps the page-cache page of its file. A process that
writes to its own text (an inline hook via ``mprotect``, a debugger's ``int3`` via
``PTRACE_POKETEXT``, a text-poke) gets a private anonymous copy of that page instead. For each
such page (share class ``private_dirty`` / ``private_file_cow`` in a file-backed ``r-x`` VMA)
the page-cache copy of the same file page (``vm_file->f_mapping``, index ``vm_pgoff + (va -
vm_start) / 4096``) is the reference, and the two are diffed byte by byte.

Verdicts: ``patched`` (the bytes differ), ``identical-private`` (a private copy with the
file's bytes), ``private-no-reference`` (the file page is not resident in the page cache:
nothing to compare with, so NEVER reported as a patch). Shared and clean code pages map the
page-cache page itself and are not rows.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only;
Python 3.8 syntax.
"""
import collections
from typing import Any, Callable, Iterable, Iterator, List, Optional, Tuple

from volatility3.framework.renderers import format_hints

from . import frames

PATCHED = "patched"
IDENTICAL = "identical-private"
NO_REFERENCE = "private-no-reference"
VERDICTS = (PATCHED, IDENTICAL, NO_REFERENCE)

VM_WRITE, VM_EXEC = 0x2, 0x4
CANDIDATE_CLASSES = frozenset({frames.PRIVATE_DIRTY, frames.PRIVATE_FILE_COW})
HEXDUMP_RANGES = 4    # ranges shown in the hexdump column
HEXDUMP_BYTES = 16    # bytes shown per range

#: One row of ``--patched-code`` (:data:`COLUMNS`). ``ranges`` is :func:`format_ranges`
#: (``start-end`` virtual addresses, end exclusive); ``hexdump`` is :func:`hexdump`.
PatchFinding = collections.namedtuple(
    "PatchFinding", "pid comm path page_va file_offset verdict ranges byte_count hexdump")

COLUMNS = [("PID", int), ("COMM", str), ("Path", str), ("PageVA", format_hints.Hex),
           ("FileOffset", format_hints.Hex),
           ("Verdict", str), ("PatchedRanges", str), ("Bytes", int), ("Hexdump", str)]


# --- pure helpers -------------------------------------------------------------------------

def is_file_code(vma: Any) -> bool:
    """A file-backed ``r-x`` mapping (executable, not writable)."""
    flags = int(vma.vm_flags)
    return bool(vma.file_backed) and bool(flags & VM_EXEC) and not flags & VM_WRITE


def is_candidate(vma: Any, page: "frames.ClassifiedPage") -> bool:
    """A private written copy of a code page: the only pages that can carry a patch."""
    return page.share_class in CANDIDATE_CLASSES and is_file_code(vma)


def file_page_index(vma_start: int, vm_pgoff: int, va: int) -> int:
    """Page-cache index of ``va``: ``vm_pgoff + (va - vm_start) / PAGE_SIZE``."""
    return vm_pgoff + ((va - vma_start) >> frames.PAGE_SHIFT)


#: Bytes compared per slice in :func:`differing_ranges`; only unequal chunks go byte by byte.
DIFF_CHUNK = 64


def differing_ranges(original: bytes, memory: bytes) -> List[Tuple[int, int]]:
    """``[start, end)`` offsets of the maximal runs where the two buffers differ."""
    length = min(len(original), len(memory))
    if original[:length] == memory[:length]:
        return []
    ranges = []  # type: List[Tuple[int, int]]
    start = None
    for base in range(0, length, DIFF_CHUNK):
        stop = min(base + DIFF_CHUNK, length)
        if original[base:stop] == memory[base:stop]:
            if start is not None:
                ranges.append((start, base))
                start = None
            continue
        start = _scan_chunk(original, memory, base, stop, start, ranges)
    if start is not None:
        ranges.append((start, length))
    return ranges


def _scan_chunk(original: bytes, memory: bytes, base: int, stop: int, start: Optional[int],
                ranges: List[Tuple[int, int]]) -> Optional[int]:
    """Byte-wise run tracking over ``[base, stop)``; returns the still-open run start."""
    for offset in range(base, stop):
        if original[offset] != memory[offset]:
            start = offset if start is None else start
        elif start is not None:
            ranges.append((start, offset))
            start = None
    return start


def verdict(original: Optional[bytes], memory: bytes) -> str:
    """:data:`NO_REFERENCE` without a page-cache copy, else patched / identical."""
    if original is None:
        return NO_REFERENCE
    return IDENTICAL if original == memory else PATCHED


def hexdump(original: bytes, memory: bytes, ranges: List[Tuple[int, int]]) -> str:
    """``+0x0: f30f1efa55 -> e9fb1f0000; ...`` (page offset: file bytes -> memory bytes)."""
    parts = []
    for start, end in ranges[:HEXDUMP_RANGES]:
        stop = min(end, start + HEXDUMP_BYTES)
        more = "..." if stop < end else ""
        parts.append("+%#x: %s%s -> %s%s" % (start, original[start:stop].hex(), more,
                                             memory[start:stop].hex(), more))
    if len(ranges) > HEXDUMP_RANGES:
        parts.append("(+%d ranges)" % (len(ranges) - HEXDUMP_RANGES))
    return "; ".join(parts)


def format_ranges(page_va: int, ranges: List[Tuple[int, int]]) -> str:
    """``0x...-0x...,...`` as virtual addresses (end exclusive); ``-`` for none."""
    return ",".join("%#x-%#x" % (page_va + s, page_va + e) for s, e in ranges) or "-"


def finding(pid: int, comm: str, vma: Any, page_va: int, original: Optional[bytes],
            memory: bytes) -> PatchFinding:
    """The row of one candidate page."""
    ranges = differing_ranges(original, memory) if original is not None else []
    offset = file_page_index(vma.start, int(getattr(vma, "pgoff", 0) or 0),
                             page_va) << frames.PAGE_SHIFT
    return PatchFinding(pid, comm, vma.name or "-", page_va, offset, verdict(original, memory),
                        format_ranges(page_va, ranges), sum(e - s for s, e in ranges),
                        hexdump(original, memory, ranges) if ranges else "-")


# --- image glue ---------------------------------------------------------------------------

#: ``reference(mapping, index)`` -> the page-cache page's bytes, or None (not resident).
ReferenceReader = Callable[[int, int], Optional[bytes]]


def member_findings(pid: int, comm: str, pairs: Iterable[Tuple[Any, "frames.ClassifiedPage"]],
                    read_memory: Callable[[int], Optional[bytes]],
                    reference: Optional[ReferenceReader]) -> Iterator[PatchFinding]:
    """One :class:`PatchFinding` per candidate page of one process.

    ``read_memory(va)`` reads the page through the process layer; ``reference`` reads the
    page cache (None: no page-cache layout, every candidate is ``private-no-reference``).
    """
    for vma, page in pairs:
        if not is_candidate(vma, page):
            continue
        memory = read_memory(page.va)
        if memory is None:
            continue
        yield finding(pid, comm, vma, page.va, _reference_page(vma, page.va, reference), memory)


def _reference_page(vma: Any, va: int, reference: Optional[ReferenceReader]) -> Optional[bytes]:
    mapping = int(getattr(vma, "mapping", 0) or 0)
    if reference is None or not mapping:
        return None
    index = file_page_index(vma.start, int(getattr(vma, "pgoff", 0) or 0), va)
    return reference(mapping, index)


def code_page_summary(pairs: Iterable[Tuple[Any, "frames.ClassifiedPage"]]) -> Tuple[int, int]:
    """``(code pages resident, candidate pages)`` of one process (the log line)."""
    resident = candidates = 0
    for vma, page in pairs:
        if not is_file_code(vma) or page.share_class in (frames.SWAPPED, frames.NOT_RESIDENT):
            continue
        resident += 1
        candidates += 1 if page.share_class in CANDIDATE_CLASSES else 0
    return resident, candidates
