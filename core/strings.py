"""Extract ASCII, UTF-8, and ASCII-subset UTF-16LE strings from byte buffers."""

import logging
import re
from dataclasses import dataclass
from typing import List

logger = logging.getLogger("memdiver.core.strings")


@dataclass(frozen=True)
class StringMatch:
    """Record a string's value, source offset, encoding, and length.

    Equality and hashing use the offset and value.
    """
    offset: int
    value: str
    encoding: str  # "ascii" or "utf-8"
    length: int

    def __hash__(self):
        return hash((self.offset, self.value))

    def __eq__(self, other):
        if not isinstance(other, StringMatch):
            return NotImplemented
        return self.offset == other.offset and self.value == other.value


# ASCII printable range: 0x20-0x7E plus tab, newline, carriage return
_PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def extract_strings(
    data: bytes,
    min_length: int = 4,
    encoding: str = "ascii",
) -> List[StringMatch]:
    """Return printable runs in offset order.

    ASCII accepts bytes 0x20 through 0x7E, tab, line feed, and carriage
    return. UTF-8 also accepts valid multibyte sequences and falls back
    to ASCII runs in a failed decode. *min_length* counts characters.
    The reported length counts bytes.
    """
    if not data:
        return []

    matches: List[StringMatch] = []

    if encoding == "utf-8":
        _extract_utf8(data, min_length, matches)
    else:
        _extract_ascii(data, min_length, matches)

    return matches


def _extract_ascii(
    data: bytes, min_length: int, matches: List[StringMatch]
) -> None:
    """Single-pass ASCII string extraction."""
    run_start = -1
    for i, byte in enumerate(data):
        if byte in _PRINTABLE:
            if run_start < 0:
                run_start = i
        else:
            if run_start >= 0:
                length = i - run_start
                if length >= min_length:
                    value = data[run_start:i].decode("ascii")
                    matches.append(StringMatch(
                        offset=run_start, value=value,
                        encoding="ascii", length=length,
                    ))
                run_start = -1

    # Handle run extending to end of data.
    if run_start >= 0:
        length = len(data) - run_start
        if length >= min_length:
            value = data[run_start:].decode("ascii")
            matches.append(StringMatch(
                offset=run_start, value=value,
                encoding="ascii", length=length,
            ))


def _extract_utf8(
    data: bytes, min_length: int, matches: List[StringMatch]
) -> None:
    """Single-pass UTF-8 string extraction.

    Extends runs to include bytes > 0x7F. When a run ends, attempts
    UTF-8 decode; on failure falls back to ASCII-only portions.
    """
    run_start = -1
    for i, byte in enumerate(data):
        if byte in _PRINTABLE or byte > 0x7F:
            if run_start < 0:
                run_start = i
        else:
            if run_start >= 0:
                _emit_utf8_run(data, run_start, i, min_length, matches)
                run_start = -1

    if run_start >= 0:
        _emit_utf8_run(data, run_start, len(data), min_length, matches)


def _emit_utf8_run(
    data: bytes, start: int, end: int,
    min_length: int, matches: List[StringMatch],
) -> None:
    """Add the decoded UTF-8 run or its printable ASCII portions."""
    chunk = data[start:end]
    try:
        value = chunk.decode("utf-8", errors="strict")
        if len(value) >= min_length:
            matches.append(StringMatch(
                offset=start, value=value,
                encoding="utf-8", length=len(chunk),
            ))
    except UnicodeDecodeError:
        # Fall back: extract ASCII-only portions from the run.
        ascii_matches: List[StringMatch] = []
        _extract_ascii(chunk, min_length, ascii_matches)
        for m in ascii_matches:
            matches.append(StringMatch(
                offset=start + m.offset, value=m.value,
                encoding="ascii", length=m.length,
            ))


def extract_utf16le_strings(data: bytes, min_length: int = 4) -> List[StringMatch]:
    """Extract UTF-16LE runs in the printable ASCII subset.

    The offset counts bytes. The length counts characters, each spanning
    two bytes. Matches can start at odd or even byte offsets.
    """
    if not data:
        return []
    return [
        StringMatch(offset=m.start(), value=m.group().decode("utf-16-le"),
                    encoding="utf16le", length=(m.end() - m.start()) // 2)
        for m in _UTF16LE_RUN.finditer(data)
        if (m.end() - m.start()) // 2 >= min_length
    ]


_UTF16LE_RUN = re.compile(rb"(?:[\x20-\x7e\t\n\r]\x00)+")
