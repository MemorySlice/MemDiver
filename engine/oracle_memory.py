"""Provide captured-memory access to format oracle checks.

Build the context from a dump source or a sequence of addressed
byte runs. Load and merge the runs on first access. A deadline or
byte limit can stop input collection. Search uses captured bytes.
Direct reads pad unavailable bytes with zeros.
"""

from __future__ import annotations

import logging
import re
import time
from bisect import bisect_right
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from memdiver.oracles import OracleVerdict, get_format, verdict_from
from memdiver.vol3plugins.memdiver.ssh_engine import Memory

#: The template's constants of the same names (a test pins them to the template).
FIND_MAX_HITS = 16
FIND_MAX_BYTES = 1 << 30
ERROR_CODE_MAX = 32

Run = Tuple[int, bytes]
_log = logging.getLogger(__name__)


def find_in_runs(runs: Iterable[Run], needle: bytes, limit: int = FIND_MAX_HITS) -> List[int]:
    """Return up to *limit* matching addresses, including overlaps.

    Each match fits inside a supplied run. An empty needle yields no
    matches.
    """
    hits: List[int] = []
    for start, data in runs if needle else ():
        position = data.find(needle)
        while position != -1 and len(hits) < limit:
            hits.append(start + position)
            position = data.find(needle, position + 1)
        if len(hits) >= limit:
            break
    return hits


def error_code(detail: Any) -> str:
    """``error:<slug>`` from a verdict detail, as the template's ``error_code``."""
    words = re.findall(r"[a-z0-9]+", str(detail).split(";")[0].lower())
    slug = ""
    for word in words:
        candidate = word if not slug else slug + "-" + word
        if len(candidate) > ERROR_CODE_MAX:
            break
        slug = candidate
    return "error:%s" % (slug or "oracle")


def source_runs(source: Any) -> Iterator[Run]:
    """Yield address and byte pairs from a source's readable ranges.

    Raise ``TypeError`` if the range iterator supplies coordinates without data.
    """
    for va, _length, data in source.iter_ranges():
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("%s.iter_ranges() does not yield bytes (a (start, end, offset) "
                            "source): pass runs= instead" % type(source).__name__)
        yield int(va), data if isinstance(data, bytes) else bytes(data)


class MemoryRuns:
    """Load captured runs on demand with a deadline and byte cap."""

    def __init__(self, runs: Iterable[Run], *, deadline: Optional[float] = None,
                 max_bytes: int = FIND_MAX_BYTES) -> None:
        self._pending_runs: Optional[Iterable[Run]] = runs
        self._deadline, self._max_bytes = deadline, max_bytes
        self._segments: Optional[List[Run]] = None
        self._starts: List[int] = []
        self.stopped: Optional[str] = None  # "budget" / "size cap" when reading stopped

    def readable(self) -> List[Run]:
        """Return the sorted, merged runs cached during the first access."""
        if self._segments is None:
            self._segments = Memory(self._collect()).segments
            self._starts = [start for start, _data in self._segments]
            self._pending_runs = None
        return self._segments

    def find(self, needle: bytes, limit: int = FIND_MAX_HITS) -> List[int]:
        return find_in_runs(self.readable(), bytes(needle), limit)

    def read(self, offset: int, length: int) -> bytes:
        """*length* bytes at *offset*; bytes outside the readable runs read as zeros (pad)."""
        segments, out, end = self.readable(), bytearray(max(length, 0)), offset + length
        for start, data in segments[max(bisect_right(self._starts, offset) - 1, 0):]:
            if start >= end:
                break
            low, high = max(start, offset), min(start + len(data), end)
            if low < high:
                out[low - offset:high - offset] = data[low - start:high - start]
        return bytes(out)

    def _collect(self) -> List[Run]:
        runs: List[Run] = []
        total, pieces = 0, iter(self._pending_runs or ())
        while True:
            if total >= self._max_bytes or self._expired():  # checked BEFORE the next read
                self._stop(total)
                break
            piece = next(pieces, None)
            if piece is None:
                break
            start, data = piece
            data = bytes(data[:self._max_bytes - total])
            runs.append((int(start), data))
            total += len(data)
        return runs

    def _expired(self) -> bool:
        return self._deadline is not None and time.monotonic() >= self._deadline

    def _stop(self, total: int) -> None:
        self.stopped = "budget" if total < self._max_bytes else "size cap"
        _log.warning("oracle memory: read stopped after %d bytes (%s)", total, self.stopped)


def oracle_context(source: Any = None, runs: Optional[Iterable[Run]] = None, *,
                   found: Sequence[bytes] = (), layer: Optional[str] = None,
                   static: Optional[Dict[str, Any]] = None,
                   find_limit: int = FIND_MAX_HITS,
                   deadline: Optional[float] = None) -> Dict[str, Any]:
    """Build a format oracle context from exactly one source or run iterable.

    Expose the captured-memory read, search, and range functions.
    Keep the candidate sequence under both ``found`` and ``pending``.
    Runtime fields take priority over supplied static fields. A deadline
    uses the monotonic clock.
    """
    if (source is None) == (runs is None):
        raise ValueError("pass exactly one of source= or runs=")
    memory = MemoryRuns(source_runs(source) if runs is None else runs, deadline=deadline)

    def find(needle: bytes) -> List[int]:
        return memory.find(needle, find_limit)

    ctx = dict(static or {})
    ctx["found"] = ctx["pending"] = tuple(bytes(key) for key in found)
    ctx["find_limit"] = find_limit
    ctx["layer"] = layer if layer is not None else _source_name(source)
    ctx["read"] = memory.read
    ctx["find"] = find
    ctx["readable"] = memory.readable
    ctx["deadline"] = deadline
    return ctx


def _source_name(source: Any) -> Optional[str]:
    path = getattr(source, "path", None)
    return None if path is None else str(path)


@dataclass(frozen=True)
class MemoryVerdict:
    """Store the normalized oracle verdict and its output label.

    Labels distinguish proof, rejection, unavailable proof, and errors.
    """

    verdict: OracleVerdict
    outcome: str

    @property
    def proven(self) -> bool:
        return self.verdict.proven


def verify_with(oracle_kind: str, params: Optional[Dict[str, Any]], key_bytes: bytes,
                ctx: Dict[str, Any], *, sample: bytes = b"", offset: Optional[int] = None,
                locators: Sequence[str] = ()) -> MemoryVerdict:
    """Check candidate bytes with the registered oracle and supplied context.

    Include the candidate site and locators if supplied. Report an
    expired deadline or undecided check as unverified.
    """
    deadline = ctx.get("deadline")
    if deadline is not None and time.monotonic() >= deadline:
        return _unverified(oracle_kind, "budget: deadline passed before verify")
    oracle = get_format(oracle_kind).build_oracle(dict(params or {}), sample)
    raw = oracle.verify(bytes(key_bytes), dict(ctx, offset=offset, locators=tuple(locators)))
    verdict = verdict_from(raw, oracle_kind)
    return MemoryVerdict(verdict, verdict_outcome(oracle_kind, verdict, raw))


def verdict_outcome(oracle_kind: str, verdict: OracleVerdict, raw: Any) -> str:
    if verdict.status == "proven":
        return "oracle:%s" % oracle_kind
    if verdict.status == "rejected":
        return "rejected"
    if isinstance(raw, dict) and raw.get("undecided"):
        return "unverified"
    return error_code(verdict.detail)


def _unverified(oracle_kind: str, detail: str) -> MemoryVerdict:
    return MemoryVerdict(OracleVerdict("error", oracle_kind, detail), "unverified")


__all__: Tuple[str, ...] = (
    "FIND_MAX_BYTES", "FIND_MAX_HITS", "MemoryRuns", "MemoryVerdict", "error_code",
    "find_in_runs", "oracle_context", "source_runs", "verdict_outcome", "verify_with",
)
