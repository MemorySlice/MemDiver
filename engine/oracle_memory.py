"""Memory-only format oracles outside a generated Volatility 3 plugin.

A memory-only format oracle (``derived-state``, ``packet-residue``: ``SAMPLE_KIND ==
"none"``) proves a candidate key by searching the SAME memory the key came from. Inside
a generated plugin that memory reaches ``oracle.verify`` through the ctx built by the
template's ``_oracle_ctx`` (``architect/templates/vol3_plugin_v2.py.tmpl``). This module
builds the same ctx from a dump source's ``iter_ranges()`` -- ``MslDumpSource`` (``.msl``)
and ``Vol3LayerSource`` (``.mdview``), both yielding ``(va, length, bytes)`` -- or from
plain ``[(start, bytes)]`` runs, so MemDiver itself can prove a key with them.

The ctx mirrors the template key for key (``found``/``pending``, ``find_limit``,
``layer``, ``read``, ``find``, ``readable``; ``offset``/``locators`` per candidate) plus
one key the template keeps on the plugin instead: ``deadline``. Memory is read once, on
the first ``find``/``readable``/``read`` call, adjacent runs merged
(:class:`~memdiver.vol3plugins.memdiver.ssh_engine.Memory`), and reading stops at the
deadline or after :data:`FIND_MAX_BYTES`, as the plugin's does.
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
    """Offsets of *needle* in ``[(start, bytes)]`` runs (``bytes.find``), at most *limit*.

    The template's ``find_in_runs``, which a generated plugin inlines and so cannot be
    imported; a test proves both return the same offsets.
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
    """``(start, bytes)`` per ``(va, length, bytes)`` that ``source.iter_ranges()`` yields."""
    for va, _length, data in source.iter_ranges():
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("%s.iter_ranges() does not yield bytes (a (start, end, offset) "
                            "source): pass runs= instead" % type(source).__name__)
        yield int(va), data if isinstance(data, bytes) else bytes(data)


class MemoryRuns:
    """The target's readable memory, read once on first use, with the plugin's caps."""

    def __init__(self, runs: Iterable[Run], *, deadline: Optional[float] = None,
                 max_bytes: int = FIND_MAX_BYTES) -> None:
        self._pending_runs: Optional[Iterable[Run]] = runs
        self._deadline, self._max_bytes = deadline, max_bytes
        self._segments: Optional[List[Run]] = None
        self._starts: List[int] = []
        self.stopped: Optional[str] = None  # "budget" / "size cap" when reading stopped

    def readable(self) -> List[Run]:
        """``[(start, bytes)]``, merged and sorted; the SAME list object on every call."""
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
    """The ctx a generated plugin hands ``oracle.verify``, over *source* or *runs*.

    Pass exactly one of *source* (anything whose ``iter_ranges()`` yields ``(va,
    length, bytes)``) or *runs* (``[(start, bytes)]``). *found* is every candidate key of
    the pass (``ctx["found"] is ctx["pending"]``, as in the template, so a pass-level
    oracle cache keys on it); *static* is merged UNDER the run-time keys; *deadline* is a
    ``time.monotonic()`` value past which memory is no longer read nor keys verified.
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
    """A normalised verdict plus the plugin's ``Proven`` column value for it.

    ``outcome`` is ``oracle:<kind>``, ``rejected``, ``unverified`` (``undecided``: no
    evidence either way, or the deadline passed) or ``error:<slug>``.
    """

    verdict: OracleVerdict
    outcome: str

    @property
    def proven(self) -> bool:
        return self.verdict.proven


def verify_with(oracle_kind: str, params: Optional[Dict[str, Any]], key_bytes: bytes,
                ctx: Dict[str, Any], *, sample: bytes = b"", offset: Optional[int] = None,
                locators: Sequence[str] = ()) -> MemoryVerdict:
    """Verify *key_bytes* with the registered *oracle_kind* over *ctx*.

    Mirrors the template's ``_verify_one``: *offset* (the key's first site) and
    *locators* join the ctx; ``undecided`` stays ``unverified``, never ``rejected``.
    Raises ``UnknownFormatError`` / ``ValueError`` (bad params) like ``build_oracle``.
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
