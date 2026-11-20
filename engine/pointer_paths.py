"""Learn pointer paths from a module root to a known key (the ``pointer_path`` locator).

A synthesized plugin that finds a key by the bytes AROUND it fails when those
bytes vary: sibling sessions fall into different heap-layout families, and an
AES key is always followed by its (varying) schedule. The key is, however,
reached from the program's own globals through the same chain of pointers in
every session, e.g. for OpenSSH's ``enc_c2s``::

    sshd+0xe1f90 -> +0x0 -> +0x158 -> +0x20 -> key+0x0

This module learns such chains from captures with a KNOWN key (ground truth
per source) by a targeted reverse search, one source at a time:

* the source's writable memory is read once; every 8-aligned qword pointing
  into private anonymous / heap memory is indexed by value (:class:`_Index`);
* from the key's address, the referrers are the slots whose value points into
  the SAME allocator object at or before the target (ptmalloc2 chunk / Go
  slot, :meth:`~memdiver.engine.pointer_alignment.ObjectProvider.object_at`);
  a source whose allocator is unknown uses a fixed window instead;
* a referrer slot inside a module (``ModuleRelativeKeyer`` ``mod:`` key,
  ``.bss`` included) is a ROOT: the path is complete; a slot in private memory
  becomes the next target, up to :data:`DEFAULT_MAX_DEPTH` dereferences.

A path is recorded pointer-relative, which is what a plugin can follow without
an allocator: ``p = *(module_base + root_offset)``; ``p = *(p + hop)`` per
hop; ``key = p + final_offset``. ``module_base`` is the lowest VMA start of
the module's file; a module is identified by its file BASENAME (container
paths differ) plus its GNU build-id when the ELF header is captured.

:func:`learn_common_paths` keeps only the paths whose (module, root offset,
hops, final offset, key length) are identical in EVERY source and whose
build-ids do not contradict each other.
"""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple, cast

import numpy as np

from memdiver.core.module_relative import BSS_KEY_MARK, MODULE_KEY_PREFIX, parse_key
from memdiver.engine.pointer_alignment import (
    PAGE, STALE_STATES, STATE_IN_USE, WORD, Member, MemoryReader, member_from_source)

__all__ = [
    "DEFAULT_MAX_DEPTH", "DEFAULT_MAX_FANOUT", "DEFAULT_WINDOW", "DEFAULT_MAX_KEPT",
    "PointerPath", "SourcePaths", "LearnedPaths", "paths_to_key", "learn_common_paths",
    "learn_paths_from_sources", "DEFAULT_TAG_WINDOW", "DEFAULT_MAX_TAGS", "ValueRootedPath",
    "value_rooted_paths_to_key", "learn_value_paths_from_indexed",
]

#: Dereferences from the root to the key (R0c: every OpenSSH kind at depth 4).
DEFAULT_MAX_DEPTH = 5
#: Referrers followed per target, closest pointer value first.
DEFAULT_MAX_FANOUT = 16
#: Bytes before a target a pointer may enter when the source has no allocator.
DEFAULT_WINDOW = 64
#: Common paths kept for a recipe (shortest first).
DEFAULT_MAX_KEPT = 8
#: Partial paths per level and complete paths per source (a runaway bound).
MAX_FRONTIER = 50_000
MAX_PATHS_PER_SOURCE = 20_000
MODULE_PREFIX = MODULE_KEY_PREFIX
BSS_MARK = BSS_KEY_MARK
#: Value-rooted paths: bytes either side of a referrer slot searched for a type tag.
DEFAULT_TAG_WINDOW = 64
#: Value-rooted paths: occurrences of a tag in a source's writable memory above which it
#: is no root (the plugin follows at most this many tag occurrences per module base).
DEFAULT_MAX_TAGS = 4096


@dataclass(frozen=True)
class PointerPath:
    """One pointer path, pointer-relative (see the module docstring)."""

    module: str
    root_offset: int
    hops: Tuple[int, ...]
    final_offset: int
    key_length: int
    build_id: Optional[str] = None

    @property
    def signature(self) -> Tuple[str, int, Tuple[int, ...], int, int]:
        """What must be identical in every source (the build-id is checked apart)."""
        return (self.module, self.root_offset, self.hops, self.final_offset, self.key_length)

    @property
    def depth(self) -> int:
        """Dereferences from the root slot to the key's pointer."""
        return len(self.hops) + 1

    def describe(self) -> str:
        steps = "".join(f" -> +{h:#x}" for h in self.hops)
        return f"{self.module}+{self.root_offset:#x}{steps} -> key+{self.final_offset:#x}"

    def to_params(self, label: str) -> Dict[str, Any]:
        """The recipe's JSON form of this path, under *label*."""
        return {"label": label, "module": self.module, "build_id": self.build_id,
                "root_offset": self.root_offset, "hops": list(self.hops),
                "final_offset": self.final_offset, "path": self.describe()}


@dataclass
class SourcePaths:
    """Every path found in one source, plus what the search counted."""

    paths: List[PointerPath]
    key_vas: List[int]
    counts: Dict[str, int] = field(default_factory=dict)


@dataclass
class LearnedPaths:
    """The common paths, or why there are none (``reason``)."""

    paths: List[PointerPath]
    per_source: List[Dict[str, Any]]
    reason: Optional[str] = None

    def summary(self) -> Dict[str, Any]:
        return {"paths": [p.describe() for p in self.paths], "per_source": self.per_source,
                "reason": self.reason}


# -- one source ---------------------------------------------------------------------


def _readable_runs(memory: MemoryReader, start: int, end: int) -> Iterable[Tuple[int, bytes]]:
    """Captured ``(va, bytes)`` pieces of ``[start, end)``: whole when possible, else per page."""
    whole = memory.read(start, end - start)
    if whole is not None:
        yield start, whole
        return
    for page in range(start, end, PAGE):
        data = memory.read(page, min(PAGE, end - page))
        if data is not None:
            yield page, data


class _Index:
    """The source's writable memory and a by-value index of its private pointers."""

    def __init__(self, member: Member) -> None:
        self.runs: List[Tuple[int, bytes]] = []
        values, slots = [], []
        for vma in member.vmas:
            if vma.protection and "w" not in vma.protection:
                continue
            for va, data in _readable_runs(member.memory, vma.start, vma.end):
                self.runs.append((va, data))
                v, s = self._private_words(member, va, data)
                values.append(v)
                slots.append(s)
        merged_v = np.concatenate(values) if values else np.zeros(0, dtype=np.uint64)
        merged_s = np.concatenate(slots) if slots else np.zeros(0, dtype=np.uint64)
        order = np.argsort(merged_v, kind="stable")
        self.values, self.slots = merged_v[order], merged_s[order]

    @staticmethod
    def _private_words(member: Member, va: int, data: bytes) -> Tuple[np.ndarray, np.ndarray]:
        first = (-va) % WORD
        count = (len(data) - first) // WORD
        if count <= 0:
            return np.zeros(0, dtype=np.uint64), np.zeros(0, dtype=np.uint64)
        words = np.frombuffer(data, dtype="<u8", count=count, offset=first)
        keep = np.flatnonzero(member.private.mask(words))
        slots = np.uint64(va + first) + keep.astype(np.uint64) * np.uint64(WORD)
        return words[keep].astype(np.uint64), slots

    def referrers(self, lo: int, hi: int, limit: int) -> List[Tuple[int, int]]:
        """``(slot, value)`` with ``lo <= value <= hi``, closest to *hi* first, at most *limit*."""
        a = int(np.searchsorted(self.values, np.uint64(lo), side="left"))
        b = int(np.searchsorted(self.values, np.uint64(hi), side="right"))
        found = [(int(self.slots[i]), int(self.values[i])) for i in range(a, b)]
        found.sort(key=lambda sv: (-sv[1], sv[0]))
        return found[:limit]

    def find(self, needle: bytes) -> List[int]:
        """Every VA of *needle* in the indexed (writable) memory."""
        hits = []
        for va, data in self.runs:
            pos = data.find(needle)
            while pos != -1:
                hits.append(va + pos)
                pos = data.find(needle, pos + 1)
        return sorted(set(hits))


@dataclass(frozen=True)
class _Partial:
    """A path being built backwards: *target* must be reached; *tail* follows it."""

    target: int
    tail: Tuple[int, ...]
    seen: frozenset


class _ReverseSearch:
    """Breadth-first reverse search from the key towards module roots in one source."""

    def __init__(self, member: Member, index: _Index, key_length: int, *, max_depth: int,
                 max_fanout: int, window: int) -> None:
        self.member, self.index, self.key_length = member, index, key_length
        self.max_depth, self.max_fanout, self.window = max_depth, max_fanout, window
        self.has_allocator = getattr(member.objects, "size_slack", None) is not None
        self.bases = _module_bases(member)
        self.counts: Dict[str, int] = {}

    def run(self, key_vas: Sequence[int]) -> List[PointerPath]:
        found: Dict[Tuple, PointerPath] = {}
        level = [_Partial(va, (), frozenset()) for va in key_vas]
        for depth in range(self.max_depth):
            level = self._step(level, depth == 0, found)[:MAX_FRONTIER]
            if not level or len(found) >= MAX_PATHS_PER_SOURCE:
                break
        return sorted(found.values(), key=_path_rank)

    def _step(self, level: Sequence[_Partial], is_key: bool,
              found: Dict[Tuple, PointerPath]) -> List[_Partial]:
        nxt = []
        for partial in level:
            lo = self._lowest_entry(partial.target, is_key)
            if lo is None:
                continue
            for slot, value in self.index.referrers(lo, partial.target, self.max_fanout):
                tail = (partial.target - value,) + partial.tail
                root = self._root(slot, tail)
                if root is not None:
                    found.setdefault(root.signature, root)
                elif slot not in partial.seen:
                    nxt.append(_Partial(slot, tail, partial.seen | {slot}))
        self._count("expanded", len(level))
        return nxt

    def _lowest_entry(self, target: int, is_key: bool) -> Optional[int]:
        """The lowest pointer value that may lead to *target* (same object), or ``None``."""
        extent = self.member.objects.object_at(target)
        if extent is None:
            if self.has_allocator:
                self._count("unknown_target")
                return None
            return max(0, target - self.window)
        if extent.state == STATE_IN_USE or (is_key and extent.state in STALE_STATES):
            return extent.start
        self._count("not_followable")
        return None

    def _root(self, slot: int, tail: Tuple[int, ...]) -> Optional[PointerPath]:
        key = self.member.keyer(slot)
        if not key or not key.startswith(MODULE_PREFIX):
            return None
        path = _module_path(key)
        base = self.bases.get(path)
        if base is None:
            return None
        return PointerPath(posixpath.basename(path), slot - base, tail[:-1], tail[-1],
                           self.key_length)

    def _count(self, what: str, n: int = 1) -> None:
        self.counts[what] = self.counts.get(what, 0) + n


def _module_path(key: str) -> str:
    """``mod:/p:0x..`` / ``mod:/p:bss:+0x..`` -> ``/p`` (callers pass ``mod:`` keys only)."""
    return parse_key(key).module_path or ""


def _module_bases(member: Member) -> Dict[str, int]:
    from memdiver.core.module_relative import module_bases

    return module_bases(member.vmas)


def _path_rank(path: PointerPath) -> Tuple:
    return (path.depth, path.module, path.root_offset, path.hops, path.final_offset)


def _build_id(member: Member, path_name: str, base: int) -> Optional[str]:
    """The module's GNU build-id from its captured ELF header, or ``None``."""
    from memdiver.core.image.siblings import parse_build_id

    first = next((v for v in member.vmas if v.start == base and v.name == path_name), None)
    if first is None:
        return None

    def read(va: int, n: int) -> bytes:
        data = member.memory.read(va, n)
        if data is None:
            raise ValueError("not captured")
        return data
    try:
        return parse_build_id(read, base, first.end - first.start)
    except (ValueError, IndexError, KeyError):
        return None


def _with_build_ids(member: Member, paths: Sequence[PointerPath]) -> List[PointerPath]:
    """*paths* with the build-id of their root module (read once per module)."""
    by_name: Dict[str, Optional[str]] = {}
    for name, base in _module_bases(member).items():
        short = posixpath.basename(name)
        if short in {p.module for p in paths} and by_name.get(short) is None:
            by_name[short] = _build_id(member, name, base)
    return [replace(p, build_id=by_name.get(p.module)) for p in paths]


def paths_to_key(member: Member, key: bytes, *, max_depth: int = DEFAULT_MAX_DEPTH,
                 max_fanout: int = DEFAULT_MAX_FANOUT,
                 window: int = DEFAULT_WINDOW, index: Optional[_Index] = None) -> SourcePaths:
    """Every module-rooted pointer path to any occurrence of *key* in one source.

    *index* is the source's :class:`IndexedMember` index, reused across keys
    (default: built here from *member*)."""
    index = _Index(member) if index is None else index
    key_vas = index.find(bytes(key))
    search = _ReverseSearch(member, index, len(key), max_depth=max_depth,
                            max_fanout=max_fanout, window=window)
    paths = _with_build_ids(member, search.run(key_vas)) if key_vas else []
    counts = dict(search.counts, pointers=int(len(index.values)), key_occurrences=len(key_vas))
    return SourcePaths(paths, key_vas, counts)


# -- across sources -----------------------------------------------------------------


def _common_build_id(paths: Sequence[PointerPath]) -> Tuple[bool, Optional[str]]:
    """``(compatible, build_id)``: at most one distinct build-id among the sources."""
    ids = {p.build_id for p in paths if p.build_id}
    return len(ids) <= 1, next(iter(ids), None)


def learn_common_paths(per_source: Sequence[SourcePaths], *,
                       max_kept: int = DEFAULT_MAX_KEPT,
                       kind: str = "module-rooted") -> LearnedPaths:
    """The paths identical in EVERY source (build-ids compatible), shortest first."""
    summary = [{"paths": len(s.paths), "key_occurrences": len(s.key_vas), **s.counts}
               for s in per_source]
    if not per_source:
        return LearnedPaths([], summary, "no sources")
    missing = [i for i, s in enumerate(per_source) if not s.key_vas]
    if missing:
        return LearnedPaths([], summary, f"the key is not in the writable memory of "
                                         f"source(s) {missing}")
    by_sig = [{p.signature: p for p in s.paths} for s in per_source]
    common: Set[Tuple] = set(by_sig[0]).intersection(*by_sig[1:])
    kept, clashes = [], 0
    for sig in common:
        ok, build_id = _common_build_id([paths[sig] for paths in by_sig])
        if not ok:
            clashes += 1
            continue
        kept.append(replace(by_sig[0][sig], build_id=build_id))
    kept.sort(key=_path_rank)
    reason = None if kept else _no_path_reason(per_source, len(common), clashes, kind)
    return LearnedPaths(kept[:max_kept], summary, reason)


def _no_path_reason(per_source: Sequence[SourcePaths], common: int, clashes: int,
                    kind: str = "module-rooted") -> str:
    if any(not s.paths for s in per_source):
        empty = [i for i, s in enumerate(per_source) if not s.paths]
        return (f"no {kind} pointer path reaches the key in source(s) {empty} "
                f"(depth <= {DEFAULT_MAX_DEPTH})")
    if common and clashes == common:
        return "the common paths start in modules whose build-ids differ between sources"
    return ("each source reaches the key, but through different paths: no (module, root "
            "offset, hops, final offset) is identical in all sources")


@dataclass(frozen=True)
class IndexedMember:
    """A source's :class:`Member` and its pointer index, built once for many keys."""

    member: Member
    index: _Index

    @classmethod
    def of(cls, member: Member) -> "IndexedMember":
        return cls(member, _Index(member))


def learn_paths_from_indexed(indexed: Sequence[IndexedMember], keys: Sequence[bytes], *,
                             is_cancelled: Optional[Callable[[], bool]] = None,
                             **search: Any) -> LearnedPaths:
    """:func:`learn_paths_from_sources` over sources already indexed (one key each)."""
    from memdiver.engine.progress import Cancelled

    max_kept = int(search.pop("max_kept", DEFAULT_MAX_KEPT))
    per_source = []
    for source, key in zip(indexed, keys):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled()
        per_source.append(paths_to_key(source.member, key, index=source.index, **search))
    return learn_common_paths(per_source, max_kept=max_kept)


def learn_paths_from_sources(sources: Sequence[Any], keys: Sequence[bytes], *,
                             member_factory: Optional[Callable[[Any], Member]] = None,
                             is_cancelled: Optional[Callable[[], bool]] = None,
                             **search: Any) -> LearnedPaths:
    """:func:`paths_to_key` on every open source with its own key, then the common paths.

    *member_factory* turns a source into a :class:`Member` (default
    :func:`~memdiver.engine.pointer_alignment.member_from_source`); *search*
    goes to :func:`paths_to_key` (``max_depth`` ...) except ``max_kept``.
    """
    from memdiver.engine.progress import Cancelled

    max_kept = int(search.pop("max_kept", DEFAULT_MAX_KEPT))
    per_source = []
    for source, key in zip(sources, keys):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled()
        per_source.append(paths_to_key((member_factory or member_from_source)(source),
                                       key, **search))
    return learn_common_paths(per_source, max_kept=max_kept)



# -- value-rooted paths -------------------------------------------------------------
#
# A module-rooted path starts at a fixed module slot. When no module slot leads to the
# key (a Go program keeps its keys in heap objects reached only from goroutine stacks),
# the object holding a referrer may still be TYPE-TAGGED: a qword near the referrer slot,
# in the same live allocator object, holds a fixed module-relative constant in a
# read-only, non-executable segment of the module (a Go type descriptor / itab, a C++
# vtable's rodata neighbour, a string literal). A plugin finds every occurrence of that
# constant (``module base + value_offset``) in anonymous memory and follows the path from
# ``tag address + root_offset``. The tag is bound to the module's build-id.


@dataclass(frozen=True)
class ValueRootedPath:
    """A pointer path rooted at a type tag: ``slot = tag_va + root_offset``, then the hops."""

    module: str
    value_offset: int
    root_offset: int
    hops: Tuple[int, ...]
    final_offset: int
    key_length: int
    build_id: Optional[str] = None

    @property
    def signature(self) -> Tuple[Any, ...]:
        """What must be identical in every source (never equal to a module-rooted one)."""
        return ("value", self.module, self.value_offset, self.root_offset, self.hops,
                self.final_offset, self.key_length)

    @property
    def depth(self) -> int:
        return len(self.hops) + 1

    def describe(self) -> str:
        steps = "".join(f" -> +{h:#x}" for h in self.hops)
        sign = "-" if self.root_offset < 0 else "+"
        return (f"[{self.module}+{self.value_offset:#x}]@T{sign}{abs(self.root_offset):#x}"
                f"{steps} -> key+{self.final_offset:#x}")

    def to_params(self, label: str) -> Dict[str, Any]:
        """The recipe's JSON form (``root: value``), under *label*."""
        return {"label": label, "root": "value", "module": self.module,
                "build_id": self.build_id, "value_offset": self.value_offset,
                "root_offset": self.root_offset, "hops": list(self.hops),
                "final_offset": self.final_offset, "path": self.describe()}


def _read_only_segments(member: Member) -> List[Tuple[int, int, str, int]]:
    """``[(start, end, module path, module base)]`` of read-only, non-exec module VMAs."""
    bases = _module_bases(member)
    return [(v.start, v.end, v.name, bases[v.name]) for v in member.vmas
            if v.is_module and v.name in bases and len(v.protection or "") == 3
            and v.protection[0] == "r" and v.protection[1] != "w" and v.protection[2] != "x"]


class _ValueRootSearch(_ReverseSearch):
    """The reverse search, recording type-tagged referrer objects as roots."""

    def __init__(self, member: Member, index: _Index, key_length: int, *, tag_window: int,
                 **search: Any) -> None:
        super().__init__(member, index, key_length, **search)
        self.tag_window = tag_window
        self.read_only = _read_only_segments(member)

    def _step(self, level: Sequence[_Partial], is_key: bool,
              found: Dict[Tuple, Any]) -> List[_Partial]:
        nxt = []
        for partial in level:
            lo = self._lowest_entry(partial.target, is_key)
            if lo is None:
                continue
            for slot, value in self.index.referrers(lo, partial.target, self.max_fanout):
                tail = (partial.target - value,) + partial.tail
                for root in self._value_roots(slot, tail):
                    found.setdefault(root.signature, root)
                if self._root(slot, tail) is None and slot not in partial.seen:
                    nxt.append(_Partial(slot, tail, partial.seen | {slot}))
        self._count("expanded", len(level))
        return nxt

    def _value_roots(self, slot: int, tail: Tuple[int, ...]) -> List[ValueRootedPath]:
        """A root per tag within ``tag_window`` of *slot* in the same live object."""
        extent = self.member.objects.object_at(slot)
        if extent is None or extent.state != STATE_IN_USE:
            return []
        lo = max(extent.start, slot - self.tag_window)
        hi = min(extent.start + extent.size, slot + self.tag_window + WORD)
        roots = []
        for at in range(lo - (lo - extent.start) % WORD, hi - WORD + 1, WORD):
            found = None if at == slot else self._tag_at(at)
            if found is not None:
                name, value_offset = found
                roots.append(ValueRootedPath(posixpath.basename(name), value_offset, slot - at,
                                             tail[:-1], tail[-1], self.key_length))
        return roots

    def _tag_at(self, at: int) -> Optional[Tuple[str, int]]:
        data = self.member.memory.read(at, WORD)
        if data is None:
            return None
        value = int.from_bytes(data, "little")
        for start, end, name, base in self.read_only:
            if start <= value < end:
                return name, value - base
        return None


def _tag_occurrences(index: _Index, tag: int, cap: int) -> int:
    """Occurrences of the qword *tag* in the indexed memory (counting stops above *cap*)."""
    needle, total = tag.to_bytes(WORD, "little"), 0
    for _va, data in index.runs:
        total += data.count(needle)
        if total > cap:
            break
    return total


def _within_tag_cap(member: Member, index: _Index, paths: Sequence[ValueRootedPath],
                    cap: int, counts: Dict[str, int]) -> List[ValueRootedPath]:
    """*paths* whose tag occurs at most *cap* times (a plugin could not follow more)."""
    bases = {posixpath.basename(name): base for name, base in _module_bases(member).items()}
    occurrences: Dict[Tuple[str, int], int] = {}
    kept = []
    for path in paths:
        tag = (path.module, path.value_offset)
        if tag not in occurrences:
            occurrences[tag] = _tag_occurrences(index, bases[path.module] + path.value_offset,
                                                cap)
        if occurrences[tag] <= cap:
            kept.append(path)
        else:
            counts["tag_over_cap"] = counts.get("tag_over_cap", 0) + 1
    return kept


def value_rooted_paths_to_key(member: Member, key: bytes, *,
                              max_depth: int = DEFAULT_MAX_DEPTH,
                              max_fanout: int = DEFAULT_MAX_FANOUT,
                              window: int = DEFAULT_WINDOW,
                              tag_window: int = DEFAULT_TAG_WINDOW,
                              max_tags: int = DEFAULT_MAX_TAGS,
                              index: Optional[_Index] = None) -> SourcePaths:
    """Every value-rooted pointer path to any occurrence of *key* in one source.

    Needs an allocator (the tag must sit in the referrer's live object). A tag
    occurring more than *max_tags* times in the source is dropped."""
    index = _Index(member) if index is None else index
    key_vas = index.find(bytes(key))
    search = _ValueRootSearch(member, index, len(key), max_depth=max_depth,
                              max_fanout=max_fanout, window=window, tag_window=tag_window)
    found = search.run(key_vas) if key_vas else []
    capped = _within_tag_cap(member, index, cast(List[ValueRootedPath], found), max_tags,
                             search.counts)
    paths = _with_build_ids(member, cast(List[PointerPath], capped))
    counts = dict(search.counts, pointers=int(len(index.values)), key_occurrences=len(key_vas))
    return SourcePaths(cast(List[PointerPath], paths), key_vas, counts)


def learn_value_paths_from_indexed(indexed: Sequence[IndexedMember], keys: Sequence[bytes], *,
                                   is_cancelled: Optional[Callable[[], bool]] = None,
                                   **search: Any) -> LearnedPaths:
    """:func:`learn_paths_from_indexed` for value-rooted paths (``max_kept`` as there)."""
    from memdiver.engine.progress import Cancelled

    max_kept = int(search.pop("max_kept", DEFAULT_MAX_KEPT))
    per_source = []
    for source, key in zip(indexed, keys):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled()
        per_source.append(value_rooted_paths_to_key(source.member, key, index=source.index,
                                                    **search))
    return learn_common_paths(per_source, max_kept=max_kept, kind="value-rooted")
