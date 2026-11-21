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

from dataclasses import dataclass, field, replace
from typing import (Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Type,
                    Tuple, TypeVar, Union, cast)

import numpy as np

from memdiver.core.module_relative import BSS_KEY_MARK, MODULE_KEY_PREFIX, module_basename, parse_key
from memdiver.engine.pointer_alignment import (
    PAGE, STALE_STATES, STATE_IN_USE, WORD, Member, MemoryReader, member_from_source,
    pointer_window_of)

__all__ = [
    "DEFAULT_MAX_DEPTH", "DEFAULT_MAX_FANOUT", "DEFAULT_WINDOW", "DEFAULT_MAX_KEPT",
    "PointerPath", "SourcePaths", "LearnedPaths", "paths_to_key", "learn_common_paths",
    "learn_paths_from_sources", "DEFAULT_TAG_WINDOW", "DEFAULT_MAX_TAGS", "ValueRootedPath",
    "value_rooted_paths_to_key", "learn_value_paths_from_indexed",
    "ROOT_MODULE", "ROOT_VALUE", "ROOT_MODULE_WINDOW", "windows_bounded_members",
    "learn_windows_bounded_paths", "ROOT_THREAD", "ROOT_THREAD_SP", "path_rank",
    "RootStage", "StageFailure", "PrecedenceResult", "learn_by_precedence",
    "module_stage", "value_stage", "thread_stage", "windows_bounded_stages",
    "pointer_precedence", "StageNames", "any_threads", "search_each_source",
]

T = TypeVar("T")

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
    #: How the paths are rooted (:data:`ROOT_MODULE` ...), set only by the Windows
    #: heap-bounded precedence (:func:`learn_windows_bounded_paths`); ``None`` elsewhere.
    root_kind: Optional[str] = None

    def summary(self) -> Dict[str, Any]:
        summary = {"paths": [p.describe() for p in self.paths], "per_source": self.per_source,
                   "reason": self.reason}
        if self.root_kind is not None:
            summary["root_kind"] = self.root_kind
        return summary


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
        #: :meth:`find`'s answers per needle (every stage and key form asks again).
        self._found: Dict[bytes, List[int]] = {}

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
        if 0 < limit < b - a:   # only the top *limit* values (and their ties) can be kept
            a = int(np.searchsorted(self.values, self.values[b - limit], side="left"))
        found = [(int(self.slots[i]), int(self.values[i])) for i in range(a, b)]
        found.sort(key=lambda sv: (-sv[1], sv[0]))
        return found[:limit]

    def find(self, needle: bytes) -> List[int]:
        """Every VA of *needle* in the indexed (writable) memory."""
        if needle in self._found:
            return list(self._found[needle])
        hits = []
        for va, data in self.runs:
            pos = data.find(needle)
            while pos != -1:
                hits.append(va + pos)
                pos = data.find(needle, pos + 1)
        self._found[needle] = sorted(set(hits))
        return list(self._found[needle])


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
        self.max_depth, self.max_fanout = max_depth, max_fanout
        self.window = max(window, pointer_window_of(member))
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
                roots, expand = self._roots_at(slot, tail)
                for root in roots:
                    found.setdefault(root.signature, root)
                if expand and slot not in partial.seen:
                    nxt.append(_Partial(slot, tail, partial.seen | {slot}))
        self._count("expanded", len(level))
        return nxt

    def _roots_at(self, slot: int, tail: Tuple[int, ...]) -> Tuple[List[Any], bool]:
        """``(roots, expand)`` of referrer *slot*: the paths it completes, and whether the
        search continues through it (here: a module slot is a root, anything else expands)."""
        root = self._root(slot, tail)
        return ([], True) if root is None else ([root], False)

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
        return PointerPath(module_basename(path), slot - base, tail[:-1], tail[-1],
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


#: Shortest first: the order of learned paths (public name of :func:`_path_rank`).
path_rank = _path_rank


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


def _with_build_ids(member: Member, paths: Sequence[PointerPath],
                    module_of: Callable[[Any], Optional[str]] = lambda p: p.module
                    ) -> List[PointerPath]:
    """*paths* with the build-id of their root module (read once per module); *module_of*
    names the module whose build-id a path records (a thread path: its frame's module)."""
    by_name: Dict[str, Optional[str]] = {}
    wanted = {module_of(p) for p in paths}
    for name, base in _module_bases(member).items():
        short = module_basename(name)
        if short in wanted and by_name.get(short) is None:
            by_name[short] = _build_id(member, name, base)
    return [replace(p, build_id=by_name.get(module_of(p) or "")) for p in paths]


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
    #: The source's threads (``engine.thread_paths.ThreadFacts``) for thread-rooted paths;
    #: ``None`` when the source carries no thread registers (or was not asked).
    threads: Optional[Any] = None

    @classmethod
    def of(cls, member: Member) -> "IndexedMember":
        return cls(member, _Index(member))

    @classmethod
    def of_source(cls, member: Member, source: Any) -> "IndexedMember":
        """:meth:`of`, plus the threads *source* records (``engine.thread_paths.thread_facts``)."""
        from memdiver.engine.thread_paths import thread_facts

        return cls(member, _Index(member), thread_facts(source, member))

    def rebound(self, member: Member) -> "IndexedMember":
        """*member* (another object model of the SAME source: same VAs and memory) with
        this index and these threads, which depend on nothing else."""
        return replace(self, member=member)


def search_each_source(items: Sequence[T], keys: Sequence[bytes],
                       search: Callable[[T, bytes], SourcePaths],
                       is_cancelled: Optional[Callable[[], bool]] = None) -> List[SourcePaths]:
    """*search(item, key)* for every source *item* with its own key, in order; checks
    *is_cancelled* before each (``engine.progress.Cancelled``)."""
    from memdiver.engine.progress import Cancelled

    found = []
    for item, key in zip(items, keys):
        if is_cancelled is not None and is_cancelled():
            raise Cancelled()
        found.append(search(item, key))
    return found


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

    def _roots_at(self, slot: int, tail: Tuple[int, ...]) -> Tuple[List[Any], bool]:
        """Every type tag near *slot* is a root; the search goes on unless *slot* is a
        module slot (a module root is the module-rooted search's, never recorded here)."""
        return self._value_roots(slot, tail), self._root(slot, tail) is None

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
                roots.append(ValueRootedPath(module_basename(name), value_offset, slot - at,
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
    bases = {module_basename(name): base for name, base in _module_bases(member).items()}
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


# -- Windows: static-data anchors before the window -----------------------------------
#
# A Windows minidump member pairs by a 0x800 window by default (``UNPARSED_HEAP_WINDOW``):
# on the real OpenSSH-for-Windows sessions every module-rooted path to a session key
# crosses heap blocks by fixed offsets from bcrypt / rpcrt4 / ntdll globals, so it holds
# only while the allocation order repeats. With the parsed segment / NT heap's real
# blocks a module-rooted path seldom exists, but a VALUE-rooted one often does: OpenSSH's
# ``struct sshenc`` holds ``cipher`` (+0x08, a pointer into ssh.exe's static cipher table
# in ``.rdata``) and ``key`` (+0x20) in one busy block, so ``[ssh.exe+X]@T+0x18 -> key``
# is one dereference inside two real blocks, the same in every process of the build and
# independent of where the allocator put them. The precedence, per label / key:
# heap-bounded module-rooted, heap-bounded value-rooted (a static-data anchor), and only
# then today's window paths -- see :func:`learn_windows_bounded_paths`.

#: Root kinds a recipe / pairing records (Windows heap-bounded precedence only).
ROOT_MODULE = "module"
ROOT_VALUE = "value"
ROOT_MODULE_WINDOW = "module_window"
#: Thread-rooted paths (``engine.thread_paths``): frame-anchored, else SP-relative only.
ROOT_THREAD = "thread"
ROOT_THREAD_SP = "thread_sp"


def windows_bounded_members(sources: Sequence[Any],
                            default: Optional[Sequence[IndexedMember]] = None
                            ) -> Optional[List[IndexedMember]]:
    """Every source's heap-bounded Windows member, indexed; ``None`` unless EVERY source is a
    Windows minidump ``.msl`` whose heap parses (``pointer_alignment.windows_heap_bounded_member``).

    Every source is checked to be a minidump before any heap is parsed. *default* -- the
    sources' :meth:`IndexedMember.of_source` members, in order -- lends each bounded member
    its pointer index and threads (same VAs and memory, so the same index), which saves
    building them again."""
    from memdiver.core.module_relative import is_minidump_module_msl
    from memdiver.engine.pointer_alignment import windows_heap_bounded_member

    if not sources or not all(is_minidump_module_msl(source) for source in sources):
        return None
    built = []
    for i, source in enumerate(sources):
        member = windows_heap_bounded_member(source)
        if member is None:
            return None
        built.append(IndexedMember.of_source(member, source) if default is None
                     else default[i].rebound(member))
    return built


# -- root precedence: one mechanism for every caller ------------------------------------
#
# A caller tries root kinds in a fixed order and keeps the first that gives a common path:
# the Windows heap-bounded stages (module -> value -> thread), then the window / default
# module stage, then (multi-key only) the value stage, then -- only off the Windows
# precedence -- the thread stage. :func:`pointer_precedence` builds that list,
# :func:`learn_by_precedence` runs it; callers name the stages for their own reasons.

Members = Union[Sequence[IndexedMember], Callable[[], Sequence[IndexedMember]]]


def _members_of(members: Members) -> Sequence[IndexedMember]:
    return members() if callable(members) else members


def _always() -> bool:
    return True


@dataclass(frozen=True)
class RootStage:
    """One root kind tried by a precedence: *learn(keys)* gives its common paths.

    *root_kind* is recorded on the paths it finds unless the stage records its own (the
    thread stage: ``thread`` / ``thread_sp``); *applies()* false skips the stage; *name*
    prefixes the stage's reason when it finds nothing."""

    name: str
    learn: Callable[[Sequence[bytes]], LearnedPaths]
    root_kind: Optional[str] = None
    applies: Callable[[], bool] = _always

    def describe(self, learned: LearnedPaths) -> str:
        return f"{self.name}: {learned.reason}" if self.name else str(learned.reason)


@dataclass(frozen=True)
class StageFailure:
    """A stage that ran without a common path: its result, or the error it raised."""

    stage: RootStage
    learned: LearnedPaths
    error: Optional[Exception] = None


@dataclass
class PrecedenceResult:
    """The first stage that found paths (``found``, as its learner returned them) or why
    every stage failed (``failed``, in stage order)."""

    found: Optional[LearnedPaths]
    stage: Optional[RootStage]
    failed: List[StageFailure]

    @property
    def ran(self) -> bool:
        """Whether any stage applied at all."""
        return self.found is not None or bool(self.failed)

    @property
    def root_kind(self) -> Optional[str]:
        """The found paths' root kind: their own, else the stage's (``None`` unrecorded)."""
        if self.found is None or self.stage is None:
            return None
        return getattr(self.found, "root_kind", None) or self.stage.root_kind

    @property
    def learned(self) -> Optional[LearnedPaths]:
        """The found paths with their root kind recorded, ``None`` without any."""
        if self.found is None or getattr(self.found, "root_kind", None) == self.root_kind:
            return self.found
        return replace(self.found, root_kind=self.root_kind)

    def failure_of(self, name: str) -> Optional[StageFailure]:
        return next((f for f in self.failed if f.stage.name == name), None)

    def joined_reason(self) -> str:
        """Every failed stage's reason, in stage order."""
        return "; ".join(f.stage.describe(f.learned) for f in self.failed)

    def explained(self, primary: str) -> LearnedPaths:
        """The *primary* stage's result, every other failed stage's reason appended."""
        base = self.failure_of(primary)
        if base is None:
            raise ValueError(f"stage {primary!r} did not run")
        rest = [f.stage.describe(f.learned) for f in self.failed if f is not base]
        if not rest:
            return base.learned
        return replace(base.learned, reason="; ".join([str(base.learned.reason)] + rest))


def learn_by_precedence(stages: Sequence[RootStage], keys: Sequence[bytes], *,
                        tolerate: Tuple[Type[Exception], ...] = ()) -> PrecedenceResult:
    """Run *stages* in order until one finds a common path. An exception of a *tolerate*
    type fails its stage (recorded with the error) instead of ending the run; raised while
    asking whether a stage applies, it skips the stage."""
    failed: List[StageFailure] = []
    for stage in stages:
        try:
            if not stage.applies():
                continue
        except tolerate:
            continue
        try:
            learned = stage.learn(keys)
        except tolerate as exc:
            failed.append(StageFailure(stage, LearnedPaths([], [], str(exc)), exc))
            continue
        if learned.paths:
            return PrecedenceResult(learned, stage, failed)
        failed.append(StageFailure(stage, learned))
    return PrecedenceResult(None, None, failed)


def module_stage(members: Members, name: str, *, root_kind: Optional[str] = None,
                 is_cancelled: Optional[Callable[[], bool]] = None, **search: Any) -> RootStage:
    """Module-rooted paths over *members* (:func:`learn_paths_from_indexed`)."""
    return RootStage(name, lambda keys: learn_paths_from_indexed(
        _members_of(members), keys, is_cancelled=is_cancelled, **dict(search)), root_kind)


def value_stage(members: Members, name: str, *, root_kind: Optional[str] = None,
                is_cancelled: Optional[Callable[[], bool]] = None, **search: Any) -> RootStage:
    """Value-rooted (type-tag) paths over *members* (:func:`learn_value_paths_from_indexed`)."""
    return RootStage(name, lambda keys: learn_value_paths_from_indexed(
        _members_of(members), keys, is_cancelled=is_cancelled, **dict(search)), root_kind)


def thread_stage(members: Members, name: str, *, when: Callable[[], bool] = _always,
                 is_cancelled: Optional[Callable[[], bool]] = None, **search: Any) -> RootStage:
    """Thread-rooted paths over *members* (``engine.thread_paths``; root kind ``thread`` /
    ``thread_sp`` by what it finds). Paths are learned only when EVERY member carries thread
    registers; otherwise the stage fails with the named refusal ``thread.no_thread_context``."""
    def learn(keys: Sequence[bytes]) -> LearnedPaths:
        from memdiver.engine.thread_paths import learn_thread_paths_from_indexed

        return learn_thread_paths_from_indexed(_members_of(members), keys,
                                               is_cancelled=is_cancelled, **dict(search))
    return RootStage(name, learn, applies=when)


def any_threads(members: Members) -> Callable[[], bool]:
    """``applies`` of an optional thread stage: some member carries thread registers."""
    return lambda: any(m.threads is not None for m in _members_of(members))


def windows_bounded_stages(bounded: Members, *, is_cancelled: Optional[Callable[[], bool]] = None,
                           **search: Any) -> List[RootStage]:
    """The Windows heap-bounded precedence: module-rooted, value-rooted (a static-data
    anchor), thread-rooted -- each over the parsed heap's real blocks."""
    return [module_stage(bounded, "heap-bounded module-rooted", root_kind=ROOT_MODULE,
                         is_cancelled=is_cancelled, **search),
            value_stage(bounded, "heap-bounded value-rooted", root_kind=ROOT_VALUE,
                        is_cancelled=is_cancelled, **search),
            thread_stage(bounded, "heap-bounded thread-rooted", is_cancelled=is_cancelled,
                         **search)]


def learn_windows_bounded_paths(bounded: Sequence[IndexedMember], keys: Sequence[bytes], *,
                                is_cancelled: Optional[Callable[[], bool]] = None,
                                **search: Any) -> LearnedPaths:
    """The heap-bounded module-rooted paths common to every source, else the heap-bounded
    value-rooted ones, else the heap-bounded thread-rooted ones (frame-anchored, else
    SP-relative; ``root_kind`` names which); without any, an empty result whose reason
    names every search (the caller then falls back to the window)."""
    result = learn_by_precedence(windows_bounded_stages(bounded, is_cancelled=is_cancelled,
                                                        **search), keys)
    if result.learned is not None:
        return result.learned
    value = result.failure_of("heap-bounded value-rooted")
    return replace(value.learned if value is not None else LearnedPaths([], []),
                   reason=result.joined_reason())


@dataclass(frozen=True)
class StageNames:
    """What a caller calls each stage of :func:`pointer_precedence` (its reasons use them)."""

    bounded: str
    module: str
    value: str
    thread: str


Learner = Callable[[Sequence[bytes]], LearnedPaths]


def pointer_precedence(default: Members, bounded: Optional[Sequence[IndexedMember]],
                       names: StageNames, *, value: bool,
                       is_cancelled: Optional[Callable[[], bool]] = None,
                       learners: Optional[Mapping[str, Learner]] = None,
                       thread_when: Optional[Callable[[], bool]] = None) -> List[RootStage]:
    """THE root precedence over a set of sources, as ordered stages.

    With *bounded* (every source a Windows minidump whose heap parses): the heap-bounded
    stages as one (:func:`learn_windows_bounded_paths`; root kind by what it finds), then the
    window module stage over *default* (root kind ``module_window``), then -- with *value* --
    the value stage over *default*. Without: the module stage (no root kind recorded),
    [the value stage], then the thread stage, which applies only when some source carries
    thread registers (and learns only when every source does). The Windows window members
    get no thread stage: the bounded stages already tried thread roots there.

    *learners* replaces a stage's learner by the :class:`StageNames` field it is under
    (``bounded`` / ``module`` / ``value`` / ``thread``), *thread_when* the thread stage's
    ``applies``; the order and the root kinds stay this function's."""
    stages = []
    if bounded is not None:
        stages.append(RootStage(names.bounded, lambda keys: learn_windows_bounded_paths(
            bounded, keys, is_cancelled=is_cancelled)))
    stages.append(module_stage(default, names.module, is_cancelled=is_cancelled,
                               root_kind=ROOT_MODULE_WINDOW if bounded is not None else None))
    if value:
        stages.append(value_stage(default, names.value, is_cancelled=is_cancelled))
    if bounded is None:
        stages.append(thread_stage(default, names.thread, is_cancelled=is_cancelled,
                                   when=thread_when or any_threads(default)))
    overrides = {getattr(names, field): learn for field, learn in (learners or {}).items()}
    return [replace(stage, learn=overrides[stage.name]) if stage.name in overrides else stage
            for stage in stages]
