"""Thread-rooted pointer paths: keys whose only stable referrer chain starts on a thread stack.

Some keys have no common module-rooted or value-rooted path: on the real OpenSSH-for-Windows
sessions the object above each session key is reached only from a thread's stack (a local
of a long-running function holds ``ssh``). A stack slot is no fixed address -- the stack top
is randomised -- but its place relative to a FRAME of the thread is: the record
``[saved fp, return address]`` of the function that holds the local has the same return
address (``ssh.exe+0x8280c``) and the local the same offset from it in every process of the
build. :class:`ThreadRootedPath` names such a root (``anchor`` ``frame``), or, as a fragile
fallback, the slot's offset from the thread's SP (``anchor`` ``sp``: it holds only while the
thread blocks in the same place). Register roots and stack-base roots are never built: on
the measured Windows sessions no register held a referrer and the stack top moved.

Learning (:func:`learn_thread_paths_from_indexed`) needs every source's thread registers
(:func:`thread_facts`: the MSL Thread Context blocks of a ``.msl``, as a minidump import or
an ``memdiver.extract --threads`` slice writes them; anything else refuses with
:data:`NO_THREAD_CONTEXT`). The reverse search is the module-rooted one
(:class:`~memdiver.engine.pointer_paths._ReverseSearch`) with stack slots as its terminal
roots: a referrer slot in a thread's live stack ``[sp, stack top)`` gives one ``frame`` root
(when its owning record returns into a module) and one ``sp`` root; a slot below SP is dead
stack and refused; stack slots are never expanded. Kept are the paths identical in every
source whose frame module's build-ids agree and that re-resolve, the way the plugin follows
them over EVERY thread, to the key and to nothing else that passes the plugin's entropy
prefilter (else ``ambiguous``). Frame paths win; only when none is common are the ``sp``
paths kept (``root_kind`` :data:`ROOT_THREAD_SP`, flagged fragile).

The frame walk itself (:mod:`memdiver.engine.thread_frames`) is the block a synthesized
plugin inlines verbatim.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field, replace
from typing import (Any, Callable, Dict, Generic, Iterator, List, Optional, Sequence, Set,
                    Tuple, TypeVar, cast)

from memdiver.core.module_relative import module_basename
from memdiver.engine.pointer_alignment import WORD, Member
from memdiver.engine.pointer_paths import (
    DEFAULT_MAX_DEPTH, DEFAULT_MAX_FANOUT, DEFAULT_MAX_KEPT, DEFAULT_WINDOW, ROOT_THREAD,
    ROOT_THREAD_SP, LearnedPaths, SourcePaths, _Index, _module_bases, _ReverseSearch,
    _with_build_ids, search_each_source)
from memdiver.engine.thread_frames import (
    frame_owner, record_reader, thread_anchor_slots, thread_context_entries,
    threads_from_registers)

__all__ = [
    "ROOT_THREAD", "ROOT_THREAD_SP", "NO_THREAD_CONTEXT", "NO_MAIN_THREAD", "ANCHOR_FRAME", "ANCHOR_SP",
    "ThreadRootedPath", "ThreadStack", "ThreadFacts", "thread_facts", "has_thread_contexts",
    "thread_rooted_paths_to_key", "learn_thread_paths_from_indexed",
]

#: The named refusal of a source that carries no thread registers.
NO_THREAD_CONTEXT = "thread.no_thread_context"
#: The named refusal of a ``thread: main`` path in a source whose main thread (the Thread
#: Context marked ``Current``: the extractor's thread-group leader) has no usable registers.
NO_MAIN_THREAD = "thread.no_main_thread"
ANCHOR_FRAME, ANCHOR_SP = "frame", "sp"
#: Which threads a path is followed in: every thread, or only the main one (the Thread
#: Context flagged ``Current``, never a position: ``thread_frames.thread_context_entries``).
THREAD_ANY, THREAD_MAIN = "any", "main"

T = TypeVar("T")


class _SpanLookup(Generic[T]):
    """The first item (in the given order) whose ``[start, end)`` holds an address.

    Bisects when the distinct spans are disjoint (VMAs, thread stacks), else scans in order
    -- the same answer either way."""

    def __init__(self, items: Sequence[Tuple[int, int, T]]) -> None:
        self._items = list(items)
        self._first: Dict[Tuple[int, int], T] = {}
        for start, end, item in self._items:
            self._first.setdefault((start, end), item)
        self._spans = sorted(self._first)
        self._starts = [start for start, _end in self._spans]
        self._disjoint = all(a[1] <= b[0] for a, b in zip(self._spans, self._spans[1:]))

    def at(self, address: int) -> Optional[T]:
        if not self._disjoint:
            return next((item for start, end, item in self._items if start <= address < end),
                        None)
        i = bisect_right(self._starts, address) - 1
        if i < 0 or address >= self._spans[i][1]:
            return None
        return self._first[self._spans[i]]


class _MemberMaps:
    """One member's lookups for thread paths, built once: the template's ``mapping_kind``,
    the module holding a VA, the module bases and a pointer reader."""

    def __init__(self, member: Member) -> None:
        self.member = member
        self.bases = _module_bases(member)
        self.kinds = _SpanLookup([(v.start, v.end, "file" if v.file_backed else "anon")
                                  for v in member.vmas])
        self.modules = _SpanLookup([(start, end, name) for start, end, name in
                                    sorted((v.start, v.end, v.name) for v in member.vmas
                                           if v.is_module)
                                    if name in self.bases])

    def module_at(self, va: int) -> Optional[Tuple[str, int]]:
        """``(module path, va - module base)`` when *va* lies in a module's mapping."""
        name = self.modules.at(va)
        return None if name is None else (name, va - self.bases[name])

    def read_pointer(self, address: int) -> Optional[int]:
        data = self.member.memory.read(address, WORD)
        return None if data is None else int.from_bytes(data, "little")


@dataclass(frozen=True)
class ThreadRootedPath:
    """A pointer path from a live stack slot: ``slot = anchor + slot_offset``, then the hops.

    ``anchor`` ``frame``: the anchor is a frame record whose return address is
    ``frame_module + frame_return`` (module identified by basename and build-id);
    ``sp``: the anchor is the thread's stack pointer."""

    anchor: str
    frame_module: Optional[str]
    frame_return: Optional[int]
    slot_offset: int
    hops: Tuple[int, ...]
    final_offset: int
    key_length: int
    arch: str
    build_id: Optional[str] = None
    thread: str = THREAD_ANY
    #: Rank only: frame records between the anchor and the thread's outermost one (a frame
    #: near the thread's entry survives a different blocking site).
    frames_above: int = field(default=0, compare=False)

    @property
    def signature(self) -> Tuple[Any, ...]:
        """What must be identical in every source (never equal to a module or value one)."""
        return ("thread", self.anchor, self.frame_module, self.frame_return, self.slot_offset,
                self.hops, self.final_offset, self.key_length)

    @property
    def module(self) -> str:
        """The frame's module (``""`` for an SP anchor)."""
        return self.frame_module or ""

    @property
    def root_offset(self) -> int:
        """What the plugin adds to the stack slot: nothing (the slot is the root)."""
        return 0

    @property
    def depth(self) -> int:
        return len(self.hops) + 1

    def describe(self) -> str:
        steps = "".join(f" -> +{h:#x}" for h in self.hops)
        sign = "-" if self.slot_offset < 0 else "+"
        where = (f"thread[{self.frame_module}+{self.frame_return:#x}]@F"
                 if self.anchor == ANCHOR_FRAME else "thread[sp]")
        return f"{where}{sign}{abs(self.slot_offset):#x}{steps} -> key+{self.final_offset:#x}"

    def to_params(self, label: str) -> Dict[str, Any]:
        """The recipe's JSON form (``root: thread``), under *label*."""
        return {"label": label, "root": ROOT_THREAD, "anchor": self.anchor,
                "frame_module": self.frame_module, "frame_return": self.frame_return,
                "frame_build_id": self.build_id, "slot_offset": self.slot_offset,
                "root_offset": 0, "hops": list(self.hops), "final_offset": self.final_offset,
                "key_length": self.key_length, "thread": self.thread, "arch": self.arch,
                "path": self.describe()}


@dataclass(frozen=True)
class ThreadStack:
    """One thread: position (diagnostics only), SP, the mapping that holds it, the frame
    records of its frame-pointer chain (innermost first) and whether it is the main thread
    (its Thread Context is flagged ``Current``)."""

    index: int
    sp: int
    stack_start: int
    stack_end: int
    frames: Tuple[Tuple[int, int], ...]
    main: bool = False

    def live(self, slot: int) -> bool:
        return self.sp <= slot and slot + WORD <= self.stack_end

    def holds(self, slot: int) -> bool:
        return self.stack_start <= slot < self.stack_end


@dataclass(frozen=True)
class ThreadFacts:
    """A source's threads (one architecture) whose SP lies in a mapping."""

    arch: str
    threads: Tuple[ThreadStack, ...]

    def holder(self) -> _SpanLookup[ThreadStack]:
        """The thread whose stack mapping holds a slot (the first such thread)."""
        return _SpanLookup([(t.stack_start, t.stack_end, t) for t in self.threads])


def _thread_contexts(source: Any) -> List[Any]:
    """The Thread Context blocks of an ``.msl`` source, in block order (a malformed one
    included: :func:`thread_context_entries` keeps its place)."""
    get_reader = getattr(source, "get_reader", None)
    if getattr(source, "format_name", "") != "msl" or not callable(get_reader):
        return []
    try:
        contexts = get_reader().collect_thread_contexts()
    except Exception:  # noqa: BLE001 -- thread contexts are optional, a bad one is no context
        return []
    return list(contexts)


def has_thread_contexts(source: Any) -> bool:
    """Whether *source* records any thread registers (decodable Thread Context blocks)."""
    return any(hasattr(context, "registers") for context in _thread_contexts(source))


def thread_facts(source: Any, member: Member) -> Optional[ThreadFacts]:
    """The source's threads with their stacks and frame records, ``None`` without any.

    Read from the source's MSL Thread Context blocks (SP / FP by the register role bits) by
    the plugin's own ``threads_from_registers``; a thread whose SP lies in no mapping of
    *member* is left out (its index is kept). Learning keeps the architecture of the first
    such thread: a path names it, and the plugin follows the path only on its threads. The
    main thread is the ``Current`` one, exactly as in the plugin."""
    entries = thread_context_entries(_thread_contexts(source))
    if not entries:
        return None
    threads = threads_from_registers(entries, [(vma.start, vma.end) for vma in member.vmas],
                                     record_reader(member.memory.read))
    if not threads:
        return None
    arch = threads[0][4]
    return ThreadFacts(arch, tuple(ThreadStack(index, sp, start, end, tuple(records), main)
                                   for index, sp, start, end, thread_arch, records, main
                                   in threads if thread_arch == arch))


# -- one source ---------------------------------------------------------------------


class _ThreadRootSearch(_ReverseSearch):
    """The reverse search with live thread-stack slots as its (terminal) roots."""

    def __init__(self, member: Member, index: _Index, key_length: int, facts: ThreadFacts,
                 maps: Optional[_MemberMaps] = None, **search: Any) -> None:
        super().__init__(member, index, key_length, **search)
        self.facts = facts
        self.maps = maps or _MemberMaps(member)
        self.holder = facts.holder()

    def run(self, key_vas: Sequence[int]) -> List[Any]:
        return sorted(super().run(key_vas), key=_thread_rank)

    def _roots_at(self, slot: int, tail: Tuple[int, ...]) -> Tuple[List[Any], bool]:
        """A stack slot is a root or nothing, never expanded; any other slot expands unless
        it is a module slot (whose path is the module-rooted search's)."""
        thread = self.holder.at(slot)
        if thread is not None:
            return self._thread_roots(thread, slot, tail), False
        return [], self._root(slot, tail) is None

    def _thread_roots(self, thread: ThreadStack, slot: int,
                      tail: Tuple[int, ...]) -> List[ThreadRootedPath]:
        if not thread.live(slot):
            self._count("dead_stack")       # below SP: a stale copy, never a root
            return []
        hops, final = tail[:-1], tail[-1]
        roots = [ThreadRootedPath(ANCHOR_SP, None, None, slot - thread.sp, hops, final,
                                  self.key_length, self.facts.arch)]
        owner = frame_owner(thread.frames, slot, self.facts.arch)
        module = None if owner is None else self.maps.module_at(owner[1])
        if owner is None or module is None:
            self._count("no_frame_anchor")
            return roots
        above = len(thread.frames) - 1 - thread.frames.index(owner)
        roots.append(ThreadRootedPath(ANCHOR_FRAME, module_basename(module[0]), module[1],
                                      slot - owner[0], hops, final, self.key_length,
                                      self.facts.arch, frames_above=above))
        return roots



def thread_rooted_paths_to_key(member: Member, key: bytes, facts: ThreadFacts, *,
                               max_depth: int = DEFAULT_MAX_DEPTH,
                               max_fanout: int = DEFAULT_MAX_FANOUT,
                               window: int = DEFAULT_WINDOW,
                               index: Optional[_Index] = None,
                               maps: Optional[_MemberMaps] = None) -> SourcePaths:
    """Every thread-rooted path (both anchors) to any occurrence of *key* in one source."""
    index = _Index(member) if index is None else index
    key_vas = index.find(bytes(key))
    search = _ThreadRootSearch(member, index, len(key), facts, maps, max_depth=max_depth,
                               max_fanout=max_fanout, window=window)
    found = search.run(key_vas) if key_vas else []
    paths = _with_build_ids(member, found, lambda p: p.frame_module)
    counts = dict(search.counts, pointers=int(len(index.values)), key_occurrences=len(key_vas),
                  threads=len(facts.threads))
    return SourcePaths(cast(List[Any], paths), key_vas, counts)


# -- re-resolution: what the plugin will find ------------------------------------------


def _follow(maps: _MemberMaps, slot: int, path: ThreadRootedPath) -> Optional[int]:
    """The template's ``follow_pointer_path`` from *slot* (root offset 0), else ``None``."""
    if maps.kinds.at(slot) is None:
        return None
    pointer = maps.read_pointer(slot)
    for hop in list(path.hops) + [None]:
        if pointer is None or maps.kinds.at(pointer) != "anon":
            return None
        if hop is None:
            break
        pointer = maps.read_pointer(pointer + hop)
    return None if pointer is None else pointer + path.final_offset


def _return_vas(maps: _MemberMaps, path: ThreadRootedPath) -> Set[int]:
    if path.anchor != ANCHOR_FRAME:
        return set()
    return {base + int(path.frame_return or 0) for name, base in maps.bases.items()
            if module_basename(name) == path.frame_module}


def resolved_candidates(member: Member, facts: ThreadFacts, path: ThreadRootedPath,
                        maps: Optional[_MemberMaps] = None) -> Dict[int, bytes]:
    """``{key address: key bytes}`` the plugin reaches by *path* over every thread
    (*maps*: the member's lookups, when the caller already built them)."""
    maps = maps or _MemberMaps(member)
    found: Dict[int, bytes] = {}
    return_vas = _return_vas(maps, path)
    for thread in facts.threads:
        if path.thread == THREAD_MAIN and not thread.main:
            continue
        for slot in thread_anchor_slots(thread.frames, thread.sp, thread.stack_end, facts.arch,
                                        path.anchor, path.slot_offset, return_vas):
            address = _follow(maps, slot, path)
            if address is None:
                continue
            data = member.memory.read(address, path.key_length)
            if data is not None:
                found[address] = bytes(data)
    return found


def _resolution_problem(member: Member, facts: ThreadFacts, path: ThreadRootedPath,
                        key: bytes, maps: Optional[_MemberMaps] = None) -> Optional[str]:
    """``None`` when *path* reaches *key* and no rival candidate, else the counter to bump.

    A rival is another resolution the plugin's entropy prefilter (``PREFILTER_MIN_ENTROPY``,
    :data:`~memdiver.engine.candidate_oracle.LOW_ENTROPY_BITS`) would let reach the oracle."""
    from memdiver.engine.candidate_oracle import LOW_ENTROPY_BITS, entropy_bits

    if path.thread == THREAD_MAIN and not any(thread.main for thread in facts.threads):
        return NO_MAIN_THREAD
    found = resolved_candidates(member, facts, path, maps)
    if bytes(key) not in found.values():
        return "unresolved"
    rivals = [d for d in found.values() if d != bytes(key) and
              entropy_bits(d) >= LOW_ENTROPY_BITS]
    return "ambiguous" if rivals else None


# -- across sources -----------------------------------------------------------------


def _thread_rank(path: ThreadRootedPath) -> Tuple:
    return (path.anchor != ANCHOR_FRAME, path.depth, path.frames_above, path.module,
            path.frame_return or 0, path.slot_offset, path.hops, path.final_offset)


def _common_thread_paths(per_source: Sequence[SourcePaths]
                         ) -> Tuple[List[ThreadRootedPath], int, int]:
    """``(kept, common, clashes)``: the paths identical in every source with compatible
    frame-module build-ids (the first source's rank attributes), how many signatures were
    common at all and how many of those clashed on their build-id."""
    by_sig = [{p.signature: p for p in cast(List[ThreadRootedPath], s.paths)}
              for s in per_source]
    common = set(by_sig[0]).intersection(*by_sig[1:])
    kept: List[ThreadRootedPath] = []
    clashes = 0
    for sig in common:
        ids = {paths[sig].build_id for paths in by_sig if paths[sig].build_id}
        if len(ids) > 1:
            clashes += 1
            continue
        kept.append(replace(by_sig[0][sig], build_id=next(iter(ids), None)))
    return kept, len(common), clashes


def _no_thread_reason(per_source: Sequence[SourcePaths], common: int, clashes: int,
                      dropped: Dict[str, int]) -> str:
    empty = [i for i, s in enumerate(per_source) if not s.paths]
    if empty:
        return (f"no thread-rooted pointer path reaches the key in source(s) {empty} "
                f"(depth <= {DEFAULT_MAX_DEPTH}, live stack only)")
    if not common:
        return ("each source reaches the key from a thread stack, but through different "
                "anchors, offsets or hops")
    if clashes == common:
        return "the common thread paths' frame modules have different build-ids"
    reason = (f"every common thread path was dropped: {dropped.get('ambiguous', 0)} ambiguous "
              f"(another candidate in some thread), {dropped.get('unresolved', 0)} not "
              f"re-resolvable")
    if dropped.get(NO_MAIN_THREAD):
        reason += (f", {dropped[NO_MAIN_THREAD]} {NO_MAIN_THREAD} (a main-thread path where "
                   f"the main thread has no usable registers)")
    return reason


def learn_thread_paths_from_indexed(indexed: Sequence[Any], keys: Sequence[bytes], *,
                                    is_cancelled: Optional[Callable[[], bool]] = None,
                                    **search: Any) -> LearnedPaths:
    """The thread-rooted paths common to every source (``IndexedMember`` with ``threads``).

    Frame-anchored paths are kept when any is common (``root_kind`` :data:`ROOT_THREAD`),
    else the SP-relative ones (:data:`ROOT_THREAD_SP`, fragile). A source without thread
    registers refuses the stage (:data:`NO_THREAD_CONTEXT`); ``max_kept`` as in
    :func:`~memdiver.engine.pointer_paths.learn_paths_from_indexed`."""
    max_kept = int(search.pop("max_kept", DEFAULT_MAX_KEPT))
    missing = [i for i, source in enumerate(indexed) if getattr(source, "threads", None) is None]
    if not indexed or missing:
        return LearnedPaths([], [], f"{NO_THREAD_CONTEXT}: source(s) {missing} carry no "
                                    f"thread registers (MSL Thread Context blocks)")
    maps = [_MemberMaps(source.member) for source in indexed]
    per_source_paths = search_each_source(
        list(zip(indexed, maps)), keys,
        lambda item, key: thread_rooted_paths_to_key(item[0].member, key, item[0].threads,
                                                     index=item[0].index, maps=item[1],
                                                     **search),
        is_cancelled)
    summary = [{"paths": len(s.paths), "key_occurrences": len(s.key_vas), **s.counts}
               for s in per_source_paths]
    missing_key = [i for i, s in enumerate(per_source_paths) if not s.key_vas]
    if missing_key:
        return LearnedPaths([], summary, f"the key is not in the writable memory of "
                                         f"source(s) {missing_key}")
    common, n_common, clashes = _common_thread_paths(per_source_paths)
    dropped: Dict[str, int] = {}
    kept = _resolvable(sorted(common, key=_thread_rank), indexed, maps, keys, max_kept, dropped)
    frames = [p for p in kept if p.anchor == ANCHOR_FRAME]
    chosen = frames or kept
    if not chosen:
        return LearnedPaths([], summary, _no_thread_reason(per_source_paths, n_common, clashes,
                                                           dropped))
    root_kind = ROOT_THREAD if frames else ROOT_THREAD_SP
    return LearnedPaths(cast(List[Any], chosen[:max_kept]), summary, None, root_kind)


def _resolvable(ranked: Sequence[ThreadRootedPath], indexed: Sequence[Any],
                maps: Sequence[_MemberMaps], keys: Sequence[bytes], max_kept: int,
                dropped: Dict[str, int]) -> List[ThreadRootedPath]:
    """The *ranked* paths that re-resolve to the key and nothing else in every source,
    counting each drop in *dropped*. Frame paths rank before SP ones, so the check stops
    once *max_kept* frame paths are kept, or at the first SP path after any frame path
    (SP paths are kept only when no frame path is), or once *max_kept* SP paths are kept."""
    kept: List[ThreadRootedPath] = []
    for path in ranked:
        frames = sum(1 for p in kept if p.anchor == ANCHOR_FRAME)
        if max_kept > 0 and (frames >= max_kept or (path.anchor != ANCHOR_FRAME and
                                                     (frames or len(kept) >= max_kept))):
            break
        problem = next((p for p in _problems(path, indexed, maps, keys) if p), None)
        if problem:
            dropped[problem] = dropped.get(problem, 0) + 1
        else:
            kept.append(path)
    return kept


def _problems(path: ThreadRootedPath, indexed: Sequence[Any], maps: Sequence[_MemberMaps],
              keys: Sequence[bytes]) -> Iterator[Optional[str]]:
    for source, member_maps, key in zip(indexed, maps, keys):
        yield _resolution_problem(source.member, source.threads, path, key, member_maps)
