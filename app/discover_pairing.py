"""Pair verified key slots across memory dumps by shared pointer paths.

Rank pairing uses the region rank and the key offset within that
region. Discovery can fall back to pointer paths when rank pairing
produces no entry. A common path identifies a location relative to a
root, such as a module and offset. Its identity includes the hop
offsets, final offset, and key length.

Make one node per distinct key in each learning dump. Skip rows
marked as low entropy. Treat equivalent AES byte orders as one key
and record the order that each path reaches. Link keys of the same
kind and length when they share a path. Process the connected groups
as follows.

* With one key from each learner, make one slot.
* With missing learners, omit the group. Record the omission if more
  than one learner contributes a key.
* With competing keys from the same learner, count paths shared by
  exactly one key per learner. Accept a tuple when it has more shared
  paths than every competing tuple that contains any of its keys.
  Report unresolved keys as ambiguous.

When every learner has a parseable Windows heap, first try paths
bounded by parsed heap blocks. Try module roots before static-data
anchors. An anchor that reaches every key in a group with equal
counts per learner can define one slot with peer keys. If neither
bounded stage produces slots, discovery can use window-based paths.

Pairing uses the verified rows and captured memory. Its summaries
include key identifiers and omit key bytes.
"""

from __future__ import annotations

import time
from collections import Counter, OrderedDict
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import (Any, Callable, Dict, Iterator, List, Mapping, Optional, Sequence, Set,
                    Tuple)

PAIRING_RANK, PAIRING_POINTER_PATH = "rank", "pointer_path"
#: A component with two keys of one learner that no common path tells apart.
AMBIGUOUS = "discover.ambiguous_pointer_path"
#: Common paths named per slot in the summary (the synthesis learns its own).
SUMMARY_PATHS = 3

Signature = Tuple[Any, ...]
#: ``(learner pid, path) -> context manager yielding (Member, pointer index)``.
MemberOpener = Callable[[int, str], Any]
#: ``(learner pid, path) -> context manager yielding ((Member, pointer index), search)``:
#: *search* finds one key's paths, ``None`` when it does not apply to the learner (a
#: thread-rooted search without thread registers).
SearchOpener = Callable[[int, str], Any]


@dataclass
class KeyNode:
    """One distinct proven key of one learner and the pointer paths that reach it."""

    learner: int                      # index into the learners
    pid: int
    row: Mapping[str, Any]
    paths: Dict[Signature, Any] = field(default_factory=dict)   # signature -> PointerPath
    #: signature -> the form of the key that path reaches (see :func:`key_forms`)
    form_of: Dict[Signature, bytes] = field(default_factory=dict)

    @property
    def key(self) -> bytes:
        return bytes(self.row["_key"])

    def form_at(self, path: Optional[Any]) -> bytes:
        """Return the form reached by the path, or the row's bytes if no form is recorded."""
        return self.form_of.get(path.signature, self.key) if path is not None else self.key

    @property
    def kind(self) -> str:
        return str(self.row["key_kind"])

    @property
    def length(self) -> int:
        return len(self.key)

    @property
    def category(self) -> Tuple[int, str]:
        return self.length, self.kind


@dataclass
class PointerSlot:
    """One key per learner (learner order) and the paths all of them share."""

    nodes: List[KeyNode]
    common: List[Any]                 # PointerPath, shortest first
    #: Windows static-anchor slots only: the learners' OTHER keys the common paths reach
    #: alike (the path cannot tell them apart, and the plugin finds them all through it).
    peers: List[KeyNode] = field(default_factory=list)

    @property
    def keys(self) -> List[bytes]:
        """Return one key per learner in the form reached by the first ranked common path."""
        best = self.common[0] if self.common else None
        return [node.form_at(best) for node in self.nodes]

    @property
    def kind(self) -> str:
        return self.nodes[0].kind

    @property
    def length(self) -> int:
        return self.nodes[0].length

    @property
    def name(self) -> str:
        where = "ptr:" + self.common[0].describe() if self.common else "ptr:linked"
        return "%s@%s/%d" % (self.kind, where, self.length)

    def summary(self) -> Dict[str, Any]:
        summary = {"slot": self.name, "key_kind": self.kind, "length": self.length,
                   "pids": [n.pid for n in self.nodes],
                   "key_ids": [n.row["key_id"] for n in self.nodes],
                   "common_paths": len(self.common),
                   "paths": [p.describe() for p in self.common[:SUMMARY_PATHS]]}
        if self.peers:
            summary["keys_per_learner"] = 1 + len(self.peers) // len(self.nodes)
            summary["peer_key_ids"] = [n.row["key_id"] for n in self.peers]
        return summary


@dataclass
class Pairing:
    """Record slots, ambiguous groups, omissions, and pairing diagnostics."""

    slots: List[PointerSlot]
    refused: List[Dict[str, Any]]
    left_out: List[str]
    info: Dict[str, Any]

    def summary(self) -> Dict[str, Any]:
        return {"slots": [s.summary() for s in self.slots], "refused": self.refused,
                "left_out": self.left_out, **self.info}


# --------------------------------------------------------------------------- nodes


@contextmanager
def _opened(path: str, member_factory: Callable[[Any], Any]
            ) -> Iterator[Tuple[Tuple[Any, Any], Any]]:
    """Yield ``((member, pointer index), source)`` while the dump source stays open."""
    from memdiver.core.dump_source import open_dump
    from memdiver.engine.pointer_paths import IndexedMember

    with open_dump(Path(path)) as source:
        indexed = IndexedMember.of(member_factory(source))
        yield (indexed.member, indexed.index), source


@contextmanager
def open_learner(pid: int, path: str) -> Iterator[Tuple[Tuple[Any, Any], Callable[[], Any]]]:
    """Yield a learner's member and pointer index, and a call reading its thread registers
    (``engine.thread_paths.thread_facts``), while its dump source stays open."""
    from memdiver.engine.pointer_alignment import member_from_source
    from memdiver.engine.thread_paths import thread_facts

    with _opened(path, member_from_source) as (opened, source):
        yield opened, lambda: thread_facts(source, opened[0])


@contextmanager
def open_member(pid: int, path: str) -> Iterator[Tuple[Any, Any]]:
    """Yield a learner's member and pointer index while its dump source stays open."""
    with open_learner(pid, path) as (opened, _threads):
        yield opened


#: How many learners a :class:`LearnerPool` keeps open at once. Up to this many learners
#: are opened once for every stage; beyond it the least recently used is closed and
#: reopened on its next stage, so memory stays bounded by this many members + indexes.
DEFAULT_MAX_OPEN_LEARNERS = 5


class LearnerPool:
    """Open each learner once for every member-based pairing stage (module-, value- and
    thread-rooted): the member and pointer index are built once, so the index's ``find``
    memo serves every stage and key form; thread registers are read on the first ask.

    At most *max_open* learners stay open (None = all): opening one more closes the least
    recently used, which a later stage reopens (same member, index and paths; more time).
    Use as a context manager; it closes every learner it still holds on exit.
    """

    def __init__(self, max_open: Optional[int] = DEFAULT_MAX_OPEN_LEARNERS) -> None:
        if max_open is not None and max_open < 1:
            raise ValueError("max_open must be at least 1, got %r" % (max_open,))
        self._max_open = max_open
        self._stacks: "OrderedDict[str, ExitStack]" = OrderedDict()
        self._learners: Dict[str, Tuple[Tuple[Any, Any], Callable[[], Any]]] = {}
        self._thread_search: Dict[str, Optional[Callable[..., Any]]] = {}

    def __enter__(self) -> "LearnerPool":
        return self

    def __exit__(self, *exc: Any) -> Optional[bool]:
        closing = ExitStack()     # most recently used first; every one, even if one fails
        for stack in self._stacks.values():
            closing.push(stack)
        self._stacks.clear()
        self._learners.clear()
        self._thread_search.clear()
        return closing.__exit__(*exc)

    def _close(self, path: str) -> None:
        """Close one learner and forget what was read through it."""
        stack = self._stacks.pop(path)
        self._learners.pop(path, None)
        self._thread_search.pop(path, None)
        stack.close()

    def _learner(self, pid: int, path: str) -> Tuple[Tuple[Any, Any], Callable[[], Any]]:
        if path in self._learners:
            self._stacks.move_to_end(path)
            return self._learners[path]
        if self._max_open is not None and len(self._stacks) >= self._max_open:
            self._close(next(iter(self._stacks)))     # the least recently used
        stack = ExitStack()
        self._learners[path] = stack.enter_context(open_learner(pid, path))
        self._stacks[path] = stack
        return self._learners[path]

    @contextmanager
    def member(self, pid: int, path: str) -> Iterator[Tuple[Any, Any]]:
        """A :data:`MemberOpener` over the pool (the learner stays open after the block)."""
        yield self._learner(pid, path)[0]

    @contextmanager
    def thread_member(self, pid: int, path: str) -> Iterator[Tuple[Tuple[Any, Any], Any]]:
        """A :data:`SearchOpener` of thread-rooted paths over the pool."""
        opened, threads = self._learner(pid, path)
        if path not in self._thread_search:
            self._thread_search[path] = _thread_search(threads())
        yield opened, self._thread_search[path]


def key_forms(row: Mapping[str, Any]) -> Tuple[bytes, ...]:
    """Return the stored key and, for an AES chain, its distinct word-swapped form.

    Include the alternative only when the key length is a multiple of
    four bytes.
    """
    key = bytes(row["_key"])
    if "aes" not in str(row.get("chain") or "") or len(key) % 4:
        return (key,)
    from memdiver.vol3plugins.linux.secrets.aes import swap_words
    swapped = swap_words(key)
    return (key,) if swapped == key else (key, swapped)


def learner_nodes(learner: int, member: Mapping[str, Any],
                  rows: Sequence[Mapping[str, Any]]) -> List[KeyNode]:
    """Keep the first row for each distinct key and skip rows marked as low entropy."""
    nodes: Dict[bytes, KeyNode] = {}
    for row in rows:
        forms = key_forms(row)
        if not row.get("low_entropy") and not any(form in nodes for form in forms):
            node = KeyNode(learner, int(member["pid"]), row)
            nodes.update({form: node for form in forms})
    return list({id(node): node for node in nodes.values()}.values())


def _with_paths(nodes: Sequence[KeyNode], opened: Tuple[Any, Any],
                search: Callable[..., Any]) -> None:
    """Record the paths to each form and the first form reached by each signature."""
    member, index = opened
    for node in nodes:
        for form in key_forms(node.row):
            for path in search(member, form, index=index).paths:
                node.paths.setdefault(path.signature, path)
                node.form_of.setdefault(path.signature, form)


def collect_nodes(learners: Sequence[Mapping[str, Any]], rows_of: Callable[[Any], Sequence[Any]],
                  opener: SearchOpener, is_cancelled: Optional[Callable[[], bool]] = None
                  ) -> Tuple[List[KeyNode], List[str], List[int]]:
    """Collect key nodes and the paths *opener*'s search finds to them.

    Also return the learners that could not be read (``"pid: error"``) and the pids
    whose search does not apply (the opener yields ``None`` for it).
    """
    from memdiver.engine.pointer_paths import search_each_source
    unreadable: List[str] = []
    missing: List[int] = []

    def learner(item: Tuple[int, Mapping[str, Any]], _key: Any) -> List[KeyNode]:
        index, member = item
        mine = learner_nodes(index, member, rows_of(member))
        try:
            with opener(int(member["pid"]), str(member["path"])) as (opened, search):
                if search is None:
                    missing.append(int(member["pid"]))
                else:
                    _with_paths(mine, opened, search)
        except (OSError, ValueError) as exc:
            unreadable.append("%s: %s" % (member["pid"], exc))
        return mine
    per_learner = search_each_source(list(enumerate(learners)), [None] * len(learners),
                                     learner, is_cancelled)
    return [node for mine in per_learner for node in mine], unreadable, missing


def _searching(opener: MemberOpener, search: Callable[..., Any]) -> SearchOpener:
    """A :data:`SearchOpener` running *search* over each member *opener* yields."""
    @contextmanager
    def opened(pid: int, path: str) -> Iterator[Tuple[Tuple[Any, Any], Callable[..., Any]]]:
        with opener(pid, path) as member_and_index:
            yield member_and_index, search
    return opened


# --------------------------------------------------------------------------- slots


def _components(nodes: Sequence[KeyNode]) -> List[List[KeyNode]]:
    """Group keys transitively by shared path signature, length, and kind."""
    parent = list(range(len(nodes)))

    def root(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first: Dict[Tuple[Tuple[int, str], Signature], int] = {}
    for i, node in enumerate(nodes):
        for sig in node.paths:
            j = first.setdefault((node.category, sig), i)
            parent[root(i)] = root(j)
    groups: Dict[int, List[KeyNode]] = {}
    for i, node in enumerate(nodes):
        groups.setdefault(root(i), []).append(node)
    return list(groups.values())


def _path_order(path: Any) -> Tuple[Any, ...]:
    """Return the pointer engine's ranking key for a path."""
    from memdiver.engine.pointer_paths import path_rank
    return path_rank(path)


def _common(nodes: Sequence[KeyNode]) -> List[Any]:
    shared: Set[Signature] = set(nodes[0].paths).intersection(*(n.paths for n in nodes[1:]))
    return sorted((nodes[0].paths[s] for s in shared), key=_path_order)


def _slot(nodes: Sequence[KeyNode]) -> PointerSlot:
    ordered = sorted(nodes, key=lambda n: n.learner)
    return PointerSlot(ordered, _common(ordered))


def _split(component: Sequence[KeyNode], learners: int
           ) -> Tuple[List[PointerSlot], List[KeyNode]]:
    """Split a group into slots with support from every learner.

    A path votes only if it reaches exactly one key per learner.
    Accept a tuple only if it has more votes than every rival that
    shares a key with it. Return the accepted slots and the unused keys.
    """
    named: Dict[Tuple[int, ...], int] = {}
    for sig in {s for n in component for s in n.paths}:
        holders = tuple(i for i, n in enumerate(component) if sig in n.paths)
        if sorted(component[i].learner for i in holders) == list(range(learners)):
            named[holders] = named.get(holders, 0) + 1
    rival: Dict[int, List[int]] = {}
    for held, count in named.items():
        for i in held:
            rival.setdefault(i, []).append(count)
    chosen = sorted(held for held, count in named.items()
                    if all(count > max([0] + _without(rival[i], count)) for i in held))
    taken = {i for held in chosen for i in held}
    slots = [_slot([component[i] for i in held]) for held in chosen]
    return slots, [n for i, n in enumerate(component) if i not in taken]


def _without(counts: List[int], one: int) -> List[int]:
    """Copy the vote counts and remove one occurrence of the tuple's own count."""
    rest = list(counts)
    rest.remove(one)
    return rest


def _ambiguous(component: Sequence[KeyNode], rest: Sequence[KeyNode]) -> Dict[str, Any]:
    """Report the remaining keys that shared paths could not pair."""
    counts = Counter(node.pid for node in component)
    doubled = sorted(pid for pid, n in counts.items() if n > 1)
    kind, length = component[0].kind, component[0].length
    return {"code": AMBIGUOUS, "key_kind": kind, "length": length,
            "pids": sorted({n.pid for n in rest}), "key_ids": [n.row["key_id"] for n in rest],
            "reason": "pid(s) %s hold several %s/%d keys linked to the same keys of the other "
                      "learners by shared pointer paths, and for these keys no pairing is named "
                      "by more paths common to every learner than a rival pairing"
                      % (doubled, kind, length)}


def _left_out(component: Sequence[KeyNode]) -> str:
    kind, length = component[0].kind, component[0].length
    pids = sorted({n.pid for n in component})
    return "%s@ptr/%d: %s in pid(s) %s only" % (
        kind, length, ",".join(n.row["key_id"] for n in component), pids)


def _slot_order(slot: PointerSlot) -> Tuple[Any, ...]:
    best = _path_order(slot.common[0]) if slot.common else (float("inf"),)
    return (best, slot.kind, slot.length, slot.nodes[0].row["key_id"])


Refusal = Callable[[Sequence[KeyNode], Sequence[KeyNode]], Dict[str, Any]]


def _pair(nodes: Sequence[KeyNode], learners: int, *, interchangeable: bool = False,
          refusal: Optional[Refusal] = None
          ) -> Tuple[List[PointerSlot], List[Dict[str, Any]], List[str]]:
    """Return the accepted slots, ambiguous groups, and reported omissions.

    Use a full group directly if it has one key per learner. Where
    enabled, check whether the keys are interchangeable before
    trying to split the group by shared-path votes.
    """
    slots: List[PointerSlot] = []
    refused: List[Dict[str, Any]] = []
    left_out: List[str] = []
    for component in _components(nodes):
        present = {n.learner for n in component}
        if len(present) < learners:
            if len(present) > 1:
                left_out.append(_left_out(component))
            continue
        if len(component) == learners:
            slots.append(_slot(component))
            continue
        slot = _interchangeable(component, learners) if interchangeable else None
        if slot is not None:
            slots.append(slot)
            continue
        split, rest = _split(component, learners)
        slots += split
        if rest:
            refused.append((refusal or _ambiguous)(component, rest))
    return sorted(slots, key=_slot_order), refused, left_out


def pair_nodes(nodes: Sequence[KeyNode], learners: int
               ) -> Tuple[List[PointerSlot], List[Dict[str, Any]], List[str]]:
    """Pair key nodes by shared pointer paths and report ambiguity and omissions."""
    return _pair(nodes, learners)


def pointer_pairing(learners: Sequence[Mapping[str, Any]],
                    rows_of: Callable[[Any], Sequence[Any]], *,
                    opener: Optional[MemberOpener] = None,
                    is_cancelled: Optional[Callable[[], bool]] = None) -> Pairing:
    """Pair learners by module-rooted paths through their captured memory.

    The row callback supplies verified rows with ``_key``, ``key_kind``,
    and ``key_id``. The opener defaults to :func:`open_member`.
    If a learner cannot be read, report the reason and return no slots.
    """
    from memdiver.engine.pointer_paths import paths_to_key
    return _stage_pairing(learners, rows_of, _searching(opener or open_member, paths_to_key),
                          is_cancelled, roots="module-rooted", needs="pointer paths")


def _stage_pairing(learners: Sequence[Mapping[str, Any]],
                   rows_of: Callable[[Any], Sequence[Any]], opener: SearchOpener,
                   is_cancelled: Optional[Callable[[], bool]], *, roots: str, needs: str,
                   root_kind: Optional[str] = None) -> Pairing:
    """Pair learners strictly by the paths *opener*'s search finds.

    *roots* names the paths in the no-slot reason, *needs* in the unreadable-learner
    reason; *root_kind* (if any) goes to the info. Pair nothing when a learner cannot be
    read or its search does not apply (a thread search without thread registers).
    """
    started = time.perf_counter()
    nodes, unreadable, missing = collect_nodes(learners, rows_of, opener, is_cancelled)
    slots, refused, left_out = ([], [], []) if unreadable or missing \
        else pair_nodes(nodes, len(learners))
    per_pid = Counter(n.pid for n in nodes)
    info: Dict[str, Any] = {
        **({"root_kind": root_kind} if root_kind else {}),
        "keys": {str(m["pid"]): per_pid[int(m["pid"])] for m in learners},
        "keys_with_paths": sum(1 for n in nodes if n.paths),
        "seconds": round(time.perf_counter() - started, 3)}
    if unreadable:
        info["reason"] = "%s need every learner's memory: %s" % (needs, "; ".join(unreadable))
    elif missing:
        info["reason"] = _no_thread_reason(missing, len(learners))
    elif not slots:
        info["reason"] = ("no proven key shares a %s pointer path with a key of every other "
                          "learner" % roots)
    return Pairing(slots, refused, left_out, info)


# --------------------------------------------------------------------------- value roots
#
# A Go heap places the keys at a different address in every run, and the module-rooted
# paths to them cross runtime hash maps / goroutine stacks whose slots move per process, so
# no module-rooted path is common (wireguard-go N=5: 2 of 5 runs had one, all different).
# The objects on the way are typed by static data instead: wireguard-go's ``device.Keypair``
# and ``device.Peer`` start with a Go malloc header holding their ``*_type`` (a pointer into
# the binary's read-only data), so ``[Keypair type]@T+0x18 -> key`` (send) and ``@T+0x28``
# (receive) hold in every run and every build (``engine.pointer_paths._ValueRootSearch``
# reads the header in front of the object). The synthesizer tries these value-rooted paths
# after the module-rooted ones (``architect.vol3_recipe_multikey``: module, value, thread);
# discover pairs by them in the same place, so both name the same locator.


def value_pairing(learners: Sequence[Mapping[str, Any]],
                  rows_of: Callable[[Any], Sequence[Any]], *,
                  opener: Optional[MemberOpener] = None,
                  is_cancelled: Optional[Callable[[], bool]] = None) -> Pairing:
    """Pair learners by value-rooted paths (a read-only static-data tag in the live object
    holding the referrer; ``engine.pointer_paths.value_rooted_paths_to_key``).

    Every key is paired strictly, as by :func:`pointer_pairing`: a tag shared by two keys of
    one learner (the ``cipher.AEAD`` itab beside both AEADs of a keypair) never pairs them by
    itself, the paths that tell them apart do. The opener defaults to :func:`open_member`.
    """
    from memdiver.engine.pointer_paths import ROOT_VALUE, value_rooted_paths_to_key
    return _stage_pairing(learners, rows_of,
                          _searching(opener or open_member, value_rooted_paths_to_key),
                          is_cancelled, roots="value-rooted (static-data tag)",
                          needs="value-rooted paths", root_kind=ROOT_VALUE)


# --------------------------------------------------------------------------- Windows


#: A static-anchor component whose learners hold different numbers of keys.
AMBIGUOUS_STATIC_ANCHOR = "discover.ambiguous_static_anchor"
#: The Windows precedence's heap-bounded stages, in order (``engine.pointer_paths`` root
#: kinds). Thread roots are not a heap-bounded stage: discover tries them afterwards as
#: its own stage (:func:`thread_pairing`, after the module- and value-rooted stages).
BOUNDED_STAGES = ("module", "value")


class NotHeapBounded(Exception):
    """Signal that a learner cannot use Windows heap-bounded pairing."""


def _heap_bounded_member(source: Any) -> Any:
    from memdiver.engine.pointer_alignment import windows_heap_bounded_member

    member = windows_heap_bounded_member(source)
    if member is None:
        raise NotHeapBounded(getattr(source, "path", ""))
    return member


@contextmanager
def open_bounded_member(pid: int, path: str) -> Iterator[Tuple[Any, Any]]:
    """Yield the indexed Windows heap member or raise :class:`NotHeapBounded`."""
    with _opened(path, _heap_bounded_member) as (opened, _source):
        yield opened


def _stage_search(stage: str) -> Callable[..., Any]:
    from memdiver.engine.pointer_paths import ROOT_MODULE, paths_to_key, value_rooted_paths_to_key
    return paths_to_key if stage == ROOT_MODULE else value_rooted_paths_to_key


def _bounded_nodes(learners: Sequence[Mapping[str, Any]],
                   rows_of: Callable[[Any], Sequence[Any]], opener: MemberOpener,
                   is_cancelled: Optional[Callable[[], bool]]) -> Dict[str, List[KeyNode]]:
    """Collect each learner's module-rooted and anchor-rooted paths in one source open."""
    from memdiver.engine.pointer_paths import search_each_source

    def learner(item: Tuple[int, Mapping[str, Any]], _key: Any) -> Dict[str, List[KeyNode]]:
        index, member = item
        staged: Dict[str, List[KeyNode]] = {}
        with opener(int(member["pid"]), str(member["path"])) as opened:
            for stage in BOUNDED_STAGES:
                staged[stage] = learner_nodes(index, member, rows_of(member))
                _with_paths(staged[stage], opened, _stage_search(stage))
        return staged
    per_learner = search_each_source(list(enumerate(learners)), [None] * len(learners),
                                     learner, is_cancelled)
    return {stage: [node for staged in per_learner for node in staged[stage]]
            for stage in BOUNDED_STAGES}


def _interchangeable(component: Sequence[KeyNode], learners: int) -> Optional[PointerSlot]:
    """Make one slot when a common path reaches every key and learner counts match.

    Use each learner's first key by identifier as its representative.
    Save its other keys as peers.
    """
    by_learner: Dict[int, List[KeyNode]] = {}
    for node in component:
        by_learner.setdefault(node.learner, []).append(node)
    counts = {len(nodes) for nodes in by_learner.values()}
    if len(by_learner) != learners or len(counts) != 1:
        return None
    shared = set(component[0].paths).intersection(*(n.paths for n in component[1:]))
    if not shared:
        return None
    ordered = [sorted(by_learner[i], key=lambda n: str(n.row["key_id"])) for i in range(learners)]
    first = [nodes[0] for nodes in ordered]
    return PointerSlot(first, sorted((first[0].paths[s] for s in shared), key=_path_order),
                       [n for nodes in ordered for n in nodes[1:]])


def _ambiguous_anchor(component: Sequence[KeyNode],
                      _rest: Sequence[KeyNode] = ()) -> Dict[str, Any]:
    counts = Counter(node.pid for node in component)
    kind, length = component[0].kind, component[0].length
    return {"code": AMBIGUOUS_STATIC_ANCHOR, "key_kind": kind, "length": length,
            "pids": sorted(counts), "key_ids": [n.row["key_id"] for n in component],
            "reason": "a heap-bounded static-anchor path links %s/%d keys of every learner, but "
                      "the learners hold different numbers of them (%s): the slot is not the "
                      "same in every process" % (kind, length, dict(sorted(counts.items())))}


def pair_static_anchor_nodes(nodes: Sequence[KeyNode], learners: int
                             ) -> Tuple[List[PointerSlot], List[Dict[str, Any]], List[str]]:
    """Pair nodes by static-data anchors and allow interchangeable keys.

    Report groups that remain ambiguous with
    :data:`AMBIGUOUS_STATIC_ANCHOR`.
    """
    return _pair(nodes, learners, interchangeable=True, refusal=_ambiguous_anchor)


def windows_bounded_pairing(learners: Sequence[Mapping[str, Any]],
                            rows_of: Callable[[Any], Sequence[Any]], *,
                            opener: Optional[MemberOpener] = None,
                            is_cancelled: Optional[Callable[[], bool]] = None
                            ) -> Optional[Pairing]:
    """Try heap-bounded module roots first and static-data anchors second.

    Return the slots from the first successful stage. Return ``None``
    if a learner has no supported Windows heap. Use ``info["reason"]``
    for a read error or when neither stage produces slots.
    """
    started = time.perf_counter()
    try:
        staged = _bounded_nodes(learners, rows_of, opener or open_bounded_member, is_cancelled)
    except NotHeapBounded:
        return None
    except (OSError, ValueError) as exc:
        return Pairing([], [], [], {"reason": "heap-bounded pairing: %s" % exc})
    refused: List[Dict[str, Any]] = []
    reasons = []
    for stage in BOUNDED_STAGES:
        pair = pair_nodes if stage == BOUNDED_STAGES[0] else pair_static_anchor_nodes
        slots, stage_refused, left_out = pair(staged[stage], len(learners))
        refused += stage_refused
        if slots:
            return Pairing(slots, refused, left_out, {
                "root_kind": stage, "keys_with_paths": sum(1 for n in staged[stage] if n.paths),
                "seconds": round(time.perf_counter() - started, 3)})
        reasons.append("no %s-rooted path over the heap's blocks is shared by a key of every "
                       "learner" % stage)
    return Pairing([], refused, [], {"reason": "; ".join(reasons),
                                     "seconds": round(time.perf_counter() - started, 3)})


# --------------------------------------------------------------------------- thread roots
#
# The synthesizer's last resort (``architect.vol3_recipe.with_window_thread_fallback`` /
# ``engine.pointer_paths.pointer_precedence``): paths rooted in a live thread stack slot.
# On Win10 x64 OpenSSH the session keys sit in an LFH subsegment the NT-heap parser cannot
# decode, no module-rooted path is common, and ``vol3 synthesize`` reaches the keys only
# through these. Discover pairs by the same paths, so both give the same plugin.


@contextmanager
def open_thread_member(pid: int, path: str) -> Iterator[Tuple[Any, Any]]:
    """Yield ``((member, index), search)``: the learner's indexed member and its
    thread-rooted search, ``search`` None when the learner records no thread registers."""
    with open_learner(pid, path) as (opened, threads):
        yield opened, _thread_search(threads())


def _thread_search(facts: Any) -> Optional[Callable[..., Any]]:
    """The thread-rooted search over a learner's thread registers (``None`` without)."""
    from memdiver.engine.thread_paths import thread_rooted_paths_to_key
    if facts is None:
        return None

    def search(member: Any, key: bytes, index: Any = None) -> Any:
        return thread_rooted_paths_to_key(member, key, facts, index=index)
    return search


def _no_thread_reason(missing: Sequence[int], learners: int) -> str:
    from memdiver.engine.thread_paths import NO_THREAD_CONTEXT
    if len(missing) == learners:
        return ("%s: no learner carries thread registers (MSL Thread Context blocks; a slice "
                "extracted from an image needs memdiver.extract --threads)" % NO_THREAD_CONTEXT)
    return ("%s: learner(s) %s carry no thread registers (MSL Thread Context blocks)"
            % (NO_THREAD_CONTEXT, list(missing)))


def thread_pairing(learners: Sequence[Mapping[str, Any]],
                   rows_of: Callable[[Any], Sequence[Any]], *,
                   opener: Optional[SearchOpener] = None,
                   is_cancelled: Optional[Callable[[], bool]] = None) -> Pairing:
    """Pair learners by thread-rooted paths (frame- or SP-anchored stack slots).

    The opener yields ``((member, index), search)`` (default :func:`open_thread_member`;
    ``search`` None for a learner without thread registers). A learner without them, or
    unreadable, gives no slots and the reason (with none, the synthesizer's thread stage,
    ``engine.pointer_paths.any_threads``, does not run either).
    """
    from memdiver.engine.pointer_paths import ROOT_THREAD
    return _stage_pairing(learners, rows_of, opener or open_thread_member, is_cancelled,
                          roots="thread-rooted", needs="thread-rooted paths",
                          root_kind=ROOT_THREAD)


__all__ = ["AMBIGUOUS", "AMBIGUOUS_STATIC_ANCHOR", "DEFAULT_MAX_OPEN_LEARNERS",
           "PAIRING_POINTER_PATH", "PAIRING_RANK",
           "KeyNode", "LearnerPool", "NotHeapBounded", "Pairing", "PointerSlot",
           "key_forms", "learner_nodes", "open_bounded_member", "open_learner", "open_member",
           "open_thread_member", "pair_nodes", "pair_static_anchor_nodes", "pointer_pairing",
           "thread_pairing", "value_pairing", "windows_bounded_pairing"]
