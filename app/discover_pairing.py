"""Pointer-path pairing: the key slots of a blind run when the differential cannot pair them.

``tools_discover.key_slots`` names a slot by the differential region a proven key sits in
(rank + offset): "the same key" in two members is the key at the same place of the same
region. That fails where the differential cannot line the members' objects up -- a Windows
minidump slice has no heap MemDiver parses, so the key of one process lands in a different
region (or in none) than the same key of the next. A module-rooted pointer path does not
depend on where the object is: ``module + root -> hops -> key + final`` is the same in every
process of one build, which is exactly what a synthesized plugin's ``pointer_path`` locator
relies on.

Rule (the synthesis fallback, used only when rank pairing gives no entry):

* every learner's distinct proven keys (``tools_discover._keys_of``, low-entropy rows left
  out, one node per distinct key; an AES key and its 32-bit-word-swapped form -- the bytes a
  keyscan schedule stores and the bytes the cipher context holds -- are one key) get their
  module-rooted pointer paths, the search the synthesis runs
  (:func:`memdiver.engine.pointer_paths.paths_to_key` on
  :func:`~memdiver.engine.pointer_alignment.member_from_source`, defaults), each path
  remembering which form it reaches;
* two keys of the same length and key kind are the same slot iff they share >= 1 identical
  path (module basename + root offset, hop offsets, final offset, key length); slots are the
  connected components of that relation (union across learners);
* a component holding exactly one key of EVERY learner is a slot (its keys, for the
  synthesis, in the form its shortest common path reaches); a component missing a learner
  is left out; a component holding two keys of one learner is split by the paths
  common to every learner: each names one key per learner, and a tuple of keys is a slot
  when more such paths name it than any other tuple holding one of its keys (with a 0x800
  window, a heap coincidence links two unrelated keys by one path, the true pair by
  hundreds); whatever no path tells apart is refused (:data:`AMBIGUOUS`).

Windows precedence (:func:`windows_bounded_pairing`, run by ``tools_discover`` first when
EVERY learner is a Windows minidump ``.msl`` whose segment / NT heap parses): the same rule
over the heap's real blocks, first with module-rooted paths, then with value-rooted paths
(static-data anchors, ``engine.pointer_paths.ValueRootedPath``); only when both name no slot
does the window pairing above run. A static anchor typically reaches BOTH directions' keys of
one cipher alike, so a component in which every learner holds the same number of keys and
some path reaches every one of them is ONE slot (its other keys are ``peers``); unequal
counts are refused (:data:`AMBIGUOUS_STATIC_ANCHOR`). Every other input pairs as before.

No ground truth, no key bytes in the summary (``key_id`` / fingerprint only).
"""

from __future__ import annotations

import time
from collections import Counter
from contextlib import contextmanager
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
        """The key as *path* reaches it (the row's own bytes without a path)."""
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
        """One key per learner, in the form the shortest common path reaches."""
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
    """The pointer-path slots of the learners, what was refused / left out, and why."""

    slots: List[PointerSlot]
    refused: List[Dict[str, Any]]
    left_out: List[str]
    info: Dict[str, Any]

    def summary(self) -> Dict[str, Any]:
        return {"slots": [s.summary() for s in self.slots], "refused": self.refused,
                "left_out": self.left_out, **self.info}


# --------------------------------------------------------------------------- nodes


@contextmanager
def _opened(path: str, member_factory: Callable[[Any], Any]) -> Iterator[Tuple[Any, Any]]:
    """The *member_factory* member of the source at *path* and its pointer index, the
    source open while in use."""
    from memdiver.core.dump_source import open_dump
    from memdiver.engine.pointer_paths import IndexedMember

    with open_dump(Path(path)) as source:
        indexed = IndexedMember.of(member_factory(source))
        yield indexed.member, indexed.index


@contextmanager
def open_member(pid: int, path: str) -> Iterator[Tuple[Any, Any]]:
    """The learner's :class:`Member` and pointer index, the source open while in use."""
    from memdiver.engine.pointer_alignment import member_from_source

    with _opened(path, member_from_source) as opened:
        yield opened


def key_forms(row: Mapping[str, Any]) -> Tuple[bytes, ...]:
    """The row's key, and for an AES proof also its 32-bit-word-swapped form (keyscan keeps
    a schedule's stored bytes; the cipher context holds the natural ones, or vice versa)."""
    key = bytes(row["_key"])
    if "aes" not in str(row.get("chain") or "") or len(key) % 4:
        return (key,)
    from memdiver.vol3plugins.linux.secrets.aes import swap_words
    swapped = swap_words(key)
    return (key,) if swapped == key else (key, swapped)


def learner_nodes(learner: int, member: Mapping[str, Any],
                  rows: Sequence[Mapping[str, Any]]) -> List[KeyNode]:
    """One node per distinct key of *rows* (first row wins; a key's other form is the same
    key), low-entropy keys left out."""
    nodes: Dict[bytes, KeyNode] = {}
    for row in rows:
        forms = key_forms(row)
        if not row.get("low_entropy") and not any(form in nodes for form in forms):
            node = KeyNode(learner, int(member["pid"]), row)
            nodes.update({form: node for form in forms})
    return list({id(node): node for node in nodes.values()}.values())


def _with_paths(nodes: Sequence[KeyNode], opened: Tuple[Any, Any],
                search: Optional[Callable[..., Any]] = None) -> None:
    """Every path *search* (default ``engine.pointer_paths.paths_to_key``) finds to each
    form of each node's key in the opened learner, remembering which form it reaches."""
    from memdiver.engine.pointer_paths import paths_to_key
    member, index = opened
    for node in nodes:
        for form in key_forms(node.row):
            for path in (search or paths_to_key)(member, form, index=index).paths:
                node.paths.setdefault(path.signature, path)
                node.form_of.setdefault(path.signature, form)


def collect_nodes(learners: Sequence[Mapping[str, Any]], rows_of: Callable[[Any], Sequence[Any]],
                  opener: Optional[MemberOpener] = None,
                  is_cancelled: Optional[Callable[[], bool]] = None
                  ) -> Tuple[List[KeyNode], List[str]]:
    """Every learner's key nodes with their paths, and the learners that could not be read
    (*opener* default :func:`open_member`)."""
    from memdiver.engine.pointer_paths import search_each_source
    unreadable: List[str] = []

    def learner(item: Tuple[int, Mapping[str, Any]], _key: Any) -> List[KeyNode]:
        index, member = item
        mine = learner_nodes(index, member, rows_of(member))
        try:
            with (opener or open_member)(int(member["pid"]), str(member["path"])) as opened:
                _with_paths(mine, opened)
        except (OSError, ValueError) as exc:
            unreadable.append("%s: %s" % (member["pid"], exc))
        return mine
    per_learner = search_each_source(list(enumerate(learners)), [None] * len(learners),
                                     learner, is_cancelled)
    return [node for mine in per_learner for node in mine], unreadable


# --------------------------------------------------------------------------- slots


def _components(nodes: Sequence[KeyNode]) -> List[List[KeyNode]]:
    """Connected components of "same length + kind and >= 1 identical path"."""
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
    """Shortest first (``engine.pointer_paths``' own order of learned paths)."""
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
    """Slots from the paths every learner shares inside *component*, and the rest.

    Each path held by one key of every learner names a tuple of keys (one per learner). A
    tuple is a slot when, for each of its keys, more paths name it than any other tuple
    holding that key: the true pairing shares hundreds of paths where a heap coincidence
    shares one. A tie leaves the keys to the refusal."""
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
    """*counts* without one occurrence of *one* (the tuple itself)."""
    rest = list(counts)
    rest.remove(one)
    return rest


def _ambiguous(component: Sequence[KeyNode], rest: Sequence[KeyNode]) -> Dict[str, Any]:
    """The named refusal of the keys of *component* that no common path separated."""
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
    """``(slots, refused, left_out)`` of the learners' key nodes: per component, one slot
    when it holds exactly one key per learner, else (*interchangeable*) ONE slot when the
    common paths reach every key alike (:func:`_interchangeable`), else the slots the common
    paths split out, the rest refused by *refusal(component, rest)*."""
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
    """``(slots, refused, left_out)`` of the learners' key nodes (module docstring rule)."""
    return _pair(nodes, learners)


def pointer_pairing(learners: Sequence[Mapping[str, Any]],
                    rows_of: Callable[[Any], Sequence[Any]], *,
                    opener: Optional[MemberOpener] = None,
                    is_cancelled: Optional[Callable[[], bool]] = None) -> Pairing:
    """The learners' pointer-path slots (module docstring). *rows_of(member)* gives a
    learner's distinct proven key rows (with ``_key``, ``key_kind``, ``key_id``); *opener*
    (default :func:`open_member`) opens a learner's memory."""
    started = time.perf_counter()
    nodes, unreadable = collect_nodes(learners, rows_of, opener, is_cancelled)
    slots, refused, left_out = pair_nodes(nodes, len(learners)) if not unreadable \
        else ([], [], [])
    per_pid = Counter(n.pid for n in nodes)
    info: Dict[str, Any] = {
        "keys": {str(m["pid"]): per_pid[int(m["pid"])] for m in learners},
        "keys_with_paths": sum(1 for n in nodes if n.paths),
        "seconds": round(time.perf_counter() - started, 3)}
    if unreadable:
        info["reason"] = "pointer paths need every learner's memory: " + "; ".join(unreadable)
    elif not slots:
        info["reason"] = ("no proven key shares a module-rooted pointer path with a key of "
                          "every other learner")
    return Pairing(slots, refused, left_out, info)


# --------------------------------------------------------------------------- Windows


#: A static-anchor component whose learners hold different numbers of keys.
AMBIGUOUS_STATIC_ANCHOR = "discover.ambiguous_static_anchor"
#: The Windows precedence's heap-bounded stages, in order (``engine.pointer_paths`` root
#: kinds). Deliberately no thread stage: a discover pairing keys every proven key by its
#: paths per learner, and thread-rooted pairing is not proven on the Windows matrix (the
#: synthesis' recipe still tries thread roots per label, ``engine.pointer_paths``).
BOUNDED_STAGES = ("module", "value")


class NotHeapBounded(Exception):
    """A learner is no Windows minidump whose heap parses: the precedence does not apply."""


def _heap_bounded_member(source: Any) -> Any:
    from memdiver.engine.pointer_alignment import windows_heap_bounded_member

    member = windows_heap_bounded_member(source)
    if member is None:
        raise NotHeapBounded(getattr(source, "path", ""))
    return member


@contextmanager
def open_bounded_member(pid: int, path: str) -> Iterator[Tuple[Any, Any]]:
    """The learner's heap-bounded Windows member and index (:class:`NotHeapBounded` else)."""
    with _opened(path, _heap_bounded_member) as opened:
        yield opened


def _stage_search(stage: str) -> Callable[..., Any]:
    from memdiver.engine.pointer_paths import ROOT_MODULE, paths_to_key, value_rooted_paths_to_key
    return paths_to_key if stage == ROOT_MODULE else value_rooted_paths_to_key


def _bounded_nodes(learners: Sequence[Mapping[str, Any]],
                   rows_of: Callable[[Any], Sequence[Any]], opener: MemberOpener,
                   is_cancelled: Optional[Callable[[], bool]]) -> Dict[str, List[KeyNode]]:
    """``{stage: nodes}``: every learner's keys with their heap-bounded paths of each stage
    (each learner opened once). Raises :class:`NotHeapBounded` / ``OSError`` / ``ValueError``."""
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
    """ONE slot for a component in which every learner holds the same number of keys and
    some path reaches EVERY key of it (a static anchor shared by both directions' keys):
    the first key of each learner (by ``key_id``) learns, the others are its peers."""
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
    """:func:`pair_nodes`, except that a component the static anchor reaches alike in every
    learner is ONE slot (:func:`_interchangeable`) and one whose learners hold different
    numbers of linked keys is refused (:data:`AMBIGUOUS_STATIC_ANCHOR`)."""
    return _pair(nodes, learners, interchangeable=True, refusal=_ambiguous_anchor)


def windows_bounded_pairing(learners: Sequence[Mapping[str, Any]],
                            rows_of: Callable[[Any], Sequence[Any]], *,
                            opener: Optional[MemberOpener] = None,
                            is_cancelled: Optional[Callable[[], bool]] = None
                            ) -> Optional[Pairing]:
    """The Windows precedence before :func:`pointer_pairing`'s window paths: pairing by
    heap-bounded module-rooted paths, else by heap-bounded value-rooted paths (static-data
    anchors, :func:`pair_static_anchor_nodes`). ``None`` when not every learner is a Windows
    minidump whose heap parses (the caller pairs exactly as before); a :class:`Pairing`
    without slots names why both stages failed (``info["reason"]``)."""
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


__all__ = ["AMBIGUOUS", "AMBIGUOUS_STATIC_ANCHOR", "PAIRING_POINTER_PATH", "PAIRING_RANK",
           "KeyNode", "NotHeapBounded", "Pairing", "PointerSlot", "key_forms", "learner_nodes",
           "open_bounded_member", "open_member", "pair_nodes", "pair_static_anchor_nodes",
           "pointer_pairing", "windows_bounded_pairing"]
