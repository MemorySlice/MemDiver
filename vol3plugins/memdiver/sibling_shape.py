"""Sibling groups and their shape: the ONE rule set of ``memdiver.page_sharing --group`` and
MemDiver's ``image.siblings`` (pure functions on plain records, no image access).

Several processes of one program inside ONE memory image can stand in for the N captures of
the differential. This module decides which processes belong together and whether they were
``fork()``-ed from one ``execve()`` (one ASLR draw, shared copy-on-write pages) or exec'd
separately. The kernel evidence it decides from is read by :mod:`.sibling_evidence`.

**Identity** (who is "the same program"): the ELF build-id, else the executable path, else
the comm. A member whose build-id could not be read borrows it from its executable path when
exactly one build-id is known for that path (an upgraded binary on disk would otherwise
merge two builds).

**Pair relation** (kernel evidence of fork lineage, measured on 163 real pairs):

``E5`` ``mm->exe_file``: ``fork()`` copies the pointer, every ``execve()`` opens the file
anew. ``E2`` ``vma->anon_vma->root``: a forked child's anonymous VMAs hang under the
parent's root; a fresh exec starts new roots. Each decides every measured pair alone.
``E1`` the 16 ``AT_RANDOM`` bytes (``mm->saved_auxv``): drawn per exec, copied by fork; an
all-zero value is NO evidence (the Go runtime wipes it). ``E3`` anonymous frames
(``PageAnon``; never KSM, never the zero page) mapped by both at the same VA: positive-only,
consulted only when E5, E2 and E1 say nothing. ``E4`` a shared ``struct file`` in the fd
tables: also inherited ACROSS an exec (a log fd), so it only links the family tree.

* ``same_exec`` when E5 is equal or E2 shares a root (E1 equal confirms);
* ``different_exec`` when E5 differs and E2 is disjoint (either alone when the other is
  unreadable);
* ``conflict`` when they disagree (E5 equal but E2 disjoint, or the reverse, or E1 against
  both): reported, never silently resolved;
* without E5/E2: E1 decides, then E3 (positive only); with NO evidence at all the pair is
  ``different_exec`` (``decided_by = "none"``).

ppid never decides a relation (a reparented forked child has ppid 1; a re-exec'd OpenSSH
monitor is a child of its listener).

**Families**: one identity can run as several process trees. Members are linked by ppid,
by a shared ``struct file`` (E4), by a shared session id and by a ``same_exec`` relation;
each connected tree is one group (``family_root`` = its lowest-pid root), the members
without any relative are pooled into one group (``family_root = None``).

**Roles** (from ppid inside the group): ``listener`` (has member children, parent not a
member), ``intermediate`` (both), ``child``, ``standalone``. The listener is listed but
left out of the shape unless ``include_parent``.

**Group shape** over the analysed members: every pair ``same_exec`` -> ``forked``; none ->
``independent``; both -> ``mixed``; any ``conflict`` -> ``conflict``; fewer than two
analysed members -> ``single`` (the group is kept, not dropped).

The layout signature (``start_code``, ``start_brk``, ``start_stack``, ``mmap_base``) is a
diagnostic only (``layout_clusters``): with ASLR off every exec draws the same layout.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only;
this module needs the standard library only and runs on Python 3.8.
"""
import collections
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

SAME_EXEC, DIFFERENT_EXEC, CONFLICT = "same_exec", "different_exec", "conflict"
#: Group shapes; a group with a conflicting pair has shape :data:`CONFLICT`.
FORKED, INDEPENDENT, MIXED, SINGLE = "forked", "independent", "mixed", "single"
ROLE_LISTENER, ROLE_INTERMEDIATE = "listener", "intermediate"
ROLE_CHILD, ROLE_STANDALONE = "child", "standalone"
SAME, DIFF = "same", "diff"
#: Decided-by label when no evidence exists for a pair.
NO_EVIDENCE = "none"
#: Session ids that never link a family (0: unreadable / kernel, 1: init's session).
UNLINKED_SIDS = (0, 1)
AT_RANDOM_HEX = 32

#: Kernel evidence of one address space (any field ``None`` = not readable).
#: ``exe_file`` int; ``anon_vma_roots`` frozenset of ints; ``at_random`` hex string;
#: ``files`` frozenset of ``struct file`` pointers; ``sid``, exec ids ints.
Evidence = collections.namedtuple(
    "Evidence", "exe_file anon_vma_roots at_random files sid self_exec_id parent_exec_id")
Evidence.__new__.__defaults__ = (None,) * len(Evidence._fields)

#: One address space as the rule sees it. ``layout`` = (start_code, start_brk, start_stack,
#: mmap_base) or ``None``; ``evidence`` an :data:`Evidence` or ``None``.
Record = collections.namedtuple(
    "Record", "pid ppid comm exe_path build_id build_id_source layout evidence")
Record.__new__.__defaults__ = (None, None, None, None, None)

#: The relation of members ``a < b`` and the evidence values behind it (``e1``/``e2``/``e5``:
#: ``"same"``/``"diff"``/``None``; ``e3``: shared anonymous frames or ``None`` = not
#: consulted; ``e4``: shared ``struct file`` count or ``None``). ``decided_by`` names the
#: evidence that decided (``"E5+E2"``, ``"E1"``, ``"E3"``, ``"none"``) or, for a conflict,
#: the disagreement (``"E5=same,E2=diff"``).
PairVerdict = collections.namedtuple("PairVerdict", "a b relation decided_by e1 e2 e3 e4 e5")

Member = collections.namedtuple("Member", "record role analysed")

#: ``pair_counts``: relation -> count over the ANALYSED pairs (they decide ``shape``);
#: ``pairs``: every member pair of the group (audit); ``layout_clusters``: analysed pids
#: per distinct layout (diagnostic).
Group = collections.namedtuple(
    "Group", "identity_kind identity family_root members shape pair_counts pairs "
             "layout_clusters")

#: ``shared_anon(pid_a, pid_b)`` -> count of shared anonymous frames at the same VA, or None.
SharedAnon = Callable[[int, int], Optional[int]]


# --- identity -------------------------------------------------------------------------------

def identity(record: Record) -> Tuple[str, str]:
    """(kind, value): build-id, else executable path, else comm."""
    if record.build_id:
        return "build_id", record.build_id
    if record.exe_path:
        return "exe_path", record.exe_path
    return "comm", record.comm or ""


def fill_build_ids(records: Iterable[Record]) -> List[Record]:
    """Missing build-ids borrowed from the executable path when exactly one is known for it."""
    records = list(records)
    by_path = {}  # type: Dict[str, set]
    for record in records:
        if record.build_id and record.exe_path:
            by_path.setdefault(record.exe_path, set()).add(record.build_id)
    out = []
    for record in records:
        known = by_path.get(record.exe_path or "", set())
        if not record.build_id and len(known) == 1:
            record = record._replace(build_id=next(iter(known)),
                                     build_id_source="inferred_from_exe")
        out.append(record)
    return out


def by_identity(records: Iterable[Record]) -> "collections.OrderedDict":
    """identity -> records (first-seen order), after :func:`fill_build_ids`."""
    groups = collections.OrderedDict()  # type: Dict[Tuple[str, str], List[Record]]
    for record in fill_build_ids(records):
        groups.setdefault(identity(record), []).append(record)
    return groups


def pids_needing_evidence(records: Iterable[Record]) -> List[int]:
    """Members whose identity has another member: only they take part in a pair."""
    return [r.pid for items in by_identity(records).values() if len(items) > 1 for r in items]


# --- pair relation --------------------------------------------------------------------------

def _evidence(record: Record) -> Evidence:
    return record.evidence if record.evidence is not None else Evidence()


def compare_exe_file(a: Evidence, b: Evidence) -> Optional[str]:
    if not a.exe_file or not b.exe_file:
        return None
    return SAME if a.exe_file == b.exe_file else DIFF


def compare_anon_vma_roots(a: Evidence, b: Evidence) -> Optional[str]:
    if not a.anon_vma_roots or not b.anon_vma_roots:
        return None
    return SAME if set(a.anon_vma_roots) & set(b.anon_vma_roots) else DIFF


def at_random_is_evidence(value: Optional[str]) -> bool:
    """16 bytes, not all zero (the Go runtime zeroes its copy)."""
    return bool(value) and len(value) == AT_RANDOM_HEX and set(value.lower()) != {"0"}


def compare_at_random(a: Evidence, b: Evidence) -> Optional[str]:
    if not at_random_is_evidence(a.at_random) or not at_random_is_evidence(b.at_random):
        return None
    return SAME if a.at_random.lower() == b.at_random.lower() else DIFF


def shared_files(a: Evidence, b: Evidence) -> Optional[int]:
    if not a.files or not b.files:
        return None
    return len(set(a.files) & set(b.files))


def pair_relation(a: Record, b: Record, shared_anon: Optional[SharedAnon] = None
                  ) -> PairVerdict:
    """The relation of one member pair (see the module docstring)."""
    if a.pid > b.pid:
        a, b = b, a
    ea, eb = _evidence(a), _evidence(b)
    e5, e2, e1 = compare_exe_file(ea, eb), compare_anon_vma_roots(ea, eb), compare_at_random(ea, eb)
    e4 = shared_files(ea, eb)
    votes = (("E5", e5), ("E2", e2))
    same = [name for name, value in votes if value == SAME]
    diff = [name for name, value in votes if value == DIFF]
    relation, decided_by = _decide(same, diff, e1)
    e3 = None
    if relation is None:
        e3 = shared_anon(a.pid, b.pid) if shared_anon is not None else None
        relation, decided_by = (SAME_EXEC, "E3") if e3 else (DIFFERENT_EXEC, NO_EVIDENCE)
    return PairVerdict(a.pid, b.pid, relation, decided_by, e1, e2, e3, e4, e5)


def _decide(same: List[str], diff: List[str], e1: Optional[str]):
    """(relation, decided_by) from E5/E2 votes and E1; relation None = undecided."""
    if same and diff:
        return CONFLICT, "%s=same,%s=diff" % ("+".join(same), "+".join(diff))
    if same:
        if e1 == DIFF:
            return CONFLICT, "%s=same,E1=diff" % "+".join(same)
        return SAME_EXEC, "+".join(same)
    if diff:
        if e1 == SAME:
            return CONFLICT, "%s=diff,E1=same" % "+".join(diff)
        return DIFFERENT_EXEC, "+".join(diff)
    if e1 is not None:
        return (SAME_EXEC if e1 == SAME else DIFFERENT_EXEC), "E1"
    return None, None


def pair_verdicts(records: Sequence[Record], shared_anon: Optional[SharedAnon] = None
                  ) -> Dict[Tuple[int, int], PairVerdict]:
    """(low pid, high pid) -> verdict for every pair of ``records``."""
    out = {}
    for i, a in enumerate(records):
        for b in records[i + 1:]:
            verdict = pair_relation(a, b, shared_anon)
            out[(verdict.a, verdict.b)] = verdict
    return out


# --- families, roles, shape -----------------------------------------------------------------

def _linked(a: Record, b: Record, verdict: Optional[PairVerdict]) -> bool:
    if a.ppid == b.pid or b.ppid == a.pid:
        return True
    sid_a, sid_b = _evidence(a).sid, _evidence(b).sid
    if sid_a is not None and sid_a == sid_b and sid_a not in UNLINKED_SIDS:
        return True
    return verdict is not None and (bool(verdict.e4) or verdict.relation == SAME_EXEC)


def lineage_families(records: Sequence[Record],
                     verdicts: Dict[Tuple[int, int], PairVerdict]
                     ) -> List[Tuple[Optional[int], List[Record]]]:
    """Connected family trees ``(root pid, members)``; members without any relative are
    pooled under root ``None`` (last)."""
    parent = {r.pid: r.pid for r in records}

    def find(pid: int) -> int:
        while parent[pid] != pid:
            parent[pid] = parent[parent[pid]]
            pid = parent[pid]
        return pid

    for i, a in enumerate(records):
        for b in records[i + 1:]:
            if _linked(a, b, verdicts.get((min(a.pid, b.pid), max(a.pid, b.pid)))):
                parent[find(a.pid)] = find(b.pid)
    trees = collections.OrderedDict()  # type: Dict[int, List[Record]]
    for record in sorted(records, key=lambda r: r.pid):
        trees.setdefault(find(record.pid), []).append(record)
    families = []  # type: List[Tuple[Optional[int], List[Record]]]
    pooled = []  # type: List[Record]
    for members in trees.values():
        if len(members) == 1:
            pooled.extend(members)
        else:
            families.append((_family_root(members), members))
    if pooled:
        families.append((None, pooled))
    return families


def _family_root(members: Sequence[Record]) -> int:
    pids = set(r.pid for r in members)
    roots = [r.pid for r in members if r.ppid not in pids]
    return min(roots) if roots else min(pids)


def member_roles(records: Sequence[Record]) -> Dict[int, str]:
    """Role hint of every member from the ppid lineage INSIDE the group."""
    pids = set(r.pid for r in records)
    with_children = set(r.ppid for r in records if r.ppid in pids and r.ppid != r.pid)
    roles = {}
    for record in records:
        has_children, has_parent = record.pid in with_children, record.ppid in pids
        if has_children:
            roles[record.pid] = ROLE_INTERMEDIATE if has_parent else ROLE_LISTENER
        else:
            roles[record.pid] = ROLE_CHILD if has_parent else ROLE_STANDALONE
    return roles


def group_shape(relations: Iterable[str], analysed: int) -> str:
    """Shape from the relations of the analysed pairs (``analysed`` = member count)."""
    if analysed < 2:
        return SINGLE
    kinds = set(relations)
    if CONFLICT in kinds:
        return CONFLICT
    if kinds == {SAME_EXEC}:
        return FORKED
    if kinds == {DIFFERENT_EXEC}:
        return INDEPENDENT
    return MIXED


def layout_clusters(records: Iterable[Record]) -> List[List[int]]:
    """pids per distinct layout signature, first seen first (a diagnostic)."""
    clusters = collections.OrderedDict()  # type: Dict[Any, List[int]]
    for record in records:
        clusters.setdefault(record.layout, []).append(record.pid)
    return list(clusters.values())


def layout_labels(records: Iterable[Record]) -> Dict[int, str]:
    """pid -> ``"L<n>"``: members with one layout share a label (first cluster = L1)."""
    labels = {}
    for number, cluster in enumerate(layout_clusters(records), start=1):
        for pid in cluster:
            labels[pid] = "L%d" % number
    return labels


def describe_group(kind: str, ident: str, root: Optional[int], records: Sequence[Record],
                   verdicts: Dict[Tuple[int, int], PairVerdict],
                   include_parent: bool = False) -> Group:
    """Roles, analysed set, pairs and shape of one group of ``records``."""
    records = sorted(records, key=lambda r: r.pid)
    roles = member_roles(records)
    members = [Member(r, roles[r.pid], include_parent or roles[r.pid] != ROLE_LISTENER)
               for r in records]
    analysed = set(m.record.pid for m in members if m.analysed)
    pairs = [verdicts[(a.pid, b.pid)] for i, a in enumerate(records) for b in records[i + 1:]
             if (a.pid, b.pid) in verdicts]
    in_shape = [p for p in pairs if p.a in analysed and p.b in analysed]
    counts = collections.Counter(p.relation for p in in_shape)
    return Group(kind, ident, root, members, group_shape(counts, len(analysed)), dict(counts),
                 pairs, layout_clusters(m.record for m in members if m.analysed))


def group_siblings(records: Iterable[Record], include_parent: bool = False,
                   split_families: bool = True, min_members: int = 1,
                   shared_anon: Optional[SharedAnon] = None) -> List[Group]:
    """Group address spaces by identity and family; keep groups with >= ``min_members``
    analysed members. Groups come largest first, then by identity and family root."""
    groups = []
    for (kind, ident), items in by_identity(records).items():
        items = sorted(items, key=lambda r: r.pid)
        verdicts = pair_verdicts(items, shared_anon)
        families = lineage_families(items, verdicts) if split_families else [(None, items)]
        groups.extend(describe_group(kind, ident, root, members, verdicts, include_parent)
                      for root, members in families)
    kept = [g for g in groups if sum(1 for m in g.members if m.analysed) >= max(1, min_members)]
    return sorted(kept, key=lambda g: (-len(g.members), g.identity, g.family_root or 0))


def describe_selection(records: Iterable[Record], include_parent: bool = False,
                       shared_anon: Optional[SharedAnon] = None) -> Group:
    """The whole selection as one group (no identity split)."""
    records = sorted(fill_build_ids(records), key=lambda r: r.pid)
    return describe_group("selection", "", None, records, pair_verdicts(records, shared_anon),
                          include_parent)


def verdict_row(verdict: PairVerdict) -> Dict[str, Any]:
    """A plain-JSON view of one verdict (both hosts' audit output)."""
    return {"a": verdict.a, "b": verdict.b, "relation": verdict.relation,
            "decided_by": verdict.decided_by,
            "evidence": {"E1": verdict.e1, "E2": verdict.e2, "E3": verdict.e3,
                         "E4": verdict.e4, "E5": verdict.e5}}
