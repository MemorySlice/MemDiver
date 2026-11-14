"""Sibling groups: several instances of one program inside ONE full memory image (plan S2).

A single image often holds several processes of the same binary (dropbear/sshd sessions,
gocryptfs mounts, forked workers). They can stand in for the N captures of the
differential. This module finds them; :mod:`memdiver.core.image.page_sharing` then
classifies their frames (T1 within the group).

* **Address-space dedup:** tasks sharing an ``mm`` are ONE member (threads, vfork/CLONE_VM
  children). The first pid in task-list order wins.
* **Identity:** the ELF build-id (``NT_GNU_BUILD_ID``) read through the process layer from
  the main executable's first mapped page (the VMA with the same ``vm_file`` as the VMA
  holding ``mm.start_code`` and ``vm_pgoff == 0``). Fallbacks, in order: the executable's
  path (name of the ``start_code`` VMA), then ``comm``. A member whose build-id page is not
  resident inherits the build-id another member with the same executable path proved. The
  inode is never used (overlayfs gives every container its own inode for one binary).
* **Grouping and shape:** :mod:`memdiver.vol3plugins.memdiver.sibling_shape`, the SAME
  pure rule set the stock-vol plugin ``memdiver.page_sharing`` runs in group mode: build-id
  borrowed from the exe path, pair relation ``same_exec``/``different_exec``/``conflict``
  from kernel evidence of fork lineage (``mm->exe_file``, shared ``anon_vma`` roots,
  ``AT_RANDOM``; :mod:`memdiver.vol3plugins.memdiver.sibling_evidence` reads it), family
  trees (ppid, shared ``struct file``, session, ``same_exec``; members without relatives
  pooled under ``family_root = None``), role hints (``listener`` listed but not analysed
  unless ``include_parent``), group shape ``forked``/``independent``/``mixed``/``conflict``
  /``single`` (singles are kept). Every pair's verdict and the evidence that decided it is
  reported (``SiblingGroup.pairs``).
* **Layout signature** ``(start_code, start_brk, start_stack, mmap_base)``: a diagnostic only
  (``layout_clusters``): with ASLR off every exec draws the same layout.

Pure grouping (:func:`group_siblings`) is separated from the vol3 walk
(:func:`collect_task_facts`) so it can be tested without an image.
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from memdiver.core.image.context import ImageContext
from memdiver.vol3plugins.memdiver import sibling_shape as rule

PAGE_SIZE = 4096
#: Bytes of a PT_NOTE segment read at most (build-id notes are tiny).
NOTE_READ_LIMIT = 4096
PT_NOTE = 4
NT_GNU_BUILD_ID = 3

ROLE_LISTENER = rule.ROLE_LISTENER
ROLE_INTERMEDIATE = rule.ROLE_INTERMEDIATE
ROLE_CHILD = rule.ROLE_CHILD
ROLE_STANDALONE = rule.ROLE_STANDALONE

SHAPE_FORKED = rule.FORKED
SHAPE_INDEPENDENT = rule.INDEPENDENT
SHAPE_MIXED = rule.MIXED
SHAPE_SINGLE = rule.SINGLE
SHAPE_CONFLICT = rule.CONFLICT

#: ELF class -> (phdr field formats, offsets) for e_phoff/e_phentsize/e_phnum and p_* fields.
_ELF_LAYOUT = {
    1: {"phoff": (0x1C, "I"), "phentsize": (0x2A, "H"), "phnum": (0x2C, "H"),
        "p_type": (0, "I"), "p_offset": (4, "I"), "p_filesz": (16, "I")},
    2: {"phoff": (0x20, "Q"), "phentsize": (0x36, "H"), "phnum": (0x38, "H"),
        "p_type": (0, "I"), "p_offset": (8, "Q"), "p_filesz": (32, "Q")},
}

#: Reads ``length`` bytes at a process VA; raises on an unreadable address.
Reader = Callable[[int, int], bytes]


@dataclass(frozen=True)
class TaskFacts:
    """What grouping needs to know about one address space."""

    pid: int
    ppid: int
    comm: str
    mm: int
    aslr: Tuple[int, int, int]           # (start_code, mmap_base, start_stack)
    exe_path: Optional[str] = None
    build_id: Optional[str] = None
    build_id_source: Optional[str] = None  # "elf_note" | "inferred_from_exe" | None
    build_id_error: Optional[str] = None
    start_brk: int = 0
    #: Kernel evidence of fork lineage (``None``: not read, e.g. a one-member identity).
    evidence: Optional[rule.Evidence] = None
    #: Script an interpreter process runs (``None``: not an interpreter / unreadable).
    script: Optional[str] = None

    @property
    def identity(self) -> Tuple[str, str]:
        return rule.identity(self.record)

    @property
    def layout(self) -> Tuple[int, int, int, int]:
        """(start_code, start_brk, start_stack, mmap_base): the shared rule's layout order."""
        start_code, mmap_base, start_stack = self.aslr
        return start_code, self.start_brk, start_stack, mmap_base

    @property
    def record(self) -> "rule.Record":
        return rule.Record(self.pid, self.ppid, self.comm, self.exe_path, self.build_id,
                           self.build_id_source, self.layout, self.evidence, self.script)


@dataclass(frozen=True)
class SiblingMember:
    facts: TaskFacts
    role: str
    analysed: bool


@dataclass
class SiblingGroup:
    identity_kind: str
    identity: str
    #: pid of the lineage root (``None``: the pooled standalone instances of the identity).
    family_root: Optional[int]
    members: List[SiblingMember]
    shape: str
    #: relation -> count over the analysed pairs (``same_exec``/``different_exec``/``conflict``).
    pair_shapes: Dict[str, int]
    #: analysed pids per distinct layout signature (a diagnostic).
    layout_clusters: List[List[int]]
    #: every member pair's verdict and the evidence that decided it.
    pairs: List[rule.PairVerdict] = field(default_factory=list)

    @property
    def analysis_pids(self) -> List[int]:
        return [m.facts.pid for m in self.members if m.analysed]


@dataclass
class SiblingDiscovery:
    groups: List[SiblingGroup]
    tasks_examined: int
    #: pid -> the pid whose ``mm`` it shares (dropped from grouping).
    same_address_space: Dict[int, int] = field(default_factory=dict)
    seconds: float = 0.0


# --- ELF build-id ---------------------------------------------------------------------------

def parse_build_id(read: Reader, base: int, mapped_len: int) -> Optional[str]:
    """The GNU build-id of the ELF image whose file offset 0 is mapped at ``base``.

    Only PT_NOTE segments that lie inside the first ``mapped_len`` bytes are read (they are
    in the first page on every common toolchain). ``None`` when the header is not ELF or no
    build-id note is found; a read error propagates.
    """
    header = read(base, 64)
    if header[:4] != b"\x7fELF" or header[4] not in _ELF_LAYOUT or header[5] not in (1, 2):
        return None
    layout = _ELF_LAYOUT[header[4]]
    endian = "<" if header[5] == 1 else ">"

    def field_of(blob: bytes, name: str, at: int = 0) -> int:
        offset, fmt = layout[name]
        return int(struct.unpack_from(endian + fmt, blob, at + offset)[0])

    phoff, phentsize, phnum = (field_of(header, k) for k in ("phoff", "phentsize", "phnum"))
    if not phnum or phoff + phentsize * phnum > mapped_len:
        return None
    table = read(base + phoff, phentsize * phnum)
    for index in range(phnum):
        at = index * phentsize
        if field_of(table, "p_type", at) != PT_NOTE:
            continue
        offset, size = field_of(table, "p_offset", at), field_of(table, "p_filesz", at)
        size = min(size, NOTE_READ_LIMIT, max(0, mapped_len - offset))
        if size <= 0:
            continue
        found = _gnu_build_id(read(base + offset, size), endian)
        if found:
            return found
    return None


def _gnu_build_id(notes: bytes, endian: str) -> Optional[str]:
    """Walk a note segment for ``NT_GNU_BUILD_ID`` with owner ``GNU``."""
    cursor = 0
    while cursor + 12 <= len(notes):
        namesz, descsz, kind = struct.unpack_from(endian + "III", notes, cursor)
        name_at = cursor + 12
        desc_at = name_at + _align4(namesz)
        end = desc_at + _align4(descsz)
        if end > len(notes) or namesz > len(notes):
            return None
        if kind == NT_GNU_BUILD_ID and notes[name_at:name_at + namesz] == b"GNU\x00" and descsz:
            return notes[desc_at:desc_at + descsz].hex()
        cursor = end
    return None


def _align4(value: int) -> int:
    return (value + 3) & ~3


# --- grouping: the shared rule set ---------------------------------------------------------

def fill_build_ids_from_exe(facts: Sequence[TaskFacts]) -> List[TaskFacts]:
    """:func:`sibling_shape.fill_build_ids` on :class:`TaskFacts`."""
    filled = rule.fill_build_ids(f.record for f in facts)
    return [replace(f, build_id=r.build_id, build_id_source=r.build_id_source)
            for f, r in zip(facts, filled)]


def group_siblings(facts: Iterable[TaskFacts], parents: Optional[Mapping[int, int]] = None,
                   *, min_members: int = 1, include_parent: bool = False,
                   split_families: bool = True,
                   shared_anon: Optional[rule.SharedAnon] = None) -> List[SiblingGroup]:
    """:func:`sibling_shape.group_siblings` over :class:`TaskFacts` (same groups, shapes and
    order as the plugin). ``parents`` is accepted for compatibility and unused: ppid lineage
    inside the group is all the rule uses, and it never decides a relation."""
    del parents
    facts = fill_build_ids_from_exe(list(facts))
    by_pid = {f.pid: f for f in facts}
    groups = rule.group_siblings([f.record for f in facts], include_parent=include_parent,
                                 split_families=split_families, min_members=min_members,
                                 shared_anon=shared_anon)
    return [SiblingGroup(g.identity_kind, g.identity, g.family_root,
                         [SiblingMember(by_pid[m.record.pid], m.role, m.analysed)
                          for m in g.members],
                         g.shape, dict(g.pair_counts), g.layout_clusters, list(g.pairs))
            for g in groups]


# --- the vol3 walk -------------------------------------------------------------------------

def discover_siblings(image_ctx: ImageContext, *, comm: Optional[str] = None,
                      min_members: int = 1, include_parent: bool = False,
                      split_families: bool = True) -> SiblingDiscovery:
    """Find the sibling groups of one image (see the module docstring)."""
    started = time.perf_counter()
    facts, _parents, duplicates, subjects = _walk_tasks(image_ctx, comm)
    groups = group_siblings(facts, min_members=min_members, include_parent=include_parent,
                            split_families=split_families,
                            shared_anon=_locked_shared_anon(image_ctx, subjects))
    return SiblingDiscovery(groups, len(facts) + len(duplicates), duplicates,
                            time.perf_counter() - started)


def collect_task_facts(image_ctx: ImageContext, *, comm: Optional[str] = None
                       ) -> Tuple[List[TaskFacts], Dict[int, int], Dict[int, int]]:
    """(facts per address space, pid -> ppid of every task, duplicate pid -> kept pid).

    Kernel threads (no ``mm``) are skipped; ``comm`` keeps only tasks with that name. The
    fork-lineage evidence is read for every member whose identity has another member.
    """
    facts, parents, duplicates, _subjects = _walk_tasks(image_ctx, comm)
    return facts, parents, duplicates


#: pid -> :class:`sibling_evidence.Subject` (task, process layer, VMAs) of every member.
Subjects = Dict[int, Any]


def _walk_tasks(image_ctx: ImageContext, comm: Optional[str]
                ) -> Tuple[List[TaskFacts], Dict[int, int], Dict[int, int], Subjects]:
    """One pass over the task list: each kept task's VMAs are walked and its process layer
    built ONCE (:class:`sibling_evidence.Subject`), then reused by the identity, the evidence
    and E3."""
    from volatility3.plugins.linux import pslist

    from memdiver.vol3plugins.memdiver.sibling_evidence import Subject, read_vmas
    facts: List[TaskFacts] = []
    parents: Dict[int, int] = {}
    seen_mm: Dict[int, int] = {}
    duplicates: Dict[int, int] = {}
    subjects: Subjects = {}
    with image_ctx.lock:  # vol3 contexts are not thread-safe
        for task in pslist.PsList.list_tasks(image_ctx.context, image_ctx.kernel.name):
            pid, ppid = int(task.tgid), int(task.get_parent_pid())
            parents[pid] = ppid
            mm = int(task.mm)
            if not mm or (comm is not None and _comm(task) != comm):
                continue
            if mm in seen_mm:
                duplicates[pid] = seen_mm[mm]
                continue
            seen_mm[mm] = pid
            subject = Subject(task, _process_layer(image_ctx, task), read_vmas(task))
            subjects[pid] = subject
            facts.append(_task_facts(image_ctx, task, pid, ppid, mm, subject.vmas,
                                     subject.layer))
        facts = _with_evidence(image_ctx, facts, subjects)
    return facts, parents, duplicates, subjects


def _with_evidence(image_ctx: ImageContext, facts: List[TaskFacts],
                   subjects: Subjects) -> List[TaskFacts]:
    """``facts`` with :mod:`sibling_evidence` read for the members that take part in a pair."""
    from memdiver.vol3plugins.memdiver import sibling_evidence
    found = sibling_evidence.collect_for(
        image_ctx.context, image_ctx.kernel.name, subjects,
        rule.pids_needing_evidence(f.record for f in facts), "image.siblings")
    return [replace(f, evidence=found[f.pid]) if f.pid in found else f for f in facts]


def _process_layer(image_ctx: ImageContext, task: Any) -> Optional[Any]:
    try:
        return image_ctx.context.layers[task.add_process_layer()]
    except Exception:  # noqa: BLE001 - no process layer: no build-id, AT_RANDOM or E3
        return None


def _locked_shared_anon(image_ctx: ImageContext, subjects: Subjects) -> rule.SharedAnon:
    """E3 (shared anonymous frames), built and read under the image lock on first use; it
    reuses the walk's process layers and VMAs."""
    from memdiver.vol3plugins.memdiver import frames, sibling_evidence
    probe: List[Any] = []

    def shared_anon(pid_a: int, pid_b: int) -> Optional[int]:
        with image_ctx.lock:
            if not probe:
                kernel = image_ctx.kernel
                probe.append(sibling_evidence.shared_anon_for_tasks(
                    image_ctx.context, kernel.name, subjects,
                    frames.zero_page_pfns(image_ctx.context, kernel)))
            return probe[0](pid_a, pid_b)
    return shared_anon


def _comm(task: Any) -> str:
    return str(task.comm.cast("string", max_length=16, errors="replace"))


def _task_facts(image_ctx: ImageContext, task: Any, pid: int, ppid: int, mm: int,
                vmas: Optional[List[Any]] = None, layer: Optional[Any] = None) -> TaskFacts:
    """``vmas``/``layer``: the task's VMAs and process layer when already read."""
    mm_obj = task.mm
    aslr = (int(mm_obj.start_code), int(mm_obj.mmap_base), int(mm_obj.start_stack))
    text_vma, header_vma = _exe_vmas(mm_obj, vmas)
    exe_path = _exe_path(image_ctx, text_vma, task)
    build_id, error = _read_build_id(image_ctx, task, header_vma, layer)
    comm = _comm(task)
    script = _read_script(task, layer, exe_path, comm)
    return TaskFacts(pid, ppid, comm, mm, aslr, exe_path, build_id,
                     "elf_note" if build_id else None, error, _int_field(mm_obj, "start_brk"),
                     script=script)


def _read_script(task: Any, layer: Optional[Any], exe_path: Optional[str], comm: str
                 ) -> Optional[str]:
    from memdiver.vol3plugins.memdiver import sibling_evidence
    return sibling_evidence.read_script(task, layer, exe_path, comm)


def _exe_vmas(mm_obj: Any, vmas: Optional[List[Any]] = None
              ) -> Tuple[Optional[Any], Optional[Any]]:
    """(VMA holding ``start_code``, the same file's VMA at file offset 0) among ``vmas``
    (default: the ``mm``'s VMA list)."""
    start_code = int(mm_obj.start_code)
    vmas = list(mm_obj.get_vma_iter()) if vmas is None else vmas
    text = next((v for v in vmas if int(v.vm_start) <= start_code < int(v.vm_end)), None)
    file_ptr = _int_field(text, "vm_file")
    if not file_ptr:
        return text, None
    header = next((v for v in vmas if _int_field(v, "vm_file") == file_ptr
                   and _int_field(v, "vm_pgoff") == 0), None)
    return text, header


def _int_field(obj: Any, name: str) -> int:
    """``int(obj.<name>)``; 0 for a missing object or an unreadable field."""
    if obj is None:
        return 0
    try:
        return int(getattr(obj, name))
    except Exception:  # noqa: BLE001 - an unreadable field reads as "absent"
        return 0


def _exe_path(image_ctx: ImageContext, vma: Optional[Any], task: Any) -> Optional[str]:
    from memdiver.core.image.adapters import UNRESOLVED_NAME, _vma_name
    if not _int_field(vma, "vm_file"):
        return None
    name = _vma_name(image_ctx, vma, task)
    return name if name and name != UNRESOLVED_NAME else None


def _read_build_id(image_ctx: ImageContext, task: Any, header_vma: Optional[Any],
                   layer: Optional[Any] = None) -> Tuple[Optional[str], Optional[str]]:
    """(build-id, why it is missing) read through the process ``layer`` (default: built)."""
    if header_vma is None:
        return None, "no file-backed VMA at offset 0 for the executable"
    try:
        if layer is None:
            layer = image_ctx.context.layers[task.add_process_layer()]
        start, end = int(header_vma.vm_start), int(header_vma.vm_end)
        found = parse_build_id(lambda va, n: layer.read(va, n, pad=False), start, end - start)
    except Exception as exc:  # noqa: BLE001 - a non-resident header page is normal
        return None, f"header page unreadable: {type(exc).__name__}"
    return found, None if found else "no NT_GNU_BUILD_ID note"


__all__ = ["SiblingDiscovery", "SiblingGroup", "SiblingMember", "TaskFacts",
           "collect_task_facts", "discover_siblings", "fill_build_ids_from_exe",
           "group_siblings", "parse_build_id"]
