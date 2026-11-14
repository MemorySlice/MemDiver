"""Fork-lineage evidence of one process, read from a Linux image (both sibling hosts call it).

``memdiver.page_sharing --group`` and MemDiver's ``image.siblings`` read the evidence of
:mod:`.sibling_shape` here, so both feed the one rule the same facts:

* ``E5`` ``mm->exe_file`` (pointer value);
* ``E2`` ``vma->anon_vma->root`` of every VMA with an ``anon_vma`` (a set of pointers);
* ``E1`` the 16 ``AT_RANDOM`` bytes: the ``AT_RANDOM`` entry of ``mm->saved_auxv`` points
  into the user stack, read through the process layer (hex);
* ``E4`` the ``struct file`` pointers of the fd table (``files->fdt->fd[0..max_fds)``);
* the session id (``signal->pids[PIDTYPE_SID]->numbers[0].nr``) and
  ``self_exec_id``/``parent_exec_id`` (diagnostics; the session links a family tree);
* ``E3`` (lazy, :class:`SharedAnonFrames`): anonymous frames both processes map at the same
  VA whose ``struct page`` says ``PageAnon`` (``page->mapping & 3 == 1``; KSM pages are
  ``3``) and that are not the zero page.

Every field reads as ``None`` when the kernel structure is unreadable; one unreadable VMA
(e.g. a smashed maple node) ends the VMA list there, keeping what was read
(:func:`read_vmas`). Measured on capture v2b (25 processes): E5 1 ms, E2 1.4 s in total.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only.
"""
import collections
import logging
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from volatility3.framework import exceptions

from . import frames
from . import sibling_shape
from ..linux import kernel_common

vollog = logging.getLogger(__name__)

AT_NULL, AT_RANDOM = 0, 25
AT_RANDOM_LEN = 16
PIDTYPE_SID = 3
#: fd tables larger than this are read only up to it (a smashed ``max_fds``).
MAX_FDS = 1 << 16
VM_SHARED = frames.VM_SHARED
PAGE_MAPPING_FLAGS, PAGE_MAPPING_ANON = 0x3, 0x1

#: kernel offsets the reader needs (``None`` = that evidence is not read).
OFFSET_KEYS = (("anon_vma.root", "anon_vma", "root"), ("pid.numbers", "pid", "numbers"),
               ("upid.nr", "upid", "nr"), ("page.mapping", "page", "mapping"))

#: What an unreadable kernel structure raises through vol3 objects.
_VOL3_ERRORS = (exceptions.VolatilityException, AttributeError, TypeError, ValueError,
                KeyError, IndexError, OverflowError)


#: What a host already read of one process: the vol3 task, its process layer (``None``: none
#: could be built) and its VMAs (:func:`read_vmas`). Both hosts keep one per member so the
#: evidence and E3 never walk the VMA list or build a process layer a second time.
Subject = collections.namedtuple("Subject", "task layer vmas")


def _try(read: Callable[[], Any]) -> Any:
    try:
        return read()
    except _VOL3_ERRORS:
        return None


#: argv is read only up to this many bytes (vol3's ``linux.psaux`` rule).
MAX_ARGV = 4096


def read_argv(task: Any, layer: Any) -> Optional[List[str]]:
    """The process's argv from ``mm->arg_start..arg_end`` (NUL-separated), as
    ``linux.psaux`` reads it; ``None`` when unreadable or implausibly sized."""
    if layer is None:
        return None
    start = _try(lambda: int(task.mm.arg_start))
    end = _try(lambda: int(task.mm.arg_end))
    if not start or not end or not 0 < end - start <= MAX_ARGV:
        return None
    data = _try(lambda: layer.read(start, end - start))
    if not data:
        return None
    return bytes(data).decode("utf8", errors="replace").rstrip("\x00").split("\x00")


def read_script(task: Any, layer: Any, exe_path: Optional[str], comm: Optional[str]
                ) -> Optional[str]:
    """The script an interpreter process runs (:func:`sibling_shape.interpreter_script`);
    ``None`` for any other executable or when argv is unreadable. Both hosts' one call."""
    if not sibling_shape.is_interpreter(exe_path, comm):
        return None
    argv = read_argv(task, layer)
    return sibling_shape.interpreter_script(argv, exe_path or comm) if argv else None


def read_vmas(task: Any, label: str = "memdiver") -> List[Any]:
    """The task's VMAs; an unreadable node ends the list (the VMAs read so far are kept)."""
    vmas = []  # type: List[Any]
    try:
        for vma in task.mm.get_vma_iter():
            vmas.append(vma)
    except _VOL3_ERRORS as err:
        vollog.warning("%s: pid %s: VMA list unreadable after %d VMAs (%s); using those",
                       label, _try(lambda: int(task.pid)), len(vmas), type(err).__name__)
    return vmas


class EvidenceReader(object):
    """Reads :data:`sibling_shape.Evidence` of tasks with one kernel ``reader``
    (:class:`kernel_common.SafeReader`) and the ``offsets`` of :data:`OFFSET_KEYS`."""

    def __init__(self, reader: Any, offsets: Dict[str, Optional[int]]) -> None:
        self.reader = reader
        self.offsets = offsets

    @classmethod
    def for_kernel(cls, context: Any, kernel_name: str) -> "EvidenceReader":
        vmlinux, _layer, reader = kernel_common.kernel_reader(context, kernel_name)
        offsets = dict((key, kernel_common.isf_offset(vmlinux, type_name, member))
                       for key, type_name, member in OFFSET_KEYS)
        return cls(reader, offsets)

    def collect(self, task: Any, layer: Any, vmas: Optional[List[Any]] = None
                ) -> "sibling_shape.Evidence":
        """Evidence of one task; ``layer`` is its process layer (``None``: no E1)."""
        mm = task.mm
        vmas = read_vmas(task) if vmas is None else vmas
        return sibling_shape.Evidence(
            exe_file=_try(lambda: int(mm.exe_file)) or None,
            anon_vma_roots=self.anon_vma_roots(vmas),
            at_random=self.at_random(mm, layer),
            files=self.files(task),
            sid=self.session_id(task),
            self_exec_id=_try(lambda: int(task.self_exec_id)),
            parent_exec_id=_try(lambda: int(task.parent_exec_id)))

    def anon_vma_roots(self, vmas: Iterable[Any]) -> Optional[frozenset]:
        offset = self.offsets.get("anon_vma.root")
        if offset is None:
            return None
        roots = set()
        for vma in vmas:
            anon_vma = _try(lambda vma=vma: int(vma.anon_vma))
            if anon_vma:
                root = self.reader.ptr(anon_vma + offset)
                if root:
                    roots.add(root)
        return frozenset(roots) or None

    def at_random(self, mm: Any, layer: Any) -> Optional[str]:
        if layer is None:
            return None
        auxv = _try(lambda: [int(value) for value in mm.saved_auxv]) or []
        address = auxv_value(auxv, AT_RANDOM)
        if not address:
            return None
        data = _try(lambda: layer.read(address, AT_RANDOM_LEN))
        return bytes(data).hex() if data and len(data) == AT_RANDOM_LEN else None

    def files(self, task: Any) -> Optional[frozenset]:
        fdt = _try(lambda: task.files.dereference().fdt.dereference())
        if fdt is None:
            return None
        max_fds, table = _try(lambda: int(fdt.max_fds)), _try(lambda: int(fdt.fd))
        if not max_fds or not table:
            return None
        size = self.reader.pointer_size
        data = self.reader.read(table, size * min(max_fds, MAX_FDS))
        if data is None:
            return None
        order = "little" if self.reader.byteorder == "little" else "big"
        pointers = (int.from_bytes(data[i:i + size], order) for i in range(0, len(data), size))
        return frozenset(p for p in pointers if p) or None

    def session_id(self, task: Any) -> Optional[int]:
        numbers, nr = self.offsets.get("pid.numbers"), self.offsets.get("upid.nr")
        if numbers is None:
            return None
        pid = _try(lambda: int(task.signal.dereference().pids[PIDTYPE_SID]))
        if not pid:
            return None
        return self.reader.u32(pid + numbers + (nr or 0))


def collect_for(context: Any, kernel_name: str, subjects: Dict[int, "Subject"],
                pids: Iterable[int], label: str = "memdiver"
                ) -> Dict[int, "sibling_shape.Evidence"]:
    """``pid -> Evidence`` of the ``pids`` that have a :data:`Subject` (both hosts' one
    entry point). ``{}`` when no pid is wanted or the kernel types are unusable: the rule
    then reads every pair as "no evidence"."""
    wanted = [pid for pid in pids if pid in subjects]
    if not wanted:
        return {}
    try:
        reader = EvidenceReader.for_kernel(context, kernel_name)
    except Exception as err:  # noqa: BLE001 - no usable kernel types: no evidence
        vollog.warning("%s: no fork-lineage evidence: %s", label, err)
        return {}
    return dict((pid, reader.collect(subjects[pid].task, subjects[pid].layer,
                                     subjects[pid].vmas)) for pid in wanted)


def auxv_value(auxv: List[int], kind: int) -> Optional[int]:
    """The value of the first ``kind`` entry of a flat ``[type, value, ...]`` auxv."""
    for index in range(0, len(auxv) - 1, 2):
        if auxv[index] == AT_NULL:
            return None
        if auxv[index] == kind:
            return auxv[index + 1]
    return None


# --- E3: shared anonymous frames (lazy) -----------------------------------------------------

def anon_map(page_frames: Iterable[Any], zero: Iterable[int] = ()) -> Dict[int, int]:
    """``va -> pfn`` of the resident :class:`frames.PageFrame` records, the zero page out."""
    zero = frozenset(zero)
    return dict((frame.va, frame.pfn) for frame in page_frames
                if frame.state == frames.RESIDENT and frame.pfn is not None
                and frame.pfn not in zero)


def anon_frame_map(layer: Any, ranges: Iterable[Tuple[int, int]], zero: Iterable[int] = ()
                   ) -> Dict[int, int]:
    """``va -> pfn`` of every resident page of the private anonymous ``ranges``, zero page out."""
    return anon_map((frame for start, end in ranges
                     for frame in frames.page_frames(layer, start, end)), zero)


def walked_anon_map(walked: Iterable[Tuple[Any, Any]], zero: Iterable[int] = ()
                    ) -> Dict[int, int]:
    """:func:`anon_frame_map` from a frames walk already done: ``(vma, frame)`` pairs whose
    ``vma`` has ``vm_flags`` and ``file_backed`` (:func:`frames.member_frames`)."""
    return anon_map((frame for vma, frame in walked
                     if not vma.file_backed and not int(vma.vm_flags) & VM_SHARED), zero)


def private_anon_ranges(vmas: Iterable[Any]) -> List[Tuple[int, int]]:
    """``(start, end)`` of the VMAs that are neither file-backed nor ``VM_SHARED``."""
    out = []
    for vma in vmas:
        info = _try(lambda vma=vma: frames.vma_info(vma))
        if info is not None and not info.file_backed and not info.vm_flags & VM_SHARED:
            out.append((info.start, info.end))
    return out


def shared_anon_count(map_a: Dict[int, int], map_b: Dict[int, int],
                      is_anon: Callable[[int], Optional[bool]]) -> int:
    """Pages both map at the same VA to the same frame, and the frame is ``PageAnon``."""
    return sum(1 for va, pfn in map_a.items() if map_b.get(va) == pfn and is_anon(pfn))


class PageAnonProbe(object):
    """``pfn -> PageAnon`` (not KSM) from ``struct page`` (``vmemmap_base`` + pfn * size)."""

    def __init__(self, reader: Any, vmemmap_base: int, page_size: int,
                 mapping_offset: int) -> None:
        self.reader, self.base = reader, vmemmap_base
        self.size, self.offset = page_size, mapping_offset
        self.cache = {}  # type: Dict[int, Optional[bool]]

    @classmethod
    def for_kernel(cls, context: Any, kernel_name: str) -> Optional["PageAnonProbe"]:
        vmlinux, layer, reader = kernel_common.kernel_reader(context, kernel_name)
        symbol = kernel_common.symbol_address(vmlinux, "vmemmap_base", layer)
        offset = kernel_common.isf_offset(vmlinux, "page", "mapping")
        size = kernel_common.isf_size(vmlinux, "page")
        base = reader.ptr(symbol) if symbol else None
        if not base or offset is None or not size:
            return None
        return cls(reader, base, size, offset)

    def __call__(self, pfn: int) -> Optional[bool]:
        if pfn not in self.cache:
            mapping = self.reader.ptr(self.base + pfn * self.size + self.offset)
            self.cache[pfn] = None if mapping is None else \
                (mapping & PAGE_MAPPING_FLAGS) == PAGE_MAPPING_ANON
        return self.cache[pfn]


class SharedAnonFrames(object):
    """E3 for :func:`sibling_shape.pair_relation`: ``(pid_a, pid_b) -> count`` or ``None``.

    ``frame_map(pid)`` returns a member's :func:`anon_frame_map` (or ``None``); maps are
    built on first use, so a capture where E5/E2/E1 decide every pair walks nothing."""

    def __init__(self, frame_map: Callable[[int], Optional[Dict[int, int]]],
                 is_anon: Optional[Callable[[int], Optional[bool]]]) -> None:
        self.frame_map, self.is_anon = frame_map, is_anon
        self.maps = {}  # type: Dict[int, Optional[Dict[int, int]]]

    def _map(self, pid: int) -> Optional[Dict[int, int]]:
        if pid not in self.maps:
            self.maps[pid] = _try(lambda: self.frame_map(pid))
        return self.maps[pid]

    def __call__(self, pid_a: int, pid_b: int) -> Optional[int]:
        if self.is_anon is None:
            return None
        map_a, map_b = self._map(pid_a), self._map(pid_b)
        if map_a is None or map_b is None:
            return None
        return shared_anon_count(map_a, map_b, self.is_anon)


def shared_anon_frames(context: Any, kernel_name: str,
                       frame_map: Callable[[int], Optional[Dict[int, int]]]
                       ) -> SharedAnonFrames:
    """:class:`SharedAnonFrames` over ``frame_map`` with the kernel's PageAnon probe."""
    try:
        probe = PageAnonProbe.for_kernel(context, kernel_name)
    except _VOL3_ERRORS:
        probe = None
    return SharedAnonFrames(frame_map, probe)


def shared_anon_for_tasks(context: Any, kernel_name: str, subjects: Dict[int, "Subject"],
                          zero: Iterable[int] = ()) -> SharedAnonFrames:
    """:class:`SharedAnonFrames` over the members' process layers and VMAs (pid ->
    :data:`Subject`; a member without a layer has no E3)."""
    zero = frozenset(zero)

    def frame_map(pid: int) -> Optional[Dict[int, int]]:
        subject = subjects.get(pid)
        if subject is None or subject.layer is None:
            return None
        return anon_frame_map(subject.layer, private_anon_ranges(subject.vmas), zero)

    return shared_anon_frames(context, kernel_name, frame_map)
