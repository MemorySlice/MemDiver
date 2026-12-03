"""Classify process pages by physical-frame sharing to identify where per-instance keys may reside.

Usage::

    vol -p <vol3plugins> -f image.lime memdiver.page_sharing --comm dropbear sshd --group
    vol -p <vol3plugins> -f image.lime memdiver.page_sharing --comm dropbear sshd --group --pairs
    vol -p <vol3plugins> -f image.lime memdiver.page_sharing --pid 11642 11653 --per-vma
    vol -p <vol3plugins> -f image.lime memdiver.page_sharing --comm gocryptfs --dump
    vol -p <vol3plugins> -f image.lime memdiver.page_sharing --comm patch_target --patched-code

A physical frame mapped by two processes has ONE content, so it cannot hold a value that
differs between them. Every resident page of every selected process is walked once (PFN +
raw PTE, :mod:`.frames`) and labelled with a share class:

``private_dirty`` / ``private_clean`` / ``private_file_cow`` -- no other process of the
compared set maps the frame: the candidate set for a per-instance secret.
``shared_lineage`` (fork CoW / KSM), ``shared_file`` (page cache), ``shmem`` (VM_SHARED),
``zero`` (the zero page), ``swapped``, ``not_resident``. Shared frames are labelled, never
dropped: they can hold a *group* secret (a key loaded before ``fork()``).

**Selection matters.** "Shared" is decided over the compared set (tier T1): without
``--global`` a page is private when no OTHER SELECTED process maps its frame. ``--comm sshd``
compares every sshd with every other one (several names follow ONE ``--comm``:
``--comm dropbear sshd``; a repeated ``--comm`` keeps only its last value); ``--group`` splits the selection into sibling
groups (same main executable) and compares inside each group only; ``--global`` compares
against every process of ``linux.pslist`` (tier T2; ``psscan`` is excluded on purpose: an
exited task's page tables are stale). A process compared with nothing has no T1 evidence:
its pages are private unless T0 (``W=0`` = ``possibly_shared``) says otherwise.

Sibling groups (``--group``): tasks are deduplicated by ``mm`` (threads, vfork) and grouped
by the main executable's identity (the ELF ``NT_GNU_BUILD_ID`` note read through the process
layer or, for pages a forked child never faulted in, the exe's page cache; else the
executable path of the VMA holding ``mm.start_code``; else the comm) and split into family
trees. The grouping and shape rules are :mod:`.sibling_shape` -- the SAME code MemDiver's
``image.siblings`` runs -- fed with the kernel evidence of :mod:`.sibling_evidence`
(``mm->exe_file``, shared ``anon_vma`` roots, ``AT_RANDOM``, ...). Shapes: ``forked``,
``independent``, ``mixed``, ``conflict`` (the evidence disagrees), ``single`` (fewer than two
analysed members; kept). ``Role`` is the lineage hint; a ``listener`` is listed and its
pages are compared, but it is not part of the shape. ``Layout`` names the layout cluster
inside the group (``L1`` ...; a diagnostic: ASLR off gives every exec one layout).
``--pairs`` prints one row per member pair instead (relation, the evidence that decided it,
E1..E5) and skips the page walk.

Columns are kB except the page counts ``Smear`` (frame seen by >= 2 members while one maps it
writable: acquisition smear, trust neither label), ``PossiblyShared`` (private but W=0) and
``PatchedCode`` (private dirty pages inside a file-backed ``r-x`` mapping: an in-place code
patching indicator). ``Rss`` counts every resident non-zero page, including the PFNMAP
``[vvar]`` page that the kernel's smaps leaves out (+4 kB against ``smaps_rollup``).
``PssKB`` is the proportional set size as ``smaps_rollup`` computes it: every resident page
(the zero page and ``VM_PFNMAP`` pages such as ``[vvar]`` excluded) counts ``4096 /
page_mapcount()``, read from the page's ``struct page`` (``_mapcount + 1``, plus the folio's
``_entire_mapcount + 1`` for a compound page) and summed with the kernel's 12-bit fixed point.
When ``struct page`` is unreadable (no ``vmemmap_base`` / ``page._mapcount`` in the ISF) the
mapcount is APPROXIMATED by how many PTEs of the analysed processes map the frame, which
undercounts a frame shared with processes outside the selection.

``--patched-code`` prints one row per private copy of a code page instead (:mod:`.patched_code`):
the page diffed against the page-cache copy of the same file page, with verdict ``patched``,
``identical-private`` or ``private-no-reference`` (not resident in the page cache: never a
patch). Shared / clean code pages map the page-cache page itself and are not rows.

``--dump`` writes, per member, ``pagesharing.<pid>.private.dmp`` (its private pages,
concatenated) and one ``pagesharing.json`` with each member's page-class runs and the
``va -> file offset`` map of the dump.

A kernel image that is not Linux (Windows, macOS) is refused by name: one ``refused`` row
(Status / Code / Detail, code ``non_linux_kernel``) and exit 0, never a symbol traceback.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only.
"""
import collections
import json
import logging
import struct
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import frames
from . import patched_code
from . import process_scope
from . import sibling_evidence
from . import sibling_shape

vollog = logging.getLogger(__name__)

VM_READ, VM_WRITE, VM_EXEC = 0x1, 0x2, 0x4
NT_GNU_BUILD_ID = 3
PT_LOAD, PT_NOTE = 1, 4
BUILD_ID_PREFIX = 16  # hex digits shown in the table
LAYOUT_FIELDS = ("start_code", "start_brk", "start_stack", "mmap_base")

FORKED, INDEPENDENT, MIXED, SINGLE = (sibling_shape.FORKED, sibling_shape.INDEPENDENT,
                                      sibling_shape.MIXED, sibling_shape.SINGLE)

#: One VMA with the facts the classifier (``vm_flags``, ``file_backed``) and the table need.
#: ``pgoff`` (``vm_pgoff``) and ``mapping`` (``vm_file->f_mapping``, 0 for anonymous) locate the
#: page-cache copy of a file page (``--patched-code``).
VmaRecord = collections.namedtuple("VmaRecord",
                                   "start end vm_flags file_backed perms name pgoff mapping")
VmaRecord.__new__.__defaults__ = (0, 0)
VM_PFNMAP = 0x400  # smaps skips these pages (vm_normal_page() is NULL): no Pss
PSS_SHIFT = 12     # fs/proc/task_mmu.c: Pss is accumulated in 1/4096 byte units

#: One process (one address space) of the comparison. ``vmas`` are :data:`VmaRecord` rows;
#: ``raw_vmas`` the vol3 VMAs they were read from (kept for the evidence reader).
Member = collections.namedtuple(
    "Member", "pid ppid comm layer_name vmas identity build_id exe layout evidence raw_vmas "
              "script")
Member.__new__.__defaults__ = (None, None, None)
#: :func:`sibling_shape.identity` kind -> the prefix of ``Member.identity``.
IDENTITY_PREFIX = {"build_id": "build-id:", "exe_path": "exe:", "comm": "comm:"}

COUNTER_COLUMNS = [("RssKB", int), ("PrivateDirtyKB", int), ("PrivateCleanKB", int),
                   ("SharedLineageKB", int), ("SharedFileKB", int), ("ShmemKB", int),
                   ("ZeroKB", int), ("SwappedKB", int), ("PssKB", int), ("PrivatePct", float),
                   ("Smear", int),
                   ("PossiblyShared", int), ("PatchedCode", int)]
#: The one row of a refused run (same shape as ``memdiver.sibling_diff``'s).
REFUSAL_COLUMNS = [("Status", str), ("Code", str), ("Detail", str)]


# --- pure helpers (unit-tested without an image) -------------------------------------------

def parse_build_id(data: bytes, base: int, read) -> Optional[str]:
    """Read the build ID from a little-endian ELF64 executable in process memory.

    Pass the first mapped page as *data*. The *read* callback reads
    further bytes by virtual address and returns ``None`` if unavailable.
    The load bias is *base* minus the page-aligned virtual address of
    the lowest PT_LOAD segment. Use that bias to locate PT_NOTE records.
    """
    if len(data) < 64 or data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        return None
    phoff, = struct.unpack_from("<Q", data, 32)
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    if phentsize < 56 or not phnum or phoff + phentsize * phnum > len(data):
        return None
    headers = [struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize) for i in range(phnum)]
    loads = [h[3] for h in headers if h[0] == PT_LOAD]
    if not loads:
        return None
    bias = base - (min(loads) & ~(frames.PAGE_SIZE - 1))
    for p_type, _flags, _offset, vaddr, _paddr, filesz, _memsz, _align in headers:
        if p_type != PT_NOTE or not filesz:
            continue
        notes = read(bias + vaddr, min(filesz, frames.PAGE_SIZE))
        found = note_build_id(notes or b"")
        if found:
            return found
    return None


def note_build_id(notes: bytes) -> Optional[str]:
    """The ``GNU`` build-id descriptor (hex) of a note segment, if any."""
    pos = 0
    while pos + 12 <= len(notes):
        namesz, descsz, ntype = struct.unpack_from("<III", notes, pos)
        name_at = pos + 12
        desc_at = name_at + ((namesz + 3) & ~3)
        end = desc_at + ((descsz + 3) & ~3)
        if end > len(notes) or namesz > 256 or descsz > 1024:
            return None
        if ntype == NT_GNU_BUILD_ID and notes[name_at:name_at + namesz].rstrip(b"\0") == b"GNU":
            return notes[desc_at:desc_at + descsz].hex() or None
        pos = end
    return None


def member_record(member: Member) -> "sibling_shape.Record":
    """The :mod:`.sibling_shape` record of one member."""
    return sibling_shape.Record(member.pid, member.ppid, member.comm, member.exe,
                                member.build_id, "elf_note" if member.build_id else None,
                                tuple(member.layout), member.evidence, member.script)


def identity_label(record: "sibling_shape.Record") -> str:
    """``Member.identity``: :func:`sibling_shape.identity` as ``build-id:``/``exe:``/``comm:``
    + value (one identity concept for the table, the JSON dump and the rule)."""
    kind, value = sibling_shape.identity(record)
    return IDENTITY_PREFIX[kind] + value


#: One group of the output: number, members (pslist rows), layout labels, the rule's group
#: (``rule.shape`` is the group's shape).
OutputGroup = collections.namedtuple("OutputGroup", "number members layouts rule")


def sibling_groups(members: Sequence[Member], split: bool,
                   shared_anon: Optional[sibling_shape.SharedAnon] = None) -> List[OutputGroup]:
    """``--group``: :func:`sibling_shape.group_siblings` (MemDiver's defaults: families split,
    listener out of the shape, singles kept); else the whole selection as one group."""
    by_pid = dict((m.pid, m) for m in members)
    records = [member_record(m) for m in members]
    rules = sibling_shape.group_siblings(records, shared_anon=shared_anon) if split \
        else [sibling_shape.describe_selection(records, shared_anon=shared_anon)] if records \
        else []
    out = []
    for number, rule in enumerate(rules, start=1):
        group = [by_pid[m.record.pid] for m in rule.members]
        layouts = sibling_shape.layout_labels(m.record for m in rule.members)
        out.append(OutputGroup(number, group, layouts, rule))
    return out


def is_code(vma: Any) -> bool:
    """A file-backed ``r-x`` mapping (executable, not writable)."""
    return patched_code.is_file_code(vma)


#: ``pfn -> page_mapcount()`` (``None`` = unknown).
Mapcount = Callable[[int], Optional[int]]


def pss_units(mapcount: Optional[int]) -> int:
    """One 4 KiB page's Pss share in 1/4096 byte units, as ``smaps_account()`` adds it."""
    full = frames.PAGE_SIZE << PSS_SHIFT
    return full // mapcount if mapcount is not None and mapcount >= 2 else full


def counts_for_pss(vma: Any, page: frames.ClassifiedPage) -> bool:
    """A page smaps accounts: resident, not the zero page, not in a ``VM_PFNMAP`` VMA."""
    if page.share_class in (frames.SWAPPED, frames.NOT_RESIDENT, frames.ZERO):
        return False
    return not int(getattr(vma, "vm_flags", 0) or 0) & VM_PFNMAP


def pss_bytes(pairs: Iterable[Tuple[Any, frames.ClassifiedPage]],
              mapcount: Optional[Mapcount] = None) -> int:
    """Calculate proportional set size in bytes and round down.

    If ``mapcount`` is omitted, use one mapping per page.
    """
    units = sum(pss_units(mapcount(page.pfn) if mapcount else 1) * (page.length // frames.PAGE_SIZE)
                for vma, page in pairs if counts_for_pss(vma, page))
    return units >> PSS_SHIFT


def frame_mapcounts(labelled: Dict[int, List[Tuple[Any, frames.ClassifiedPage]]]
                    ) -> Dict[int, int]:
    """``pfn -> PTEs of the analysed processes mapping it``: the Pss fallback mapcount."""
    counts = collections.Counter()  # type: Dict[int, int]
    for pairs in labelled.values():
        for vma, page in pairs:
            if counts_for_pss(vma, page):
                counts[page.pfn] += 1
    return counts


def tally(pairs: Iterable[Tuple[Any, frames.ClassifiedPage]],
          mapcount: Optional[Mapcount] = None) -> Dict[str, Any]:
    """Counters of one process or one VMA from ``(vma, classified page)`` pairs
    (``mapcount``: the Pss source, see :func:`pss_bytes`)."""
    pairs = list(pairs)
    pages = [page for _vma, page in pairs]
    totals = frames.account(pages)
    by_class = collections.Counter()  # type: Dict[str, int]
    for page in pages:
        by_class[page.share_class] += page.length
    return {
        "rss": totals["rss"], "private_dirty": totals["private_dirty"],
        "private_clean": totals["private_clean"],
        "shared_lineage": by_class[frames.SHARED_LINEAGE],
        "shared_file": by_class[frames.SHARED_FILE], "shmem": by_class[frames.SHMEM],
        "zero": totals["zero"], "swapped": totals["swapped"],
        "pss": pss_bytes(pairs, mapcount),
        "private_pct": round(100.0 * frames.private_ratio(totals), 2),
        "smear": sum(1 for p in pages if p.smear_conflict),
        "possibly_shared": sum(1 for p in pages if p.possibly_shared),
        "patched_code": sum(1 for vma, p in pairs if p.share_class in frames.PRIVATE_CLASSES
                            and p.dirty and is_code(vma)),
    }


def counter_values(counts: Dict[str, Any]) -> Tuple:
    kb = 1024
    return (counts["rss"] // kb, counts["private_dirty"] // kb, counts["private_clean"] // kb,
            counts["shared_lineage"] // kb, counts["shared_file"] // kb, counts["shmem"] // kb,
            counts["zero"] // kb, counts["swapped"] // kb, counts["pss"] // kb,
            float(counts["private_pct"]),
            counts["smear"], counts["possibly_shared"], counts["patched_code"])


def class_runs(pages: Iterable[frames.ClassifiedPage]) -> List[List[Any]]:
    """``[va hex, length, share_class, decided_by, smear, possibly_shared]``, adjacent equal
    pages merged (the ``--dump`` JSON sidecar)."""
    runs = []  # type: List[List[Any]]
    end = None
    for page in pages:
        key = (page.share_class, page.decided_by, page.smear_conflict, page.possibly_shared)
        if runs and end == page.va and tuple(runs[-1][2:]) == key:
            runs[-1][1] += page.length
        else:
            runs.append([page.va, page.length] + list(key))
        end = page.va + page.length
    for run in runs:
        run[0] = hex(run[0])
    return runs


def split_by_member(classification: frames.FrameClassification,
                    walked: Dict[int, List[Tuple[Any, frames.PageFrame]]]
                    ) -> Dict[int, List[Tuple[Any, frames.ClassifiedPage]]]:
    """``classify_frames`` emits pages in member order, then walk order: re-attach the VMAs."""
    out, cursor = {}, 0
    for member, pairs in walked.items():
        pages = classification.pages[cursor:cursor + len(pairs)]
        out[member] = [(vma, page) for (vma, _frame), page in zip(pairs, pages)]
        cursor += len(pairs)
    return out


# --- image access ---------------------------------------------------------------------------

def _int_field(obj: Any, name: str) -> int:
    try:
        return int(getattr(obj, name))
    except Exception:  # vol3 raises InvalidAddressException / AttributeError
        return 0


def task_ppid(task: Any) -> int:
    getter = getattr(task, "get_parent_pid", None)
    for read in ((lambda: getter()) if getter else None,
                 lambda: task.real_parent.tgid, lambda: task.parent.pid):
        if read is None:
            continue
        try:
            return int(read())
        except Exception:  # nosec B112  # fallback chain: vol3 raises InvalidAddressException / AttributeError
            continue
    return 0


def vma_records(context: Any, task: Any, vmas: Optional[List[Any]] = None) -> List[VmaRecord]:
    """Convert supplied VMAs, or read them from the task when omitted.

    Keep records found before a failed tree walk. Skip entries with
    unreadable bounds or flags, and entries with an empty or inverted span.
    """
    mm = task.mm
    brk = (_int_field(mm, "start_brk"), _int_field(mm, "brk"))
    records = []
    for vma in (sibling_evidence.read_vmas(task, "memdiver.page_sharing") if vmas is None
                else vmas):
        try:
            start, end, flags = int(vma.vm_start), int(vma.vm_end), int(vma.vm_flags)
        except exceptions.InvalidAddressException:
            continue
        if end <= start:
            continue
        info = frames.vma_info(vma)
        records.append(VmaRecord(start, end, flags, info.file_backed, _perms(vma, flags),
                                 _vma_name(context, task, vma, start, end, brk),
                                 _int_field(vma, "vm_pgoff"),
                                 _f_mapping(vma) if info.file_backed else 0))
    return records


def _perms(vma: Any, flags: int) -> str:
    try:
        return str(vma.get_protection())
    except Exception:  # vol3 raises InvalidAddressException / AttributeError
        return "".join(c if flags & bit else "-" for c, bit in
                       (("r", VM_READ), ("w", VM_WRITE), ("x", VM_EXEC)))


def _vma_name(context: Any, task: Any, vma: Any, start: int, end: int, brk) -> str:
    if brk[0] < brk[1] and start < brk[1] and brk[0] < end:
        return "[heap]"
    try:
        return vma.get_name(context, task) or ""
    except Exception:  # a smashed dentry / mount must not kill the row
        return "?"


def _vm_file(vma: Any) -> int:
    try:
        return int(vma.vm_file)
    except Exception:  # vol3 raises InvalidAddressException / AttributeError
        return 0


class PageCacheReader(object):
    """Reads page ``index`` of a file through the kernel page cache (``vm_file->f_mapping``).

    A forked child has no PTEs for file pages it never touched (``fork()`` does not copy
    them), so the exe's first page is often absent from its process layer while the page
    cache still holds it.
    """

    KEYS = (("address_space.i_pages", "address_space", "i_pages"),
            ("xarray.xa_head", "xarray", "xa_head"), ("xa_node.shift", "xa_node", "shift"),
            ("xa_node.slots", "xa_node", "slots"), ("page.mapping", "page", "mapping"))

    def __init__(self, context: Any, kernel_name: str) -> None:
        from ..linux import kernel_common
        from ..linux.secrets import pagecache

        self._pagecache = pagecache
        vmlinux, kernel_layer, self._reader = kernel_common.kernel_reader(context, kernel_name)
        self._layout = {}  # type: Dict[str, int]
        for key, type_name, member in self.KEYS:
            offset = kernel_common.isf_offset(vmlinux, type_name, member)
            if offset is not None:
                self._layout[key] = offset
        self._to_phys = pagecache.make_page_to_phys(
            page_object=lambda a: vmlinux.object("page", offset=a, absolute=True))
        self._physical = context.layers[kernel_layer.config["memory_layer"]]

    def read(self, mapping: int, index: int) -> Optional[bytes]:
        try:
            phys = self._pagecache.mapping_page(self._reader, self._layout, mapping, index,
                                                self._to_phys)
            return None if phys is None else self._physical.read(phys, frames.PAGE_SIZE)
        except exceptions.InvalidAddressException:
            return None


class PageMapcount(object):
    """``pfn -> page_mapcount()`` from ``struct page`` (``vmemmap_base`` + pfn * size), as
    ``/proc/kpagecount`` reports it: ``_mapcount + 1`` (a typed page counts 0), plus the
    folio's ``_entire_mapcount + 1`` when the page is part of a compound page."""

    def __init__(self, reader: Any, base: int, size: int, offsets: Dict[str, int],
                 head_bit: int = 6) -> None:
        self.reader, self.base, self.size = reader, base, size
        self.offsets, self.head_bit = offsets, head_bit
        self.cache = {}  # type: Dict[int, Optional[int]]

    @classmethod
    def for_kernel(cls, context: Any, kernel_name: str) -> Optional["PageMapcount"]:
        from ..linux import kernel_common

        vmlinux, layer, reader = kernel_common.kernel_reader(context, kernel_name)
        symbol = kernel_common.symbol_address(vmlinux, "vmemmap_base", layer)
        size = kernel_common.isf_size(vmlinux, "page")
        offsets = {"mapcount": kernel_common.isf_offset(vmlinux, "page", "_mapcount"),
                   "compound_head": kernel_common.isf_offset(vmlinux, "page", "compound_head"),
                   "entire": kernel_common.isf_offset(vmlinux, "folio", "_entire_mapcount")}
        base = reader.ptr(symbol) if symbol else None
        if not base or not size or offsets["mapcount"] is None:
            return None
        return cls(reader, base, size, offsets, _page_flag_bit(vmlinux, "PG_head", 6))

    def _s32(self, address: int) -> Optional[int]:
        value = self.reader.u32(address)
        return None if value is None else value - (1 << 32) if value & (1 << 31) else value

    def _folio(self, page: int) -> Optional[int]:
        """The compound head of ``page`` (``None``: not a compound page)."""
        head = self.offsets.get("compound_head")
        tail = self.reader.ptr(page + head) if head is not None else None
        if tail is not None and tail & 1:
            return tail - 1
        flags = self.reader.u64(page)
        return page if flags is not None and flags >> self.head_bit & 1 else None

    def __call__(self, pfn: int) -> Optional[int]:
        if pfn not in self.cache:
            self.cache[pfn] = self._read(pfn)
        return self.cache[pfn]

    def _read(self, pfn: int) -> Optional[int]:
        page = self.base + pfn * self.size
        raw = self._s32(page + self.offsets["mapcount"])
        if raw is None:
            return None
        count = max(raw + 1, 0)
        folio = self._folio(page) if self.offsets.get("entire") is not None else None
        entire = self._s32(folio + self.offsets["entire"]) if folio is not None else None
        return count + (entire + 1 if entire is not None and entire >= 0 else 0)


def _page_flag_bit(vmlinux: Any, name: str, default: int) -> int:
    try:
        return int(vmlinux.get_enumeration("pageflags").choices[name])
    except Exception:  # vol3 raises SymbolError / KeyError: keep the v6.8 value
        return default


def mapcount_source(probe: Optional[Mapcount],
                    labelled: Dict[int, List[Tuple[Any, frames.ClassifiedPage]]]) -> Mapcount:
    """``probe`` with the analysed-PTE count (:func:`frame_mapcounts`) where it says nothing."""
    fallback = frame_mapcounts(labelled)

    def mapcount(pfn: int) -> Optional[int]:
        found = probe(pfn) if probe is not None else None
        return found if found is not None else fallback.get(pfn)

    return mapcount


def _f_mapping(vma: Any) -> int:
    try:
        return int(vma.vm_file.dereference().f_mapping)
    except Exception:  # vol3 raises InvalidAddressException / AttributeError
        return 0


def exe_identity(context: Any, task: Any, layer: Any,
                 page_cache: Optional[PageCacheReader] = None,
                 vmas: Optional[List[Any]] = None) -> Tuple[Optional[str], Optional[str]]:
    """``(build_id, exe path)`` of the task's main executable (either may be ``None``).

    The ELF header and notes are read through the process layer, falling back to the
    executable's page cache (``page_cache``) for pages the process never faulted in."""
    start_code = _int_field(task.mm, "start_code")
    vmas = sibling_evidence.read_vmas(task, "memdiver.page_sharing") if vmas is None else vmas
    holder = next((v for v in vmas if int(v.vm_start) <= start_code < int(v.vm_end)), None)
    file_ptr = _vm_file(holder) if holder is not None else 0
    if not file_ptr:
        return None, None
    try:
        exe = holder.get_name(context, task) or None
    except Exception:  # unresolvable path: identity falls back to the build-id or comm
        exe = None
    mapped = sorted((int(v.vm_start), _int_field(v, "vm_pgoff"))
                    for v in vmas if _vm_file(v) == file_ptr)
    base = next((start for start, pgoff in mapped if pgoff == 0), mapped[0][0])

    mapping = _f_mapping(holder) if page_cache is not None else 0

    def read(va, size):
        try:
            return layer.read(va, size)
        except exceptions.InvalidAddressException:
            pass
        if not mapping or va < base:  # page cache: file offset = va - base (first segment)
            return None
        first, last = (va - base) >> frames.PAGE_SHIFT, (va - base + size - 1) >> frames.PAGE_SHIFT
        pages = [page_cache.read(mapping, index) for index in range(first, last + 1)]
        if any(page is None for page in pages):
            return None
        start = (va - base) & (frames.PAGE_SIZE - 1)
        return b"".join(pages)[start:start + size]

    header = read(base, frames.PAGE_SIZE)
    return (parse_build_id(header, base, read) if header else None), exe


def make_member(context: Any, task: Any,
                page_cache: Optional[PageCacheReader] = None) -> Optional[Member]:
    try:
        layer_name = task.add_process_layer()
    except exceptions.InvalidAddressException:
        return None
    if not layer_name:
        return None
    pid, name = int(task.pid), process_scope.comm(task)
    vmas = sibling_evidence.read_vmas(task, "memdiver.page_sharing")
    try:
        build_id, exe = exe_identity(context, task, context.layers[layer_name], page_cache,
                                     vmas)
    except exceptions.InvalidAddressException:
        build_id, exe = None, None
    script = sibling_evidence.read_script(task, context.layers[layer_name], exe, name)
    identity = identity_label(sibling_shape.Record(pid, 0, name, exe, build_id, script=script))
    layout = tuple(_int_field(task.mm, f) for f in LAYOUT_FIELDS)
    return Member(pid, task_ppid(task), name, layer_name, vma_records(context, task, vmas),
                  identity, build_id, exe, layout, raw_vmas=vmas, script=script)


def with_evidence(context: Any, kernel_name: str, members: List[Member],
                  tasks: Dict[int, Any], pids: Iterable[int]) -> List[Member]:
    """``members`` with the :mod:`.sibling_evidence` of ``pids`` filled in (the member's own
    process layer and VMAs: nothing is read twice)."""
    subjects = dict((m.pid, sibling_evidence.Subject(tasks[m.pid], context.layers[m.layer_name],
                                                     m.raw_vmas))
                    for m in members if m.pid in tasks)
    found = sibling_evidence.collect_for(context, kernel_name, subjects, pids,
                                         "memdiver.page_sharing")
    return [m._replace(evidence=found[m.pid]) if m.pid in found else m for m in members]


def walk(context: Any, member: Member) -> List[Tuple[Any, frames.PageFrame]]:
    began = time.time()
    pairs = list(frames.member_frames(context.layers[member.layer_name], member.vmas))
    vollog.info("memdiver.page_sharing: pid %d walked %d VMAs, %d records in %.2f s",
                member.pid, len(member.vmas), len(pairs), time.time() - began)
    return pairs


# --- the plugin ----------------------------------------------------------------------------

class PageSharing(interfaces.plugins.PluginInterface):
    """Labels every page of the selected processes private / shared by physical frame."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 2, 0)  # 1.2: --patched-code, PssKB

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(name="kernel", description="Linux kernel",
                                           architectures=["Intel32", "Intel64"]),
            requirements.ListRequirement(
                name="pid", element_type=int, optional=True,
                description="Process IDs to compare (default: every process with an mm)"),
            process_scope.comm_requirement(
                "Process names (task comm, exact match); several follow ONE --comm "
                "(--comm dropbear sshd): a repeated --comm keeps only the last"),
            requirements.BooleanRequirement(
                name="group", optional=True, default=False,
                description="Split the selection into sibling groups (same main executable) "
                            "and decide sharing inside each group"),
            requirements.BooleanRequirement(
                name="pairs", optional=True, default=False,
                description="One row per member pair: relation and the kernel evidence that "
                            "decided it (no page walk unless --dump)"),
            requirements.BooleanRequirement(
                name="per_vma", optional=True, default=False,
                description="One row per VMA instead of one per process"),
            requirements.BooleanRequirement(
                name="global", optional=True, default=False,
                description="Decide 'shared' against every pslist process (T2), not only "
                            "the selection"),
            requirements.BooleanRequirement(
                name="dump", optional=True, default=False,
                description="Write each member's private pages + pagesharing.json"),
            requirements.BooleanRequirement(
                name="patched_code", optional=True, default=False,
                description="One row per private copy of a file-backed r-x page, diffed "
                            "against the page-cache copy of the same file page"),
        ]

    # ------------------------------------------------------------------ analysis

    def _members(self, tasks) -> List[Member]:
        if not hasattr(self, "_page_cache"):
            try:
                self._page_cache = PageCacheReader(self.context, self.config["kernel"])
            except Exception as err:  # no usable page-cache layout: process layer only
                vollog.info("memdiver.page_sharing: page-cache fallback off: %s", err)
                self._page_cache = None
        members = []
        for task in tasks:
            member = make_member(self.context, task, self._page_cache)
            if member is not None:
                members.append(member)
        return members

    def _analyse(self):
        kernel_name = self.config["kernel"]
        kernel = self.context.modules[kernel_name]
        wanted = process_scope.selected_tasks(self.context, kernel_name,
                                              self.config.get("pid", None),
                                              self.config.get("comm", None))
        wanted, dropped = process_scope.dedup_by_mm(wanted)
        for pid, kept in sorted(dropped.items()):
            vollog.info("memdiver.page_sharing: pid %d shares the mm of pid %d; skipped", pid, kept)
        tasks = collections.OrderedDict((int(t.pid), t) for t in wanted)
        zero = frames.zero_page_pfns(self.context, kernel)
        rules = frames.rules_for_image(self.context, kernel)
        groups = self._groups(kernel, self._members(wanted), tasks, zero)
        members = [m for group in groups for m in group.members]
        if self.config.get("pairs") and not self.config.get("dump") \
                and not self.config.get("patched_code"):
            return groups, {}
        walked = collections.OrderedDict((m.pid, self._walk(m)) for m in members)
        if self.config.get("global"):
            everyone = process_scope.selected_tasks(self.context, kernel_name)
            others, _ = process_scope.dedup_by_mm(
                [t for t in everyone if int(t.pid) not in walked])
            mms = set(int(task.mm) for task in wanted)
            compare = collections.OrderedDict(walked)
            for member in self._members(t for t in others if int(t.mm) not in mms):
                compare[member.pid] = walk(self.context, member)
            labelled = split_by_member(frames.classify_frames(compare, zero, rules), compare)
        else:
            labelled = {}
            for group in groups:
                part = collections.OrderedDict((m.pid, walked[m.pid]) for m in group.members)
                labelled.update(split_by_member(frames.classify_frames(part, zero, rules), part))
        return groups, labelled

    def _walk(self, member: Member) -> List[Tuple[Any, frames.PageFrame]]:
        """:func:`walk`, once per member (E3 and the classification share it)."""
        cache = self.__dict__.setdefault("_walks", {})
        if member.pid not in cache:
            cache[member.pid] = walk(self.context, member)
        return cache[member.pid]

    def _groups(self, kernel, members: List[Member], tasks, zero) -> List[OutputGroup]:
        """Sibling groups (or the whole selection) with the fork-lineage evidence read for
        every member that takes part in a pair. E3 (consulted only when E5/E2/E1 say
        nothing) reuses the member's page walk."""
        split = bool(self.config.get("group"))
        records = [member_record(m) for m in members]
        needed = sibling_shape.pids_needing_evidence(records) if split else list(tasks)
        began = time.time()
        members = with_evidence(self.context, kernel.name, members, tasks, needed)
        by_pid = dict((m.pid, m) for m in members)

        def frame_map(pid: int) -> Optional[Dict[int, int]]:
            member = by_pid.get(pid)
            return None if member is None else \
                sibling_evidence.walked_anon_map(self._walk(member), zero)

        shared_anon = sibling_evidence.shared_anon_frames(self.context, kernel.name, frame_map)
        groups = sibling_groups(members, split, shared_anon)
        vollog.info("memdiver.page_sharing: evidence of %d members + grouping in %.2f s",
                    len(needed), time.time() - began)
        return groups

    # ------------------------------------------------------------------ output

    def _dump(self, groups: List[OutputGroup], labelled) -> None:
        document = []
        for group in groups:
            for member, rule in zip(group.members, group.rule.members):
                document.append(self._dump_member(group, member, rule, labelled[member.pid],
                                                  self._mapcount(labelled)))
        process_scope.write_text(self, "pagesharing.json",
                                 json.dumps(document, indent=1, sort_keys=True))

    def _dump_member(self, group: OutputGroup, member: Member, rule: "sibling_shape.Member",
                     pairs, mapcount: Optional[Mapcount] = None) -> Dict[str, Any]:
        layer = self.context.layers[member.layer_name]
        name = "pagesharing.%d.private.dmp" % member.pid
        offsets = []  # type: List[List[Any]]
        offset = 0
        with self.open(name) as handle:
            for _vma, page in pairs:
                if page.share_class not in frames.PRIVATE_CLASSES:
                    continue
                handle.write(layer.read(page.va, page.length, pad=True))
                if offsets and offsets[-1][3] == page.va:
                    offsets[-1][1] += page.length
                    offsets[-1][3] += page.length
                else:
                    offsets.append([page.va, page.length, offset, page.va + page.length])
                offset += page.length
        return {"group": group.number, "shape": group.rule.shape, "pid": member.pid,
                "ppid": member.ppid, "comm": member.comm,
                "identity": identity_label(rule.record),
                "build_id": rule.record.build_id, "exe": member.exe, "role": rule.role,
                "analysed": rule.analysed, "family_root": group.rule.family_root,
                "pairs": [sibling_shape.verdict_row(v) for v in group.rule.pairs
                          if member.pid in (v.a, v.b)],
                "private_file": name,
                "private_runs": [[hex(va), size, at] for va, size, at, _end in offsets],
                "classes": class_runs(page for _vma, page in pairs),
                "counts": tally(pairs, mapcount)}

    def _mapcount(self, labelled) -> Mapcount:
        """The Pss mapcount source: ``struct page`` (once per run), else the analysed PTEs."""
        if not hasattr(self, "_page_mapcount"):
            try:
                self._page_mapcount = PageMapcount.for_kernel(self.context, self.config["kernel"])
            except Exception as err:  # no usable struct page layout: approximate Pss
                vollog.info("memdiver.page_sharing: struct page mapcount off: %s", err)
                self._page_mapcount = None
            if self._page_mapcount is None:
                vollog.warning("memdiver.page_sharing: PssKB approximated from the analysed "
                               "processes' PTEs (no struct page mapcount)")
        return mapcount_source(self._page_mapcount, labelled)

    def _process_rows(self, groups: List[OutputGroup], labelled):
        mapcount = self._mapcount(labelled)
        for group in groups:
            for member, rule in zip(group.members, group.rule.members):
                yield 0, (group.number, group.rule.shape, group.layouts[member.pid], member.pid,
                          member.ppid, member.comm or "-", rule.role,
                          _short_identity(member, rule.record.build_id)) + \
                    counter_values(tally(labelled[member.pid], mapcount))

    def _vma_rows(self, groups: List[OutputGroup], labelled):
        mapcount = self._mapcount(labelled)
        for group in groups:
            for member in group.members:
                by_vma = collections.OrderedDict()  # type: Dict[Any, List[Any]]
                for vma, page in labelled[member.pid]:
                    by_vma.setdefault((vma.start, vma.end), []).append((vma, page))
                for vma in member.vmas:
                    yield 0, (group.number, member.pid, member.comm or "-",
                              format_hints.Hex(vma.start), format_hints.Hex(vma.end), vma.perms,
                              vma.name or "-") + \
                        counter_values(tally(by_vma.get((vma.start, vma.end), []), mapcount))

    def _patched_rows(self, groups: List[OutputGroup], labelled):
        """``--patched-code``: :func:`patched_code.member_findings` of every selected member."""
        cache = getattr(self, "_page_cache", None)
        reference = cache.read if cache is not None else None
        for group in groups:
            for member in group.members:
                pairs = labelled[member.pid]
                vollog.info("memdiver.page_sharing: pid %d: %d resident code pages, %d private",
                            member.pid, *patched_code.code_page_summary(pairs))
                read = _page_reader(self.context.layers[member.layer_name])
                for found in patched_code.member_findings(member.pid, member.comm or "-", pairs,
                                                          read, reference):
                    yield 0, tuple(found._replace(page_va=format_hints.Hex(found.page_va),
                                                  file_offset=format_hints.Hex(found.file_offset)))

    def run(self):
        refusal = process_scope.non_linux_refusal(self.context, self.config)
        if refusal is not None:
            vollog.error("memdiver.page_sharing refused (%s): %s", *refusal)
            return renderers.TreeGrid(REFUSAL_COLUMNS, iter([(0, ("refused",) + refusal)]))
        groups, labelled = self._analyse()
        if self.config.get("dump"):
            self._dump(groups, labelled)
        if self.config.get("patched_code"):
            return renderers.TreeGrid(patched_code.COLUMNS, self._patched_rows(groups, labelled))
        if self.config.get("pairs"):
            return renderers.TreeGrid(PAIR_COLUMNS, pair_rows(groups))
        if self.config.get("per_vma"):
            columns = [("Group", int), ("PID", int), ("COMM", str), ("Start", format_hints.Hex),
                       ("End", format_hints.Hex), ("Perms", str), ("Name", str)]
            return renderers.TreeGrid(columns + COUNTER_COLUMNS, self._vma_rows(groups, labelled))
        columns = [("Group", int), ("Shape", str), ("Layout", str), ("PID", int), ("PPID", int),
                   ("COMM", str), ("Role", str), ("BuildId", str)]
        return renderers.TreeGrid(columns + COUNTER_COLUMNS, self._process_rows(groups, labelled))


def _page_reader(layer: Any) -> Callable[[int], Optional[bytes]]:
    """``va -> the 4 KiB page`` through a process layer (``None`` when it does not translate)."""
    def read(va: int) -> Optional[bytes]:
        try:
            return bytes(layer.read(va, frames.PAGE_SIZE))
        except exceptions.InvalidAddressException:
            return None
    return read


#: ``--pairs``: one row per member pair of a group.
PAIR_COLUMNS = [("Group", int), ("Shape", str), ("PID", int), ("PeerPID", int),
                ("InShape", bool), ("Relation", str), ("DecidedBy", str), ("E1", str),
                ("E2", str), ("E3", str), ("E4", str), ("E5", str)]


def pair_rows(groups: List[OutputGroup]):
    """Rows of :data:`PAIR_COLUMNS` (``-`` = evidence not available / not consulted)."""
    for group in groups:
        analysed = set(m.record.pid for m in group.rule.members if m.analysed)
        for verdict in group.rule.pairs:
            evidence = [verdict.e1, verdict.e2, verdict.e3, verdict.e4, verdict.e5]
            yield 0, (group.number, group.rule.shape, verdict.a, verdict.b,
                      verdict.a in analysed and verdict.b in analysed, verdict.relation,
                      verdict.decided_by) + tuple("-" if v is None else str(v) for v in evidence)


def _short_identity(member: Member, build_id: Optional[str] = None) -> str:
    build_id = build_id or member.build_id
    if build_id:
        return build_id[:BUILD_ID_PREFIX]
    return member.identity
