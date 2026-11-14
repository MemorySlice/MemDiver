"""Target platform and memory map of a dump, whatever its format.

MemDiver's dump sources each know their platform in a different way — the
``.msl`` file header (``os_type``/``arch_type``/``endianness``), the ELF core
``e_machine`` plus NT_FILE paths, a regioned dump's ``.maps`` names — and a
flat raw dump knows nothing at all. Allocator parsers need one answer
(pointer size, endianness, "is this Android?"), so this module asks each
source the way it can be asked and falls back to an ASSUMED x86_64
little-endian target.

:func:`memory_map_of` does the same for the mapping list: one
:class:`MappedRegion` shape over MSL region blocks, ``.maps`` sidecars and
PT_LOAD tables and the VMAs of an image process view
(:class:`~memdiver.core.image.sources.Vol3LayerSource`).

Nothing here raises for an unknown or unopened source: the answers are
:data:`ASSUMED_PLATFORM` and ``[]``. Sources are expected to be open.
"""

from __future__ import annotations

import bisect
import logging
from dataclasses import dataclass
from typing import Any, Callable, Iterable, List, Literal, Optional, Tuple

logger = logging.getLogger("memdiver.heap.platform")

Endianness = Literal["little", "big"]


@dataclass(frozen=True)
class TargetPlatform:
    """OS / CPU facts an allocator parser needs. ``source`` says how we know."""

    os: str
    arch: str
    pointer_size: int
    endianness: Endianness
    source: str

    @property
    def is_android(self) -> bool:
        return self.os == "android"


ASSUMED_PLATFORM = TargetPlatform("unknown", "x86_64", 8, "little", "assumed")


@dataclass(frozen=True)
class MappedRegion:
    """One mapping of the dumped process. ``perms`` is ``"rwx"``-style."""

    va: int
    size: int
    perms: str
    name: str
    module_path: Optional[str]
    captured: bool

    @property
    def end(self) -> int:
        return self.va + self.size


# -- vocabulary ---------------------------------------------------------------

_OS_NAMES = {0x0000: "windows", 0x0001: "linux", 0x0002: "macos",
             0x0003: "android", 0x0004: "ios", 0x0005: "freebsd"}
_ARCH_NAMES = {0x0000: "x86", 0x0001: "x86_64", 0x0002: "arm64", 0x0003: "arm32"}
_POINTER_SIZES = {"x86": 4, "arm32": 4}
#: ``PagingSpec.arch`` spellings of a view descriptor -> our arch names.
_PAGING_ARCH_NAMES = {"x86_64": "x86_64", "x86": "x86", "i386": "x86",
                      "aarch64": "arm64", "arm64": "arm64", "arm": "arm32"}

# Path fragments that betray the CPU of a Linux-family process, in order.
_ARCH_PATH_HINTS = (
    ("aarch64", "arm64"), ("arm64", "arm64"), ("x86_64", "x86_64"),
    ("i386", "x86"), ("i686", "x86"), ("arm-linux-gnueabi", "arm32"),
)


def _pointer_size(arch: str) -> int:
    return _POINTER_SIZES.get(arch, 8)


def _make_platform(os_name: str, arch: str, endianness: Endianness,
                   source: str) -> TargetPlatform:
    return TargetPlatform(os_name, arch, _pointer_size(arch), endianness, source)


def _perms_string(readable: bool, writable: bool, executable: bool) -> str:
    return (("r" if readable else "-") + ("w" if writable else "-")
            + ("x" if executable else "-"))


def _arch_from_names(names: Iterable[Optional[str]], os_name: str) -> str:
    """CPU guessed from mapping paths; Android with ``lib64`` means arm64."""
    present = [n for n in names if n]
    for name in present:
        for fragment, arch in _ARCH_PATH_HINTS:
            if fragment in name:
                return arch
    if os_name == "android" and any("/lib64/" in n for n in present):
        return "arm64"
    return ASSUMED_PLATFORM.arch


# -- source probes ----------------------------------------------------------------


def _msl_reader(source: Any) -> Any:
    """The open MslReader behind *source*, or ``None``."""
    from memdiver.core.dump_source import MslDumpSource

    if not isinstance(source, MslDumpSource):
        return None
    try:
        return source.get_reader()
    except RuntimeError:
        return None


def _gcore_info(source: Any) -> Any:
    """Parsed ElfCoreInfo of an open gcore source, or ``None``."""
    from memdiver.core.dump_sources.gcore import GCoreDumpSource

    if not isinstance(source, GCoreDumpSource):
        return None
    reader = source._reader  # noqa: SLF001 — no public accessor for the info
    return reader.info if reader._mmap is not None else None  # noqa: SLF001


def _regioned_maps(source: Any) -> Optional[list]:
    """The parsed ``.maps`` MapRegion list of a regioned raw source, or ``None``."""
    from memdiver.core.dump_sources._regioned_base import _RegionedRawSource

    if not isinstance(source, _RegionedRawSource):
        return None
    return list(source._regions)  # noqa: SLF001 — no public accessor


def _image_vmas(source: Any) -> Optional[list]:
    """The VMAs of an open image process view, or ``None`` (not a view / not open).

    A physical or kernel view is an image view too but lists no VMAs: ``[]``.
    """
    from memdiver.core.image.sources import Vol3LayerSource

    if not isinstance(source, Vol3LayerSource):
        return None
    try:
        return source.vmas()
    except RuntimeError:  # the view is not open
        return None


def _msl_platform(source: Any) -> Optional[TargetPlatform]:
    reader = _msl_reader(source)
    if reader is None:
        return None
    hdr = reader.file_header
    os_name = _OS_NAMES.get(int(hdr.os_type), "unknown")
    if os_name == "unknown":
        os_name = _names_os(r.name for r in _msl_region_infos(reader))
    arch = _ARCH_NAMES.get(int(hdr.arch_type), "unknown")
    endianness: Endianness = "big" if int(hdr.endianness) == 0x02 else "little"
    return _make_platform(os_name, arch, endianness, "msl_header")


def _gcore_platform(source: Any) -> Optional[TargetPlatform]:
    from memdiver.core.binary_formats.elf_core_reader import machine_to_arch_type

    info = _gcore_info(source)
    if info is None:
        return None
    arch = _ARCH_NAMES.get(int(machine_to_arch_type(info.machine)), "unknown")
    os_name = _names_os(m.path for m in info.file_mappings)
    # ElfCoreReader only accepts ELFDATA2LSB cores.
    return _make_platform(os_name, arch, "little", "elf_header")


def _regioned_platform(source: Any) -> Optional[TargetPlatform]:
    regions = _regioned_maps(source)
    if not regions:
        return None
    names = [r.path for r in regions]
    os_name = _names_os(names)
    return _make_platform(os_name, _arch_from_names(names, os_name), "little",
                          "mapping_names")


def _image_platform(source: Any) -> Optional[TargetPlatform]:
    """Linux (or Android, by VMA names) of an image process view.

    The CPU is the descriptor's explicit ``paging.arch`` when it names one;
    otherwise the VMA paths decide, defaulting to x86_64, the only CPU the
    process-view adapters (Volatility 3 Linux, x86 paging) can read.
    """
    vmas = _image_vmas(source)
    if not vmas:  # not a process view: a physical / kernel view has no OS to name
        return None
    names = [v.name for v in vmas]
    os_name = _names_os(names)
    paging = source.descriptor.paging
    arch = _paging_arch(paging) or _arch_from_names(names, os_name)
    endianness: Endianness = "big" if paging and paging.endian == "big" else "little"
    return _make_platform(os_name, arch, endianness, "image_view")


def _paging_arch(paging: Any) -> Optional[str]:
    """Our arch name for a descriptor's ``PagingSpec.arch``, ``None`` if unstated."""
    return _PAGING_ARCH_NAMES.get(paging.arch or "") if paging else None


def _names_os(names: Iterable[Optional[str]]) -> str:
    from memdiver.msl.import_preview import names_platform

    return names_platform(names)[0]


_PLATFORM_PROBES: Tuple[Callable[[Any], Optional[TargetPlatform]], ...] = (
    _msl_platform, _gcore_platform, _regioned_platform, _image_platform,
)


def platform_of(source: Any) -> TargetPlatform:
    """Best-known :class:`TargetPlatform` of *source* (never raises)."""
    for probe in _PLATFORM_PROBES:
        found = _safe_call(probe, source)
        if found is not None:
            return found
    return ASSUMED_PLATFORM


def _safe_call(func: Callable[[Any], Any], source: Any) -> Any:
    try:
        return func(source)
    except Exception:  # noqa: BLE001 — a broken source must not break callers
        logger.debug("%s failed on %r", func.__name__, source, exc_info=True)
        return None


# -- memory map ---------------------------------------------------------------


def _msl_region_infos(reader: Any) -> list:
    from memdiver.core.region_view_filter import stored_region_infos

    return stored_region_infos(reader)


def _msl_map(source: Any) -> Optional[List[MappedRegion]]:
    reader = _msl_reader(source)
    if reader is None:
        return None
    vas = _msl_vas_entries(reader)
    return [_msl_mapped_region(info, vas) for info in _msl_region_infos(reader)]


def _msl_vas_entries(reader: Any) -> List[Tuple[int, int, str]]:
    """``(start, end, mapped_path)`` of every effective VAS_MAP entry, sorted.

    :func:`stored_region_infos` only names regions when the VAS_MAP passes
    the *classification* trust rule (``msl_classification_context``), so an
    IMPORTED file without a ``region_names=1`` provenance note comes back
    nameless. The heap layer needs the mapping names whatever that rule
    says, so it joins the VAS_MAP itself.
    """
    entries = [(int(e.base_addr), int(e.base_addr) + int(e.region_size),
                e.mapped_path or "")
               for vas in _safe_call(_msl_vas_maps, reader) or ()
               for e in vas.entries]
    return sorted(entries)


def _msl_vas_maps(reader: Any) -> list:
    """The effective VAS map (last one wins, spec 5.8) as a 0/1-item list."""
    vas_map = reader.effective_vas_map()
    return [vas_map] if vas_map is not None else []


def _vas_name(vas: List[Tuple[int, int, str]], va: int, end: int) -> str:
    """Path of the named VAS entry overlapping ``[va, end)`` the most, or ``""``."""
    best, best_overlap = "", 0
    for start, stop, path in vas:
        if start >= end:
            break
        overlap = min(stop, end) - max(start, va)
        if path and overlap > best_overlap:
            best, best_overlap = path, overlap
    return best


def _module_path_of(name: str) -> Optional[str]:
    """*name* when it is a file path (starts with ``/``), else ``None``."""
    return name if name.startswith("/") else None


def _msl_mapped_region(info: Any, vas: List[Tuple[int, int, str]]
                       ) -> MappedRegion:
    prot = int(info.protection)
    va, size = int(info.base_addr), int(info.size)
    vas_name = "" if info.name else _vas_name(vas, va, va + max(size, 1))
    named_path = info.name or vas_name  # a non-imported .msl names the file here
    module_path = info.module_path or _module_path_of(named_path)
    return MappedRegion(
        va=va, size=size,
        perms=_perms_string(bool(prot & 0x01), bool(prot & 0x02),
                            bool(prot & 0x04)),
        name=info.name or vas_name or info.module_path or "",
        module_path=module_path, captured=info.captured_bytes > 0,
    )


def _regioned_map(source: Any) -> Optional[List[MappedRegion]]:
    regions = _regioned_maps(source)
    if regions is None:
        return None
    usable = source._usable_region_count  # noqa: SLF001
    return [
        MappedRegion(va=r.start, size=r.size, perms=r.perm[:3], name=r.path,
                     module_path=_module_path_of(r.path),
                     captured=idx < usable)
        for idx, r in enumerate(regions)
    ]


def _gcore_map(source: Any) -> Optional[List[MappedRegion]]:
    from memdiver.core.binary_formats.elf_core_reader import PF_R, PF_W, PF_X

    info = _gcore_info(source)
    if info is None:
        return None
    result = []
    for seg in info.segments:
        path = _nt_file_path(info.file_mappings, seg.vaddr)
        result.append(MappedRegion(
            va=seg.vaddr, size=seg.memsz,
            perms=_perms_string(bool(seg.flags & PF_R), bool(seg.flags & PF_W),
                                bool(seg.flags & PF_X)),
            name=path or "", module_path=path, captured=seg.filesz > 0,
        ))
    return result


def _nt_file_path(mappings: Iterable[Any], va: int) -> Optional[str]:
    for mapping in mappings:
        if mapping.start <= va < mapping.end:
            return mapping.path or None
    return None


#: Volatility 3's name for a VMA with no file that is neither heap, stack nor vDSO.
_ANONYMOUS_VMA_NAME = "Anonymous Mapping"


class _CapturedSpans:
    """Which ``[start, end)`` ranges overlap a captured run of an image view."""

    def __init__(self, runs: Iterable[Tuple[int, int, int]]):
        """*runs*: ``(va, length, vas_offset)``, ascending and non-overlapping."""
        spans = [(va, va + length) for va, length, _vas in runs]
        self._starts = [start for start, _end in spans]
        self._ends = [end for _start, end in spans]

    def overlaps(self, start: int, end: int) -> bool:
        last = bisect.bisect_left(self._starts, end) - 1
        return last >= 0 and self._ends[last] > start


def _image_region_name(vma: Any) -> str:
    """The name the heap parsers expect: ``[heap]``, a path, ``[stack]``, or ``""``.

    The image adapter labels the brk heap ``[heap]``; a VMA flagged
    ``is_heap`` is named so whatever label it carries. Volatility's
    "Anonymous Mapping" becomes ``""``, the name of an anonymous mapping in a
    ``.maps`` listing (thread-arena discovery looks for nameless regions).
    """
    if vma.is_heap:
        return "[heap]"
    name = str(vma.name or "")
    return "" if name == _ANONYMOUS_VMA_NAME else name


def _image_mapped_region(vma: Any, captured: _CapturedSpans) -> MappedRegion:
    name = _image_region_name(vma)
    protection = vma.protection or ""
    return MappedRegion(
        va=int(vma.start), size=int(vma.end) - int(vma.start),
        perms=_perms_string("r" in protection, "w" in protection, "x" in protection),
        name=name, module_path=_module_path_of(name) if vma.file_backed else None,
        captured=captured.overlaps(int(vma.start), int(vma.end)),
    )


def _image_map(source: Any) -> Optional[List[MappedRegion]]:
    vmas = _image_vmas(source)
    if vmas is None:
        return None
    captured = _CapturedSpans(source.captured_runs())
    regions = [_image_mapped_region(vma, captured) for vma in vmas]
    return _joined_heap_regions(sorted(regions, key=lambda r: r.va))


def _joined_heap_regions(regions: List[MappedRegion]) -> List[MappedRegion]:
    """Back-to-back ``[heap]`` regions of equal permissions as one region.

    The kernel splits the brk heap into several VMAs once their flags differ
    (a grown ``brk`` gets its own VMA), yet ptmalloc2 sees ONE heap: its
    ``top`` chunk usually spans the seam, and a per-VMA walk would cut it off
    (an implausible header, then no ``top`` to anchor ``main_arena`` on).
    """
    joined: List[MappedRegion] = []
    for region in regions:
        if joined and _continues_heap(joined[-1], region):
            joined[-1] = _joined(joined[-1], region)
        else:
            joined.append(region)
    return joined


def _continues_heap(first: MappedRegion, second: MappedRegion) -> bool:
    return (first.name == second.name == "[heap]" and first.end == second.va
            and first.perms == second.perms)


def _joined(first: MappedRegion, second: MappedRegion) -> MappedRegion:
    return MappedRegion(va=first.va, size=first.size + second.size, perms=first.perms,
                        name=first.name, module_path=None,
                        captured=first.captured or second.captured)


_MAP_PROBES: Tuple[Callable[[Any], Optional[List[MappedRegion]]], ...] = (
    _msl_map, _gcore_map, _regioned_map, _image_map,
)


def memory_map_of(source: Any) -> List[MappedRegion]:
    """Every mapping of *source*, sorted by VA; ``[]`` when unknown."""
    for probe in _MAP_PROBES:
        found = _safe_call(probe, source)
        if found is not None:
            return sorted(found, key=lambda r: r.va)
    return []


def module_paths(source: Any) -> List[str]:
    """Distinct file paths mapped into the process (modules), first-seen order."""
    paths = [r.module_path for r in memory_map_of(source) if r.module_path]
    reader = _safe_call(_msl_reader, source)
    if reader is not None:
        paths.extend(m.path for m in _safe_call(_msl_modules, reader) or ()
                     if m.path)
    return list(dict.fromkeys(paths))


def _msl_modules(reader: Any) -> list:
    return list(reader.collect_modules())
