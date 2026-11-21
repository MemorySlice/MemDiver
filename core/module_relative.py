"""Module-relative page keys for VA-capable process views (``module_relative``).

Two independently launched instances of one program map the same modules at
different ASLR bases, so absolute-VA keys (``va:{va}``) line up almost nothing
between them. This module re-keys each captured page by WHAT it is rather than
WHERE it is, from the process's own VMA list:

* a page of a file-backed VMA -> ``mod:{path}:{va - module_base:#014x}``, where
  ``module_base`` is the lowest ``vm_start`` among that file's VMAs (the
  native ``.msl`` key style of ``core.region_align.build_dump_region_map``);
* the anonymous VMA directly adjacent to a module's LAST file VMA (its
  ``.bss``) -> ``mod:{path}:bss:+{va - bss_start:#014x}``;
* ``[heap]`` -> ``heap:+{va - heap_start:#014x}``, heap start being the lowest
  heap VMA start (the kernel's ``start_brk`` page);
* a writable private anonymous VMA whose START VA is identical in EVERY member
  of the alignment -> ``anon:va:{start:#x}:+{va - start:#014x}``. ASLR moves
  modules and ``[heap]``, but a runtime that picks its arena address itself
  (Go: ``0xc000000000``) places it at the same VA in every instance, so the
  start VA is an ASLR-invariant key. Never ``[stack]``/``[vdso]``/``[vvar]``,
  never file-backed, shared or non-writable memory (guard regions);
* every other anonymous VMA (mmap arenas at random addresses, thread stacks,
  ``[stack]``, ``[vdso]``) -> no key: the page is left OUT of the alignment.

Why other anonymous memory is dropped rather than given an ordinal key: an
ordinal (``anon:{size}:{n}``) only corresponds when both processes created
their anonymous mappings in the same order and size, which independent
launches do not guarantee (threads, arenas and lazily-loaded plugins race).
A false correspondence silently classifies unrelated bytes as variance; a
dropped page is counted in ``bytes_discarded`` and named by the
:data:`MODULE_RELATIVE_UNKEYED` diagnostic, which is the honest failure mode.

Offsets are zero-padded so :func:`core.region_align.align_dumps`' lexicographic
key ordering is also numeric ordering within a module.

The VMA listing comes from an image view's ``vmas()`` (``.mdview`` process
view) or from an image-EXTRACTED ``.msl``'s effective VAS map (which
``msl.image_extract`` writes one entry per VMA). No other source offers one.
"""

from __future__ import annotations

import bisect
import ntpath
import posixpath
import re
from dataclasses import dataclass
from typing import (Any, Collection, Dict, FrozenSet, List, NamedTuple, Optional, Sequence,
                    Tuple)

from memdiver.core.image.adapters import VM_SHARED

#: Diagnostic code: captured bytes the module-relative scheme had no key for.
#: Its details also count the bytes keyed by an identical anonymous start VA
#: (``anon_va_keyed_bytes``) when there are any.
MODULE_RELATIVE_UNKEYED = "module_relative_unkeyed"

_OFFSET_FORMAT = "{:#014x}"
#: Key prefix of a page in a VA-identical anonymous VMA; ``{start:#x}`` follows.
ANON_VA_PREFIX = "anon:va:"
#: Key prefix of a module page: ``mod:{path}:{offset}``.
MODULE_KEY_PREFIX = "mod:"
#: Between a module's path and the offset of a page of its ``.bss``.
BSS_KEY_MARK = ":bss:+"


@dataclass(frozen=True)
class AlignmentVma:
    """The facts module-relative keying needs about one VMA."""

    start: int
    end: int
    name: str
    file_backed: bool
    is_heap: bool
    #: ``"rwx"``-style permissions (``"-"`` for a missing bit); ``""`` = unknown,
    #: which never qualifies for :attr:`is_va_keyable_anon`.
    protection: str = ""
    #: Raw ``vm_area_struct.vm_flags``; ``0`` when unknown (an extracted ``.msl``
    #: keeps no flags, so it cannot tell MAP_SHARED from private anonymous).
    vm_flags: int = 0

    @property
    def is_module(self) -> bool:
        """A file mapping with a real path (``<unresolved>`` names never key).

        A Windows path (``C:\\...`` / ``\\\\server\\...``, a minidump's module
        list) is as real as a POSIX one.
        """
        return self.file_backed and (self.name.startswith("/")
                                     or is_windows_path(self.name))

    @property
    def is_va_keyable_anon(self) -> bool:
        """Writable private anonymous memory: what an identical start VA may key.

        ``[stack]`` / ``[vdso]`` / ``[vvar]`` (bracketed names) never qualify;
        neither do ``[heap]`` (keyed by its own rule), file mappings, MAP_SHARED
        mappings, or ``---`` guard regions (no ``w``).
        """
        return (not self.file_backed and not self.is_heap
                and not self.name.startswith("[")
                and "w" in self.protection
                and not self.vm_flags & VM_SHARED)


# -- module names ------------------------------------------------------------------

_WINDOWS_PATH = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")


def is_windows_path(name: str) -> bool:
    """``C:\\dir\\x.dll`` / ``c:/dir/x.dll`` / ``\\\\server\\share\\x.dll``."""
    return bool(_WINDOWS_PATH.match(name or ""))


def module_basename(path: str) -> str:
    """The file name of a module path: POSIX as before, Windows split on ``\\`` too.

    A POSIX path keeps :func:`posixpath.basename` exactly (a ``\\`` is a legal
    character in a Linux file name), so Linux recipes are unchanged.
    """
    if is_windows_path(path):
        return ntpath.basename(path)
    return posixpath.basename(path)


# -- VMA listings ------------------------------------------------------------------

def alignment_vmas(source: Any) -> Optional[List[AlignmentVma]]:
    """The VMA listing *source* can be module-relative keyed by, else ``None``.

    ``None`` for every source that is not a process image view or an
    image-extracted ``.msl`` -- they keep the alignment they always had.
    """
    if getattr(source, "format_name", "") == "msl":
        return _extracted_msl_vmas(source) or _minidump_msl_vmas(source)
    listing = getattr(source, "vmas", None)
    if not (callable(listing) and getattr(source, "supports_va_alignment", False)):
        return None
    vmas = [AlignmentVma(int(v.start), int(v.end), str(v.name or ""),
                         bool(getattr(v, "file_backed", False)),
                         bool(getattr(v, "is_heap", False)),
                         str(getattr(v, "protection", "") or ""),
                         int(getattr(v, "vm_flags", 0) or 0))
            for v in listing()]
    return vmas or None


def is_image_extracted_msl(source: Any) -> bool:
    """An ``.msl`` that ``msl.image_extract`` wrote from a process view."""
    if getattr(source, "format_name", "") != "msl":
        return False
    from memdiver.msl.source_format import reader_is_image_extracted
    return reader_is_image_extracted(source.get_reader())


def _extracted_msl_vmas(source: Any) -> Optional[List[AlignmentVma]]:
    if not is_image_extracted_msl(source):
        return None
    from memdiver.msl.enums import RegionType
    vas_map = source.get_reader().effective_vas_map()
    if vas_map is None:
        return None
    file_types = {int(RegionType.IMAGE), int(RegionType.MAPPED_FILE)}
    vmas = [AlignmentVma(int(e.base_addr), int(e.base_addr) + int(e.region_size),
                         str(e.mapped_path or ""),
                         int(e.region_type) in file_types,
                         int(e.region_type) == int(RegionType.HEAP),
                         _rwx_from_protection_bits(int(e.protection)))
            for e in vas_map.entries]
    return vmas or None


def is_minidump_module_msl(source: Any) -> bool:
    """An ``.msl`` imported from a Windows minidump that carries a module list.

    Such a slice holds every committed region at its real VA and names each
    image by the module list, so it is VA / module-relative alignable. A
    minidump ``.msl`` written before the ModuleListStream was imported has no
    module entries and keeps its flat file-offset fallback.
    """
    if getattr(source, "format_name", "") != "msl":
        return False
    from memdiver.msl.source_format import reader_is_minidump_import
    reader = source.get_reader()
    return reader_is_minidump_import(reader) and bool(reader.collect_modules())


def _minidump_msl_vmas(source: Any) -> Optional[List[AlignmentVma]]:
    """One :class:`AlignmentVma` per committed region of a minidump ``.msl``.

    A region inside a module's ``[base, base + size)`` takes the module path; a
    STACK region is named ``[stack]`` (never a pointer target, never keyed);
    copy-on-write counts as writable (an image's not-yet-written ``.data``
    pages are ``PAGE_WRITECOPY``).
    """
    if not is_minidump_module_msl(source):
        return None
    from memdiver.msl.enums import RegionType
    reader = source.get_reader()
    modules = sorted((int(m.base_addr), int(m.base_addr) + int(m.module_size), str(m.path))
                     for m in reader.collect_modules())
    starts = [m[0] for m in modules]
    file_types = {int(RegionType.IMAGE), int(RegionType.MAPPED_FILE)}
    vmas = []
    for region in reader.collect_regions():
        base, rtype = int(region.base_addr), int(region.region_type)
        name = "[stack]" if rtype == int(RegionType.STACK) else \
            _module_path_at(base, starts, modules)
        vmas.append(AlignmentVma(base, base + int(region.region_size), name,
                                 rtype in file_types, False,
                                 _rwx_from_protection_bits(int(region.protection),
                                                           cow_writable=True)))
    return vmas or None


def _module_path_at(va: int, starts: Sequence[int],
                    modules: Sequence[Tuple[int, int, str]]) -> str:
    """Path of the module whose image holds *va*, else ``""``."""
    i = bisect.bisect_right(starts, va) - 1
    if i >= 0 and va < modules[i][1]:
        return modules[i][2]
    return ""


def _rwx_from_protection_bits(bits: int, *, cow_writable: bool = False) -> str:
    """``"rw-"``-style string of an MSL ``Protection`` bit set (guard has none)."""
    from memdiver.msl.enums import Protection
    if bits & int(Protection.GUARD):
        return "---"
    write = int(Protection.WRITE) | (int(Protection.COW) if cow_writable else 0)
    return "".join(flag if bits & bit else "-" for flag, bit in
                   (("r", int(Protection.READ)), ("w", write),
                    ("x", int(Protection.EXECUTE))))


# -- layout comparison -------------------------------------------------------------

def module_bases(vmas: Sequence[AlignmentVma]) -> Dict[str, int]:
    """``{path: lowest vm_start}`` over the file-backed VMAs."""
    bases: Dict[str, int] = {}
    for vma in vmas:
        if vma.is_module:
            bases[vma.name] = min(bases.get(vma.name, vma.start), vma.start)
    return bases


def layouts_differ(listings: Sequence[Sequence[AlignmentVma]]) -> bool:
    """True when some module common to every listing sits at different bases.

    Different bases mean independent ASLR (separately launched processes);
    forked siblings inherit their parent's layout and keep ``virtual_address``.
    No common module at all is not evidence of anything: ``False``.
    """
    bases = [module_bases(vmas) for vmas in listings]
    if not bases:
        return False
    common = set(bases[0]).intersection(*bases[1:])
    return any(len({b[path] for b in bases}) > 1 for path in common)


def va_identical_anon_starts(
        listings: Sequence[Optional[Sequence[AlignmentVma]]]) -> FrozenSet[int]:
    """Start VAs at which EVERY listing has a :attr:`~AlignmentVma.is_va_keyable_anon` VMA.

    Empty when any listing is missing (the alignment is refused for it anyway)
    or there is none; one member's anonymous VMAs alone prove nothing.
    """
    if not listings or not all(listings):
        return frozenset()
    per_member = [{v.start for v in vmas if v.is_va_keyable_anon}  # type: ignore[union-attr]
                  for vmas in listings]
    return frozenset(set.intersection(*per_member))


def va_identical_anon_starts_of(sources: Sequence[Any]) -> FrozenSet[int]:
    """:func:`va_identical_anon_starts` over the VMA listings of *sources*."""
    return va_identical_anon_starts([alignment_vmas(s) for s in sources])


# -- keying ------------------------------------------------------------------------

class ModuleRelativeKeyer:
    """Page VA -> module-relative key (or ``None``) for one process's VMAs.

    *anon_va_starts* are the start VAs that are keyable anonymous VMAs in every
    member of the alignment (:func:`va_identical_anon_starts`); a keyer cannot
    see the other members, so the caller computes them. Empty (the default) =
    the original rules only. ``heap_keys=False`` leaves ``[heap]`` unkeyed
    (see :func:`_keyed_spans`); the default keeps the ``heap:+off`` rule.
    """

    def __init__(self, vmas: Sequence[AlignmentVma],
                 anon_va_starts: Collection[int] = frozenset(), *,
                 heap_keys: bool = True) -> None:
        ordered = sorted(vmas, key=lambda v: v.start)
        self._spans = _keyed_spans(ordered, anon_va_starts, heap_keys=heap_keys)
        self._starts = [span[0] for span in self._spans]

    def __call__(self, va: int) -> Optional[str]:
        i = bisect.bisect_right(self._starts, va) - 1
        if i < 0:
            return None
        start, end, prefix, base = self._spans[i]
        if va >= end:
            return None
        return prefix + _OFFSET_FORMAT.format(va - base)


class ParsedKey(NamedTuple):
    """A :class:`ModuleRelativeKeyer` key split back into its parts."""

    #: Everything before the offset, as the keyer prepends it (``"mod:/p:bss:+"``).
    prefix: str
    offset: int
    #: The module path of a ``mod:`` key (``.bss`` included), else ``None``.
    module_path: Optional[str]


def parse_key(key: str) -> ParsedKey:
    """``"mod:/p:bss:+0x..10"`` -> ``ParsedKey("mod:/p:bss:+", 0x10, "/p")``.

    The inverse of :class:`ModuleRelativeKeyer`: ``mod:/p:0x..``, ``mod:/p:bss:+0x..``,
    ``heap:+0x..`` and ``anon:va:0x..:+0x..``.
    """
    head, tail = key.rsplit(":", 1)
    sign = "+" if tail.startswith("+") else ""
    return ParsedKey(f"{head}:{sign}", int(tail.lstrip("+"), 16), _module_path_of(key))


def _module_path_of(key: str) -> Optional[str]:
    if not key.startswith(MODULE_KEY_PREFIX):
        return None
    body = key[len(MODULE_KEY_PREFIX):]
    return body.split(BSS_KEY_MARK, 1)[0] if BSS_KEY_MARK in body else body.rsplit(":", 1)[0]


def _keyed_spans(ordered: Sequence[AlignmentVma],
                 anon_va_starts: Collection[int] = frozenset(), *,
                 heap_keys: bool = True,
                 ) -> List[Tuple[int, int, str, int]]:
    """``(start, end, key_prefix, key_base)`` for every keyable VMA, by start.

    ``heap_keys=False`` leaves ``[heap]`` unkeyed (pointer propagation pairs
    heap objects instead; ``heap:+off`` pairs unrelated objects across
    allocation-order families).
    """
    bases = module_bases(ordered)
    last_start = {v.name: v.start for v in ordered if v.is_module}
    heap_starts = [v.start for v in ordered if v.is_heap]
    heap_base = min(heap_starts) if heap_starts else 0
    spans: List[Tuple[int, int, str, int]] = []
    prev: Optional[AlignmentVma] = None
    for vma in ordered:
        if vma.is_module:
            spans.append((vma.start, vma.end, f"{MODULE_KEY_PREFIX}{vma.name}:",
                          bases[vma.name]))
        elif vma.is_heap:
            if heap_keys:
                spans.append((vma.start, vma.end, "heap:+", heap_base))
        elif _is_bss_of(vma, prev, last_start):
            assert prev is not None  # nosec B101 - _is_bss_of checked it
            spans.append((vma.start, vma.end, f"{MODULE_KEY_PREFIX}{prev.name}{BSS_KEY_MARK}",
                          vma.start))
        elif vma.start in anon_va_starts and vma.is_va_keyable_anon:
            spans.append((vma.start, vma.end,
                          f"{ANON_VA_PREFIX}{vma.start:#x}:+", vma.start))
        prev = vma
    return spans


def _is_bss_of(vma: AlignmentVma, prev: Optional[AlignmentVma],
               last_start: Dict[str, int]) -> bool:
    """Anonymous, directly adjacent to the previous VMA, which ends its module."""
    return (prev is not None and not vma.file_backed and prev.is_module
            and prev.end == vma.start and last_start[prev.name] == prev.start)


def unkeyed_diagnostic(unkeyed_bytes: Sequence[int],
                       anon_va_keyed_bytes: Sequence[int] = ()) -> Optional[Any]:
    """INFO ``Diagnostic`` naming the captured bytes left out per dump, if any.

    *anon_va_keyed_bytes* (per dump) are the bytes keyed by an identical
    anonymous start VA; they are reported beside the unkeyed count and only
    appear in ``details`` when non-zero, so a run without any keeps the exact
    pre-existing diagnostic.
    """
    unkeyed_any, anon_any = any(unkeyed_bytes), any(anon_va_keyed_bytes)
    if not (unkeyed_any or anon_any):
        return None
    from memdiver.core.service_result import Diagnostic, Severity
    details: dict = {"unkeyed_bytes": [int(n) for n in unkeyed_bytes]}
    if anon_any:
        details["anon_va_keyed_bytes"] = [int(n) for n in anon_va_keyed_bytes]
    return Diagnostic(
        code=MODULE_RELATIVE_UNKEYED,
        message=_diagnostic_message(sum(unkeyed_bytes), sum(anon_va_keyed_bytes)),
        severity=Severity.INFO,
        details=details,
    )


def _diagnostic_message(unkeyed_total: int, anon_total: int) -> str:
    parts = []
    if unkeyed_total:
        parts.append(f"module_relative alignment left {unkeyed_total} captured "
                     f"bytes unaligned: anonymous memory outside heap and module "
                     f".bss has no ASLR-invariant key across independent processes")
    if anon_total:
        parts.append(f"module_relative alignment keyed {anon_total} captured "
                     f"bytes of anonymous memory by a start VA identical in every "
                     f"dump (anon:va: keys)")
    return "; ".join(parts)
