"""Write one Windows x64 process of a full memory image as a ``.msl`` slice.

The Windows twin of MemDiver's ``msl.image_extract`` (which reads a Linux process view): the
input is a :class:`process_scope.Target` of :mod:`windows_scope` -- its Volatility process
layer and its VAD :class:`windows_scope.Region` records. Every VAD becomes one MSL Memory
Region at its real VA (an image VAD is split into its writable PE sections, protection
``rw``, and the read-only rest, so a reader that keeps writable regions sees an image's
``.data`` like a Linux ELF's writable segment). The region type comes from the VAD kind
(:data:`KIND_REGION_TYPES`).

Page states are honest, as for a minidump import: a page the process layer translates is
``Captured`` (its bytes are written), every other page of a VAD is ``Failed`` (paged out,
demand-zero, reserved-only or unreadable -- the image does not say which, so nothing is
invented and no ``Unmapped`` state is synthesized); the writer flags the file
``PAGE_STATES_INFERRED``. A VAD above :data:`MAX_REGION_PAGES` (the CFG bitmap reservation,
~2 TiB) is listed in the VAS map but not written, as ``msl.image_extract`` skips such VMAs.

Also written: a Module List Index (one module per image VAD), Process Identity (the exe
path of the image at ``PEB.ImageBaseAddress``, the parent pid), optional Thread Context
blocks (``rsp``/``rbp``/``rip`` from each thread's saved trap frame, main thread first and
``Current``; flagged ``Partial``: only three registers), a VAS map, and Import Provenance
whose note names the image file, its size and mtime, and the pid. The image is NOT hashed
(a 35 GB image would take minutes): its identity is ``name + size + mtime``, and the note
says so.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only;
MemDiver (``memdiver.msl``) is imported inside the functions that write; Python 3.8 syntax.
"""
import logging
import os
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from volatility3.framework import exceptions

from . import windows_scope

vollog = logging.getLogger(__name__)

PAGE_SIZE_LOG2 = 12
PAGE_SIZE = 1 << PAGE_SIZE_LOG2
#: Same bound as ``msl.image_extract.MAX_VMA_PAGES`` (64 GiB at 4 KiB).
MAX_REGION_PAGES = 1 << 24
#: VAD kind -> ``memdiver.msl.enums.RegionType`` member name.
KIND_REGION_TYPES = {
    windows_scope.KIND_HEAP: "HEAP",
    windows_scope.KIND_STACK: "STACK",
    windows_scope.KIND_IMAGE: "IMAGE",
    windows_scope.KIND_MAPPED: "MAPPED_FILE",
    windows_scope.KIND_PRIVATE: "ANONYMOUS",
    windows_scope.KIND_SHARED: "SHARED_MEM",
}
#: The ``msl.source_format.IMAGE_EXTRACT_NOTE_MARKER`` value (a slice with a VAS map that
#: aligns by address); repeated here so this module imports no MemDiver at load time.
IMAGE_EXTRACT_NOTE_MARKER = "physical-image extraction"
IMAGE_ID_NOTE = "image not hashed: identified by name+size+mtime"


# --- pure helpers (unit-tested without an image) -------------------------------------------

def region_type_name(kind: str) -> str:
    """The ``RegionType`` member name of a VAD kind (``UNKNOWN`` for an unknown kind)."""
    return KIND_REGION_TYPES.get(kind, "UNKNOWN")


def region_pieces(region) -> List[Tuple[int, int, bool]]:
    """``(start, size, writable)`` pieces of one VAD: an image is cut at its writable PE
    sections (those pieces writable, the gaps not); any other VAD is one piece."""
    if region.kind != windows_scope.KIND_IMAGE or not region.spans:
        return [(region.start, region.size, bool(region.writable))]
    pieces, cursor = [], region.start
    for start, length in sorted(region.spans):
        start, end = max(start, cursor), min(start + length, region.end)
        if end <= start:
            continue
        if start > cursor:
            pieces.append((cursor, start - cursor, False))
        pieces.append((start, end - start, True))
        cursor = end
    if cursor < region.end:
        pieces.append((cursor, region.end - cursor, False))
    return pieces


def page_states(start: int, pages: int, runs: Sequence[Tuple[int, int]],
                captured: int, failed: int) -> bytearray:
    """Per-page states of ``pages`` pages at ``start``: ``captured`` where one readable run
    ``(va, length)`` covers the whole page, else ``failed``."""
    states = bytearray([failed]) * pages
    end = start + pages * PAGE_SIZE
    for run_start, length in runs:
        lo, hi = max(run_start, start), min(run_start + length, end)
        first = (lo - start + PAGE_SIZE - 1) // PAGE_SIZE
        last = (hi - start) // PAGE_SIZE
        if last > first:
            states[first:last] = bytes([captured]) * (last - first)
    return states


def captured_spans(start: int, states: bytearray, captured: int) -> List[Tuple[int, int, int]]:
    """``(stream offset, va, length)`` of each run of captured pages, in page order."""
    spans, stream, page, count = [], 0, 0, len(states)
    while page < count:
        if states[page] != captured:
            page += 1
            continue
        end = page
        while end < count and states[end] == captured:
            end += 1
        length = (end - page) * PAGE_SIZE
        spans.append((stream, start + page * PAGE_SIZE, length))
        stream += length
        page = end
    return spans


def chunk_reader(read: Callable[[int, int], bytes],
                 spans: Sequence[Tuple[int, int, int]]) -> Callable[[int, int], bytes]:
    """``read_chunk(offset, length)`` over the captured-page byte stream of one region."""
    def read_chunk(offset: int, length: int) -> bytes:
        out = bytearray()
        for span_offset, va, span_length in spans:
            lo, hi = max(offset, span_offset), min(offset + length, span_offset + span_length)
            if lo < hi:
                out += read(va + (lo - span_offset), hi - lo)
        return bytes(out)
    return read_chunk


def merged_runs(pieces: Sequence[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Contiguous ``(va, length)`` pieces joined (vol's ``mapping`` yields page pieces)."""
    runs: List[List[int]] = []
    for va, length in pieces:
        if runs and runs[-1][0] + runs[-1][1] == va:
            runs[-1][1] += length
        else:
            runs.append([va, length])
    return [(va, length) for va, length in runs]


def thread_entries(contexts: Sequence[Tuple[Optional[int], Optional[Tuple[int, int, int]], bool]]
                   ) -> List[Tuple[int, Tuple[int, int, int], bool]]:
    """``(tid, (rsp, rbp, rip), current)`` of each thread with registers, list order; only
    the main thread can be ``current`` (a main thread without registers leaves none)."""
    return [(int(tid or 0), regs, bool(main)) for tid, regs, main in contexts
            if regs is not None]


def image_identity(path: Optional[str]) -> Dict[str, str]:
    """Cheap identity fields of the image file (never its sha256)."""
    fields = {"image": os.path.basename(path) if path else "unknown"}
    try:
        stat = os.stat(path) if path else None
    except OSError:
        stat = None
    if stat is not None:
        fields["image_size"] = str(stat.st_size)
        fields["image_mtime_ns"] = str(stat.st_mtime_ns)
    fields["image_id"] = IMAGE_ID_NOTE
    return fields


def note_text(fields: Dict[str, str]) -> str:
    return "%s; %s" % (IMAGE_EXTRACT_NOTE_MARKER,
                       "; ".join("%s=%s" % (k, v) for k, v in fields.items() if v != ""))


# --- the Volatility side ------------------------------------------------------------------

def layer_runs(layer, start: int, size: int) -> List[Tuple[int, int]]:
    """Readable runs of ``[start, start + size)`` of a process layer (vol's ``mapping``)."""
    pieces = []
    try:
        for offset, length, _m_off, _m_len, _layer in layer.mapping(start, size,
                                                                     ignore_errors=True):
            pieces.append((offset, length))
    except exceptions.InvalidAddressException:
        pass
    return merged_runs(pieces)


def _process_field(proc, getter: Callable[[Any], Any]) -> Optional[int]:
    try:
        return int(getter(proc))
    except (exceptions.InvalidAddressException, AttributeError, TypeError, ValueError):
        return None


def exe_path(target) -> str:
    """The path of the image VAD at ``PEB.ImageBaseAddress`` (else the one named like the
    process), empty when neither is known."""
    base = _process_field(target.process, lambda p: p.get_peb().ImageBaseAddress)
    images = [r for r in target.regions or () if r.kind == windows_scope.KIND_IMAGE and r.path]
    for region in images:
        if base is not None and region.start == base:
            return region.path
    name = windows_scope.normalized_name(target.name or "")
    for region in images:
        if name and windows_scope.normalized_name(region.path) == name:
            return region.path
    return ""


def _thread_specs(contexts) -> List[Any]:
    from memdiver.msl.enums import REG_ROLE_FP, REG_ROLE_PC, REG_ROLE_SP
    from memdiver.msl.import_threads import ImportedThread
    from memdiver.msl.thread_registers import thread_context_flags
    from memdiver.msl.types import MslThreadRegister

    def register(name, role, value):
        return MslThreadRegister(name=name, width=8, flags=role,
                                 value=int(value).to_bytes(8, "little"))
    return [ImportedThread(tid, [register("rsp", REG_ROLE_SP, rsp),
                                 register("rbp", REG_ROLE_FP, rbp),
                                 register("rip", REG_ROLE_PC, rip)],
                           thread_context_flags(crashed=False, current=current, partial=True))
            for tid, (rsp, rbp, rip), current in thread_entries(contexts)]


def _add_identity(writer, target, modules) -> None:
    from memdiver.msl.writer import ModuleEntrySpec
    specs = [ModuleEntrySpec(base_addr=r.start, module_size=r.size, path=r.path)
             for r in target.regions or () if r.kind == windows_scope.KIND_IMAGE and r.path]
    if specs:
        writer.add_module_list_index(specs)
    modules.extend(specs)
    path = exe_path(target)
    ppid = _process_field(target.process, lambda p: p.InheritedFromUniqueProcessId) or 0
    if path or ppid:
        writer.add_process_identity(ppid=ppid & 0xFFFFFFFF, exe_path=path,
                                    emit_when_imported=True)


def _add_regions(writer, layer, regions) -> Dict[str, int]:
    """Queue every VAD piece as a streamed Memory Region; return the counts."""
    from memdiver.msl.enums import PageState, Protection, RegionType, VasNameSource
    from memdiver.msl.types import MslVasEntry
    captured, failed = int(PageState.CAPTURED), int(PageState.FAILED)
    counts = {"regions": 0, "skipped": 0, "captured_bytes": 0, "failed_bytes": 0}
    vas = []
    for region in regions:
        region_type = int(getattr(RegionType, region_type_name(region.kind)))
        for start, size, writable in region_pieces(region):
            protection = int(Protection.READ) | (int(Protection.WRITE) if writable else 0)
            pages = (size + PAGE_SIZE - 1) // PAGE_SIZE
            vas.append(MslVasEntry(start, pages * PAGE_SIZE, protection, region_type,
                                   region.path or "", int(VasNameSource.SOURCE_METADATA)
                                   if region.path else int(VasNameSource.UNSPECIFIED)))
            if pages > MAX_REGION_PAGES or pages <= 0:
                counts["skipped"] += 1
                continue
            states = page_states(start, pages, layer_runs(layer, start, pages * PAGE_SIZE),
                                 captured, failed)
            got = states.count(captured) * PAGE_SIZE
            counts["captured_bytes"] += got
            counts["failed_bytes"] += pages * PAGE_SIZE - got
            writer.add_memory_region_source(
                start, pages * PAGE_SIZE,
                chunk_reader(layer.read, captured_spans(start, states, captured)),
                protection=protection, region_type=region_type,
                page_size_log2=PAGE_SIZE_LOG2, page_states=states)
            counts["regions"] += 1
    writer.add_vas_map(vas)
    return counts


def write_process_msl(context, kernel_name: Optional[str], target, out_path: str,
                      image_path: Optional[str], threads: bool = False) -> Dict[str, int]:
    """Write *target* (a Windows :class:`process_scope.Target`) to *out_path*.

    Returns ``regions_written``, ``skipped_regions``, ``captured_bytes``,
    ``failed_bytes``, ``modules_written`` and ``thread_contexts``. Raises ``ValueError``
    when the target has no VAD list (nothing honest to write)."""
    from memdiver.msl.enums import ArchType, OSType, SourceFormat
    from memdiver.msl.import_threads import add_thread_contexts
    from memdiver.msl.writer import MslWriter

    if target.regions is None:
        raise ValueError("pid %s: the VAD tree is unreadable" % target.pid)
    layer = context.layers[target.layer_name]
    writer = MslWriter(out_path, pid=int(target.pid), os_type=OSType.WINDOWS,
                       arch_type=ArchType.X86_64, imported=True)
    modules: List[Any] = []
    _add_identity(writer, target, modules)
    thread_count = 0
    if threads and kernel_name is not None and target.process is not None:
        contexts = windows_scope.process_thread_contexts(context, kernel_name, target.process)
        thread_count = add_thread_contexts(writer, _thread_specs(contexts))
    counts = _add_regions(writer, layer, target.regions)
    fields = image_identity(image_path)
    fields.update(os="windows", pid=str(target.pid), comm=target.name or "",
                  dtb=_dtb(target.process), source="vad")
    size = int(fields.get("image_size", "0"))
    writer.add_import_provenance(source_format=SourceFormat.OTHER, tool_name="memdiver",
                                 orig_file_size=size, note=note_text(fields))
    writer.add_end_of_capture()
    writer.write_streaming()
    return {"regions_written": counts["regions"], "skipped_regions": counts["skipped"],
            "captured_bytes": counts["captured_bytes"], "failed_bytes": counts["failed_bytes"],
            "modules_written": len(modules), "thread_contexts": thread_count}


def _dtb(proc) -> str:
    value = _process_field(proc, lambda p: p.Pcb.DirectoryTableBase)
    return "" if value is None else hex(value)
