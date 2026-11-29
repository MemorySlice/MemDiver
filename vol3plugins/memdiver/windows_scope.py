"""Windows x64 processes of a full memory image as MemDiver scan targets (the ``--pid`` adapter).

:func:`process_scope.targets` dispatches here when :func:`process_scope.kernel_os` says
``windows``. A process becomes the same :class:`process_scope.Target` the Linux path builds:
its process layer (``EPROCESS.add_process_layer()``), its sections as ``(va, length)`` from
the VAD tree (writable ones unless ``--all-regions``), its pid, name and ``process:<pid>``
scope. The Windows target also carries :class:`Region` records (a ``kind`` per VAD: ``image``,
``mapped_file``, ``heap``, ``stack`` or ``private``) and its ``EPROCESS`` for thread registers.

Thread registers (:func:`process_thread_registers`), the Windows analogue of the Linux
``pt_regs`` walk: the threads of ``EPROCESS.ThreadListHead`` (cycle guard; a thread whose
``Cid.UniqueProcess`` is another pid is dropped -- a smeared list mixes foreign threads in),
the first own thread is the main thread, and the user registers come from the ``_KTRAP_FRAME``
at ``KTHREAD.InitialStack - sizeof(_KTRAP_FRAME)`` (the base trap frame), else from
``KTHREAD.TrapFrame``; a frame counts only when ``SegCs & 0xffff == 0x33`` (64-bit user CS).
The result has the template's shape: ``[((sp, fp, "x86_64") | None, main)]``.

The pure helpers (:func:`own_threads`, :func:`user_registers`, :func:`trap_frame_addresses`,
:func:`region_kind`, :func:`select_sections`, ...) take plain values or callables, so a
synthesized plugin can inline them verbatim and the tests drive them with fake objects.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only;
every ``volatility3.plugins.windows`` import stays inside a function; Python 3.8 syntax.
"""
import logging
import re
import struct
from typing import Any, Callable, Iterable, List, Optional, Sequence, Set, Tuple

from volatility3.framework import exceptions

vollog = logging.getLogger(__name__)

#: ``KTRAP_FRAME.SegCs`` of a thread that entered the kernel from 64-bit user mode.
USER_CS = 0x33
#: The architecture label of the register tuples (the ``.msl`` Thread Context name).
ARCH = "x86_64"
#: ``MMVAD_FLAGS.Protection`` is an MM protection index; its low 3 bits are the base
#: protection (``MM_READWRITE`` 4, ``MM_WRITECOPY`` 5, ``MM_EXECUTE_READWRITE`` 6,
#: ``MM_EXECUTE_WRITECOPY`` 7), the high bits modifiers (nocache, guard, decommit).
MM_PROTECTION_BASE = 0x7
MM_WRITABLE = frozenset((4, 5, 6, 7))
MM_NOACCESS_MODIFIERS = 0x18   # MM_DECOMMIT / MM_NOACCESS (0x18 and 0x10 with base 0)
#: ``MMVAD_FLAGS.VadType`` of an image (exe/dll) view.
VAD_IMAGE_MAP = 2
MAX_HEAPS = 256
PAGE_SIZE = 0x1000
IMAGE_SCN_MEM_WRITE = 0x80000000
MAX_PE_SECTIONS = 96
MAX_THREADS = 4096

KIND_IMAGE = "image"
KIND_MAPPED = "mapped_file"
KIND_HEAP = "heap"
KIND_STACK = "stack"
KIND_PRIVATE = "private"
KIND_SHARED = "shared"
#: Private config subtree where :func:`build_kernel` builds the Windows kernel module.
KERNEL_CONFIG_PATH = "memdiver_windows_kernel"


class Region(object):
    """One VAD of a Windows process: ``start``, ``size``, ``kind``, ``writable``, ``path`` and,
    for an image, ``spans``: its writable PE sections as ``(va, length)``.

    An image VAD is always ``EXECUTE_WRITECOPY`` whatever its sections are, so it is not
    ``writable`` itself; its ``.data``-like sections are -- the Windows analogue of the
    writable segment mappings of a Linux ELF."""

    __slots__ = ("start", "size", "kind", "writable", "path", "spans")

    def __init__(self, start, size, kind, writable, path=None, spans=()):
        self.start = start
        self.size = size
        self.kind = kind
        self.writable = writable
        self.path = path
        self.spans = list(spans)

    @property
    def end(self) -> int:
        return self.start + self.size

    def __repr__(self):
        return "Region(0x%x, 0x%x, %s, %s)" % (self.start, self.size, self.kind,
                                                "rw" if self.writable else "ro")


def _int(value, default=None):
    try:
        return int(value)
    except (exceptions.InvalidAddressException, TypeError, ValueError, AttributeError):
        return default


# --- names --------------------------------------------------------------------------------

def normalized_name(name: str) -> str:
    """``ssh.exe`` / ``SSH.EXE`` -> ``ssh``: the Linux comm form a ``wanted(comm)`` knows."""
    base = re.split(r"[/\\]", name or "")[-1]
    return base[:-4].lower() if base.lower().endswith(".exe") else base


def name_matches(name: str, names: Iterable[str]) -> bool:
    """``--comm`` on Windows: the image name exactly, or both without ``.exe`` (any case)."""
    names = list(names)
    return name in names or normalized_name(name) in set(normalized_name(n) for n in names)


def wanted_by(wanted: Optional[Callable[[str], bool]], name: str) -> bool:
    """A Linux ``wanted(comm)`` predicate asked about a Windows image name (with and without
    ``.exe``); ``None`` wants every process."""
    return wanted is None or bool(wanted(name)) or bool(wanted(normalized_name(name)))


def process_pid(proc) -> Optional[int]:
    return _int(getattr(proc, "UniqueProcessId", None))


def process_name(proc) -> str:
    """``EPROCESS.ImageFileName`` (15 characters at most), empty when unreadable."""
    try:
        field = proc.ImageFileName
        return field.cast("string", max_length=field.vol.count, errors="replace")
    except (exceptions.InvalidAddressException, AttributeError):
        return ""


# --- the kernel module ----------------------------------------------------------------------

def build_kernel(context, layer_name: str) -> Optional[str]:
    """The name of a Windows kernel module built on *layer_name* (vol's PDB scan + module
    automagic on a private config path, once per context), or None when no kernel PDB resolves.

    vol builds a plugin's OPTIONAL kernel requirement only on Linux; the PDB scan skips a
    plugin whose mandatory requirements are all met, so a Windows image arrives without one."""
    from volatility3.framework import interfaces

    key = interfaces.configuration.path_join(KERNEL_CONFIG_PATH, "kernel")
    failed = interfaces.configuration.path_join(KERNEL_CONFIG_PATH, "unresolved")
    try:
        built = _module_name(context, context.config.get(key, None))
        if built or context.config.get(failed, False):
            return built
        _run_kernel_automagic(context, layer_name, key)
        built = _module_name(context, context.config.get(key, None))
        if not built:
            context.config[failed] = True
        return built
    except Exception as err:  # any automagic failure: no kernel, a named refusal upstream
        vollog.warning("Windows kernel symbols could not be resolved: %s", err)
        return None


def _run_kernel_automagic(context, layer_name: str, key: str) -> None:
    """vol's ``KernelPDBScanner`` then ``KernelModule`` on a mandatory kernel requirement
    whose ``layer_name`` is the stacked Windows layer."""
    from volatility3.framework import interfaces
    from volatility3.framework.automagic import module as module_magic
    from volatility3.framework.automagic import pdbscan
    from volatility3.framework.configuration import requirements

    path = interfaces.configuration.path_join
    requirement = requirements.ModuleRequirement(
        name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"])
    layer = context.layers[layer_name]
    context.config[path(key, "layer_name")] = layer_name
    # The PDB scan only scans a layer whose ``memory_layer`` is configured too.
    context.config[path(key, "layer_name", "memory_layer")] = layer.config["memory_layer"]
    pdbscan.KernelPDBScanner(context, KERNEL_CONFIG_PATH)(context, KERNEL_CONFIG_PATH,
                                                          requirement)
    # The scan records the kernel's offset on the layer's own config path; the module
    # automagic reads it below the requirement (the stacked layer lives elsewhere).
    offset = layer.config.get("kernel_virtual_offset", None)
    if offset is None:
        vollog.warning("Windows kernel not found by the PDB scan of layer %s", layer_name)
        return
    context.config[path(key, "layer_name", "kernel_virtual_offset")] = offset
    module_magic.KernelModule(context, KERNEL_CONFIG_PATH)(context, KERNEL_CONFIG_PATH,
                                                           requirement)


def _module_name(context, name) -> Optional[str]:
    if not isinstance(name, str) or not name:
        return None
    try:
        context.modules[name]
    except (KeyError, AttributeError):
        return None
    return name


# --- process list -------------------------------------------------------------------------

def list_processes(context, kernel_name: str, pids: Sequence[int] = ()) -> List[Any]:
    """The ``EPROCESS`` objects of the image (``windows.pslist``), only ``pids`` when given."""
    from volatility3.plugins.windows import pslist  # lazy: only on a Windows image

    filter_func = pslist.PsList.create_pid_filter(list(pids)) if pids else (lambda _p: False)
    return list(pslist.PsList.list_processes(context, kernel_module_name=kernel_name,
                                             filter_func=filter_func))


def select_processes(procs, pids=(), comms=(), wanted=None) -> List[Any]:
    """``pids`` OR ``comms`` (a union, as on Linux); neither: the ones ``wanted`` names."""
    pids, comms = set(int(p) for p in pids or ()), list(comms or ())
    chosen = []
    for proc in procs:
        pid, name = process_pid(proc), process_name(proc)
        if pid is None:
            continue
        if pids or comms:
            if pid in pids or (comms and name_matches(name, comms)):
                chosen.append(proc)
        elif wanted_by(wanted, name):
            chosen.append(proc)
    return chosen


# --- threads and their user registers -----------------------------------------------------

def own_threads(threads: Iterable[Any], pid: int, offset_of: Callable[[Any], int],
                owner_of: Callable[[Any], Optional[int]]) -> List[Any]:
    """The threads of *pid* in list order: stop at the first repeated entry (cycle guard)
    and drop a thread whose owner is another process (a smeared list)."""
    seen: Set[int] = set()
    kept = []
    for thread in threads:
        offset = offset_of(thread)
        if offset in seen or len(seen) >= MAX_THREADS:
            break
        seen.add(offset)
        if owner_of(thread) == pid:
            kept.append(thread)
    return kept


def trap_frame_addresses(initial_stack: Optional[int], trap_frame: Optional[int],
                         trap_size: int) -> List[Tuple[str, int]]:
    """Where the user registers of a thread are saved, in the order they are tried: the base
    trap frame at the top of the kernel stack, then ``KTHREAD.TrapFrame``."""
    found = []
    if initial_stack:
        found.append(("basetrap", initial_stack - trap_size))
    if trap_frame:
        found.append(("trapframe", trap_frame))
    return found


def user_registers(frames: Iterable[Optional[Tuple[int, int, int, int]]]
                   ) -> Optional[Tuple[int, int, int]]:
    """``(rsp, rbp, rip)`` of the first ``(cs, rip, rsp, rbp)`` frame from 64-bit user mode."""
    for frame in frames:
        if frame is None or frame[0] is None or frame[2] is None:
            continue
        cs, rip, rsp, rbp = frame
        if cs & 0xFFFF == USER_CS:
            return rsp, rbp or 0, rip
    return None


def _owner(thread) -> Optional[int]:
    return _int(getattr(getattr(thread, "Cid", None), "UniqueProcess", None))


def process_threads(context, kernel_name: str, proc) -> List[Any]:
    """The ``_ETHREAD`` objects of *proc* (:func:`own_threads` over ``ThreadListHead``)."""
    kernel = context.modules[kernel_name]
    try:
        entries = proc.ThreadListHead.to_list(kernel.symbol_table_name + "!_ETHREAD",
                                              "ThreadListEntry")
        return own_threads(entries or (), process_pid(proc), lambda t: t.vol.offset, _owner)
    except (exceptions.InvalidAddressException, AttributeError) as err:
        vollog.debug("pid %s: thread list unreadable: %s", process_pid(proc), err)
        return []


def _read_trap_frame(kernel, address) -> Optional[Tuple[int, int, int, int]]:
    try:
        frame = kernel.object(object_type="_KTRAP_FRAME", offset=address, absolute=True)
        return _int(frame.SegCs), _int(frame.Rip), _int(frame.Rsp), _int(frame.Rbp)
    except (exceptions.InvalidAddressException, exceptions.SymbolError, AttributeError):
        return None


def thread_user_registers(kernel, thread, trap_size: int) -> Optional[Tuple[int, int, int]]:
    """``(rsp, rbp, rip)`` of one ``_ETHREAD`` from its saved trap frame, else None."""
    tcb = getattr(thread, "Tcb", None)
    addresses = trap_frame_addresses(_int(getattr(tcb, "InitialStack", None)),
                                     _int(getattr(tcb, "TrapFrame", None)), trap_size)
    return user_registers(_read_trap_frame(kernel, address) for _source, address in addresses)


def register_entries(registers: Sequence[Optional[Tuple[int, int, int]]]
                     ) -> List[Tuple[Optional[Tuple[int, int, str]], bool]]:
    """``[((sp, fp, "x86_64") | None, main)]``, the first thread being the main one."""
    return [(None if regs is None else (regs[0], regs[1], ARCH), index == 0)
            for index, regs in enumerate(registers)]


def process_thread_contexts(context, kernel_name: str, proc
                            ) -> List[Tuple[Optional[int], Optional[Tuple[int, int, int]], bool]]:
    """``[(tid, (rsp, rbp, rip) | None, main)]`` of every thread of *proc*, list order (the
    first is the main thread): what a ``.msl`` Thread Context block records."""
    kernel = context.modules[kernel_name]
    try:
        trap_size = kernel.get_type("_KTRAP_FRAME").size
    except (exceptions.SymbolError, AttributeError):
        return []
    return [(_int(getattr(getattr(thread, "Cid", None), "UniqueThread", None)),
             thread_user_registers(kernel, thread, trap_size), index == 0)
            for index, thread in enumerate(process_threads(context, kernel_name, proc))]


def process_thread_registers(context, kernel_name: str, proc
                             ) -> List[Tuple[Optional[Tuple[int, int, str]], bool]]:
    """``[((sp, fp, "x86_64") | None, main)]`` of every thread of *proc* (see module doc)."""
    return register_entries([regs for _tid, regs, _main
                             in process_thread_contexts(context, kernel_name, proc)])


# --- VAD regions ---------------------------------------------------------------------------

def is_writable(protection: Optional[int]) -> bool:
    """A VAD ``Protection`` index that allows writes (copy-on-write counts)."""
    if protection is None:
        return False
    return (protection & MM_PROTECTION_BASE) in MM_WRITABLE


def region_kind(start: int, end: int, vad_type: Optional[int], file_name: Optional[str],
                private: Optional[int], heaps: Iterable[int], stack_sps: Iterable[int]) -> str:
    """``image`` / ``mapped_file`` / ``stack`` / ``heap`` / ``private`` / ``shared`` (a
    section without a file, e.g. pagefile-backed shared memory) of one VAD."""
    if vad_type == VAD_IMAGE_MAP:
        return KIND_IMAGE
    if file_name:
        return KIND_MAPPED
    if any(start <= sp < end for sp in stack_sps):
        return KIND_STACK
    if any(start <= heap < end for heap in heaps):
        return KIND_HEAP
    return KIND_PRIVATE if private or private is None else KIND_SHARED


def select_sections(regions: Iterable[Region], all_regions: bool) -> List[Tuple[int, int]]:
    """The ``(va, length)`` sections a plugin reads: writable regions and the writable
    sections of images, or every region whole (``all_regions``)."""
    sections = []
    for region in regions:
        if region.size <= 0:
            continue
        if all_regions or region.writable:
            sections.append((region.start, region.size))
        else:
            sections.extend(span for span in region.spans if span[1] > 0)
    return sections


def pe_writable_spans(read: Callable[[int, int], Optional[bytes]], base: int,
                      image_size: int) -> List[Tuple[int, int]]:
    """The writable sections (``IMAGE_SCN_MEM_WRITE``) of the PE image mapped at *base*, as
    page-rounded ``(va, length)`` inside the image; empty when its headers are unreadable."""
    header = read(base, 0x40)
    if not header or len(header) < 0x40 or header[:2] != b"MZ":
        return []
    e_lfanew = struct.unpack_from("<I", header, 0x3C)[0]
    if e_lfanew > PAGE_SIZE - 24:
        return []
    file_header = read(base + e_lfanew, 24)
    if not file_header or len(file_header) < 24 or file_header[:4] != b"PE\0\0":
        return []
    count, = struct.unpack_from("<H", file_header, 6)
    optional_size, = struct.unpack_from("<H", file_header, 20)
    count = min(count, MAX_PE_SECTIONS)
    table = read(base + e_lfanew + 24 + optional_size, 40 * count) if count else b""
    if not table or len(table) < 40 * count:
        return []
    spans = []
    for index in range(count):
        virtual_size, rva, raw_size = struct.unpack_from("<III", table, 40 * index + 8)
        flags, = struct.unpack_from("<I", table, 40 * index + 36)
        size = _page_up(virtual_size or raw_size)
        if not flags & IMAGE_SCN_MEM_WRITE or not size or rva >= image_size:
            continue
        spans.append((base + rva, min(size, image_size - rva)))
    return spans


def _page_up(value: int) -> int:
    return (value + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)


def _vad_flags(vad):
    for path in (("u", "VadFlags"), ("Core", "u", "VadFlags")):
        node = vad
        try:
            for member in path:
                if not node.has_member(member):
                    node = None
                    break
                node = getattr(node, member)
        except (exceptions.InvalidAddressException, AttributeError):
            node = None
        if node is not None:
            return node
    return None


def _vad_file_name(vad) -> Optional[str]:
    try:
        name = vad.get_file_name()
    except (exceptions.InvalidAddressException, AttributeError):
        return None
    return name if isinstance(name, str) and name else None


def _vad_private(vad) -> Optional[int]:
    try:
        return _int(vad.get_private_memory())
    except (exceptions.InvalidAddressException, AttributeError):
        return None


def process_heaps(context, layer_name: str, proc) -> List[int]:
    """The heap bases of ``PEB.ProcessHeaps`` (empty when the PEB is not readable)."""
    try:
        peb = proc.get_peb()
        count = min(_int(peb.NumberOfHeaps, 0), MAX_HEAPS)
        array = _int(peb.ProcessHeaps, 0)
        if not count or not array:
            return []
        data = context.layers[layer_name].read(array, 8 * count)
    except (exceptions.InvalidAddressException, AttributeError, TypeError):
        return []
    return [value for value in struct.unpack("<%dQ" % count, data) if value]


def vad_regions(proc, heaps: Iterable[int] = (), stack_sps: Iterable[int] = (),
                read: Optional[Callable[[int, int], Optional[bytes]]] = None
                ) -> Optional[List[Region]]:
    """Every VAD of *proc* as a :class:`Region`, sorted; None when the tree is unreadable.
    *read* (process-layer bytes or None) finds the writable PE sections of image VADs."""
    heaps, stack_sps = list(heaps), list(stack_sps)
    regions = []
    try:
        for vad in proc.get_vad_root().traverse():
            start, end = _int(vad.get_start()), _int(vad.get_end())
            if start is None or end is None or end < start:
                continue
            flags = _vad_flags(vad)
            protection = _int(getattr(flags, "Protection", None)) if flags is not None else None
            vad_type = _int(getattr(flags, "VadType", None)) if flags is not None else None
            path = _vad_file_name(vad)
            kind = region_kind(start, end + 1, vad_type, path, _vad_private(vad), heaps,
                               stack_sps)
            size = end + 1 - start
            if kind == KIND_IMAGE:
                spans = pe_writable_spans(read, start, size) if read is not None else []
                regions.append(Region(start, size, kind, False, path, spans))
            else:
                regions.append(Region(start, size, kind, is_writable(protection), path))
    except (exceptions.InvalidAddressException, AttributeError, RuntimeError) as err:
        vollog.warning("could not list the VADs of pid %s: %s", process_pid(proc), err)
        return None
    return sorted(regions, key=lambda r: r.start)


def layer_reader(layer) -> Callable[[int, int], Optional[bytes]]:
    """``read(va, length)``: the bytes, or None when any of them is not mapped."""
    def read(address, length):
        try:
            return layer.read(address, length)
        except exceptions.InvalidAddressException:
            return None
    return read


# --- targets --------------------------------------------------------------------------------

def process_target(context, kernel_name: str, proc, all_regions: bool, target_class):
    """One :class:`process_scope.Target` of a Windows process, or None without a layer."""
    pid, name = process_pid(proc), process_name(proc)
    try:
        layer = proc.add_process_layer()
    except (exceptions.InvalidAddressException, AttributeError):
        layer = None
    if not layer:
        vollog.info("pid %s (%s): no process layer (exited or no address space)", pid, name)
        return None
    registers = process_thread_registers(context, kernel_name, proc)
    stack_sps = [regs[0] for regs, _main in registers if regs is not None]
    regions = vad_regions(proc, process_heaps(context, layer, proc), stack_sps,
                          layer_reader(context.layers[layer]))
    sections = None if regions is None else select_sections(regions, all_regions)
    target = target_class(layer, sections, pid, name, "process:%d" % pid)
    target.regions = regions
    target.process = proc
    target.thread_registers = registers
    return target


def windows_targets(context, kernel_name: str, pids=(), comms=(), wanted=None,
                    all_regions: bool = False, target_class=None) -> List[Any]:
    """The targets of the selected processes, sorted by pid (see :func:`select_processes`)."""
    procs = select_processes(list_processes(context, kernel_name, pids if not comms else ()),
                             pids, comms, wanted)
    found = []
    for proc in sorted(procs, key=lambda p: process_pid(p)):
        target = process_target(context, kernel_name, proc, all_regions, target_class)
        if target is not None:
            found.append(target)
    return found
