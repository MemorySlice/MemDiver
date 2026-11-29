"""Select process targets and read their mapped memory in Volatility 3.

A stacked MSL file supplies one target. For a Linux memory image, select
tasks by PID or process name; for a Windows image, processes by PID or image
name (:mod:`windows_scope`, the ``--pid`` adapter). The default region filter selects writable
mappings. Enable ``all_regions`` to include other mappings. A byte limit
bounds each process read, and unmapped or unreadable ranges can leave gaps.

Use only the standard library, Volatility 3, and sibling modules here.
"""
import logging
import re
from typing import Callable, Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements

vollog = logging.getLogger(__name__)

VM_WRITE = 0x2
MSL_WRITE = 0x2
READ_CHUNK = 16 << 20
DEFAULT_MAX_MB = 1024


class PrimaryOrKernelLayer(requirements.TranslationLayerRequirement):
    """Mandatory layer requirement that the kernel module's layer also satisfies (so the
    LayerStacker runs, and on a kernel image the symbol automagic can build ``kernel``)."""

    def unsatisfied(self, context, config_path):
        own = interfaces.configuration.path_join(config_path, self.name)
        kernel_layer = interfaces.configuration.path_join(config_path, "kernel", "layer_name")
        if context.config.get(own, None) is None and context.config.get(kernel_layer, None):
            return {}
        return super().unsatisfied(context, config_path)


def target_requirements(pid_description: str) -> List[interfaces.configuration.RequirementInterface]:
    """Which process to read, shared by every process plugin: kernel, layer and ``--pid``."""
    return [
        requirements.ModuleRequirement(
            name="kernel", description="Linux kernel (for --pid on a memory image)",
            architectures=["Intel32", "Intel64"], optional=True),
        PrimaryOrKernelLayer(name="primary", description="Memory layer"),
        requirements.ListRequirement(
            name="pid", element_type=int, optional=True, description=pid_description),
    ]


def read_requirements() -> List[interfaces.configuration.RequirementInterface]:
    """How much of it to read, shared by every process plugin: ``--all-regions``, ``--max-mb``."""
    return [
        requirements.BooleanRequirement(
            name="all_regions", optional=True, default=False,
            description="Also read non-writable mappings"),
        requirements.IntRequirement(
            name="max_mb", optional=True, default=DEFAULT_MAX_MB,
            description="Read at most this many MiB per process"),
    ]


# ``write_text`` lives in the kernel helpers so ``linux.*`` plugins never import a process plugin;
# it is re-exported here for ``memdiver.ssh`` / ``memdiver.wireguard_go``.
from ..linux.kernel_common import write_text  # noqa: E402,F401
from . import windows_scope  # noqa: E402  (stdlib + volatility3.framework only at import)


class Target(object):
    """One process to analyse: its layer, sections (``None`` = whole layer), pid and name.

    A Windows image target (:mod:`windows_scope`) also carries ``regions`` (one
    :class:`windows_scope.Region` per VAD, with its ``kind``), ``process`` (its ``EPROCESS``)
    and ``thread_registers`` (``[((sp, fp, arch) | None, main)]``); elsewhere they are None."""

    def __init__(self, layer_name, sections, pid, name, scope, regions=None, process=None,
                 thread_registers=None):
        self.layer_name = layer_name
        self.sections = sections
        self.pid = pid
        self.name = name
        self.scope = scope
        self.regions = regions
        self.process = process
        self.thread_registers = thread_registers


def kernel_module(context, config):
    name = config.get("kernel", None)
    if not name or not isinstance(name, str):
        return None
    try:
        return context.modules[name]
    except (KeyError, AttributeError):
        return None


# --- which OS the image's kernel is (one detector for every MemDiver plugin) ---------------

#: Refusal code of a kernel image that is not Linux (Windows, macOS): one code, every plugin.
NON_LINUX_KERNEL = "non_linux_kernel"
#: A symbol only that OS's kernel symbol table has (the fallback when no layer names its OS).
_OS_MARKER_SYMBOLS = (("linux", "init_task"), ("windows", "PsActiveProcessHead"))
_OS_LABELS = {"windows": "Windows", "mac": "macOS"}


#: Vol's OS-specific Intel layer mixins (``layers.intel``), matched by name: no import needed.
_OS_LAYER_MIXINS = (("windows", "WindowsMixin"), ("linux", "LinuxMixin"))


def layer_os(context, layer_name) -> Optional[str]:
    """The OS a kernel layer belongs to (lower case), else None.

    First the ``os`` a vol stacker published (``metadata={"os": ...}``; ``Unknown`` or missing
    means "not said" -- the Windows self-referential DTB stacker leaves it ``Unknown``), then
    the layer's class: vol's ``WindowsIntel*`` / ``LinuxIntel*`` layers carry an OS mixin."""
    try:
        layer = context.layers[layer_name]
        value = layer.metadata.get("os", None)
    except (KeyError, AttributeError, TypeError):
        return None
    if isinstance(value, str) and value.lower() not in ("", "unknown"):
        return value.lower()
    bases = set(cls.__name__ for cls in type(layer).__mro__)
    for os_name, mixin in _OS_LAYER_MIXINS:
        if mixin in bases:
            return os_name
    return None


def symbol_table_os(context, table_name) -> Optional[str]:
    """``linux`` / ``windows`` by a marker symbol in the kernel's symbol table, else None."""
    for os_name, symbol in _OS_MARKER_SYMBOLS:
        try:
            context.symbol_space[table_name].get_symbol(symbol)
        except (exceptions.SymbolError, KeyError, AttributeError, TypeError, ValueError):
            continue
        return os_name
    return None


def kernel_os(context, config) -> Optional[str]:
    """The OS of the image's kernel (``linux``, ``windows``, ``mac``), or None when nothing says.

    Checks the kernel's layer, then the primary layer, then the kernel symbol table. Never
    imports an OS plugin, so it is safe at refusal time and for a future Windows ``--pid``
    adapter (:func:`targets` would dispatch on ``kernel_os(...) == "windows"``)."""
    module = kernel_module(context, config)
    layers = [getattr(module, "layer_name", None), config.get("kernel.layer_name", None),
              config.get("primary", None)]
    for name in layers:
        found = layer_os(context, name) if name else None
        if found:
            return found
    table = (getattr(module, "symbol_table_name", None)
             or config.get("kernel.symbol_table_name", None))
    return symbol_table_os(context, table) if table else None


def non_linux_detail(os_name: str) -> str:
    """The one honest explanation every MemDiver plugin gives on a non-Linux kernel image."""
    label = _OS_LABELS.get(os_name, os_name)
    if os_name == "windows":
        return ("Windows kernel image: this plugin needs a Linux kernel image (Linux tasks and "
                "their page frames) or a .msl slice; on a Windows image the per-process plugins "
                "(memdiver.ssh, memdiver.keyscan, memdiver.extract, memdiver.discover, "
                "memdiver.ssh_hostkeys, memdiver.wireguard_go) take --pid, or use a process "
                "dump (minidump -> memdiver import) as a .msl slice")
    return ("%s kernel image: MemDiver's process plugins need a Linux kernel image or a .msl "
            "slice; for %s use a .msl process slice - full-image %s support: not available"
            % (label, label, label))


def non_linux_refusal(context, config, windows_ok: bool = False) -> Optional[Tuple[str, str]]:
    """``(NON_LINUX_KERNEL, detail)`` when the image's kernel is identified and not Linux.

    None for Linux, a ``.msl`` slice or an unidentified kernel (the plugin's own checks run),
    and for Windows when the plugin has a Windows path (``windows_ok``)."""
    if _is_msl_input(context, config):
        return None
    os_name = kernel_os(context, config)
    if os_name is None or os_name == "linux" or (windows_ok and os_name == "windows"):
        return None
    return NON_LINUX_KERNEL, non_linux_detail(os_name)


# --- Windows images: the --pid adapter (windows_scope) -------------------------------------

#: Refusal code of a Windows image whose kernel symbols could not be resolved.
NO_WINDOWS_KERNEL = "no_kernel"
NO_WINDOWS_KERNEL_DETAIL = ("Windows kernel image without usable kernel symbols: the ntkrnlmp "
                            "PDB was not found (pass -s <dir with the ntkrnlmp ISF>, or run "
                            "without --offline once to download it)")


def is_windows_image(context, config) -> bool:
    """The input is a full Windows kernel image (never a ``.msl`` slice)."""
    return not _is_msl_input(context, config) and kernel_os(context, config) == "windows"


def windows_kernel_name(context, config) -> Optional[str]:
    """The Windows kernel module of this run: the plugin's own, else one built on the stacked
    kernel layer (vol leaves an OPTIONAL kernel requirement unbuilt on a Windows image)."""
    module = kernel_module(context, config)
    if module is not None:
        return config["kernel"]
    layer = config.get("kernel.layer_name", None) or config.get("primary", None)
    return windows_scope.build_kernel(context, layer) if layer else None


def windows_targets(context, config, pids=(), comms=(), wanted=None) -> Optional[List[Target]]:
    """The selected processes of a Windows image (``pids`` OR ``comms``, else ``wanted``);
    None when its kernel symbols cannot be resolved."""
    kernel = windows_kernel_name(context, config)
    if kernel is None:
        return None
    return windows_scope.windows_targets(context, kernel, pids, comms, wanted,
                                         bool(config.get("all_regions")), Target)


def target_thread_registers(context, config, target: Target):
    """``([((sp, fp, arch) | None, main) per thread], reason)`` of a target; registers are
    known for a Windows image process (its saved trap frames), else ``(None, reason)``."""
    if target.thread_registers is None and target.process is not None:
        kernel = windows_kernel_name(context, config)
        if kernel is not None:
            target.thread_registers = windows_scope.process_thread_registers(
                context, kernel, target.process)
    if target.thread_registers:
        return target.thread_registers, None
    return None, ("thread.no_thread_context: no thread registers for %s (a Windows image "
                  "process with readable trap frames has them)" % target.scope)


def _is_msl_input(context, config) -> bool:
    """The ``-f`` input is a ``.msl`` slice (its layer publishes ``msl``; never an ``os``)."""
    primary = config.get("primary", None)
    try:
        return bool(primary and context.layers[primary].metadata.get("msl"))
    except (KeyError, AttributeError, TypeError):
        return False


def base_layer(context, config) -> str:
    primary = config.get("primary", None)
    if primary:
        return primary
    module = kernel_module(context, config)
    if module is not None:
        return module.layer_name
    name = config.get("kernel.layer_name", None)
    if name:
        return name
    raise ValueError("no memory layer was stacked; pass -f <image>")


def targets(context, config, plugin_name: str, wanted: Callable[[str], bool]) -> List[Target]:
    """The ``.msl`` slice, or the image's tasks selected by ``--pid`` or by ``wanted(comm)``."""
    base = base_layer(context, config)
    metadata = context.layers[base].metadata
    pids = config.get("pid", None) or []
    all_regions = bool(config.get("all_regions"))
    if metadata.get("msl"):
        return [msl_target(context, base, metadata, pids, all_regions)]
    if is_windows_image(context, config):
        return windows_pid_targets(context, config, plugin_name, pids, (), wanted)
    refusal = non_linux_refusal(context, config)
    if refusal is not None:
        vollog.error("%s refused (%s): %s", plugin_name, refusal[0], refusal[1])
        return []
    if kernel_module(context, config) is None:
        # A named refusal, not a traceback: the image has no usable symbol table.
        vollog.error("%s refused: it needs a .msl process slice or a Linux image with symbols "
                     "(it reads process virtual memory); no kernel was identified", plugin_name)
        return []
    return process_targets(context, config["kernel"], pids, wanted, all_regions)


def windows_selection(context, config, pids=(), comms=(), wanted=None
                      ) -> Optional[Tuple[List[Target], List[int], List[str]]]:
    """``(targets, missing pids, missing names)`` of a Windows image selection, or None when
    its kernel symbols cannot be resolved (refusal ``no_kernel``)."""
    found = windows_targets(context, config, pids, comms, wanted)
    if found is None:
        return None
    missing_pids = sorted(set(int(p) for p in pids or ()) - set(t.pid for t in found))
    missing_names = [name for name in comms or ()
                     if not any(windows_scope.name_matches(t.name, [name]) for t in found)]
    return found, missing_pids, missing_names


def windows_pid_targets(context, config, plugin_name: str, pids, comms, wanted) -> List[Target]:
    """:func:`windows_selection` with the refusal and the not-found pids/names logged."""
    selection = windows_selection(context, config, pids, comms, wanted)
    if selection is None:
        vollog.error("%s refused (%s): %s", plugin_name, NO_WINDOWS_KERNEL,
                     NO_WINDOWS_KERNEL_DETAIL)
        return []
    found, missing_pids, missing_names = selection
    if missing_pids:
        vollog.warning("%s: --pid %s: no such process with an address space", plugin_name,
                       " ".join(str(p) for p in missing_pids))
    if missing_names:
        vollog.warning("%s: --comm %s: no such process", plugin_name, " ".join(missing_names))
    return found


def exe_basename(path: str) -> str:
    """The last component of a POSIX or Windows exe path (split on ``/`` and ``\\``)."""
    return re.split(r"[/\\]", path)[-1]


def msl_target(context, base, metadata, pids, all_regions) -> Target:
    pid = metadata.get("pid")
    if pids and pid is not None and int(pid) not in pids:
        vollog.warning("--pid %s: this .msl slice holds pid %s; scanning it anyway", pids, pid)
    layer = context.layers[base]
    sections = None
    if not all_regions and hasattr(layer, "region_map"):
        sections = [(r.start, r.end - r.start) for r in layer.region_map()
                    if r.protection & MSL_WRITE and r.end > r.start]
    name = exe_basename(metadata.get("msl_exe_path") or "")
    return Target(base, sections, pid, name, "msl:%s" % (pid if pid is not None else "?"))


def process_targets(context, kernel, pids, wanted, all_regions) -> List[Target]:
    from volatility3.plugins.linux import pslist  # lazy: only on a kernel image

    if pids:
        tasks = pslist.PsList.list_tasks(context, kernel,
                                         pslist.PsList.create_pid_filter(list(pids)))
    else:
        tasks = (t for t in pslist.PsList.list_tasks(context, kernel) if wanted(comm(t)))
    found = []
    for task in tasks:
        try:
            if not task.mm:
                continue
            layer = task.add_process_layer()
        except exceptions.InvalidAddressException:
            continue
        if layer:
            found.append(Target(layer, vma_sections(task, all_regions), int(task.pid),
                                comm(task), "process:%d" % int(task.pid)))
    return found


def comm(task) -> str:
    """Read the task name, or return an empty string if unavailable."""
    try:
        return task.comm.cast("string", max_length=16, errors="replace")
    except (exceptions.InvalidAddressException, AttributeError):
        return ""


def vma_sections(task, all_regions) -> Optional[List[Tuple[int, int]]]:
    """Return the selected mappings as virtual addresses and byte lengths.

    Return None when the VMAs cannot be enumerated. An empty list means
    that enumeration succeeded but selected no mappings.
    """
    sections = []
    try:
        for vma in task.mm.get_vma_iter():
            start, end = int(vma.vm_start), int(vma.vm_end)
            if end <= start:
                continue
            if all_regions or int(vma.vm_flags) & VM_WRITE:
                sections.append((start, end - start))
    except (exceptions.InvalidAddressException, AttributeError) as err:
        vollog.warning("could not list the VMAs of pid %s: %s", task.pid, err)
        return None
    return sections


def target_segments(context, config, target: Target) -> List[Tuple[int, bytes]]:
    """:func:`read_segments` of ``target`` within the ``--max-mb`` budget."""
    budget = int(config.get("max_mb") or DEFAULT_MAX_MB) << 20
    return read_segments(context.layers[target.layer_name], target.sections, budget, target.pid)


def read_segments(layer, sections, budget: int, pid=None) -> List[Tuple[int, bytes]]:
    """Return readable runs as virtual addresses and bytes within the budget.

    A None value for *sections* requests the bounds of the layer. The
    result can end early when the byte budget is exhausted.
    """
    if sections is None:
        sections = [(layer.minimum_address, layer.maximum_address - layer.minimum_address)]
    pieces = []
    for start, size in sections:
        for offset, length in mapped_runs(layer, start, size):
            if budget <= 0:
                vollog.warning("pid %s: --max-mb reached, rest of the process not read", pid)
                return pieces
            length = min(length, budget)
            try:
                data = layer.read(offset, length)
            except exceptions.InvalidAddressException:
                continue
            budget -= length
            pieces.append((offset, data))
    return pieces


def mapped_runs(layer, start, size) -> Iterable[Tuple[int, int]]:
    """Readable runs ``(va, length)`` inside a section, contiguous pieces joined."""
    run_start, run_end = None, None
    try:
        for offset, length, _m_offset, _m_length, _layer in layer.mapping(start, size,
                                                                            ignore_errors=True):
            if run_end == offset:
                run_end += length
                continue
            if run_start is not None:
                yield from _chunks(run_start, run_end)
            run_start, run_end = offset, offset + length
    except exceptions.InvalidAddressException:
        pass
    if run_start is not None:
        yield from _chunks(run_start, run_end)


def _chunks(start, end):
    while start < end:
        yield start, min(READ_CHUNK, end - start)
        start += READ_CHUNK


# --- task selection with --comm and address-space dedup (memdiver.page_sharing) -----------

def comm_requirement(description: str = "Process names (task comm, exact match); "
                                        "repeatable") -> interfaces.configuration.RequirementInterface:
    """``--comm``: select tasks by name (combined with ``--pid`` as a union)."""
    return requirements.ListRequirement(name="comm", element_type=str, optional=True,
                                        description=description)


def selected_tasks(context, kernel_name: str, pids=None, comms=None) -> List:
    """Thread-group leaders with an address space, selected by ``pids`` OR ``comms``
    (both empty: every task with an ``mm``). Same pslist walk as :func:`process_targets`."""
    from volatility3.plugins.linux import pslist  # lazy: only on a kernel image

    pids = set(int(p) for p in (pids or ()))
    comms = set(comms or ())
    found = []
    for task in pslist.PsList.list_tasks(context, kernel_name):
        try:
            if not task.mm:
                continue
            pid = int(task.pid)
        except exceptions.InvalidAddressException:
            continue
        if (pids or comms) and pid not in pids and comm(task) not in comms:
            continue
        found.append(task)
    return found


def dedup_by_mm(tasks) -> Tuple[List, dict]:
    """One task per address space (threads / ``CLONE_VM`` children share an ``mm``): the
    first wins. Returns the kept tasks and ``{dropped pid: kept pid}``."""
    kept, owner, dropped = [], {}, {}
    for task in tasks:
        try:
            mm = int(task.mm)
        except exceptions.InvalidAddressException:
            continue
        if mm in owner:
            dropped[int(task.pid)] = owner[mm]
            continue
        owner[mm] = int(task.pid)
        kept.append(task)
    return kept, dropped
