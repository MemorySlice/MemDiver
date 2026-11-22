"""Per-thread user registers of a Linux process in a memory image (MSL Thread Context input).

Every user thread enters the kernel through the entry code, which saves the thread's
user-mode register file as ``struct pt_regs`` at the top of its kernel stack
(``task_pt_regs()``: ``task->stack + THREAD_SIZE - sizeof(struct pt_regs)``). Read on the
kernel layer, those 21 slots are the thread's user context at capture time; the TLS bases
and the data-segment selectors come from ``task->thread``. Together they form the 27-slot
``user_regs_struct`` an ELF core's ``NT_PRSTATUS`` carries, so the registers are decoded by
the same function the ELF-core importer uses and get the same role bits (PC ``rip``,
SP ``rsp``, FP ``rbp``, TLS ``fs_base``, FLAGS ``rflags``).

``THREAD_SIZE`` is 16 KiB, or 32 KiB on a KASAN kernel; the first size whose saved ``cs`` and
``ss`` are user-mode selectors (RPL 3) wins. A thread with neither (no stack, unreadable
stack page, or a kernel-mode frame) is skipped with a debug log. x86_64 only: any other
architecture yields no threads.

The leader comes first and is the ONLY thread marked ``Current``: that flag, not the block
position, is what a thread-rooted path's ``thread: main`` selects (``engine.thread_frames``),
so a leader whose registers are unreadable leaves the slice without a main thread instead of
promoting another one. ``Suspended`` is always set (a memory image is a stopped snapshot) and
``Partial`` when the thread's ``fsbase`` / ``gsbase`` could not be read.

The pt_regs layout, the THREAD_SIZE probe, the user-mode test, the stack-base masking and the
thread-group walk live between the two ``memdiver-linux-pt-regs-runtime`` markers below;
that block is inlined verbatim into every synthesized plugin with a thread path (its mode
that targets one process of a memory image), so the extractor and the plugin read the same
registers of the same threads. It is
import-free and Python 3.8 safe.
"""

from __future__ import annotations

import logging
import struct
from typing import Any, Dict, List, Optional, Tuple

from memdiver.msl.import_threads import ImportedThread
from memdiver.msl.thread_registers import elf_x86_64_prstatus_regs, thread_context_flags

logger = logging.getLogger("memdiver.core.image.thread_regs")

# memdiver-linux-pt-regs-runtime: begin
#: ``struct pt_regs`` on x86_64 (21 x u64), in memory order.
LINUX_PT_REGS = ("r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax",
                 "rcx", "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss")
LINUX_PT_REGS_SIZE = 8 * len(LINUX_PT_REGS)
#: x86_64 ``THREAD_SIZE`` candidates, in order: default, then KASAN (doubled).
LINUX_THREAD_SIZES = (16384, 32768)
#: Requested privilege level of a user-mode segment selector.
LINUX_USER_RPL = 3
#: vol3's ``architecture`` metadata of an x86_64 (4- or 5-level) paging layer.
LINUX_X86_64_ARCHITECTURE = "Intel64"


def linux_is_x86_64(kernel_layer):
    """Whether the kernel layer is x86_64 (the only pt_regs layout read here)."""
    metadata = getattr(kernel_layer, "metadata", None) or {}
    return metadata.get("architecture") == LINUX_X86_64_ARCHITECTURE


def linux_pt_reg(pt_regs, name):
    """One named slot of a decoded pt_regs tuple."""
    return pt_regs[LINUX_PT_REGS.index(name)]


def linux_is_user_mode(pt_regs):
    """Saved ``cs`` and ``ss`` both carry RPL 3 (a frame entered from user mode)."""
    return (linux_pt_reg(pt_regs, "cs") & 3 == LINUX_USER_RPL
            and linux_pt_reg(pt_regs, "ss") & 3 == LINUX_USER_RPL)


def linux_pt_regs_at(read_kernel, address):
    """The 21 pt_regs slots at *address*, or None. *read_kernel(address, length)* reads the
    kernel layer (``None``: unreadable)."""
    raw = read_kernel(address, LINUX_PT_REGS_SIZE)
    if raw is None or len(raw) < LINUX_PT_REGS_SIZE:
        return None
    return tuple(int.from_bytes(bytes(raw[i * 8:i * 8 + 8]), "little")
                 for i in range(len(LINUX_PT_REGS)))


def linux_user_pt_regs(read_kernel, stack_base):
    """The pt_regs at the top of the kernel stack at *stack_base*, for the first
    THREAD_SIZE candidate whose frame is user-mode; None without one."""
    if not stack_base:
        return None
    for size in LINUX_THREAD_SIZES:
        regs = linux_pt_regs_at(read_kernel, stack_base + size - LINUX_PT_REGS_SIZE)
        if regs is not None and linux_is_user_mode(regs):
            return regs
    return None


def linux_stack_base(task, address_mask):
    """``task->stack`` masked to the kernel layer's VA width (vol3 reads de-canonicalized
    VAs); 0 when unreadable."""
    try:
        stack = int(task.stack)
    except Exception:  # noqa: BLE001 - a member the profile lacks / an unreadable task
        return 0
    return stack & address_mask if address_mask else stack


def linux_thread_group(leader, log_debug):
    """The leader followed by its other threads (``get_threads()``), deduplicated by tid. A
    thread list that breaks part-way keeps what was read (*log_debug(fmt, *args)* says so)."""
    group, seen = [leader], set([int(leader.pid)])
    try:
        for task in leader.get_threads():
            tid = int(task.pid)
            if tid not in seen:
                seen.add(tid)
                group.append(task)
    except Exception as err:  # noqa: BLE001 - no get_threads / a smashed thread list
        log_debug("thread group of pid %s is incomplete: %s", int(leader.pid), err)
    return group


def linux_thread_pt_regs(read_kernel, address_mask, leader, log_debug):
    """``[(task, pt_regs | None)]`` of the leader's thread group, leader first; a thread
    whose user registers cannot be read keeps its place with ``None``."""
    return [(task, linux_user_pt_regs(read_kernel, linux_stack_base(task, address_mask)))
            for task in linux_thread_group(leader, log_debug)]
# memdiver-linux-pt-regs-runtime: end


#: The markers around the block inlined into synthesized plugins
#: (``architect.vol3_recipe.thread_runtime_source``).
PT_REGS_RUNTIME_BEGIN = "# memdiver-linux-pt-regs-runtime: begin\n"
PT_REGS_RUNTIME_END = "# memdiver-linux-pt-regs-runtime: end\n"

#: ``struct pt_regs`` on x86_64: 21 x u64 (the runtime block's layout).
PT_REGS_SLOTS = len(LINUX_PT_REGS)
PT_REGS_SIZE = LINUX_PT_REGS_SIZE
#: ``task->thread`` members appended to pt_regs: user_regs_struct slots 21..26.
THREAD_STRUCT_FIELDS = ("fsbase", "gsbase", "ds", "es", "fsindex", "gsindex")
#: Members whose absence makes the register file ``Partial``.
TLS_BASE_FIELDS = ("fsbase", "gsbase")


def process_thread_contexts(image_ctx: Any, pid: int) -> List[ImportedThread]:
    """Thread Context inputs for every thread of ``pid`` (leader first); [] off x86_64."""
    if not image_ctx.has_kernel:
        return []
    from memdiver.core.image.adapters import find_task
    with image_ctx.lock:
        layer = image_ctx.context.layers[image_ctx.kernel.layer_name]
        if not linux_is_x86_64(layer):
            logger.debug("pid %d: kernel layer is not x86_64; no thread contexts", pid)
            return []
        return thread_contexts(layer, find_task(image_ctx, pid))


def thread_contexts(layer: Any, leader: Any) -> List[ImportedThread]:
    """One :class:`ImportedThread` per decodable task of the leader's thread group; only the
    leader is ``Current`` (an undecodable leader leaves no thread marked main)."""
    threads = []
    walk = linux_thread_pt_regs(_kernel_reader(layer), getattr(layer, "address_mask", None),
                                leader, logger.debug)
    for task, pt_regs in walk:
        if pt_regs is None:
            logger.debug("Thread %d: no user-mode pt_regs on its kernel stack; skipped",
                         int(task.pid))
            continue
        threads.append(task_thread_context(task, pt_regs, is_leader=task is leader))
    return threads


def task_thread_context(task: Any, pt_regs: Tuple[int, ...], *,
                        is_leader: bool) -> ImportedThread:
    """The task's saved user registers (*pt_regs*) as a Thread Context input."""
    extra, partial = thread_struct_values(task)
    decoded = elf_x86_64_prstatus_regs(user_regs_struct(pt_regs, extra))
    flags = thread_context_flags(crashed=False, current=is_leader, partial=partial)
    return ImportedThread(int(task.pid), decoded.registers, flags, _comm(task))


def _kernel_reader(layer: Any) -> Any:
    """``read_kernel(address, length)`` of the runtime block over *layer* (None: unreadable)."""
    def read_kernel(address: int, length: int) -> Optional[bytes]:
        try:
            return bytes(layer.read(address, length, pad=False))
        except Exception:  # noqa: BLE001 - untranslated / absent stack page: no registers
            return None
    return read_kernel


def thread_struct_values(task: Any) -> Tuple[Dict[str, int], bool]:
    """``task->thread`` TLS bases / selectors (0 when unreadable) and the Partial bit."""
    thread = _member(task, "thread")
    values = {name: _int_member(thread, name) for name in THREAD_STRUCT_FIELDS}
    partial = any(values[name] is None for name in TLS_BASE_FIELDS)
    return {name: value or 0 for name, value in values.items()}, partial


def user_regs_struct(pt_regs: Tuple[int, ...], extra: Dict[str, int]) -> bytes:
    """The 27-slot x86_64 ``user_regs_struct`` (the ELF ``NT_PRSTATUS`` ``pr_reg``)."""
    tail = [extra.get(name, 0) for name in THREAD_STRUCT_FIELDS]
    return struct.pack(f"<{PT_REGS_SLOTS + len(tail)}Q", *pt_regs, *tail)


def _member(obj: Any, name: str) -> Any:
    if obj is None:
        return None
    try:
        return getattr(obj, name)
    except Exception:  # noqa: BLE001 - vol3 raises on members the profile lacks / unreadable
        return None


def _int_member(obj: Any, name: str) -> Optional[int]:
    value = _member(obj, name)
    if value is None:
        return None
    try:
        return int(value)
    except Exception:  # noqa: BLE001 - unreadable member value
        return None


def _comm(task: Any) -> str:
    """The task's name (``core.image.siblings``' reading), ``""`` when unreadable."""
    from memdiver.core.image.siblings import _comm as task_comm

    try:
        return task_comm(task)
    except Exception:  # noqa: BLE001 - a name is optional (Thread Context NameLen 0)
        return ""
