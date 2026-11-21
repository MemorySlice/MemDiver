"""The frame walk of thread-rooted pointer paths, shared VERBATIM by learner and plugin.

A thread-rooted pointer path (``root: thread``, :class:`memdiver.engine.thread_paths.
ThreadRootedPath`) starts at a slot of a thread's LIVE stack, ``[sp, stack top)``, named
relative to an anchor the next process of the same build has as well:

* ``frame``: a frame record ``[saved frame pointer, return address]`` of the frame-pointer
  chain (x86_64 ``rbp``, arm64 ``x29``) whose return address is ``module + frame_return``;
  the slot is ``record + slot_offset``. The record OWNING a slot is the nearest one at or
  below it on arm64 (the record sits at the bottom of its frame) and the nearest one above
  it on x86_64 (``rbp`` points at the top of the frame's locals);
* ``sp``: ``sp + slot_offset`` (fragile: it holds only while the thread blocks in the same
  place).

Everything between the two ``memdiver-thread-runtime`` markers below is inlined verbatim
into every synthesized plugin whose recipe has a thread path
(``architect.vol3_recipe.thread_runtime_source``), so the learner and the plugin walk the
same frames with the same code and cannot drift. That block is stdlib-free, Python 3.8
safe and never imports anything.
"""

# memdiver-thread-runtime: begin
#: Frame records walked per thread at most (a runaway bound).
THREAD_MAX_FRAMES = 256
#: Bytes of one frame record ``[saved frame pointer, return address]`` and of a pointer.
THREAD_RECORD_SIZE = 16
THREAD_POINTER_SIZE = 8
#: MSL Thread Context register role bits (spec Table 19b): stack and frame pointer.
THREAD_ROLE_SP = 0x0002
THREAD_ROLE_FP = 0x0004
#: The frame-pointer register of each supported frame-record chain, and its architecture.
THREAD_FP_ARCH = {"x29": "arm64", "rbp": "x86_64"}
THREAD_SP_NAMES = ("sp", "rsp")
#: MSL Thread Context ``Current`` flag (spec Table 19a, bit 0): the main thread. The
#: extractor sets it on the thread-group leader only; ``--pid`` marks the leader the same way.
THREAD_FLAG_CURRENT = 0x0001


def thread_registers(registers):
    """``(sp, fp, arch)`` of one thread's registers, or ``None``.

    *registers* have ``name``, ``flags`` (MSL role bits) and little-endian ``value`` bytes.
    The roles decide; a register file without role bits falls back to the conventional
    names. ``arch`` is ``"arm64"`` (frame pointer ``x29``) or ``"x86_64"`` (``rbp``); any
    other frame pointer is unsupported (``None``)."""
    sp = fp = arch = None
    by_name = {}
    for register in registers:
        name = str(register.name).lower()
        value = int.from_bytes(bytes(register.value[:THREAD_POINTER_SIZE]), "little")
        by_name[name] = value
        if register.flags & THREAD_ROLE_SP:
            sp = value
        if register.flags & THREAD_ROLE_FP and name in THREAD_FP_ARCH:
            fp, arch = value, THREAD_FP_ARCH[name]
    if sp is None:
        sp = next((by_name[n] for n in THREAD_SP_NAMES if n in by_name), None)
    if fp is None:
        for name in sorted(THREAD_FP_ARCH):
            if name in by_name:
                fp, arch = by_name[name], THREAD_FP_ARCH[name]
                break
    if sp is None or fp is None or arch is None:
        return None
    return sp, fp, arch


def thread_context_entries(contexts):
    """``[(thread_registers(...) | None, main)]`` of an ``.msl`` slice's Thread Context blocks,
    in block order. A malformed block keeps its place (``None``); ``main`` is the block's
    ``Current`` flag (:data:`THREAD_FLAG_CURRENT`), never its position."""
    entries = []
    for context in contexts:
        registers = getattr(context, "registers", None)
        main = bool(int(getattr(context, "flags", 0) or 0) & THREAD_FLAG_CURRENT)
        entries.append((None if registers is None else thread_registers(registers), main))
    return entries


def thread_stack(spans, sp):
    """``(start, end)`` of the mapping that holds *sp* among ``(start, end)`` *spans*."""
    for start, end in spans:
        if start <= sp < end:
            return start, end
    return None


def record_reader(read_bytes):
    """``read_record(address)``: the frame record ``(saved fp, return address)`` stored there,
    one *read_bytes(address, length)* of :data:`THREAD_RECORD_SIZE` bytes (``None``:
    unreadable)."""
    def read_record(address):
        data = read_bytes(address, THREAD_RECORD_SIZE)
        if data is None or len(data) < THREAD_RECORD_SIZE:
            return None
        return (int.from_bytes(bytes(data[:THREAD_POINTER_SIZE]), "little"),
                int.from_bytes(bytes(data[THREAD_POINTER_SIZE:THREAD_RECORD_SIZE]), "little"))
    return read_record


def walk_frame_records(read_record, fp, sp, stack_end, max_frames=THREAD_MAX_FRAMES):
    """``[(record, return address)]`` of the frame-pointer chain from *fp*, innermost first.

    *read_record(address)* is the record ``(saved fp, return address)`` stored there
    (``None``: unreadable; :func:`record_reader`). The walk stops at a record outside the
    live stack ``[sp, stack_end)``, at an unreadable record, at a saved frame pointer that
    does not grow (end of chain, or a corrupt one) and after *max_frames* records."""
    records = []
    while fp and sp <= fp and fp + THREAD_RECORD_SIZE <= stack_end and \
            len(records) < max_frames:
        record = read_record(fp)
        if record is None:
            break
        saved, ret = record
        records.append((fp, ret))
        if saved <= fp:
            break
        fp = saved
    return records


def threads_from_registers(entries, spans, read_record):
    """``[(index, sp, stack_start, stack_end, arch, frame records, main)]`` of a target's threads.

    *entries* hold one ``(thread_registers(...) | None, main)`` per thread, in capture order
    (:func:`thread_context_entries`; ``--pid``: leader first); *spans* the target's
    ``(start, end)`` mappings. ``index`` is the position (diagnostics only); ``main`` alone
    names the main thread, so a dropped or undecodable thread never makes another one main.
    A thread whose SP lies in no mapping is left out. Every architecture is kept: a thread
    path names its own and holds only on the threads of that architecture."""
    threads = []
    for index, (registers, main) in enumerate(entries):
        bounds = None if registers is None else thread_stack(spans, registers[0])
        if bounds is None:
            continue
        sp, fp, arch = registers
        threads.append((index, sp, bounds[0], bounds[1], arch,
                        walk_frame_records(read_record, fp, sp, bounds[1]), main))
    return threads


def frame_owner(records, slot, arch):
    """The ``(record, return address)`` whose frame holds stack *slot*, else ``None``:
    arm64 the nearest record at or below the slot, x86_64 the nearest record above it."""
    best = None
    for record in records:
        if arch == "arm64":
            if record[0] <= slot and (best is None or record[0] > best[0]):
                best = record
        elif record[0] > slot and (best is None or record[0] < best[0]):
            best = record
    return best


def thread_anchor_slots(records, sp, stack_end, arch, anchor, slot_offset, return_vas):
    """Live stack slots where a thread path starts in ONE thread.

    ``anchor == "sp"``: ``sp + slot_offset``. ``"frame"``: ``record + slot_offset`` of every
    frame record whose return address is in *return_vas* and that owns that slot
    (:func:`frame_owner`). A slot below *sp* (dead stack) or past *stack_end* is dropped."""
    if anchor == "sp":
        slots = [sp + slot_offset]
    else:
        slots = [record + slot_offset for record, ret in records
                 if ret in return_vas
                 and frame_owner(records, record + slot_offset, arch) == (record, ret)]
    return [slot for slot in slots if sp <= slot and slot + THREAD_POINTER_SIZE <= stack_end]
# memdiver-thread-runtime: end


#: The markers around the block inlined into synthesized plugins.
RUNTIME_BEGIN = "# memdiver-thread-runtime: begin\n"
RUNTIME_END = "# memdiver-thread-runtime: end\n"


def marked_block(path: str, begin: str, end: str) -> str:
    """The text of file *path* between the *begin* and *end* marker lines, verbatim."""
    from pathlib import Path

    text = Path(path).read_text(encoding="utf-8")
    start = text.index(begin) + len(begin)
    return text[start:text.index(end, start)]


def runtime_source() -> str:
    """The inlined block: this file's text between the two runtime markers, verbatim."""
    return marked_block(__file__, RUNTIME_BEGIN, RUNTIME_END)
