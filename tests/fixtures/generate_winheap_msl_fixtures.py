"""Build synthetic native ``.msl`` captures of a Windows process's segment heap.

The Windows sibling of :mod:`tests.fixtures.generate_scudo_msl_fixtures`: each
run is one separately started process, so the segment heap lands at a
different base (ASLR) and the secret lands in a different LFH slot, while the
real heap parsers (:func:`memdiver.heap.analyze.analyze_heap`) read the heap
out of the ``.msl`` exactly as they read a real capture.

The heap bytes come from the byte-exact builders of
:mod:`tests._heap_segheap_fixtures` (``SegHeapBuilder`` + ``add_peb`` in a
``SparseMemory``); this module only chooses per-run addresses and block
contents, then writes every captured page run as a memory region of a native
``.msl`` whose file header says ``os_type = windows``. Detection needs, beside
the ``0xDDEEDDEE`` heap header: the ``ntdll.dll`` module entry (the Windows
gate) and a thread context whose TLS-role register names the TEB (TEB -> PEB
-> ``ProcessHeaps``), which gives the heap its ``process`` role.

Per run (1-based, like the file names ``winheap_run_<k>.msl``), the process
heap's 32-byte LFH subsegment holds:

* the SECRET: :data:`SECRET_SIZE` bytes derived from sha256 of the run index
  (fresh per run), at a slot that differs per run;
* :data:`CONSTANT_COUNT` constant blocks, identical content in every run
  (``content_invariant``: dropped);
* one block whose first word points into the heap (its value moves with the
  heap base, the pointer mask hides it: still ``content_invariant``);

plus a busy VS chunk with constant content (signature-unique, invariant).
Every VA and key is invented; no real dump bytes are involved.
"""

from __future__ import annotations

import hashlib
import itertools
import struct
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator, List, Tuple
from unittest import mock
from uuid import UUID

from tests import _heap_segheap_fixtures as F
from tests.fixtures.generate_scudo_msl_fixtures import vas_entry

__all__ = [
    "SECRET_SIZE", "SECRET_SIG", "CONSTANT_COUNT", "LFH_BLOCK", "VS_CONST_SIZE",
    "VS_CONST_SIG", "NTDLL_PATH", "heap_base", "segment_base", "lfh_subsegment",
    "secret_slot", "secret_value", "secret_user_va", "constant_value",
    "constant_user_va", "pointer_block_user_va", "pointer_block_value",
    "vs_const_user_va", "vs_const_value", "build_memory", "write_winheap_msl",
    "write_winheap_msl_runs",
]

#: The LFH size class the secret lives in, and the secret's length.
LFH_BLOCK = 0x20
SECRET_SIZE = 32
#: ``win:<heap kind>:<role>:<component>:<bucket>:s<user length>``.
SECRET_SIG = f"win:segment_heap:process:lfh:b{LFH_BLOCK}:s{SECRET_SIZE}"

#: Constant blocks of the secret's size class (identical in every run).
CONSTANT_COUNT = 4
_CONSTANT_SLOTS = (3, 7, 11, 15)
_POINTER_SLOT = 20
#: Offset (from the segment base) the pointer block's first word targets.
_POINTER_TARGET = 0x2040

#: The busy VS chunk with constant content: 0x40 bytes incl. its 16-byte header.
_VS_CHUNK = 0x40
VS_CONST_SIZE = _VS_CHUNK - 0x10
VS_CONST_SIG = f"win:segment_heap:process:vs:vs:s{VS_CONST_SIZE}"

NTDLL_PATH = F.NTDLL
_EXE_PATH = "C:\\Program Files\\Toy\\toy.exe"

#: Per-run address layout. The segment is 1 MiB aligned (context-0 mask).
_HEAP_BASE_0 = 0x0000_0200_0000_0000
_ASLR_STRIDE = 0x0000_0010_0000_0000
_SEGMENT_OFFSET = 0x10_0000
_TEB_BASE_0 = 0x0000_7FF0_0000_0000
_TEB_STRIDE = 0x10_0000
_NTDLL_BASE = 0x0000_7FFB_0000_0000
_NTDLL_SIZE = 0x1F_0000

#: LFH subsegment indices inside the page segment, as in ``standard_heap``.
_LFH32_INDEX = 5

_PROT_RW = 0x03
_PROT_RX = 0x05
_REGION_HEAP = 0x01
_REGION_IMAGE = 0x03
_REGION_ANON = 0x05


# -- per-run facts (runs are 1-based) ----------------------------------------


def heap_base(run: int) -> int:
    """VA of the ``_SEGMENT_HEAP`` header in ``run``."""
    return _HEAP_BASE_0 + run * _ASLR_STRIDE


def segment_base(run: int) -> int:
    return heap_base(run) + _SEGMENT_OFFSET


def _teb(run: int) -> int:
    return _TEB_BASE_0 + run * _TEB_STRIDE


def secret_slot(run: int) -> int:
    """A different free slot of the 32-byte LFH subsegment per run."""
    return 25 + 5 * run


def secret_value(run: int) -> bytes:
    """Fresh, random-looking secret bytes of ``run`` (deterministic)."""
    return hashlib.sha256(f"memdiver-winheap-secret-{run}".encode()).digest()[:SECRET_SIZE]


def constant_value(k: int) -> bytes:
    """Constant block ``k``: the same bytes in every run."""
    return bytes([0xC0 + k]) * SECRET_SIZE


def pointer_block_value(run: int) -> bytes:
    """``[pointer into the heap][constant tail]``: raw bytes move with ASLR."""
    return struct.pack("<Q", segment_base(run) + _POINTER_TARGET) + bytes([0xA5]) * 24


def vs_const_value() -> bytes:
    return bytes([0x5C]) * VS_CONST_SIZE


# -- the heap image ------------------------------------------------------------


def _lfh_block_va(sub: int, fbo: int, slot: int) -> int:
    return sub + fbo + slot * LFH_BLOCK


def _lfh32(placed: F.Placed) -> Tuple[int, int]:
    sub, _size, _count, fbo = next(p for p in placed.lfh if p[1] == LFH_BLOCK)
    return sub, fbo


def build_memory(run: int) -> Tuple[F.SparseMemory, F.Placed, int]:
    """``(memory, placed, teb)`` of run ``run``: the heap image to capture.

    The segment mirrors :func:`tests._heap_segheap_fixtures.standard_heap`
    (three LFH subsegments are the smallest set whose solve leaves a unique
    LfhKey); only the 32-byte subsegment's busy slots and contents differ.
    """
    mem = F.SparseMemory()
    heap = F.SegHeapBuilder(mem, va=heap_base(run))
    seg = heap.segment(segment_base(run))
    seg.vs(2, 2, [(_VS_CHUNK, True, 0), (0x100, False, 0), (0x80, True, 0x18)])
    seg.lfh(4, 0x40, busy=range(0, 40, 2), unused={0: 8})
    busy = (*_CONSTANT_SLOTS, _POINTER_SLOT, secret_slot(run))
    seg.lfh(_LFH32_INDEX, LFH_BLOCK, busy=busy)
    seg.lfh(6, 0x30, units=2, busy=(1, 2, 3))
    seg.backend(8, 1, unused=0x100)
    sub, fbo = _lfh32(heap.placed)
    for k, slot in enumerate(_CONSTANT_SLOTS):
        mem.write(_lfh_block_va(sub, fbo, slot), constant_value(k))
    mem.write(_lfh_block_va(sub, fbo, _POINTER_SLOT), pointer_block_value(run))
    mem.write(_lfh_block_va(sub, fbo, secret_slot(run)), secret_value(run))
    mem.write(heap.placed.vs_chunks[0][0] + 0x10, vs_const_value())
    teb = _teb(run)
    F.add_peb(mem, [heap_base(run)], teb=teb, peb=teb + 0x200, array=teb + 0x400)
    return mem, heap.placed, teb


def secret_user_va(run: int) -> int:
    """Absolute VA of the secret's user bytes in ``run``."""
    sub, fbo = _lfh32(build_memory(run)[1])
    return _lfh_block_va(sub, fbo, secret_slot(run))


def constant_user_va(run: int, k: int) -> int:
    sub, fbo = _lfh32(build_memory(run)[1])
    return _lfh_block_va(sub, fbo, _CONSTANT_SLOTS[k])


def pointer_block_user_va(run: int) -> int:
    sub, fbo = _lfh32(build_memory(run)[1])
    return _lfh_block_va(sub, fbo, _POINTER_SLOT)


def vs_const_user_va(run: int) -> int:
    return build_memory(run)[1].vs_chunks[0][0] + 0x10


def lfh_subsegment(run: int) -> int:
    """VA of the 32-byte LFH subsegment in ``run``."""
    return _lfh32(build_memory(run)[1])[0]


# -- the .msl --------------------------------------------------------------------


@contextmanager
def _deterministic_uuids(run: int) -> Iterator[None]:
    """Make the writer's block UUIDs a pure function of ``run`` (stable files)."""
    counter = itertools.count()

    def fake_uuid4() -> UUID:
        digest = hashlib.sha256(f"winheap-{run}-{next(counter)}".encode()).digest()
        return UUID(bytes=digest[:16], version=4)

    with mock.patch("memdiver.msl.writer.uuid4", fake_uuid4):
        yield


def _region_type(va: int, teb: int) -> int:
    return _REGION_ANON if va == teb else _REGION_HEAP


def write_winheap_msl(path, run: int) -> Path:
    """Write run ``run`` (1-based) as one native Windows x64 ``.msl``."""
    from memdiver.msl.enums import REG_ROLE_TLS, TC_FLAG_CURRENT, ArchType, OSType
    from memdiver.msl.types import MslThreadRegister
    from memdiver.msl.writer import ModuleEntrySpec, MslWriter

    mem, _placed, teb = build_memory(run)
    runs = mem.runs()
    timestamp = 1_700_000_000_000_000_000 + run * 1_000_000
    with _deterministic_uuids(run):
        writer = MslWriter(
            str(path), pid=6100 + run, os_type=OSType.WINDOWS,
            arch_type=ArchType.X86_64, imported=False,
            dump_uuid=UUID(int=0x57_1E_A9 << 64 | run, version=4),
            timestamp_ns=timestamp)
        writer.add_process_identity(exe_path=_EXE_PATH)
        writer.add_module_list_index(
            [ModuleEntrySpec(_NTDLL_BASE, _NTDLL_SIZE, NTDLL_PATH, "10.0.26100.1")])
        writer.add_thread_context(
            1000 + run,
            [MslThreadRegister("gs_base", 8, REG_ROLE_TLS, struct.pack("<Q", teb))],
            flags=TC_FLAG_CURRENT)
        for va, size in runs:
            writer.add_memory_region(va, mem.read(va, size), protection=_PROT_RW,
                                     region_type=_region_type(va, teb))
        entries = [vas_entry(va, size, "", region_type=_region_type(va, teb))
                   for va, size in runs]
        entries.append(vas_entry(_NTDLL_BASE, _NTDLL_SIZE, NTDLL_PATH, prot=_PROT_RX,
                                 region_type=_REGION_IMAGE))
        writer.add_vas_map(sorted(entries, key=lambda e: e.base_addr))
        writer.add_end_of_capture(acq_end_ns=timestamp + 1_000_000_000)
        writer.write()
    return Path(path)


def write_winheap_msl_runs(root, n_runs: int = 3) -> List[Path]:
    """Write ``root/winheap_run_<k>.msl`` for ``k`` in 1..n_runs; return the paths."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    return [write_winheap_msl(root / f"winheap_run_{run}.msl", run)
            for run in range(1, n_runs + 1)]


if __name__ == "__main__":
    out = write_winheap_msl_runs(Path(__file__).parent / "dataset" / "msl" / "winheap")
    print(f"Windows heap MSL fixtures written to: {out[0].parent}")
