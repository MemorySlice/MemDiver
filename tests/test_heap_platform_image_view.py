"""Heap analysis over an image process view (``Vol3LayerSource``, ``.mdview``).

``heap.platform.memory_map_of`` / ``platform_of`` used to know only ``.msl``,
gcore and regioned sources, so ``analyze_heap`` / ``heap_detect`` over an image
view found nothing (``AllocatorKind.UNKNOWN``). Part 1 drives the whole chain
(map -> detect -> ptmalloc2 parse -> ``HeapLayout.chunk_at``) over a SYNTHETIC
process view; part 2 repeats it on real OpenSSH / dropbear sessions of the
acquired-secrets capture v2b.

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the capture dir (unset -> part 2
is skipped). Stem ``ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic``;
ground truth is the sidecar's ``siblings[]`` (``frames[].va`` of every
occurrence of a session key, ``ssh.session_keys`` for the key bytes).
"""

from __future__ import annotations

import dataclasses
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import List

import pytest

from memdiver.core.image.adapters import Vma
from memdiver.core.image.context import file_sha256
from memdiver.core.image.run_index import LayerRun, RunState
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import (PagingSpec, ProfileRef,
                                                 ViewDescriptor, ViewKind)
from memdiver.heap.analyze import analyze_heap, clear_heap_cache
from memdiver.heap.detect import detect_allocator
from memdiver.heap.model import AllocatorKind, ChunkState, HeapChunk
from memdiver.heap.platform import (ASSUMED_PLATFORM, MappedRegion, memory_map_of,
                                    platform_of)
from tests.fixtures import synth_heap as sh

SHA = "ab" * 32
PAGE = sh.PAGE
SSHD = "/usr/sbin/sshd"
LIBC = sh.LIBC_PATHS[8]
KEY = bytes(range(0x80, 0xA0))
KEY_LEN = len(KEY)
#: Past 2**53: ``Vol3LayerSource`` then drops its sparse "va" view and
#: ``VaMemory`` reads through the dense "vas" stream instead.
FAR_VA = 0xFFFF_8000_0000_0000


@pytest.fixture(autouse=True)
def _fresh_heap_cache():
    clear_heap_cache()
    yield
    clear_heap_cache()


# -- a fake layer behind a real Vol3LayerSource -------------------------------------


class _Adapter:
    """Layer adapter over fixed run / VMA tables and captured byte segments."""

    def __init__(self, runs, vmas, segments):
        self._runs, self._vmas, self._segments = runs, vmas, segments

    def runs(self):
        return self._runs

    def vmas(self):
        return self._vmas

    def read(self, address, length):
        out, covered = bytearray(length), 0
        for start, data in self._segments:
            lo, hi = max(address, start), min(address + length, start + len(data))
            if lo < hi:
                out[lo - address:hi - address] = data[lo - start:hi - start]
                covered += hi - lo
        assert covered == length, f"read of {address:#x}+{length} left the segments"
        return bytes(out)

    def describe(self):
        return {"layer": "fake"}

    def close(self):
        pass


class _KernelAdapter:
    """A layer with no ``vmas`` listing (what a kernel / physical view has)."""

    def runs(self):
        return [LayerRun(0x1000, PAGE, RunState.CAPTURED)]

    def read(self, address, length):
        return bytes(length)

    def describe(self):
        return {"layer": "fake"}

    def close(self):
        pass


def _open_view(tmp_path, adapter, *, kind=ViewKind.PROCESS, paging=None) -> Vol3LayerSource:
    (tmp_path / "img.bin").write_bytes(b"\0" * 64)
    process = kind is ViewKind.PROCESS
    descriptor = ViewDescriptor("img.bin", SHA, kind,
                                pid=42 if process else None,
                                profile=ProfileRef("p.json") if process else None,
                                paging=paging or (PagingSpec(pgd_phys=0x1000, arch="x86_64")
                                                  if kind is ViewKind.KERNEL else None))
    path = descriptor.write(tmp_path / f"{kind.value}.mdview")
    source = Vol3LayerSource(path, adapter_factory=lambda _d, _p: adapter)
    source.open()
    return source


def _single(vma: Vma, tmp_path) -> Vol3LayerSource:
    """An open process view with just *vma* (captured, so the map includes it)."""
    run = LayerRun(vma.start, vma.end - vma.start, RunState.CAPTURED)
    return _open_view(tmp_path, _Adapter([run], [vma], [(vma.start, bytes(run.length))]))


# -- a synthetic sshd-like process: split [heap], libc main_arena, odds and ends -----


def _with_key(heap: sh.SynthHeap) -> sh.SynthHeap:
    """*heap* with ``KEY`` inside its 0x100-byte in-use chunk (VA in ``meta["key_va"]``)."""
    chunk = heap.chunks[6]
    assert chunk.state is ChunkState.IN_USE and chunk.size == 0x100
    key_va = chunk.va + chunk.header_len + 0x20
    buf = bytearray(heap.data)
    buf[key_va - heap.base_va:key_va - heap.base_va + KEY_LEN] = KEY
    return dataclasses.replace(heap, data=bytes(buf), meta={**heap.meta, "key_va": key_va})


def _synthetic_process(far: bool):
    """``(runs, vmas, segments, heap, libc)`` of a process whose brk heap is TWO VMAs."""
    heap = _with_key(sh.glibc_heap(region_size=4 * PAGE))
    libc = sh.glibc_main_arena_page(heap.chunks[-1].va)
    base, half = heap.base_va, 2 * PAGE
    vmas = [
        Vma(base - 0x4000, base, SSHD, "r-x", False, True),
        Vma(base, base + half, "[heap]", "rw-", True, False),
        Vma(base + half, base + 2 * half, "[heap]", "rw-", True, False),
        Vma(libc.base_va - 0x2000, libc.base_va, LIBC, "r-x", False, True),
        Vma(libc.base_va, libc.base_va + PAGE, LIBC, "rw-", False, True),
        Vma(0x7FFF_F7F0_0000, 0x7FFF_F7F0_1000, "Anonymous Mapping", "rw-", False, False),
        Vma(0x7FFF_FFF0_0000, 0x7FFF_FFF0_2000, "[stack]", "rw-", False, False),
        Vma(0x7FFF_FFF8_0000, 0x7FFF_FFF8_2000, "[vdso]", "r-x", False, False),
    ]
    segments = [(base, heap.data), (libc.base_va, libc.data),
                (0x7FFF_FFF0_0000, bytes(0x2000)), (0x7FFF_FFF8_0000, bytes(0x2000))]
    runs = [LayerRun(vmas[0].start, 0x4000, RunState.FAILED),
            LayerRun(base, 2 * half, RunState.CAPTURED),
            LayerRun(vmas[3].start, 0x2000, RunState.FAILED),
            LayerRun(libc.base_va, PAGE, RunState.CAPTURED),
            LayerRun(0x7FFF_F7F0_0000, PAGE, RunState.NOT_RESIDENT),
            LayerRun(0x7FFF_FFF0_0000, 0x2000, RunState.CAPTURED),
            LayerRun(0x7FFF_FFF8_0000, 0x2000, RunState.CAPTURED)]
    if far:
        runs.append(LayerRun(FAR_VA, PAGE, RunState.CAPTURED))
        segments.append((FAR_VA, bytes(PAGE)))
    return runs, vmas, segments, heap, libc


@pytest.fixture(params=["sparse_va_view", "dense_vas_view"])
def process(request, tmp_path):
    """The synthetic process as an open view, read through each ``VaMemory`` path."""
    runs, vmas, segments, heap, libc = _synthetic_process(far=request.param.startswith("dense"))
    source = _open_view(tmp_path, _Adapter(runs, vmas, segments))
    assert ("va" in source.SUPPORTED_VIEWS) is request.param.startswith("sparse")
    yield SimpleNamespace(source=source, heap=heap, libc=libc, key_va=heap.meta["key_va"])
    source.close()


# -- platform_of --------------------------------------------------------------------


def test_platform_of_a_process_view_is_linux_x86_64(process):
    assert platform_of(process.source) == dataclasses.replace(
        ASSUMED_PLATFORM, os="linux", source="image_view")


@pytest.mark.parametrize("paging, names, expected", [
    (None, [SSHD], ("linux", "x86_64")),
    (PagingSpec(arch="aarch64"), [SSHD], ("linux", "arm64")),
    (None, ["/apex/com.android.runtime/lib64/bionic/libc.so"], ("android", "arm64")),
], ids=["linux-default", "descriptor-arch", "android-names"])
def test_platform_of_reads_descriptor_and_vma_names(tmp_path, paging, names, expected):
    vma = Vma(0x10000, 0x11000, names[0], "r-x", False, True)
    run = LayerRun(vma.start, PAGE, RunState.CAPTURED)
    adapter = _Adapter([run], [vma], [(vma.start, bytes(PAGE))])
    with _open_view(tmp_path, adapter, paging=paging) as source:
        platform = platform_of(source)
    assert (platform.os, platform.arch) == expected
    assert (platform.pointer_size, platform.endianness) == (8, "little")
    assert platform.source == "image_view"


def test_a_kernel_view_has_no_process_to_describe(tmp_path):
    with _open_view(tmp_path, _KernelAdapter(), kind=ViewKind.KERNEL) as source:
        assert platform_of(source) is ASSUMED_PLATFORM
        assert memory_map_of(source) == []


def test_an_unopened_view_is_unknown_not_an_error(tmp_path):
    source = _open_view(tmp_path, _KernelAdapter(), kind=ViewKind.KERNEL)
    source.close()
    assert platform_of(source) is ASSUMED_PLATFORM
    assert memory_map_of(source) == []


# -- memory_map_of ------------------------------------------------------------------


def _region(va, size, perms, name, module_path, captured):
    return MappedRegion(va, size, perms, name, module_path, captured)


def test_memory_map_classifies_every_vma(process):
    base, libc_va = process.heap.base_va, process.libc.base_va
    assert memory_map_of(process.source) == [
        _region(base - 0x4000, 0x4000, "r-x", SSHD, SSHD, False),
        _region(base, 0x4000, "rw-", "[heap]", None, True),
        _region(libc_va - 0x2000, 0x2000, "r-x", LIBC, LIBC, False),
        _region(libc_va, PAGE, "rw-", LIBC, LIBC, True),
        _region(0x7FFF_F7F0_0000, PAGE, "rw-", "", None, False),
        _region(0x7FFF_FFF0_0000, 0x2000, "rw-", "[stack]", None, True),
        _region(0x7FFF_FFF8_0000, 0x2000, "r-x", "[vdso]", None, True),
    ]


@pytest.mark.parametrize("vma_name, is_heap, expected", [
    ("Anonymous Mapping", False, ""),            # vol3's name for a plain anon VMA
    ("", False, ""),
    ("Anonymous Mapping", True, "[heap]"),       # vol3 does not label the brk heap
    ("[heap]", True, "[heap]"),
    ("[stack]", False, "[stack]"),
    ("<unresolved>", False, "<unresolved>"),     # a name we could not read stays visible
])
def test_region_name_follows_the_heap_flag_and_vol3_anonymous_label(
        tmp_path, vma_name, is_heap, expected):
    vma = Vma(0x10000, 0x12000, vma_name, "rw-", is_heap, file_backed=False)
    with _single(vma, tmp_path) as source:
        (region,) = memory_map_of(source)
    assert (region.name, region.module_path) == (expected, None)


def test_only_a_file_backed_vma_with_a_path_is_a_module(tmp_path):
    named = Vma(0x10000, 0x11000, LIBC, "r--", False, file_backed=True)
    unresolved = Vma(0x11000, 0x12000, "<unresolved>", "r--", False, file_backed=True)
    runs = [LayerRun(0x10000, 0x2000, RunState.CAPTURED)]
    with _open_view(tmp_path, _Adapter(runs, [named, unresolved],
                                       [(0x10000, bytes(0x2000))])) as source:
        regions = memory_map_of(source)
    assert [r.module_path for r in regions] == [LIBC, None]


def _heap_vmas(second_start, second_perms="rw-", names=("[heap]", "[heap]")):
    return [Vma(0x10000, 0x12000, names[0], "rw-", True, False),
            Vma(second_start, second_start + 0x2000, names[1], second_perms, True, False)]


@pytest.mark.parametrize("vmas, joined", [
    (_heap_vmas(0x12000), True),
    (_heap_vmas(0x12000, names=("[heap]", "Anonymous Mapping")), True),
    (_heap_vmas(0x14000), False),                 # a gap: two heaps, not one
    (_heap_vmas(0x12000, second_perms="r--"), False),
], ids=["adjacent", "adjacent-unlabelled", "gap", "other-perms"])
def test_back_to_back_heap_vmas_of_equal_perms_are_one_region(tmp_path, vmas, joined):
    runs = [LayerRun(v.start, 0x2000, RunState.CAPTURED) for v in vmas]
    segments = [(v.start, bytes(0x2000)) for v in vmas]
    with _open_view(tmp_path, _Adapter(runs, vmas, segments)) as source:
        regions = memory_map_of(source)
    assert len(regions) == (1 if joined else 2)
    assert regions[0].va == 0x10000
    assert regions[0].size == (0x4000 if joined else 0x2000)


def test_a_joined_heap_is_captured_when_any_part_is(tmp_path):
    vmas = _heap_vmas(0x12000)
    runs = [LayerRun(0x10000, 0x2000, RunState.NOT_RESIDENT),
            LayerRun(0x12000, 0x2000, RunState.CAPTURED)]
    with _open_view(tmp_path, _Adapter(runs, vmas, [(0x12000, bytes(0x2000))])) as source:
        (region,) = memory_map_of(source)
    assert region.captured


# -- the chain: detect -> parse -> chunk_at --------------------------------------------


def _observed(layout):
    return [(c.va, c.size, c.state, c.header_len, c.user_len, c.bin) for c in layout.chunks]


def _expected(heap):
    return [(c.va, c.size, c.state, c.header_len, c.user_len, c.bin) for c in heap.chunks]


def assert_key_in_in_use_chunk(layout, source, key_va, key: bytes) -> HeapChunk:
    """*key* is at *key_va* in the view and ``chunk_at`` puts it in user data of an in-use chunk."""
    assert source.read_location(key_va, len(key)).data == key
    chunk = layout.chunk_at(key_va)
    assert chunk is not None, f"no chunk covers {key_va:#x}"
    assert chunk.state is ChunkState.IN_USE, (hex(key_va), chunk.state)
    assert chunk.user_va <= key_va and key_va + len(key) <= chunk.user_va + chunk.user_len
    return chunk


def test_detect_allocator_names_ptmalloc2_for_an_image_view(process):
    result = detect_allocator(process.source)
    assert result.best is AllocatorKind.PTMALLOC2
    assert result.platform.source == "image_view"
    assert any(e.source == "content" for c in result.candidates
               if c.kind is AllocatorKind.PTMALLOC2 for e in c.evidence)


def test_analyze_heap_walks_the_split_heap_as_one(process):
    layout = analyze_heap(process.source)
    assert layout.allocator is AllocatorKind.PTMALLOC2
    assert _observed(layout) == _expected(process.heap)
    assert layout.coverage["regions"] == ["[heap]"]
    assert layout.coverage["bytes_total"] == layout.coverage["bytes_walked"] == 4 * PAGE
    assert layout.coverage["main_arena_top_va"] == process.libc.meta["top_slot_va"]
    assert not layout.diagnostics


def test_the_top_chunk_spans_the_seam_between_the_two_heap_vmas(process):
    seam = process.heap.base_va + 2 * PAGE
    top = analyze_heap(process.source).chunk_at(seam)
    assert top is not None and top.bin == "top"
    assert top.va < seam < top.va + top.size


def test_chunk_at_puts_a_key_in_an_in_use_chunk(process):
    layout = analyze_heap(process.source)
    chunk = assert_key_in_in_use_chunk(layout, process.source, process.key_va, KEY)
    assert (chunk.va, chunk.size) == (process.heap.chunks[6].va, 0x100)


def test_cached_chunks_are_not_in_use(process):
    layout = analyze_heap(process.source)
    cached = process.heap.chunks[2]
    assert layout.chunk_at(cached.va + cached.header_len).state is ChunkState.CACHED


# -- part 2: real sessions of capture v2b ---------------------------------------------

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEM = "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic"
#: (group, session pid): OpenSSH 9.6 (6 GT frames, 2 per enc key) and dropbear (2 MAC keys).
SESSIONS = [("openssh", 11794), ("dropbear", 11642)]
needs_corpus = pytest.mark.skipif(
    not all((CAPTURE_DIR / f"{STEM}{ext}").is_file()
            for ext in (".lime", ".isf.json", ".secrets.json")),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture v2b directory")


@pytest.fixture(scope="module")
def truth():
    rows = json.loads((CAPTURE_DIR / f"{STEM}.secrets.json").read_text())["siblings"]
    return {row["pid"]: row for row in rows}


@pytest.fixture(scope="module")
def open_session(tmp_path_factory):
    """``open_session(pid)`` -> the opened process view of that pid (closed at teardown)."""
    lime, isf = CAPTURE_DIR / f"{STEM}.lime", CAPTURE_DIR / f"{STEM}.isf.json"
    profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
    sha, out, opened = file_sha256(lime), tmp_path_factory.mktemp("views"), []

    def _open(pid):
        descriptor = ViewDescriptor(str(lime), sha, ViewKind.PROCESS, pid=pid, profile=profile)
        source = Vol3LayerSource(descriptor.write(out / f"{pid}.mdview"))
        source.open()
        opened.append(source)
        return source

    yield _open
    for source in opened:
        source.close()


def _key_bytes(record, frame) -> bytes:
    """The sidecar's key for a GT frame: ``enc_c2s`` -> ``session_keys.c2s.enc_key_hex``."""
    kind, direction = frame["secret"].split("_")
    return bytes.fromhex(record["ssh"]["session_keys"][direction][f"{kind}_key_hex"])


def _report(group, pid, layout, rows: List[tuple]) -> None:
    states = {s.value: sum(c.state is s for c in layout.chunks) for s in ChunkState}
    print(f"\n{group} {pid}: {len(layout.chunks)} chunks {states} "
          f"arenas={len(layout.arenas)} coverage={layout.coverage['regions']} "
          f"skipped={layout.coverage['bytes_skipped']} "
          f"uncaptured={layout.coverage['bytes_uncaptured']}")
    for secret, va, chunk in rows:
        print(f"  {secret:8} {va:#x} -> chunk {chunk.va:#x} size {chunk.size:#x} "
              f"{chunk.state.value} (user {chunk.user_len:#x})")


@needs_corpus
@pytest.mark.parametrize("group, pid", SESSIONS)
def test_ground_truth_keys_resolve_to_in_use_chunks_with_the_key_bytes(
        group, pid, truth, open_session):
    source, record = open_session(pid), truth[pid]
    assert detect_allocator(source).best is AllocatorKind.PTMALLOC2
    layout = analyze_heap(source)
    assert layout.allocator is AllocatorKind.PTMALLOC2
    assert layout.chunks and not layout.diagnostics
    assert layout.coverage["main_arena_top_va"] is not None
    rows = []
    for frame in record["frames"]:
        va = int(frame["va"], 16)
        chunk = assert_key_in_in_use_chunk(layout, source, va, _key_bytes(record, frame))
        rows.append((frame["secret"], va, chunk))
    assert len(rows) == {"openssh": 6, "dropbear": 2}[group]
    _report(group, pid, layout, rows)
