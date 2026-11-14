"""Real-data acceptance of the symbol-free Go heap parser on captures v2b and v2c.

``MEMDIVER_SECRETS_CORPUS`` = absolute path of the acquired-secrets capture dir (unset ->
skipped). For every gocryptfs daemon in a stem's sidecar (``siblings[]``, group
``gocryptfs``) the process view is opened as ``test_private_frames_corpus_gate.py`` does,
its Go heap parsed from the dump alone (stripped go1.22.2 binary: no symbols), and:

  * every ground-truth master-key VA resolves to a 128-byte object of spanclass 21
    (size class 10, noscan) at offset 32, in a FREED slot (the key copies are stale
    residue: allocBits clear, freeindex below them);
  * the bytes there are the master key;
  * the validated spans cover >= 95 % of the resident in-use arena pages (in-use per
    the runtime's own ``heapArena.spans`` index), and every ``pageInUse`` span start
    matches a validated in-use span.

Run with ``-s`` to see the per-daemon numbers.
"""

import json
import os
import time
from pathlib import Path

import pytest

from memdiver.core.image.context import file_sha256
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.heap.allocators.golang import parse_go_heap
from memdiver.heap.allocators.golang_runtime import FREE
from memdiver.heap.memory import VaMemory
from memdiver.heap.platform import MappedRegion, TargetPlatform

_CORPUS = os.environ.get("MEMDIVER_SECRETS_CORPUS", "")
CAPTURE_DIR = Path(_CORPUS) if _CORPUS else Path("/nonexistent")
STEMS = {
    "v2b": "ubuntu-24.04-secrets-x86-4level-v2b_6.8.0-136-generic",
    "v2c": "ubuntu-24.04-secrets-x86-la57-v2c_6.8.0-136-generic",
}
PLATFORM = TargetPlatform("linux", "x86_64", 8, "little", "corpus")
MIN_IN_USE_COVERAGE = 0.95
KEY_ELEMSIZE, KEY_SPANCLASS, KEY_OFFSET = 128, 21, 32


def _stem_present(stem: str) -> bool:
    return all((CAPTURE_DIR / f"{stem}{ext}").is_file()
               for ext in (".lime", ".isf.json", ".secrets.json"))


pytestmark = pytest.mark.skipif(
    not all(_stem_present(stem) for stem in STEMS.values()),
    reason="set MEMDIVER_SECRETS_CORPUS to the capture dir holding v2b and v2c")


def _daemons(stem: str):
    records = json.loads((CAPTURE_DIR / f"{stem}.secrets.json").read_text())["siblings"]
    return [r for r in records if r["group"] == "gocryptfs" and r["role"] == "daemon"]


@pytest.fixture(scope="module")
def views(tmp_path_factory):
    """``(image, pid) -> .mdview path`` for every gocryptfs daemon of both stems."""
    out, paths = tmp_path_factory.mktemp("go_views"), {}
    for image, stem in STEMS.items():
        lime, isf = CAPTURE_DIR / f"{stem}.lime", CAPTURE_DIR / f"{stem}.isf.json"
        sha = file_sha256(lime)
        profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
        for record in _daemons(stem):
            desc = ViewDescriptor(str(lime), sha, ViewKind.PROCESS, pid=record["pid"],
                                  profile=profile)
            paths[(image, record["pid"])] = desc.write(out / f"{image}_{record['pid']}.mdview")
    return paths


def _regions(src: Vol3LayerSource):
    """The view's VMAs as :class:`MappedRegion` (captured = any byte captured)."""
    runs = [(va, va + length) for va, length, _ in src.captured_runs()]
    return [MappedRegion(v.start, v.end - v.start, str(v.protection), v.name,
                         v.name if v.file_backed else None,
                         any(lo < v.end and v.start < hi for lo, hi in runs))
            for v in src.vmas()]


def _cases():
    if not all(_stem_present(stem) for stem in STEMS.values()):
        return [pytest.param("v2b", None, id="corpus-missing")]
    return [pytest.param(image, r["pid"], id=f"{image}-{r['pid']}")
            for image, stem in STEMS.items() for r in _daemons(stem)]


@pytest.mark.parametrize("image,pid", _cases())
def test_gocryptfs_master_keys_resolve_to_freed_128_byte_slots(image, pid, views):
    record = next(r for r in _daemons(STEMS[image]) if r["pid"] == pid)
    key = bytes.fromhex(record["gocryptfs"]["master_key_hex"])
    src = Vol3LayerSource(views[(image, pid)])
    src.open()
    try:
        started = time.perf_counter()
        memory = VaMemory(src, PLATFORM)
        heap = parse_go_heap(memory, _regions(src))
        elapsed = time.perf_counter() - started
        key_bytes = [memory.read(int(f["va"], 16), len(key)) for f in record["frames"]]
    finally:
        src.close()

    cov = heap.coverage
    print(f"\n[{image} {pid}] {elapsed:.2f}s {heap.go_version} {heap.profile.name} "
          f"tables={ {k: (hex(v[0]), v[1]) for k, v in heap.span_tables.items()} }")
    print(f"  spans={cov['spans']} (table {cov['spans_from_table']}, scan-validated "
          f"{cov['spans_validated_by_scan']}, kinds {cov['spans_by_kind']}) candidates={cov['candidates']}")
    print(f"  resident arena pages={cov['resident_arena_pages']} in-use={cov['resident_in_use_pages']} "
          f"covered={cov['resident_in_use_pages_covered']} coverage={cov['in_use_coverage']} "
          f"pageInUse {cov['page_in_use_bits_matched']}/{cov['page_in_use_bits']}")

    assert heap.go_version == "go1.22.2" and heap.profile.name == "go1.22-1.25"
    assert key_bytes == [key] * len(record["frames"])
    for frame in record["frames"]:
        va = int(frame["va"], 16)
        obj = heap.object_at(va)
        print(f"  GT {va:#x}: object {obj.start:#x} size {obj.size} spanclass "
              f"{obj.span.spanclass} index {obj.index} +{obj.offset_of(va)} "
              f"{obj.alloc_state} ({obj.span.source})")
        assert (obj.size, obj.span.spanclass, obj.offset_of(va)) == (
            KEY_ELEMSIZE, KEY_SPANCLASS, KEY_OFFSET)
        assert obj.alloc_state == FREE
    assert cov["in_use_coverage"] >= MIN_IN_USE_COVERAGE
    assert cov["page_in_use_bits_matched"] == cov["page_in_use_bits"] > 0


# -- detection through the framework (step 2: golang beats the cgo glibc signals) --------

PTMALLOC2_SESSIONS = (11794, 11642)   # OpenSSH session, dropbear session (v2b)


def _open_v2b(pid, tmp_path):
    stem = STEMS["v2b"]
    lime, isf = CAPTURE_DIR / f"{stem}.lime", CAPTURE_DIR / f"{stem}.isf.json"
    profile = ProfileRef(str(isf), sha256=file_sha256(isf), origin="explicit")
    desc = ViewDescriptor(str(lime), file_sha256(lime), ViewKind.PROCESS, pid=pid, profile=profile)
    src = Vol3LayerSource(desc.write(tmp_path / f"{pid}.mdview"))
    src.open()
    return src


@pytest.mark.parametrize("pid", [r["pid"] for r in _daemons(STEMS["v2b"])]
                         if _stem_present(STEMS["v2b"]) else [0])
def test_gocryptfs_daemons_are_detected_and_analyzed_as_golang(pid, tmp_path):
    from memdiver.heap.analyze import analyze_heap, clear_heap_cache
    from memdiver.heap.detect import detect_allocator
    from memdiver.heap.model import AllocatorKind
    clear_heap_cache()
    src = _open_v2b(pid, tmp_path)
    try:
        detection = detect_allocator(src)
        layout = analyze_heap(src)
    finally:
        src.close()
    by_kind = {c.kind: c.score for c in detection.candidates}
    assert detection.best is AllocatorKind.GOLANG
    assert by_kind[AllocatorKind.PTMALLOC2] > 0   # cgo links glibc: still a candidate
    assert layout.allocator is AllocatorKind.GOLANG and layout.chunks


@pytest.mark.parametrize("pid", PTMALLOC2_SESSIONS)
def test_ssh_sessions_stay_ptmalloc2(pid, tmp_path):
    from memdiver.heap.analyze import analyze_heap, clear_heap_cache
    from memdiver.heap.detect import detect_allocator
    from memdiver.heap.model import AllocatorKind
    clear_heap_cache()
    src = _open_v2b(pid, tmp_path)
    try:
        detection = detect_allocator(src)
        layout = analyze_heap(src)
    finally:
        src.close()
    assert detection.best is AllocatorKind.PTMALLOC2
    assert layout.allocator is AllocatorKind.PTMALLOC2
    assert next(c for c in detection.candidates if c.kind is AllocatorKind.GOLANG).score == 0.0
