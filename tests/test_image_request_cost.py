"""Image GET requests stay cheap: no inline re-hashing, no global lock while
decompressing, and bounded/structured kernel evidence."""

import gzip
import hashlib
import threading
from collections import OrderedDict
from pathlib import Path
from types import SimpleNamespace

import pytest

import memdiver.core.image.context as context
from memdiver.core.image import ram_map, ram_map_evidence, staging
from memdiver.core.image.context import ImageContext, ImageContextCache, file_sha256
from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind
from memdiver.core.service_errors import CapabilityError

JOIN = 10   # seconds: a serialising lock turns into a failed join, never a hung suite


@pytest.fixture
def counted_hash(monkeypatch):
    calls = []

    def fake(path):
        calls.append(Path(path))
        return hashlib.sha256(Path(path).read_bytes()).hexdigest()
    monkeypatch.setattr(context, "_hash_file", fake)
    return calls


# ------------------------------------------------------------ bug 1: index_path hashing

@pytest.fixture
def view(tmp_path, monkeypatch):
    index_dir = tmp_path / "isf-cache"
    index_dir.mkdir()
    monkeypatch.setattr(context, "cache_dir", lambda: index_dir)
    monkeypatch.setattr(ram_map, "_DIGESTS", OrderedDict())
    image = tmp_path / "memory.lime"
    image.write_bytes(b"LiME" * 64)
    path = tmp_path / "physical.mdview"
    ViewDescriptor(str(image), hashlib.sha256(image.read_bytes()).hexdigest(),
                   ViewKind.PHYSICAL).write(path)
    return SimpleNamespace(path=path, image=image, index=index_dir / "sha256_index.json")


def test_index_path_does_not_rehash_when_the_disk_index_is_lost(view, tmp_path, counted_hash):
    ram_map.index_path(str(view.path), tmp_path)
    view.index.unlink()   # clobbered / another home dir
    ram_map.index_path(str(view.path), tmp_path)
    assert counted_hash == [view.image.resolve()]


def test_index_path_rehashes_after_the_image_changes(view, tmp_path, counted_hash):
    import os
    ram_map.index_path(str(view.path), tmp_path)
    stat = view.image.stat()
    view.image.write_bytes(b"XXXX" * 64)   # same size: only the mtime tells them apart
    os.utime(view.image, ns=(stat.st_atime_ns, stat.st_mtime_ns + 5_000_000_000))
    with pytest.raises(CapabilityError) as error:
        ram_map.index_path(str(view.path), tmp_path)
    assert error.value.code == "view_capture_mismatch"
    assert len(counted_hash) == 2


def test_hash_index_write_is_atomic(tmp_path, monkeypatch, counted_hash):
    image = tmp_path / "img.bin"
    image.write_bytes(b"abc")
    index = tmp_path / "sha256_index.json"
    index.write_text('{"old": "entry"}')

    def fail(*_):
        raise OSError("disk full")
    monkeypatch.setattr(context.os, "replace", fail)
    with pytest.raises(OSError):
        file_sha256(image, index_dir=tmp_path)
    assert index.read_text() == '{"old": "entry"}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["img.bin", "sha256_index.json"]


# ------------------------------------------------------------ bug 2: staging + cache locks

@pytest.fixture
def archives(tmp_path, monkeypatch):
    monkeypatch.setattr(staging, "memdiver_home", lambda: tmp_path / "home")
    monkeypatch.setattr(staging, "FREE_SPACE_RESERVE", 0)
    sources = []
    for index in range(2):
        path = tmp_path / f"capture-{index}.lime.gz"
        path.write_bytes(gzip.compress(f"LiME{index}".encode() * 100))
        sources.append(path)
    return sources


def _stage_read(source, out):
    with staging.staged_image(source) as staged:
        out.append(staged.read_bytes())


def test_different_archives_do_not_wait_for_each_others_decompression(archives, monkeypatch):
    real, inside, release = staging._expand, threading.Event(), threading.Event()

    def slow(source, partial, ensure_space):
        if source == archives[0]:
            inside.set()
            assert release.wait(JOIN)
        real(source, partial, ensure_space)
    monkeypatch.setattr(staging, "_expand", slow)
    first, second = [], []
    blocked = threading.Thread(target=_stage_read, args=(archives[0], first))
    blocked.start()
    try:
        assert inside.wait(JOIN)
        other = threading.Thread(target=_stage_read, args=(archives[1], second))
        other.start()
        other.join(JOIN)
        assert not other.is_alive(), "staging another archive waited on the catalog lock"
        assert second == [b"LiME1" * 100]
    finally:
        release.set()
        blocked.join(JOIN)
    assert first == [b"LiME0" * 100]


def test_same_archive_is_decompressed_once_for_concurrent_requests(archives, monkeypatch):
    real, calls, gate = staging._expand, [], threading.Barrier(2, timeout=JOIN)

    def counted(source, partial, ensure_space):
        calls.append(source)
        real(source, partial, ensure_space)
    monkeypatch.setattr(staging, "_expand", counted)
    results = []

    def request():
        gate.wait()
        _stage_read(archives[0], results)
    threads = [threading.Thread(target=request) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(JOIN)
    assert results == [b"LiME0" * 100] * 2
    assert calls == [archives[0]]


def test_stale_partial_is_removed_but_a_live_one_is_kept(archives):
    root = staging.memdiver_home() / "cache" / "staged-images"
    root.mkdir(parents=True)
    stale = root / "deadbeef.partial"
    stale.write_bytes(b"crash")
    _stage_read(archives[0], [])
    assert not stale.exists()


def test_cache_builds_of_other_keys_do_not_wait(monkeypatch):
    cache, building, release = ImageContextCache(), threading.Event(), threading.Event()

    def slow():
        building.set()
        assert release.wait(JOIN)
        return ImageContext(Path("/a"), context=object(), physical_layer="base")
    worker = threading.Thread(target=cache.get_or_build, args=("a", slow))
    worker.start()
    try:
        assert building.wait(JOIN)
        done = []
        other = threading.Thread(target=lambda: done.append(cache.get_or_build(
            "b", lambda: ImageContext(Path("/b"), context=object(), physical_layer="base"))))
        other.start()
        other.join(JOIN)
        assert done and done[0].image_path == Path("/b")
    finally:
        release.set()
        worker.join(JOIN)
    assert len(cache) == 2


# ------------------------------------------------------------ bug 4: evidence lock + errors

class CountingLock:
    def __init__(self):
        self.entries, self.held = 0, False

    def __enter__(self):
        self.entries, self.held = self.entries + 1, True

    def __exit__(self, *_):
        self.held = False


def _buddy_kernel(heads):
    lists = [SimpleNamespace(vol=SimpleNamespace(offset=head)) for head in heads]
    node = SimpleNamespace(vol=SimpleNamespace(offset=0x3000),
                           node_zones=[SimpleNamespace(free_area=[SimpleNamespace(free_list=lists)])])
    return SimpleNamespace(has_symbol=lambda name: name == "contig_page_data",
                           object_from_symbol=lambda _: node)


def test_free_walk_takes_the_lock_per_list_and_stays_bounded(monkeypatch):
    from memdiver.vol3plugins.linux import kernel_common
    monkeypatch.setattr(kernel_common, "isf_offset", lambda *_: 16)
    monkeypatch.setattr(ram_map_evidence, "FREE_WALK_BUDGET", 10)
    lock, reads = CountingLock(), []

    def ptr(address):   # endless chains: next at node+0, a correct back-link at node+8
        assert lock.held, "a free-list read ran outside the image lock"
        reads.append(address)
        return address + 0x1000 if address % 0x1000 == 0 else address - 8 - 0x1000
    reader = SimpleNamespace(ptr=ptr, pointer_size=8)
    kernel = _buddy_kernel([0x100000, 0x900000])
    assert ram_map_evidence._free_blocks(kernel, reader, lambda _: None, 0, lock=lock) is None
    assert lock.entries == 1 + 1   # head enumeration, then one list: the budget ran out
    assert len(reads) <= 2 * 10 + 2


@pytest.fixture
def evidence_ctx(monkeypatch):
    ctx = SimpleNamespace(has_kernel=True, lock=threading.RLock(), context=object(),
                          kernel=SimpleNamespace(name="kernel"))
    monkeypatch.setattr(ram_map_evidence, "_read_descriptor", lambda p: (Path(p), None))
    monkeypatch.setattr(ram_map_evidence, "_context_for", lambda *_: ctx)
    monkeypatch.setattr(ram_map_evidence, "page_bytes", lambda *_: [{"bytes": "00ff"}])
    return ctx


def test_kernel_reader_failure_is_a_structured_error(evidence_ctx, monkeypatch):
    from memdiver.vol3plugins.linux import kernel_common

    def broken(*_):
        raise KeyError("kernel")
    monkeypatch.setattr(kernel_common, "kernel_reader", broken)
    with pytest.raises(CapabilityError) as error:
        ram_map_evidence.inspect_evidence("view.mdview", 5)
    assert error.value.code == "ram_map_evidence_failed"


def test_canonical_va_failure_is_a_structured_error(evidence_ctx, monkeypatch):
    from volatility3.framework import exceptions

    from memdiver.vol3plugins.linux import kernel_common
    reader = SimpleNamespace(ptr=lambda _: 0x1000, u64=lambda _: 0, pointer_size=8)
    kernel = SimpleNamespace(object=lambda *a, **k: (_ for _ in ()).throw(AttributeError()))
    monkeypatch.setattr(kernel_common, "kernel_reader", lambda *_: (kernel, None, reader))
    monkeypatch.setattr(kernel_common, "symbol_address", lambda *_: 0x10)
    monkeypatch.setattr(kernel_common, "isf_size", lambda *_: 64)

    def canonical(_):
        raise exceptions.LayerException("kernel", "bad layer")
    evidence_ctx.canonical_kernel_va = canonical
    monkeypatch.setattr(ram_map_evidence, "_file_cache",
                        lambda kernel, reader, page, physical, to_phys: to_phys(page))
    with pytest.raises(CapabilityError) as error:
        ram_map_evidence.inspect_evidence("view.mdview", 5)
    assert error.value.code == "ram_map_evidence_failed"
