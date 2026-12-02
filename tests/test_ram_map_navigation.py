import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.core.image import ram_map_navigation as nav
from memdiver.core.image.adapters import Vma
from memdiver.core.image.context import file_sha256
from memdiver.core.image.run_index import LayerRun, RunIndex, RunState
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.core.service_errors import CapabilityError


def test_hex_target_preserves_exact_high_addresses_and_stops_at_gaps():
    base = 0xffff888000000000
    index = RunIndex([
        LayerRun(base, 0x1000, RunState.CAPTURED),
        LayerRun(base + 0x2000, 0x1000, RunState.CAPTURED),
    ])
    assert nav.captured_target(index, base + 0x800, 0x3000) == (0x800, 0x800)
    assert nav.captured_target(index, base + 0x1400, 0x1000) == (0x1000, 0x400)
    with pytest.raises(CapabilityError, match="no addressable captured bytes"):
        nav.captured_target(index, base + 0x1000, 0x1000)


def test_hex_resolution_preserves_image_and_profile_identity(tmp_path, monkeypatch):
    source = ViewDescriptor("memory.bin", "a" * 64, ViewKind.KERNEL,
                            profile=ProfileRef("kernel.json", "b" * 64))
    path = tmp_path / "source.mdview"
    source.write(path)
    seen = []

    class Adapter:
        _ctx = SimpleNamespace(lock=threading.RLock())
        _layer = None

        def __init__(self, context, pid=None):
            seen.append((context, pid))

        def runs(self):
            return [LayerRun(0x4000, 0x1000, RunState.CAPTURED)]

        def vmas(self):
            return [Vma(0x4000, 0x5000, "", "rw-", False)]

    monkeypatch.setattr(nav, "classify", lambda _layer, start, length, missing:
                        [LayerRun(start, length, RunState.CAPTURED)])

    monkeypatch.setattr(nav, "index_path", lambda *_: (path, source, tmp_path / "index.duckdb"))
    monkeypatch.setattr(nav, "_context_for", lambda descriptor, _: descriptor)
    monkeypatch.setattr(nav, "ProcessAdapter", Adapter)
    monkeypatch.setattr(nav, "PhysicalAdapter", Adapter)

    response = nav.resolve(str(path), tmp_path, 0x4ff0, 0x20, 73)
    assert response["view"] == "vas"
    assert response["offset"] == 0xff0
    assert response["length"] == 0x10
    process = ViewDescriptor.read(Path(response["view_path"]))
    assert process.view is ViewKind.PROCESS
    assert process.image == str(tmp_path / "memory.bin")
    assert process.image_sha256 == source.image_sha256
    assert process.pid == 73
    assert process.profile is not None
    assert process.profile.isf == str(tmp_path / "kernel.json")
    assert process.profile.sha256 == source.profile.sha256

    response = nav.resolve(str(path), tmp_path, 0x4000, 0x1000, None)
    physical = ViewDescriptor.read(Path(response["view_path"]))
    assert physical.view is ViewKind.PHYSICAL
    assert physical.image_sha256 == source.image_sha256
    assert physical.profile is None
    assert seen == [(process, 73), (physical, None)]


def test_process_target_classifies_only_vmas_below_the_range_end(monkeypatch):
    """Only VMAs starting below ``start + length`` are classified; the packed offset
    still counts the captured bytes of lower VMAs, exactly as the full walk."""
    vmas = [Vma(0x1000, 0x3000, "a", "r--", False), Vma(0x5000, 0x6000, "b", "rw-", False),
            Vma(0x8000, 0x9000, "c", "rw-", False), Vma(0xa000, 0xf000, "d", "rw-", False)]
    classified = []

    def classify(_layer, start, length, missing):
        classified.append(start)
        return [LayerRun(start, length, RunState.CAPTURED)]

    adapter = SimpleNamespace(_ctx=SimpleNamespace(lock=threading.RLock()), _layer=None,
                              vmas=lambda: vmas)
    monkeypatch.setattr(nav, "classify", classify)
    runs = nav.process_runs_through(adapter, 0x5000 + 0x20)
    assert classified == [0x1000, 0x5000]
    assert nav.captured_target(RunIndex(runs), 0x5010, 0x10) == (0x2010, 0x10)
    full = RunIndex([LayerRun(v.start, v.end - v.start, RunState.CAPTURED) for v in vmas])
    assert nav.captured_target(full, 0x5010, 0x10) == (0x2010, 0x10)


def test_image_only_physical_address_uses_packed_runs_and_preserves_capture(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    image = tmp_path / "memory.dmp"
    image.write_bytes(b"evidence")
    isf = tmp_path / "windows.json"
    isf.write_text("{}")
    source = ViewDescriptor(str(image), file_sha256(image), ViewKind.IMAGE,
                            profile=ProfileRef(str(isf), file_sha256(isf)))
    path = source.write(tmp_path / "windows.mdview")
    monkeypatch.setattr(nav, "_context_for", lambda descriptor, _: descriptor)
    monkeypatch.setattr(nav, "PhysicalAdapter", lambda _: SimpleNamespace(runs=lambda: [
        LayerRun(0x1000, 0x1000, RunState.CAPTURED),
        LayerRun(0x4000, 0x1000, RunState.CAPTURED),
    ]))
    target = nav.resolve_location(str(path), tmp_path, 0x4200, 1, "physical", None, source.capture_id)
    assert (target["kind"], target["source_kind"], target["offset"]) == ("physical", "image", 0x1200)
    assert ViewDescriptor.read(Path(target["view_path"])).capture_id == source.capture_id
    with pytest.raises(CapabilityError, match="no captured bytes"):
        nav.resolve_location(str(path), tmp_path, 0x3fff, 2, "physical", None, source.capture_id)
    with pytest.raises(CapabilityError, match="another capture"):
        nav.resolve_location(str(path), tmp_path, 0x4200, 1, "physical", None, "another")
