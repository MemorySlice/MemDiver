from pathlib import Path

import pytest

from memdiver.core.image import ram_map_navigation as nav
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
        def __init__(self, context, pid=None):
            seen.append((context, pid))

        def runs(self):
            return [LayerRun(0x4000, 0x1000, RunState.CAPTURED)]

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
