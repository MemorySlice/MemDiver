"""L3: ``align_by`` / ``frames`` / ``propagate`` on the batch ``consensus`` stage.

Every default leaves the stage byte-identical (no echo, no ``slab_layout.json``);
non-default options are echoed and persist the slab-to-VA layout so a hit offset
maps back to its VA; ``persist_welford=True`` refuses them; ``group_by`` threads
them; the MCP tool and the ``consensus`` CLI pass them through.
"""

import json
import sys
from pathlib import Path

import numpy as np
import pytest

from memdiver.app import tools_pipeline
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.slab_layout import (
    SLAB_LAYOUT_FILENAME, load_slab_layout, slab_offset_to_va)

sys.path.insert(0, str(Path(__file__).parent))
from test_private_frames_msl_group import (  # noqa: E402
    BASE_A, PAGE, FakeView, _classes)

from memdiver.msl.image_extract import extract_process_to_msl  # noqa: E402

REGIME_KEYS = ("align_by", "frames", "propagate", "slab_layout_path")


@pytest.fixture
def raw_dumps(tmp_path):
    rng = np.random.default_rng(7)
    paths = []
    for i in range(3):
        buf = bytearray(4096)
        buf[100:132] = rng.integers(0, 256, 32, dtype=np.uint8).tobytes()
        path = tmp_path / f"d{i}.bin"
        path.write_bytes(bytes(buf))
        paths.append(str(path))
    return paths


class PagedView(FakeView):
    """A process view whose bytes name their own page: ``page_index ^ pid``."""

    def read_location(self, va, length):
        data = bytes(((va + i) >> 12) & 0xFF ^ self.pid for i in range(length))
        return type(super().read_location(va, 0))(data=data)


def _paged_msl(tmp_path, pid):
    path = tmp_path / ("%d.msl" % pid)
    extract_process_to_msl(PagedView(pid), path, note_fields={},
                           frame_classes=_classes((1, 2), pid))
    return path


@pytest.fixture
def group_msl(tmp_path):
    """Two image-extracted ``.msl`` members of one share-pid group (pids 1, 2)."""
    return [str(_paged_msl(tmp_path, 1)), str(_paged_msl(tmp_path, 2))]


def _run(tmp_path, name, paths, **kw):
    out = tmp_path / name
    meta = tools_pipeline.consensus(dump_paths=paths, output_dir=str(out),
                                    allocator="off", **kw)
    return out, meta


def test_defaults_are_byte_identical_and_unechoed(tmp_path, raw_dumps):
    a, meta_a = _run(tmp_path, "a", raw_dumps)
    b, meta_b = _run(tmp_path, "b", raw_dumps, align_by="auto", frames="all",
                     propagate=False)
    for name in ("variance.npy", "reference.bin"):
        assert (a / name).read_bytes() == (b / name).read_bytes()
    on_disk = json.loads((a / "consensus.json").read_text())
    assert not set(REGIME_KEYS) & (set(meta_a) | set(on_disk))
    assert meta_a.keys() == meta_b.keys()
    assert not (a / SLAB_LAYOUT_FILENAME).exists()


def test_non_default_options_are_echoed_individually(tmp_path, group_msl):
    out, meta = _run(tmp_path, "o", group_msl, align_by="virtual_address")
    on_disk = json.loads((out / "consensus.json").read_text())
    assert on_disk["align_by"] == meta["align_by"] == "virtual_address"
    assert "frames" not in on_disk and "propagate" not in on_disk
    assert on_disk["slab_layout_path"] == str(out / SLAB_LAYOUT_FILENAME)


def test_flat_build_echoes_but_has_no_layout(tmp_path, raw_dumps):
    out, meta = _run(tmp_path, "f", raw_dumps, align_by="file_offset")
    assert meta["align_by"] == "file_offset" and meta["slab_layout_path"] is None
    assert not (out / SLAB_LAYOUT_FILENAME).exists()


@pytest.mark.parametrize("kw", [{"align_by": "virtual_address"}, {"frames": "private"},
                                {"propagate": True}])
def test_options_refused_with_persist_welford(tmp_path, raw_dumps, kw):
    with pytest.raises(CapabilityError) as err:
        _run(tmp_path, "w", raw_dumps, persist_welford=True, **kw)
    assert err.value.code == tools_pipeline.CONSENSUS_OPTIONS_NEED_BATCH
    assert err.value.category == ErrorCategory.INVALID_INPUT
    assert not (tmp_path / "w").exists()


def test_frames_private_on_extracted_msl_maps_a_hit_to_its_va(tmp_path, group_msl):
    full_out, full = _run(tmp_path, "all", group_msl, align_by="virtual_address")
    out, meta = _run(tmp_path, "priv", group_msl, frames="private")
    assert meta["frames"] == "private" and meta["size"] == 2 * PAGE < full["size"]
    layout_path = meta["slab_layout_path"]
    saved = json.loads(Path(layout_path).read_text())
    assert saved["dump_paths"] == group_msl and saved["size"] == meta["size"]
    # Slab byte PAGE+5 is the 2nd PRIVATE heap page (page 1 is shared, skipped).
    for dump_index in range(2):
        assert slab_offset_to_va(layout_path, dump_index, PAGE + 5) == BASE_A + 2 * PAGE + 5
    assert slab_offset_to_va(layout_path, 0, meta["size"]) == -1
    # The reference byte at a slab offset is the dump's byte at the mapped VA.
    ref = (out / "reference.bin").read_bytes()
    assert ref[PAGE + 5] == ((BASE_A + 2 * PAGE) >> 12) & 0xFF ^ 1 == 3
    assert ref[5] == 1  # slab 0 is heap page 0 (VA BASE_A)
    assert load_slab_layout(layout_path).msl_layout[0][0] == 0
    assert full_out.exists()


def test_frames_private_refuses_raw_inputs(tmp_path, raw_dumps):
    with pytest.raises(CapabilityError) as err:
        _run(tmp_path, "r", raw_dumps, frames="private")
    assert err.value.code == "consensus.frames_unavailable"


def test_propagate_is_echoed(tmp_path, group_msl):
    _out, meta = _run(tmp_path, "p", group_msl, align_by="virtual_address", propagate=True)
    assert (meta["align_by"], meta["propagate"]) == ("virtual_address", True)
    assert Path(meta["slab_layout_path"]).is_file()


def test_group_by_threads_the_options(tmp_path, group_msl, monkeypatch):
    seen = []
    real = tools_pipeline.consensus

    def spy(**kw):
        seen.append({k: kw.get(k) for k in ("align_by", "frames", "propagate")})
        return real(**kw)
    # ``_consensus_by_cohort`` looks ``consensus`` up in the module it was moved to.
    monkeypatch.setattr("memdiver.app.tools_consensus_stage.consensus", spy)
    result = real(dump_paths=group_msl, output_dir=str(tmp_path / "g"),
                  group_by="cohort", allocator="off", frames="private")
    assert seen == [{"align_by": "auto", "frames": "private", "propagate": False}]
    assert result["cohorts"][0]["frames"] == "private"


def test_mcp_tool_forwards_the_options(tmp_path, group_msl):
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server
    tool = {t.name: t for t in create_server()._tool_manager.list_tools()}["consensus"]
    out = json.loads(tool.fn(dump_paths=group_msl, output_dir=str(tmp_path / "m"),
                             allocator="off", frames="private",
                             align_by="virtual_address", propagate=True))
    assert (out["frames"], out["align_by"], out["propagate"]) == (
        "private", "virtual_address", True)
    assert out["slab_layout_path"]


def test_cli_consensus_passes_options_through(tmp_path, group_msl, monkeypatch):
    from memdiver.cli import _build_parser
    from memdiver.cli import consensus as cli_consensus
    from memdiver.engine import consensus_service

    seen = {}
    real = consensus_service.build_consensus

    def spy(paths, **kw):
        seen.clear()
        seen.update(kw)
        return real(paths, **kw)
    monkeypatch.setattr(consensus_service, "build_consensus", spy)
    out = tmp_path / "c.json"
    args = _build_parser().parse_args(["consensus", *group_msl, "-o", str(out),
                                       "--allocator", "off"])
    assert cli_consensus._cmd_consensus(args) == 0
    assert not {"alignment", "frames", "propagate"} & set(seen)
    assert not set(REGIME_KEYS) & set(json.loads(out.read_text()))
    args = _build_parser().parse_args(
        ["consensus", *group_msl, "-o", str(out), "--allocator", "off",
         "--align-by", "virtual_address", "--frames", "private", "--propagate"])
    assert cli_consensus._cmd_consensus(args) == 0
    assert (seen["alignment"], seen["frames"], seen["propagate"]) == (
        "virtual_address", "private", True)
    report = json.loads(out.read_text())
    assert (report["align_by"], report["frames"], report["propagate"]) == (
        "virtual_address", "private", True)
    assert report["size"] == 2 * PAGE
