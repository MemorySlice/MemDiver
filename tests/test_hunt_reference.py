import json
import os
from threading import RLock
from types import SimpleNamespace

import pytest

from memdiver.app.hunt_location import reference_location
from memdiver.app.hunt_signature import signature_matches, signature_preview
from memdiver.app.tools_consensus_stage import consensus
from memdiver.core.image.adapters import ProcessAdapter
from memdiver.core.service_errors import CapabilityError
from memdiver.msl.writer import MslWriter


@pytest.fixture
def hunt(tmp_path):
    key = b"\x9a\xbc\xde\xf0"
    paths = [tmp_path / f"capture-{index}.msl" for index in range(2)]
    for index, path in enumerate(paths):
        memory = bytearray(bytes([0, 1, 2, 3]) * 1024)
        memory[256:260] = key if index == 0 else b"\x10" * 4
        memory[300:304] = key if index == 0 else b"\x10" * 4
        memory[272] = index
        writer = MslWriter(path, pid=index + 1)
        writer.add_memory_region(0x10000 * (index + 1), bytes(memory))
        writer.write()
    out = tmp_path / "consensus"
    consensus(dump_paths=list(map(str, paths)), output_dir=str(out), persist_welford=True)
    hits = tmp_path / "brute_force" / "hits.json"
    hits.parent.mkdir()
    hits.write_text(json.dumps({"hits": [{"offset": 256, "length": 4, "key_hex": key.hex()}]}))
    return out, paths


def test_signature_masks_finding_and_duplicate_bytes_in_all_views(hunt):
    out, _ = hunt
    preview = signature_preview(out / "state.json", 256, 4, 1)
    assert len(preview["cells"]) == 160
    assert preview["blocked"] == []
    for offset in (256, 300):
        start = offset - preview["start"]
        assert preview["cells"][start:start + 4] == [
            {"type": "masked", "reference": None, "variance": None},
        ] * 4
    with pytest.raises(CapabilityError) as error:
        signature_preview(out / "state.json", 257, 4, 1)
    assert error.value.code == "signature_unknown_hit"


def test_matches_validate_threshold_and_use_aligned_capture_bytes(hunt):
    out, paths = hunt
    result = signature_matches(out / "state.json", 256, 4, 1, [out.parent])
    assert [row["status"] for row in result["captures"]] == ["match", "mismatch"]
    assert result["captures"][1]["matched"] == result["anchors"] - 1
    with pytest.raises(CapabilityError) as error:
        signature_matches(out / "state.json", 256, 4, 16000, [out.parent])
    assert error.value.code == "signature_blocked"
    stat = paths[1].stat()
    os.utime(paths[1], ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000))
    assert signature_matches(out / "state.json", 256, 4, 1, [out.parent])["captures"][1]["status"] == "changed"


def test_aligned_offset_resolves_to_virtual_address_and_file_block(hunt):
    out, paths = hunt
    location = reference_location(out / "reference_locations.json", 256, 4, [out.parent])
    assert location["capture_path"] == str(paths[0])
    assert location["virtual_address"] == "0x10100"
    assert location["view_offset"] == 256
    assert location["file_block_offset"] > 0
    assert reference_location(out / "reference_locations.json", 4095, 4, [out.parent]) is None


@pytest.mark.parametrize("first, second, expected", [
    (0x2000, 0x2004, 0x2000),
    (0x2000, 0x4000, None),
])
def test_physical_finding_address_requires_contiguous_frames(first, second, expected):
    adapter = object.__new__(ProcessAdapter)
    adapter._ctx = SimpleNamespace(lock=RLock(), physical_layer="physical")
    adapter._layer = SimpleNamespace(mapping=lambda *_args, **_kwargs: [
        (0x1000, 4, first, 4, "physical"),
        (0x1004, 4, second, 4, "physical"),
    ])
    assert adapter.physical_address(0x1000, 8) == expected
