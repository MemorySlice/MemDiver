"""Evidence boundaries in cross-capture comparison."""
from memdiver.core.image.ram_map_compare import Fragment, compare_fragments, fragments


def test_comparison_separates_uncaptured_bytes_from_changed_content():
    def read_before(address, length):
        return bytes([address // 4096]) * length

    result = compare_fragments(
        4 * 4096,
        [Fragment(0, 0, 3 * 4096)],
        [Fragment(0, 0, 2 * 4096), Fragment(3 * 4096, 4096, 4096)],
        read_before,
        lambda _address, length: bytes(length),
        {0, 1},
        {0},
    )
    assert result["counts"] == dict(equal=4096, changed=4096, before_only=4096,
                                    after_only=4096, unavailable=0)
    assert result["rows"][1]["before_mapped"] is True
    assert result["rows"][1]["after_mapped"] is False
    assert result["rows"][2]["after_mapped"] is None


def test_virtual_projection_drops_ambiguous_aliases_and_preserves_order():
    entries = {"fragments": [
        {"virtual": "0x3000", "physical": "0x8000", "length": 4096},
        {"virtual": "0x1000", "physical": "0xa000", "length": 4096},
        {"virtual": "0x2000", "physical": "0x1000", "length": 4096},
        {"virtual": "0x2000", "physical": "0x2000", "length": 4096},
    ]}
    assert fragments(entries, 0x1000, "virtual") == [
        Fragment(0, 0xa000, 4096), Fragment(8192, 0x8000, 4096),
    ]


def test_artifact_comparison_reads_separate_unindexed_images(tmp_path, monkeypatch):
    from hashlib import sha256

    import pytest

    pytest.importorskip("volatility3")
    from memdiver.api.routers import image
    from memdiver.core.image import ram_map
    from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind

    def create_view(name, contents):
        raw = tmp_path / f"{name}.raw"
        raw.write_bytes(contents)
        descriptor = ViewDescriptor(raw.name, sha256(contents).hexdigest(), ViewKind.PHYSICAL)
        return str(descriptor.write(tmp_path / f"{name}.mdview"))

    before = create_view("before", b"prefix:match:before")
    after = create_view("after", b"after:match:suffix")
    monkeypatch.setattr(image, "_ram_map_inputs", lambda path: (path, tmp_path))
    monkeypatch.setattr(ram_map, "file_sha256", lambda path: sha256(path.read_bytes()).hexdigest())

    result = image.ram_map_compare(image.RamMapCompareRequest(
        view_path=before, after_view_path=after, mode="artifact",
        before_address="0x7", after_address="0x6", length=6, confirmed_alignment=True,
    ))

    assert result["counts"] == dict(equal=6, changed=0, before_only=0,
                                    after_only=0, unavailable=0)
    assert result["rows"][0]["before_mapped"] is None
    assert result["rows"][0]["after_mapped"] is None
    assert result["partial_attribution"]


def test_real_lime_captures_match_independent_physical_byte_counts(tmp_path, monkeypatch):
    import os
    from pathlib import Path
    from struct import Struct

    import pytest

    baseline = os.environ.get("MEMDIVER_RAM_MAP_COMPARE_BASE")
    revisit = os.environ.get("MEMDIVER_RAM_MAP_COMPARE_NEXT")
    address = os.environ.get("MEMDIVER_RAM_MAP_COMPARE_ADDRESS")
    if not (baseline and revisit and address):
        pytest.skip("set the RAM map compare variables for two LiME acquisitions from the same system and a captured address")

    from memdiver.api.routers.image import RamMapCompareRequest, ram_map_compare
    from memdiver.core.image.context import file_sha256
    from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind

    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    start, length = int(address, 16), 65536
    header = Struct("<IIQQQ")

    def expected_bytes(path):
        with path.open("rb") as stream:
            while raw := stream.read(header.size):
                magic, version, low, high, _ = header.unpack(raw)
                assert (magic, version) == (0x4C694D45, 1)
                if low <= start and start + length - 1 <= high:
                    stream.seek(start - low, 1)
                    return stream.read(length)
                stream.seek(high - low + 1, 1)
        pytest.fail("test address must cover a complete 64 KiB range in both captures")

    before, after = [Path(value).expanduser().resolve() for value in (baseline, revisit)]
    expected = sum(a != b for a, b in zip(expected_bytes(before), expected_bytes(after), strict=True))
    views = [
        str(ViewDescriptor(str(path), file_sha256(path), ViewKind.PHYSICAL).write(tmp_path / name))
        for path, name in ((before, "before.mdview"), (after, "after.mdview"))
    ]
    result = ram_map_compare(RamMapCompareRequest(
        view_path=views[0], after_view_path=views[1], mode="physical",
        before_address=hex(start), length=length, confirmed_alignment=True,
    ))
    assert result["counts"] == dict(equal=length-expected, changed=expected, before_only=0,
                                    after_only=0, unavailable=0)
