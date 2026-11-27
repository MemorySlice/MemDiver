"""User-caused failures on the RAM-map routes answer with coded 4xx errors, never a 500.

Covers a moved image/ISF behind a view, unbounded result-page offsets, a bad
``view_path`` or deleted capture in the hunt reference location, and
annotations read from a view's readable-but-not-writable case.
"""
from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path

import pytest

from memdiver.analysis.record import AnalysisEntry
from memdiver.analysis.record_store import AnalysisRecord
from memdiver.app.hunt_location import reference_location
from memdiver.app.tools_consensus_stage import consensus
from memdiver.core.image.view_descriptor import ProfileRef, ViewDescriptor, ViewKind
from memdiver.core.location import AddressSpace, Location
from memdiver.core.service_errors import CapabilityError
from memdiver.msl.writer import MslWriter

_IMAGE = bytes(range(256)) * 32


@pytest.fixture
def client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path / "xdg"))
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield TestClient(create_app())
    get_settings.cache_clear()


def _view(folder: Path, name: str = "image", kind=ViewKind.PHYSICAL) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    raw = folder / f"{name}.raw"
    raw.write_bytes(_IMAGE)
    extra = {}
    if kind is ViewKind.PROCESS:
        isf = folder / f"{name}.isf.json"
        isf.write_text("{}")
        extra = {"pid": 1, "profile": ProfileRef(str(isf))}
    descriptor = ViewDescriptor(str(raw), sha256(_IMAGE).hexdigest(), kind, **extra)
    return descriptor.write(folder / f"{name}.mdview")


def _assert_error(response, status: int, code: str) -> None:
    assert response.status_code == status, response.text
    assert response.json()["code"] == code


# -- missing image / ISF behind a view ---------------------------------------

_VIEW_ROUTES = [
    ("get", "/api/image/ram-map", {}),
    ("get", "/api/image/ram-map/tiles", {"start": 0, "width": 1, "buckets": 1}),
    ("get", "/api/image/ram-map/page", {"pfn": 0}),
    ("get", "/api/image/ram-map/bytes", {"pfn": 0}),
    ("get", "/api/image/ram-map/evidence", {"pfn": 0}),
    ("get", "/api/image/ram-map/overlap", {"left_pid": 1, "right_pid": 2}),
    ("get", "/api/image/ram-map/project", {"pid": 1, "virtual_address": "0x1000", "length": 8}),
    ("get", "/api/image/ram-map/annotations", {"start": "0x0", "end": "0x1000"}),
    ("post", "/api/image/ram-map/build", {}),
    ("post", "/api/image/ram-map/hex-target", {"address": "0x0", "length": 8}),
]


@pytest.mark.parametrize("method, url, params", _VIEW_ROUTES)
def test_moved_image_is_a_coded_404_on_every_ram_map_route(client, tmp_path, method, url, params):
    view = _view(tmp_path / "case")
    (tmp_path / "case" / "image.raw").unlink()
    query = {"view_path": str(view), **params}
    if method == "get":
        response = client.get(url, params=query)
    else:
        response = client.post(url, json=query)
    _assert_error(response, 404, "image_not_found")


def test_missing_isf_is_a_coded_404(client, tmp_path):
    view = _view(tmp_path / "case", kind=ViewKind.PROCESS)
    (tmp_path / "case" / "image.isf.json").unlink()
    _assert_error(client.get("/api/image/ram-map", params={"view_path": str(view)}),
                  404, "isf_not_found")


def test_finding_with_moved_source_image_is_a_coded_404(client, tmp_path):
    view = _view(tmp_path / "target")
    source = _view(tmp_path / "source")
    (tmp_path / "source" / "image.raw").unlink()
    response = client.get("/api/image/ram-map/finding", params={
        "view_path": str(view), "source_view_path": str(source),
        "address": "0x0", "length": 4})
    _assert_error(response, 404, "image_not_found")


@pytest.mark.parametrize("make, status, code", [
    (lambda tmp: tmp / "nowhere.mdview", 404, "view_not_found"),
    (lambda tmp: _garbage(tmp), 400, "invalid_view_descriptor"),
])
def test_bad_view_path_is_coded(client, tmp_path, make, status, code):
    response = client.get("/api/image/ram-map", params={"view_path": str(make(tmp_path))})
    _assert_error(response, status, code)


def _garbage(tmp: Path) -> Path:
    path = tmp / "bad.mdview"
    path.write_text("not a descriptor\n{}")
    return path


def test_status_success_path_still_answers(client, tmp_path):
    view = _view(tmp_path / "case")
    response = client.get("/api/image/ram-map", params={"view_path": str(view)})
    assert response.status_code == 200, response.text
    assert response.json()["ready"] is False


# -- unbounded offsets --------------------------------------------------------


@pytest.mark.parametrize("url, params, code", [
    ("/api/image/ram-map/tiles", {"start": 0, "width": 1, "buckets": 1},
     "invalid_ram_map_window"),
    ("/api/image/ram-map/page", {"pfn": 0}, "invalid_ram_map_page"),
])
@pytest.mark.parametrize("offset", [2**31, 2**63, 2**70])
def test_huge_offset_is_a_coded_400(client, tmp_path, url, params, code, offset):
    response = client.get(url, params={"view_path": str(tmp_path / "v.mdview"),
                                       "offset": offset, **params})
    _assert_error(response, 400, code)


@pytest.mark.parametrize("url, params", [
    ("/api/image/ram-map/tiles", {"start": 0, "width": 1, "buckets": 1}),
    ("/api/image/ram-map/page", {"pfn": 0}),
])
def test_largest_offset_passes_validation(client, tmp_path, url, params):
    view = _view(tmp_path / "case")
    response = client.get(url, params={"view_path": str(view), "offset": 2**31 - 1, **params})
    _assert_error(response, 400, "ram_map_missing")


# -- annotations from a readable, non-writable case --------------------------


def test_annotations_come_from_the_views_read_only_case(client, tmp_path):
    case = tmp_path / "readonly-case"
    view = _view(case / "views")
    (case / "case.json").write_text("{}")
    capture_id = ViewDescriptor.read(view).capture_id
    entry = AnalysisEntry(capture_id, "annotation", "human", label="marker", length=4,
                          locations=(Location(AddressSpace.PHYSICAL, 0x100),))
    AnalysisRecord(case).append(entry)
    response = client.get("/api/image/ram-map/annotations", params={
        "view_path": str(view), "start": "0x0", "end": "0x1000"})
    assert response.status_code == 200, response.text
    assert [row["label"] for row in response.json()["entries"]] == ["marker"]


def test_annotations_without_a_case_still_answer_empty(client, tmp_path):
    view = _view(tmp_path / "loose")
    response = client.get("/api/image/ram-map/annotations", params={
        "view_path": str(view), "start": "0x0", "end": "0x1000"})
    assert response.status_code == 200, response.text
    assert response.json()["entries"] == []


# -- hunt reference location ---------------------------------------------------


@pytest.fixture
def hunt(tmp_path):
    paths = [tmp_path / f"capture-{index}.msl" for index in range(2)]
    for index, path in enumerate(paths):
        memory = bytearray(bytes([0, 1, 2, 3]) * 1024)
        memory[272] = index
        writer = MslWriter(path, pid=index + 1)
        writer.add_memory_region(0x10000 * (index + 1), bytes(memory))
        writer.write()
    out = tmp_path / "consensus"
    consensus(dump_paths=list(map(str, paths)), output_dir=str(out), persist_welford=True)
    return out / "reference_locations.json", paths


@pytest.mark.parametrize("make, status, code", [
    (lambda tmp: tmp / "typo.mdview", 404, "view_not_found"),
    (lambda tmp: _garbage(tmp), 400, "invalid_view_descriptor"),
])
def test_hunt_location_bad_view_path_is_coded(hunt, tmp_path, make, status, code):
    layout, _ = hunt
    with pytest.raises(CapabilityError) as caught:
        reference_location(layout, 256, 4, [tmp_path], str(make(tmp_path)))
    assert (caught.value.status, caught.value.code) == (status, code)


def test_hunt_location_deleted_capture_is_a_coded_404(hunt, tmp_path):
    layout, paths = hunt
    reference = json.loads(layout.read_text())["path"]
    Path(reference).unlink()
    with pytest.raises(CapabilityError) as caught:
        reference_location(layout, 256, 4, [tmp_path])
    assert (caught.value.status, caught.value.code) == (404, "hunt_capture_not_found")


def test_hunt_location_success_path_is_unchanged(hunt, tmp_path):
    layout, paths = hunt
    location = reference_location(layout, 256, 4, [tmp_path])
    assert location["capture_path"] == str(paths[0])
    assert location["view_offset"] == 256
