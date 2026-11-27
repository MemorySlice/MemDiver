"""RAM-map input resolution and cross-capture comparison (app/tools_ram_map.py).

These pin the error contract (status + code + message) the REST routes have
returned since the logic lived inline in ``api/routers/image.py``.
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path

import duckdb
import pytest

from memdiver.app import tools_image, tools_ram_map
from memdiver.core.image import ram_map
from memdiver.core.image.view_descriptor import (
    ProfileRef, ViewDescriptor, ViewKind, read_view_descriptor,
)
from memdiver.core.service_errors import CapabilityError


def _view(tmp_path: Path, name: str, contents: bytes, kind=ViewKind.PHYSICAL,
          folder: str = "") -> str:
    raw = tmp_path / f"{name}.raw"
    raw.write_bytes(contents)
    extra = {}
    if kind is ViewKind.PROCESS:
        isf = tmp_path / f"{name}.isf.json"
        isf.write_text("{}")
        extra = {"pid": 1, "profile": ProfileRef(str(isf))}
    descriptor = ViewDescriptor(str(raw), sha256(contents).hexdigest(), kind, **extra)
    target = tmp_path / folder / f"{name}.mdview"
    target.parent.mkdir(parents=True, exist_ok=True)
    return str(descriptor.write(target))


def _empty_index(view: str, case: Path) -> None:
    """An index with the RAM-map tables but no rows (enough for attribution queries)."""
    target = ram_map.index_path(view, case)[2]
    target.parent.mkdir(parents=True, exist_ok=True)
    with duckdb.connect(str(target)) as db:
        db.execute("CREATE TABLE spaces(pid INTEGER, name VARCHAR, state VARCHAR)")
        db.execute("CREATE TABLE aliases(owner INTEGER, pid INTEGER)")
        db.execute("CREATE TABLE mappings(pid INTEGER, va UBIGINT, pfn UBIGINT, kind VARCHAR,"
                   " permissions VARCHAR, leaf BIGINT)")
        db.execute("CREATE TABLE captured_bytes(lo UHUGEINT, hi UHUGEINT)")


@pytest.fixture
def hashed(monkeypatch):
    monkeypatch.setattr(ram_map, "file_sha256", lambda path: sha256(path.read_bytes()).hexdigest())


def _same(path):
    return Path(path)


# -- descriptor reader moved to core -----------------------------------------


def test_app_reader_is_the_core_reader():
    assert tools_image._read_descriptor is read_view_descriptor


@pytest.mark.parametrize("make, status, code", [
    (lambda tmp: str(tmp / "missing.mdview"), 404, "view_not_found"),
    (lambda tmp: _garbage(tmp), 400, "invalid_view_descriptor"),
])
def test_core_reader_keeps_the_service_error_contract(tmp_path, make, status, code):
    with pytest.raises(CapabilityError) as caught:
        read_view_descriptor(make(tmp_path))
    assert (caught.value.status, caught.value.code) == (status, code)


def _garbage(tmp: Path) -> str:
    path = tmp / "bad.mdview"
    path.write_text("not a descriptor\n{}")
    return str(path)


# -- ram_map_inputs ------------------------------------------------------------


def test_inputs_admit_view_image_and_isf_and_use_the_owning_case(tmp_path):
    case = tmp_path / "case"
    case.mkdir()
    (case / "case.json").write_text("{}")
    view = _view(case, "a", b"abc", ViewKind.PROCESS, folder="views")
    admitted = []

    def admit(path):
        admitted.append(Path(path).name)
        return Path(path)

    resolved, case_dir = tools_ram_map.ram_map_inputs(view, admit, str)
    assert (resolved, case_dir) == (view, case)
    assert admitted == ["a.mdview", "a.raw", "a.isf.json"]


def test_inputs_fall_back_to_the_shared_case_outside_a_case(tmp_path, monkeypatch):
    monkeypatch.setattr(tools_ram_map, "memdiver_home", lambda: tmp_path / "home")
    view = _view(tmp_path, "a", b"abc")
    _, case_dir = tools_ram_map.ram_map_inputs(view, _same, str)
    assert case_dir == tmp_path / "home" / "cases" / "ram-map"


def test_inputs_refuse_a_redirected_shared_workspace(tmp_path, monkeypatch):
    monkeypatch.setattr(tools_ram_map, "memdiver_home", lambda: tmp_path / "home")
    view = _view(tmp_path, "a", b"abc")

    def redirect(case_dir):
        return case_dir + "-elsewhere" if case_dir.endswith("ram-map/ram-map") else case_dir

    with pytest.raises(CapabilityError) as caught:
        tools_ram_map.ram_map_inputs(view, _same, redirect)
    assert caught.value.status == 400 and caught.value.code == "ram_map_workspace"
    assert caught.value.message == "The RAM map workspace is redirected."


# -- compare_captures ----------------------------------------------------------


def _compare(tmp_path, **overrides):
    pytest.importorskip("volatility3")
    args = dict(view_path="unused", after_view_path="unused", before_address="0x0",
                length=4, confirmed_alignment=True, mode="physical",
                resolve_inputs=lambda path: (path, tmp_path))
    args.update(overrides)
    return tools_ram_map.compare_captures(**args)


@pytest.mark.parametrize("overrides, code, message", [
    (dict(confirmed_alignment=False), "ram_map_alignment_required",
     "Confirm the capture and coordinate alignment."),
    (dict(mode="artifact"), "invalid_ram_map_range", "Specify the address in capture B."),
    (dict(before_address="zz"), "invalid_ram_map_range", "Use hexadecimal comparison addresses."),
    (dict(before_address=hex(2**64 - 2)), "invalid_ram_map_range", "Invalid address range."),
    (dict(after_address="0x10"), "ram_map_alignment_required",
     "Physical comparison requires the same address in both images."),
])
def test_compare_validates_before_touching_any_view(tmp_path, overrides, code, message):
    with pytest.raises(CapabilityError) as caught:
        _compare(tmp_path, **overrides)
    assert (caught.value.status, caught.value.code, caught.value.message) == (400, code, message)


def test_compare_refuses_two_views_of_one_capture(tmp_path, hashed):
    first = _view(tmp_path, "a", b"same bytes")
    second = _view(tmp_path, "b", b"same bytes")
    with pytest.raises(CapabilityError) as caught:
        _compare(tmp_path, view_path=first, after_view_path=second, mode="artifact",
                 after_address="0x0")
    assert caught.value.code == "ram_map_same_capture"
    assert caught.value.message == "Select two different captures."


def test_virtual_compare_requires_process_views(tmp_path, hashed):
    view = _view(tmp_path, "a", b"physical bytes")
    _empty_index(view, tmp_path)
    with pytest.raises(CapabilityError) as caught:
        _compare(tmp_path, view_path=view, after_view_path=view, mode="virtual",
                 after_address="0x0")
    assert caught.value.code == "ram_map_process_views_required"


def test_virtual_compare_refuses_a_process_view_of_another_image(tmp_path, hashed):
    anchor = _view(tmp_path, "anchor", b"capture A")
    process = _view(tmp_path, "process", b"capture B", ViewKind.PROCESS)
    _empty_index(process, tmp_path)
    with pytest.raises(CapabilityError) as caught:
        _compare(tmp_path, view_path=anchor, before_view_path=process,
                 after_view_path=anchor, mode="virtual", after_address="0x0")
    assert caught.value.code == "ram_map_image_mismatch"
    assert caught.value.message == "The process view for capture A belongs to another image."


# -- REST surface is unchanged ---------------------------------------------------


@pytest.fixture
def client(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from memdiver.api.config import get_settings
    from memdiver.api.main import create_app
    monkeypatch.delenv("MEMDIVER_ALLOWED_ROOTS", raising=False)
    monkeypatch.setenv("MEMDIVER_UPLOAD_DIR", str(tmp_path / "uploads"))
    get_settings.cache_clear()
    yield TestClient(create_app())
    get_settings.cache_clear()


def test_rest_compare_error_body_is_unchanged(client):
    pytest.importorskip("volatility3")
    response = client.post("/api/image/ram-map/compare", json={
        "view_path": "a.mdview", "after_view_path": "b.mdview", "before_address": "0x0",
        "length": 4, "confirmed_alignment": False})
    assert response.status_code == 400
    assert response.json() == {"error": "Confirm the capture and coordinate alignment.",
                               "code": "ram_map_alignment_required", "category": "INVALID_INPUT"}


def test_rest_ram_map_status_reports_a_missing_view(client, tmp_path):
    response = client.get("/api/image/ram-map", params={"view_path": str(tmp_path / "x.mdview")})
    assert response.status_code == 404
    assert response.json()["code"] == "view_not_found"
