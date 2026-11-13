"""REST + MCP inspect surfaces carry the coded error's ``code`` (additive).

A gzip-compressed ``.msl`` makes ``open_dump`` raise a coded INVALID_INPUT
``CapabilityError`` (``dump.compressed_capture``). The CLI already shows the
code; the REST/MCP inspect surfaces used to drop it from their legacy
200-with-error-dict body. The body now adds ``code`` and keeps every existing
key (``error`` + merged details) and the HTTP 200 status.
"""

import gzip
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from memdiver.api.main import create_app
from memdiver.core.service_errors import CapabilityError, OffsetOutOfRangeError
from tests.fixtures.generate_msl_fixtures import generate_msl_file

CODE = "dump.compressed_capture"


@pytest.fixture
def gz_msl(tmp_path: Path) -> str:
    path = tmp_path / "capture.msl.gz"
    with gzip.open(path, "wb") as handle:
        handle.write(generate_msl_file())
    return str(path)


# -- the shared helper ------------------------------------------------------

def test_coded_body_adds_code_and_keeps_legacy_keys():
    err = OffsetOutOfRangeError("oob", code="x.y", details={"offset": 9})
    assert err.to_coded_error_body() == {"error": "oob", "offset": 9, "code": "x.y"}
    # the pinned legacy shape is untouched
    assert err.to_error_body() == {"error": "oob", "offset": 9}


def test_coded_body_without_code_equals_legacy_body():
    err = CapabilityError("boom")
    assert err.to_coded_error_body() == err.to_error_body() == {"error": "boom"}


def test_coded_body_never_overwrites_a_code_detail():
    err = CapabilityError("boom", code="x.y", details={"code": "detail"})
    assert err.to_coded_error_body()["code"] == "detail"


# -- REST -------------------------------------------------------------------

def test_rest_hex_returns_code_for_gzipped_msl(gz_msl):
    resp = TestClient(create_app()).get(
        "/api/inspect/hex", params={"dump_path": gz_msl, "length": 16})
    assert resp.status_code == 200
    body = resp.json()
    assert body["code"] == CODE
    assert "compressed MSL capture" in body["error"]
    assert f"gunzip -k {gz_msl}" in body["error"]


# -- MCP --------------------------------------------------------------------

@pytest.fixture
def mcp_tools():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    return {t.name: t.fn for t in create_server()._tool_manager.list_tools()}


def test_mcp_read_hex_returns_code_for_gzipped_msl(mcp_tools, gz_msl):
    body = json.loads(mcp_tools["read_hex"](dump_path=gz_msl, length=16))
    assert body["code"] == CODE
    assert "compressed MSL capture" in body["error"]


def test_mcp_legacy_body_keeps_its_keys(mcp_tools, gz_msl):
    body = json.loads(mcp_tools["read_hex"](dump_path=gz_msl, length=16))
    # legacy flat shape + code; no structured-payload keys leak in
    assert set(body) == {"error", "code"}
    assert "category" not in body
