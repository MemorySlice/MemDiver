"""Check region analysis through the library, CLI, web, and MCP.

Each surface reports the byte value, local entropy, and printable
strings around the requested offset. The HTTP route uses 404 for a
missing dump and 400 for an invalid offset. CLI and MCP include the
error message and available details. The library raises a typed error.
"""

import argparse
import io
import json
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import memdiver  # noqa: E402
from memdiver.api.main import create_app  # noqa: E402
from memdiver.core.service_errors import (  # noqa: E402
    ErrorCategory,
    FileNotFoundServiceError,
    OffsetOutOfRangeError,
)

_ROUTE = "/api/inspect/region"

# The fixture is hand-built rather than generated so every asserted number is
# derivable by reading this file: a 256-byte zero dump with one ASCII string
# planted at 64 and one distinctive byte at the offset under investigation.
_DUMP_SIZE = 256
_STRING_AT = 64
_PLANTED_STRING = b"MEMDIVER_HI\x00"
_PROBE_OFFSET = 100
_PROBE_BYTE = 0xAB
_MISSING = "/nonexistent/region.dump"
_PAYLOAD_KEYS = {
    "offset", "byte_value", "entropy", "entropy_level", "variance_at_offset",
    "variance_class", "matching_secrets", "strings", "neighborhood_hex",
    "window", "view",
}


@pytest.fixture(scope="module")
def dump_path(tmp_path_factory):
    """A raw ``.dump`` with a known byte at ``_PROBE_OFFSET`` and one string."""
    data = bytearray(_DUMP_SIZE)
    data[_STRING_AT:_STRING_AT + len(_PLANTED_STRING)] = _PLANTED_STRING
    data[_PROBE_OFFSET] = _PROBE_BYTE
    path = tmp_path_factory.mktemp("analyze_region") / "probe.dump"
    path.write_bytes(bytes(data))
    return str(path)


@pytest.fixture(scope="module")
def client():
    return TestClient(create_app())


# ---------------------------------------------------------------------------
# Web: GET /api/inspect/region
# ---------------------------------------------------------------------------


def test_route_returns_the_producer_payload(client, dump_path):
    """Check the response fields and probe byte in the HTTP payload."""
    resp = client.get(_ROUTE, params={"dump_path": dump_path,
                                      "offset": _PROBE_OFFSET})

    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert set(body) == _PAYLOAD_KEYS, body
    assert body["offset"] == _PROBE_OFFSET
    assert body["byte_value"] == _PROBE_BYTE
    assert body["window"] == 64
    assert body["view"] == "raw"


def test_route_reports_variance_fields_as_empty(client, dump_path):
    """Check that single-dump inspection leaves cross-run variance and matching secrets empty."""
    body = client.get(_ROUTE, params={"dump_path": dump_path,
                                      "offset": _PROBE_OFFSET}).json()

    assert body["variance_at_offset"] is None
    assert body["variance_class"] is None
    assert body["matching_secrets"] == []


def test_route_honours_the_window(client, dump_path):
    """Check that the returned hex decodes to the requested window length."""
    body = client.get(_ROUTE, params={"dump_path": dump_path,
                                      "offset": _PROBE_OFFSET,
                                      "window": 16}).json()

    assert body["window"] == 16
    assert len(bytes.fromhex(body["neighborhood_hex"])) == 16


def test_route_finds_strings_in_the_neighbourhood(client, dump_path):
    """Find the planted string only when the requested window reaches it."""
    wide = client.get(_ROUTE, params={"dump_path": dump_path,
                                      "offset": _PROBE_OFFSET,
                                      "window": 128}).json()
    narrow = client.get(_ROUTE, params={"dump_path": dump_path,
                                        "offset": _PROBE_OFFSET,
                                        "window": 8}).json()

    assert any("MEMDIVER" in s["value"] for s in wide["strings"]), wide["strings"]
    assert narrow["strings"] == []


def test_route_reports_a_missing_file_as_not_found(client):
    """Check for HTTP 404 with the not-found category."""
    resp = client.get(_ROUTE, params={"dump_path": _MISSING, "offset": 0})

    assert resp.status_code == 404, resp.text
    assert resp.json()["category"] == ErrorCategory.NOT_FOUND.name
    assert resp.json()["error"] == f"File not found: {_MISSING}"


def test_route_reports_an_out_of_range_offset_as_invalid_input(client, dump_path):
    """Check for HTTP 400 with the invalid-input category."""
    resp = client.get(_ROUTE, params={"dump_path": dump_path,
                                      "offset": _DUMP_SIZE * 10})

    assert resp.status_code == 400, resp.text
    assert resp.json()["category"] == ErrorCategory.INVALID_INPUT.name
    assert resp.json()["error"] == "offset out of range"


def test_route_rejects_a_negative_offset(client, dump_path):
    """Check that request validation rejects a negative offset with HTTP 422."""
    resp = client.get(_ROUTE, params={"dump_path": dump_path, "offset": -1})

    assert resp.status_code == 422, resp.text


# ---------------------------------------------------------------------------
# MCP: the analyze_region tool
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def mcp_tool():
    """The registered MCP tool's callable, presenter and all."""
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    assert "analyze_region" in tools, sorted(tools)
    return tools["analyze_region"].fn


def test_mcp_tool_returns_json_payload(mcp_tool, dump_path):
    """Check that the MCP tool returns the inspection fields as JSON text."""
    raw = mcp_tool(dump_path=dump_path, offset=_PROBE_OFFSET)
    assert isinstance(raw, str)

    payload = json.loads(raw)
    assert "error" not in payload, payload
    assert set(payload) == _PAYLOAD_KEYS
    assert payload["byte_value"] == _PROBE_BYTE


def test_mcp_tool_reports_a_missing_file(mcp_tool):
    """Check that MCP returns a JSON error for the missing file."""
    payload = json.loads(mcp_tool(dump_path=_MISSING, offset=0))

    assert payload == {"error": f"File not found: {_MISSING}"}


def test_mcp_tool_reports_an_out_of_range_offset_with_details(mcp_tool, dump_path):
    """Check that the MCP error gives the requested offset, file size, and view."""
    payload = json.loads(mcp_tool(dump_path=dump_path, offset=_DUMP_SIZE * 10))

    assert payload == {
        "error": "offset out of range",
        "offset": _DUMP_SIZE * 10,
        "file_size": _DUMP_SIZE,
        "view": "raw",
    }


# ---------------------------------------------------------------------------
# CLI: memdiver inspect region
# ---------------------------------------------------------------------------


def _run_inspect_region(argv: list) -> tuple:
    """Parse a real ``inspect region`` argv and dispatch it; return (rc, json).

    Goes through ``build_parser()`` rather than a hand-built Namespace so the
    subcommand's REGISTRATION is proven too — a handler wired into
    ``_INSPECT_HANDLERS`` but missing its parser would still pass otherwise.
    """
    from memdiver.cli.inspect import _cmd_inspect
    from memdiver.cli.main import build_parser

    args = build_parser().parse_args(argv)
    assert isinstance(args, argparse.Namespace)
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = _cmd_inspect(args)
    return rc, json.loads(buf.getvalue())


def test_cli_region_emits_the_payload(dump_path):
    """Exit 0 and the producer's payload as JSON on stdout."""
    rc, payload = _run_inspect_region(
        ["inspect", "region", dump_path, "--offset", str(_PROBE_OFFSET)])

    assert rc == 0
    assert set(payload) == _PAYLOAD_KEYS
    assert payload["byte_value"] == _PROBE_BYTE


def test_cli_region_accepts_hex_offsets_and_a_window(dump_path):
    """Check that the CLI accepts a hexadecimal offset and passes the window length."""
    rc, payload = _run_inspect_region(
        ["inspect", "region", dump_path, "--offset", hex(_PROBE_OFFSET),
         "--window", "16"])

    assert rc == 0
    assert payload["offset"] == _PROBE_OFFSET
    assert payload["window"] == 16


def test_cli_region_reports_a_missing_file(dump_path):
    """Check that the CLI returns exit code 1 and a JSON error."""
    rc, payload = _run_inspect_region(["inspect", "region", _MISSING])

    assert rc == 1
    assert payload == {"error": f"File not found: {_MISSING}"}


def test_cli_region_reports_an_out_of_range_offset(dump_path):
    """Exit 1 with the structured details merged in, mirroring MCP."""
    rc, payload = _run_inspect_region(
        ["inspect", "region", dump_path, "--offset", str(_DUMP_SIZE * 10)])

    assert rc == 1
    assert payload["error"] == "offset out of range"
    assert payload["file_size"] == _DUMP_SIZE


# ---------------------------------------------------------------------------
# Library: memdiver.services.analyze_region_result
# ---------------------------------------------------------------------------


def test_library_producer_is_public():
    """Check that the top-level package and services expose the same function."""
    assert "analyze_region_result" in memdiver.services.__all__
    assert "analyze_region_result" in memdiver.__all__
    assert memdiver.analyze_region_result is memdiver.services.analyze_region_result


def test_library_producer_returns_a_status_carrying_result(dump_path):
    """Check the library payload and its decryption status."""
    result = memdiver.services.analyze_region_result(
        memdiver.ToolSession(), dump_path, _PROBE_OFFSET)

    assert result.payload["byte_value"] == _PROBE_BYTE
    assert result.status.key.decrypted is True


def test_library_producer_raises_typed_errors(dump_path):
    """Check the library exception categories and out-of-range details."""
    session = memdiver.ToolSession()

    with pytest.raises(FileNotFoundServiceError) as missing:
        memdiver.services.analyze_region_result(session, _MISSING, 0)
    assert missing.value.category is ErrorCategory.NOT_FOUND

    with pytest.raises(OffsetOutOfRangeError) as out_of_range:
        memdiver.services.analyze_region_result(
            session, dump_path, _DUMP_SIZE * 10)
    assert out_of_range.value.category is ErrorCategory.INVALID_INPUT
    assert out_of_range.value.details["file_size"] == _DUMP_SIZE


# ---------------------------------------------------------------------------
# Cross-surface parity
# ---------------------------------------------------------------------------


def test_all_four_surfaces_agree(mcp_tool, client, dump_path):
    """Compare the inspection payload from the library, MCP, HTTP, and CLI."""
    from_lib = memdiver.services.analyze_region_result(
        memdiver.ToolSession(), dump_path, _PROBE_OFFSET, 32).payload
    from_mcp = json.loads(mcp_tool(dump_path=dump_path, offset=_PROBE_OFFSET,
                                   window=32))
    from_web = client.get(_ROUTE, params={"dump_path": dump_path,
                                          "offset": _PROBE_OFFSET,
                                          "window": 32}).json()
    _rc, from_cli = _run_inspect_region(
        ["inspect", "region", dump_path, "--offset", str(_PROBE_OFFSET),
         "--window", "32"])

    assert from_lib == from_mcp == from_web == from_cli


def test_capability_is_registered_on_all_four_surfaces():
    """Check that the capability lists its producer and all four interfaces."""
    from memdiver.app.capabilities import CAPABILITIES

    cap = next(c for c in CAPABILITIES if c.name == "inspect.analyze_region")
    assert cap.producer == "memdiver.app.tools_inspect.analyze_region_result"
    assert cap.surfaces == frozenset({"library", "cli", "web", "mcp"})
