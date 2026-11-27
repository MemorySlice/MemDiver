"""The explicit capture verifier on the CLI and MCP surfaces.

``pcap.protocols`` / ``pcap.verify_candidate`` were library + web only; these
pin the CLI commands (``inspect-pcap-protocols`` / ``verify-pcap-candidate``)
and MCP tools (``inspect_pcap_protocols`` / ``verify_pcap_candidate``) to the
producers the REST routes answer with, and the key-handling rules: the CLI
never takes the key from argv, and no surface echoes it back.
"""

from __future__ import annotations

import io
import json
import sys

import pytest
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from memdiver.app.capabilities import CAPABILITIES, KNOWN_PARITY_GAPS
from memdiver.app.tools_pcap_capture import (capture_protocols_result,
                                             capture_verify_result)
from memdiver.engine.resources import pcap_adapters
from memdiver.engine.resources.pcap_adapters import NO_MATCH, UNAVAILABLE
from tests.test_pcap_adapters import KEY, capture, udp

KEY_HEX = KEY.hex()
OUTSIDE = "/definitely/not/admitted.pcap"


@pytest.fixture
def wireguard_capture(tmp_path):
    """One synthetic WireGuard keepalive sealed under the fixture key ``KEY``."""
    nonce = bytes(4) + (9).to_bytes(8, "little")
    header = b"\x04\x00\x00\x00" + b"\x01\x00\x00\x00" + nonce[4:]
    payload = header + ChaCha20Poly1305(KEY).encrypt(nonce, b"", b"")
    return capture(tmp_path / "wg.pcap", udp(payload, 51820))


@pytest.fixture
def no_tshark(monkeypatch):
    monkeypatch.setattr(pcap_adapters.shutil, "which", lambda name: None)


def _run_cli(monkeypatch, capsys, argv, stdin=""):
    """Run ``memdiver <argv>`` through the real dispatcher; (exit, stdout, stderr)."""
    from memdiver.cli.main import main

    monkeypatch.setattr(sys, "argv", ["memdiver", *argv])
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin))
    with pytest.raises(SystemExit) as exited:
        main()
    out, err = capsys.readouterr()
    return exited.value.code, out, err


def _verify_argv(pcap, *extra):
    return ["verify-pcap-candidate", str(pcap), "--protocol", "wireguard",
            "--key-type", "transport_key", "--frame", "1", *extra]


# -- registry ------------------------------------------------------------------

def test_both_capabilities_are_wired_on_all_four_surfaces():
    by_name = {c.name: c for c in CAPABILITIES}
    for name in ("pcap.protocols", "pcap.verify_candidate"):
        assert by_name[name].surfaces == {"library", "cli", "web", "mcp"}
        assert not {gap for gap in KNOWN_PARITY_GAPS if gap[0] == name}


# -- CLI -----------------------------------------------------------------------

def test_cli_protocols_prints_the_producer_payload(monkeypatch, capsys, no_tshark,
                                                   wireguard_capture):
    code, out, _ = _run_cli(monkeypatch, capsys,
                            ["inspect-pcap-protocols", str(wireguard_capture)])
    assert code == 0
    expected = capture_protocols_result(str(wireguard_capture)).payload
    assert json.loads(out) == json.loads(json.dumps(expected))


def test_cli_verify_reads_the_key_from_a_file(monkeypatch, capsys, tmp_path,
                                              wireguard_capture):
    key_file = tmp_path / "candidate.hex"
    key_file.write_text(KEY_HEX + "\n")
    code, out, err = _run_cli(monkeypatch, capsys,
                              _verify_argv(wireguard_capture, "--key-file", str(key_file)))
    assert code == 0
    verdict = json.loads(out)
    assert (verdict["status"], verdict["frame"], verdict["evidence"]) == (
        "key_verified", 1, "aead_tag")
    assert KEY_HEX not in out + err


@pytest.mark.parametrize("flag", [["--key-stdin"], ["--key-file", "-"]])
def test_cli_verify_reads_the_key_from_stdin(monkeypatch, capsys, flag, wireguard_capture):
    code, out, err = _run_cli(monkeypatch, capsys, _verify_argv(wireguard_capture, *flag),
                              stdin=f"  {KEY_HEX}\n")
    assert code == 0 and json.loads(out)["status"] == "key_verified"
    assert KEY_HEX not in out + err


def test_cli_verify_a_wrong_key_is_no_match(monkeypatch, capsys, wireguard_capture):
    code, out, _ = _run_cli(monkeypatch, capsys, _verify_argv(wireguard_capture, "--key-stdin"),
                            stdin=bytes(32).hex())
    assert code == 0 and json.loads(out)["status"] == NO_MATCH


@pytest.mark.parametrize("bad", ["", "zz", "abc", f"zz{KEY_HEX}", f"{KEY_HEX}g"])
def test_cli_verify_refuses_a_non_hex_key_without_echoing_it(monkeypatch, capsys, bad,
                                                             wireguard_capture):
    code, out, err = _run_cli(monkeypatch, capsys,
                              _verify_argv(wireguard_capture, "--key-stdin"), stdin=bad)
    assert code == 2 and out == ""
    assert "must be hexadecimal" in err
    assert KEY_HEX not in err and (not bad or bad not in err)


def test_cli_verify_an_unreadable_key_file_is_invalid_input(monkeypatch, capsys, tmp_path,
                                                            wireguard_capture):
    missing = tmp_path / "absent.hex"
    code, out, err = _run_cli(monkeypatch, capsys,
                              _verify_argv(wireguard_capture, "--key-file", str(missing)))
    assert code == 2 and out == ""
    assert "cannot read the candidate key" in err


def test_cli_verify_a_binary_key_file_does_not_quote_its_bytes(monkeypatch, capsys, tmp_path,
                                                               wireguard_capture):
    key_file = tmp_path / "raw.key"
    key_file.write_bytes(b"\xff" + KEY)
    code, _, err = _run_cli(monkeypatch, capsys,
                            _verify_argv(wireguard_capture, "--key-file", str(key_file)))
    assert code == 2 and "0xff" not in err and "must be hex text" in err


def test_cli_verify_has_no_argv_key_option():
    from memdiver.cli.main import build_parser

    with pytest.raises(SystemExit):
        build_parser().parse_args(["verify-pcap-candidate", "x.pcap", "--protocol", "wireguard",
                                   "--key-type", "transport_key", "--candidate-hex", KEY_HEX])
    with pytest.raises(SystemExit):  # one key source is required
        build_parser().parse_args(["verify-pcap-candidate", "x.pcap", "--protocol", "wireguard",
                                   "--key-type", "transport_key"])


def test_cli_verify_a_missing_capture_is_an_unavailable_verdict(monkeypatch, capsys, tmp_path):
    code, out, _ = _run_cli(monkeypatch, capsys, _verify_argv(tmp_path / "absent.pcap",
                                                              "--key-stdin"), stdin=KEY_HEX)
    assert code == 0
    assert (json.loads(out)["status"], json.loads(out)["reason"]) == (
        UNAVAILABLE, "capture not found")


def test_cli_verify_rejects_bad_metadata_and_frames(monkeypatch, capsys, wireguard_capture):
    code, _, err = _run_cli(monkeypatch, capsys,
                            _verify_argv(wireguard_capture, "--key-stdin", "--metadata", "[1]"),
                            stdin=KEY_HEX)
    assert code == 2 and "--metadata must be a JSON object" in err
    code, _, err = _run_cli(monkeypatch, capsys, _verify_argv(wireguard_capture, "--key-stdin",
                                                              "--frame", "0"), stdin=KEY_HEX)
    assert code == 2 and "frame numbers start at 1" in err


# -- MCP -----------------------------------------------------------------------

@pytest.fixture
def sandbox_root(tmp_path, monkeypatch):
    """Sandbox ON with ``tmp_path`` as the one configured root."""
    from memdiver.api.config import get_settings
    from memdiver.core import path_sandbox

    monkeypatch.setenv("MEMDIVER_ALLOWED_ROOTS", str(tmp_path))
    monkeypatch.setattr(path_sandbox, "STARTUP_CWD", str(tmp_path))
    get_settings.cache_clear()
    yield tmp_path
    get_settings.cache_clear()


@pytest.fixture
def tools(sandbox_root):
    from memdiver.mcp_server.server import create_server

    return {t.name: t for t in create_server()._tool_manager.list_tools()}


def _call(tools, name, **kwargs):
    raw = tools[name].fn(**kwargs)
    assert isinstance(raw, str)
    return raw, json.loads(raw)


def _verify_kwargs(pcap, candidate_hex=KEY_HEX, **extra):
    return {"pcap_path": str(pcap), "protocol": "wireguard", "key_type": "transport_key",
            "candidate_hex": candidate_hex, "frames": [1], **extra}


def test_mcp_protocols_answers_what_the_producer_returns(tools, no_tshark, wireguard_capture):
    _, payload = _call(tools, "inspect_pcap_protocols", pcap_path=str(wireguard_capture))
    expected = capture_protocols_result(str(wireguard_capture)).payload
    assert payload == json.loads(json.dumps(expected))


def test_mcp_verify_matches_the_producer_and_never_echoes_the_key(tools, wireguard_capture):
    raw, payload = _call(tools, "verify_pcap_candidate", **_verify_kwargs(wireguard_capture))
    expected = capture_verify_result(str(wireguard_capture), "wireguard", "transport_key",
                                     KEY_HEX, frames=[1]).payload
    assert payload == expected and payload["status"] == "key_verified"
    assert KEY_HEX not in raw and KEY_HEX.upper() not in raw


def test_mcp_verify_a_non_hex_candidate_is_the_rest_unavailable_verdict(tools,
                                                                         wireguard_capture):
    raw, payload = _call(tools, "verify_pcap_candidate",
                         **_verify_kwargs(wireguard_capture, candidate_hex=f"zz{KEY_HEX}"))
    assert (payload["status"], payload["reason"]) == (UNAVAILABLE, "candidate must be hexadecimal")
    assert KEY_HEX not in raw


@pytest.mark.parametrize("frames", [[0], list(range(1, 258))])
def test_mcp_verify_out_of_bounds_frames_are_a_structured_error(tools, wireguard_capture, frames):
    raw, payload = _call(tools, "verify_pcap_candidate",
                         **_verify_kwargs(wireguard_capture, frames=frames))
    assert payload["category"] == "INVALID_INPUT" and "frames" in payload["error"]
    assert KEY_HEX not in raw


@pytest.mark.parametrize("name, kwargs", [
    ("inspect_pcap_protocols", {"pcap_path": OUTSIDE}),
    ("verify_pcap_candidate", _verify_kwargs(OUTSIDE)),
])
def test_mcp_a_capture_outside_the_sandbox_is_denied(tools, name, kwargs):
    raw, payload = _call(tools, name, **kwargs)
    assert payload["code"] == "path.outside_sandbox"
    assert KEY_HEX not in raw


def test_mcp_tools_are_read_only_in_the_agent_chat_policy():
    from memdiver.mcp_server import tool_policy

    for name in ("inspect_pcap_protocols", "verify_pcap_candidate"):
        assert name in tool_policy.READ_TOOLS


def test_mcp_verify_description_flags_the_key_as_sensitive(tools):
    assert "SENSITIVE" in tools["verify_pcap_candidate"].description
