"""The ``pcap.protocols`` / ``pcap.verify_candidate`` producers and their web routes.

``POST /api/pcaps/inspect-protocols`` and ``/verify`` used to call the engine's
capture-adapter table directly; they now route through
``app.tools_pcap_capture``. These tests pin the producer results and that the
routes answer exactly what the producers return (same shape as before).
"""

from __future__ import annotations

import json

import pytest
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from fastapi.testclient import TestClient

from memdiver.app.capabilities import CAPABILITIES
from memdiver.app.tools_pcap_capture import (capture_protocols_result,
                                             capture_verify_result)
from memdiver.engine.resources import pcap_adapters
from memdiver.engine.resources.pcap_adapters import NO_MATCH, UNAVAILABLE
from tests.test_pcap_adapters import KEY, capture, udp


@pytest.fixture
def wireguard_capture(tmp_path):
    """One synthetic WireGuard keepalive sealed under the fixture key ``KEY``."""
    nonce = bytes(4) + (9).to_bytes(8, "little")
    header = b"\x04\x00\x00\x00" + b"\x01\x00\x00\x00" + nonce[4:]
    payload = header + ChaCha20Poly1305(KEY).encrypt(nonce, b"", b"")
    return capture(tmp_path / "wg.pcap", udp(payload, 51820))


@pytest.fixture
def client():
    from memdiver.api.main import create_app

    with TestClient(create_app()) as test_client:
        yield test_client


def test_both_producers_are_registered_capabilities():
    producers = {c.producer: c for c in CAPABILITIES}
    for leaf in ("capture_protocols_result", "capture_verify_result"):
        cap = producers[f"memdiver.app.tools_pcap_capture.{leaf}"]
        assert {"library", "web"} <= cap.surfaces


def test_verify_returns_the_adapter_verdict(wireguard_capture):
    result = capture_verify_result(str(wireguard_capture), "wireguard",
                                   "transport_key", KEY.hex(), frames=[1])
    assert (result.payload["status"], result.payload["frame"],
            result.payload["evidence"]) == ("key_verified", 1, "aead_tag")
    wrong = capture_verify_result(str(wireguard_capture), "wireguard",
                                  "transport_key", bytes(32).hex(), frames=[1])
    assert wrong.payload["status"] == NO_MATCH


@pytest.mark.parametrize("candidate_hex", ["", "a", "zz", "0" * 32770])
def test_verify_answers_a_non_hex_candidate_as_unavailable(wireguard_capture, candidate_hex):
    result = capture_verify_result(str(wireguard_capture), "wireguard",
                                   "transport_key", candidate_hex, frames=[1])
    assert result.payload == {"status": UNAVAILABLE, "adapter": "wireguard", "frame": None,
                              "evidence": None, "reason": "candidate must be hexadecimal"}


def test_verify_a_missing_capture_is_unavailable(tmp_path):
    result = capture_verify_result(str(tmp_path / "absent.pcap"), "wireguard",
                                   "transport_key", KEY.hex(), frames=[1])
    assert (result.payload["status"], result.payload["reason"]) == (UNAVAILABLE, "capture not found")


def test_protocols_inventory_lists_every_adapter(tmp_path, monkeypatch, wireguard_capture):
    monkeypatch.setattr(pcap_adapters.shutil, "which", lambda name: None)
    payload = capture_protocols_result(str(wireguard_capture)).payload
    assert {a["protocol"] for a in payload["adapters"]} == set(pcap_adapters.ADAPTERS)
    assert payload["reason"] == "TShark is not installed"


def test_routes_answer_what_the_producers_return(client, monkeypatch, wireguard_capture):
    monkeypatch.setattr(pcap_adapters.shutil, "which", lambda name: None)
    inventory = client.post("/api/pcaps/inspect-protocols",
                            json={"pcap_path": str(wireguard_capture)})
    assert inventory.status_code == 200
    expected = capture_protocols_result(str(wireguard_capture)).payload
    assert inventory.json() == json.loads(json.dumps(expected))

    body = {"pcap_path": str(wireguard_capture), "protocol": "wireguard",
            "key_type": "transport_key", "candidate_hex": KEY.hex(), "frames": [1]}
    verdict = client.post("/api/pcaps/verify", json=body)
    assert verdict.status_code == 200 and verdict.json()["status"] == "key_verified"
    bad = client.post("/api/pcaps/verify", json={**body, "candidate_hex": "zz"})
    assert bad.status_code == 200
    assert bad.json()["reason"] == "candidate must be hexadecimal"
