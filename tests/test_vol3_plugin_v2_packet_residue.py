"""The recipe-v2 template with the ``packet-residue`` oracle (R9e).

* ``ctx["readable"]()`` hands the oracle the target's readable runs, the same memory
  ``ctx["find"]`` searches (read once per target);
* a packet residue proves the key end to end; no residue is ``unverified``, never
  ``rejected``.
"""

from __future__ import annotations

import hashlib
import hmac
import struct

import pytest

from memdiver.architect import vol3_recipe as vr
from tests import _vol3_recipe_fixtures as fx
from tests.test_vol3_plugin_v2_derived_state import _bare_plugin, _MappedLayer

pytest.importorskip("volatility3")

MAC_KEY = hashlib.sha256(b"template packet-residue key").digest()
SITE = fx.KEY_SITES[0]
RESIDUE_SITE = 0xA008


def _recipe() -> vr.PluginRecipe:
    tokens = " ".join([f"{b:02x}" for b in fx.PREFIX] + ["??"] * 32)
    return vr.PluginRecipe(
        name="memdiver_residue_synth", class_name="MemDiverSynthResidue",
        description="memory-only proof (R9e test)",
        locators=(vr.Locator("anchor_regex", {"pattern": tokens, "static_ratio": 0.5,
                                              "max_hits": 64, "alignment": 1}),),
        decoder=vr.Decoder(len(fx.PREFIX), 32),
        oracle=vr.OracleSpec("packet-residue", {"protocol": "ssh"}, None))


def _residue(key: bytes, seq: int = 3) -> bytes:
    packet = struct.pack(">IB", 28, 10) + bytes([52]) + b"userauth-success" + bytes(10)
    return packet + hmac.new(key, struct.pack(">I", seq) + packet, hashlib.sha256).digest()


def _buffer(residue: bytes = b"") -> bytes:
    data = bytearray(fx.filler(fx.BUFFER_SIZE))
    data[SITE - len(fx.PREFIX):SITE] = fx.PREFIX
    data[SITE:SITE + 32] = MAC_KEY
    data[RESIDUE_SITE:RESIDUE_SITE + len(residue)] = residue
    return bytes(data)


def _mine(data):
    from memdiver.engine.vol3_verify import run_rows_over_buffer

    rows = run_rows_over_buffer(vr.render(_recipe()), data,
                                extra_config={"show_unverified": True})
    return [r for r in rows if r["KeyHex"] == MAC_KEY.hex()]


def test_a_plaintext_residue_proves_the_mac_key_end_to_end():
    mine = _mine(_buffer(_residue(MAC_KEY)))
    assert mine and mine[0]["Proven"] == "oracle:packet-residue", mine
    assert "packet-residue:A:seq=3" in mine[0]["Detail"], mine


def test_no_residue_is_unverified_never_rejected():
    other = bytes([MAC_KEY[0] ^ 1]) + MAC_KEY[1:]
    mine = _mine(_buffer(_residue(other)))
    assert [r["Proven"] for r in mine] == ["unverified"], mine
    assert "no packet residue matched" in mine[0]["Detail"]


def test_readable_hands_out_the_runs_find_searches_read_once():
    from memdiver.engine.vol3_verify import load_plugin_class

    cls = load_plugin_class(vr.render(_recipe()), "memdiver_v2_residue_%d" % id(object()))
    layer = _MappedLayer()
    plugin = _bare_plugin(cls, layer, sections=[(0x1000, 0x2000)])
    plugin._budget_left = None
    readable = plugin._memory_runs("proc")
    runs = readable()
    assert [(start, len(data)) for start, data in runs] == [(0x1000, 0x2000)]
    reads = list(layer.reads)
    assert plugin._memory_finder("proc")(b"\x20" * 4)[0] == 0x2000
    assert readable() is runs and layer.reads == reads, "one read per target"
    assert plugin._memory_runs(None) is None
