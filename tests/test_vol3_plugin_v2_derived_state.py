"""The recipe-v2 template with a memory-only oracle (R9c).

* a format whose ``SAMPLE_KIND`` is ``"none"`` loads without ``--oracle-sample``;
* ``ctx["find"]`` searches the target's readable memory (read once per target,
  capped hits, within the oracle budget);
* an ``undecided`` error verdict is shown as ``unverified``, never ``rejected``.
"""

from __future__ import annotations

import hashlib
import sys
import time

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.vol3plugins.linux.secrets import aes, hkdf_midstate
from tests import _vol3_recipe_fixtures as fx

pytest.importorskip("volatility3")

KEY = hashlib.sha256(b"template derived-state key").digest()
SITE = fx.KEY_SITES[0]


def _recipe(chain: str) -> vr.PluginRecipe:
    tokens = " ".join([f"{b:02x}" for b in fx.PREFIX] + ["??"] * 32)
    return vr.PluginRecipe(
        name="memdiver_derived_synth", class_name="MemDiverSynthDerived",
        description="memory-only proof (R9c test)",
        locators=(vr.Locator("anchor_regex", {"pattern": tokens, "static_ratio": 0.5,
                                              "max_hits": 64, "alignment": 1}),),
        decoder=vr.Decoder(len(fx.PREFIX), 32),
        oracle=vr.OracleSpec("derived-state", {"chain": chain}, None))


def _buffer(key: bytes, *state) -> bytes:
    """Filler, the anchored key at SITE, and ``(offset, bytes)`` derived state."""
    data = bytearray(fx.filler(fx.BUFFER_SIZE))
    data[SITE - len(fx.PREFIX):SITE] = fx.PREFIX
    data[SITE:SITE + len(key)] = key
    for offset, blob in state:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def _rows(recipe, data, **config):
    from memdiver.engine.vol3_verify import run_rows_over_buffer

    return run_rows_over_buffer(vr.render(recipe), data,
                                extra_config=dict(config, show_unverified=True))


def _mine(rows, key=KEY):
    return [r for r in rows if r["KeyHex"] == key.hex()]


def _plugin_class(recipe):
    from memdiver.engine.vol3_verify import load_plugin_class

    cls = load_plugin_class(vr.render(recipe), "memdiver_v2_derived_%d" % id(recipe))
    return cls, sys.modules[cls.__module__]


# -- end to end over a buffer ---------------------------------------------------------------

def test_sampleless_format_loads_and_proves_from_the_schedule_after_the_key():
    data = _buffer(aes.expand_key(KEY))  # key immediately followed by its schedule
    mine = _mine(_rows(_recipe("aes"), data))
    assert mine and mine[0]["Proven"] == "oracle:derived-state", mine
    assert "derived-state:aes:natural" in mine[0]["Detail"]


def test_hmac_midstates_far_from_the_key_prove_it():
    inner, outer = hkdf_midstate.hmac_sha256_midstates(KEY)
    state = hkdf_midstate.pack_state(inner) + hkdf_midstate.pack_state(outer)
    mine = _mine(_rows(_recipe("hmac-sha256"), _buffer(KEY, (0xA000, state))))
    assert mine and mine[0]["Proven"] == "oracle:derived-state", mine
    assert "derived-state:hmac-sha256:le; 2 hit(s)" in mine[0]["Detail"]


def test_one_bit_off_decoy_is_unverified_never_rejected():
    other = bytes([KEY[0] ^ 1]) + KEY[1:]
    data = _buffer(KEY, (SITE + 32, aes.expand_key(other)[32:]))
    mine = _mine(_rows(_recipe("aes"), data))
    assert mine and mine[0]["Proven"] == "unverified", mine
    assert "no derived state resident" in mine[0]["Detail"]


def test_absent_state_is_unverified():
    mine = _mine(_rows(_recipe("hmac-sha256"), _buffer(KEY)))
    assert [r["Proven"] for r in mine] == ["unverified"], mine


def test_sample_formats_still_need_their_sample():
    from memdiver.engine.vol3_verify import run_over_buffer

    report = run_over_buffer(vr.render(fx.synthetic_recipe(with_oracle=False)),
                             fx.process_buffer())
    assert {h.proven for h in report.hits} == {"unverified"}
    _cls, module = _plugin_class(fx.synthetic_recipe())
    assert module.NO_SAMPLE_KIND == "none"


# -- ctx["find"] pieces ---------------------------------------------------------------------

def test_find_in_runs_is_capped_and_offsets_are_absolute():
    _cls, module = _plugin_class(_recipe("aes"))
    runs = [(0x1000, b"ab" * 20), (0x9000, b"xxab")]
    assert module.find_in_runs(runs, b"ab", limit=3) == [0x1000, 0x1002, 0x1004]
    assert module.find_in_runs(runs, b"xxab") == [0x9000]
    assert len(module.find_in_runs(runs, b"ab")) == module.FIND_MAX_HITS
    assert module.find_in_runs(runs, b"") == []


class _MappedLayer:
    """A fake translation layer: mapped pieces at 0x1000..0x3000 and 0x8000."""

    minimum_address, maximum_address = 0, 0xFFFF
    pieces = ((0x1000, 0x1000), (0x2000, 0x1000), (0x8000, 0x100))

    def __init__(self):
        self.reads = []

    def mapping(self, offset, length, ignore_errors=False):
        for start, size in self.pieces:
            lo, hi = max(start, offset), min(start + size, offset + length)
            if lo < hi:
                yield lo, hi - lo, lo, hi - lo, "phys"

    def read(self, offset, length, pad=False):
        self.reads.append((offset, length))
        return bytes((offset + i) >> 8 & 0xFF for i in range(length))  # 256-byte blocks


def test_readable_runs_merge_adjacent_pieces_and_keep_to_the_sections():
    cls, _module = _plugin_class(_recipe("aes"))
    layer = _MappedLayer()
    assert cls._readable_runs(layer, [(0, 0x10000)]) == [(0x1000, 0x2000), (0x8000, 0x100)]
    assert cls._readable_runs(layer, [(0x8000, 0x80)]) == [(0x8000, 0x80)]


def _bare_plugin(cls, layer, sections=None):
    from types import SimpleNamespace

    plugin = cls.__new__(cls)
    plugin._context = SimpleNamespace(layers={"proc": layer})
    plugin._layer_sections = {"proc": sections}
    return plugin


def test_finder_reads_the_target_once_and_only_its_sections():
    cls, _module = _plugin_class(_recipe("aes"))
    layer = _MappedLayer()
    plugin = _bare_plugin(cls, layer, sections=[(0x1000, 0x2000)])
    plugin._budget_left = None
    find = plugin._memory_finder("proc")
    assert find(b"\x20" * 4) == list(range(0x2000, 0x2010))  # capped at FIND_MAX_HITS
    reads = list(layer.reads)
    assert find(b"\x80") == []  # mapped, but outside the target's sections
    assert layer.reads == reads, "the target memory is read once, not per needle"
    assert all(0x1000 <= off < 0x3000 for off, _len in reads), reads


def test_finder_stops_reading_when_the_budget_is_spent():
    cls, _module = _plugin_class(_recipe("aes"))
    layer = _MappedLayer()
    plugin = _bare_plugin(cls, layer)
    assert plugin._readable_memory("proc", deadline=time.monotonic() - 1) == []
    assert layer.reads == []
