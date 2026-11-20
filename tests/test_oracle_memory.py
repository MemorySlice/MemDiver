"""engine.oracle_memory: the generated plugin's oracle ctx, built outside a plugin.

Memory is synthetic: random filler with derived state planted in it, split into runs.
The template's own ``find_in_runs`` / ``error_code`` and constants are executed from
``architect/templates/vol3_plugin_v2.py.tmpl`` to prove the copies here behave the same.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from types import SimpleNamespace

import pytest

from memdiver.architect.vol3_recipe import RUNTIME_ORACLE_CTX_KEYS, TEMPLATE_PATH
from memdiver.engine import oracle_memory as om
from memdiver.oracles.formats import derived_state as ds
from memdiver.vol3plugins.linux.secrets import aes, hkdf_midstate

KEY = hashlib.sha256(b"oracle-memory key").digest()
BASE = 0x7F0000000000
SIZE = 1 << 16
SPLIT = 0x4000  # where the planted memory is cut into two adjacent runs
SITE = 0x2000


def _flip(key: bytes) -> bytes:
    return bytes([key[0] ^ 1]) + key[1:]


def _memory(*placed) -> bytes:
    data = bytearray(os.urandom(SIZE))
    for offset, blob in placed:
        data[offset:offset + len(blob)] = blob
    return bytes(data)


def _split_runs(data: bytes):
    """Two ADJACENT runs (so a needle across SPLIT needs the merge) + a run past a gap."""
    return [(BASE + SPLIT, data[SPLIT:]), (BASE, data[:SPLIT]),
            (BASE + 2 * SIZE, os.urandom(64))]


def _template():
    """The template's constants and its find_in_runs / error_code, executed as written."""
    text = TEMPLATE_PATH.read_text(encoding="utf-8")
    namespace = {"re": re}
    for name in ("ERROR_CODE_MAX", "FIND_MAX_HITS", "FIND_MAX_BYTES"):
        exec(re.search(r"^%s = .*$" % name, text, re.M).group(0), namespace)
    for name in ("find_in_runs", "error_code"):
        exec(re.search(r"^def %s\(.*?(?=^\S)" % name, text, re.M | re.S).group(0), namespace)
    return namespace


TEMPLATE = _template()


# -- ctx shape ---------------------------------------------------------------------------

def test_ctx_carries_every_template_key_and_found_is_pending():
    ctx = om.oracle_context(runs=[(0, b"x")], found=[KEY], layer="L", static={"s": 1})
    assert set(RUNTIME_ORACLE_CTX_KEYS) - {"offset", "locators"} <= set(ctx)
    assert {"pending", "find_limit", "readable", "s"} <= set(ctx)
    assert ctx["found"] is ctx["pending"] and ctx["found"] == (KEY,)
    assert ctx["find_limit"] == TEMPLATE["FIND_MAX_HITS"] == om.FIND_MAX_HITS == 16
    assert ctx["layer"] == "L" and ctx["deadline"] is None


def test_static_ctx_is_merged_under_the_runtime_keys():
    ctx = om.oracle_context(runs=[], static={"find": "static", "found": "static"})
    assert callable(ctx["find"]) and ctx["found"] == ()


def test_exactly_one_of_source_and_runs():
    with pytest.raises(ValueError):
        om.oracle_context()
    with pytest.raises(ValueError):
        om.oracle_context(source=object(), runs=[])


def test_readable_is_the_same_list_and_adjacent_runs_merge_sorted():
    data = _memory()
    ctx = om.oracle_context(runs=_split_runs(data))
    first = ctx["readable"]()
    assert first is ctx["readable"]()
    assert [(start, len(blob)) for start, blob in first] == [(BASE, SIZE), (BASE + 2 * SIZE, 64)]
    assert first[0][1] == data


def test_find_crosses_a_merged_boundary_but_never_a_gap():
    data = _memory((SPLIT - 8, b"NEEDLE-ACROSS-SPLIT"))
    ctx = om.oracle_context(runs=_split_runs(data) + [(BASE + 3 * SIZE, b"LE-ACROSS")])
    assert ctx["find"](b"NEEDLE-ACROSS-SPLIT") == [BASE + SPLIT - 8]
    tail = (BASE + SIZE - 3, b"NEE")  # a NEEDLE split by a gap is no hit
    assert om.oracle_context(runs=[tail, (BASE + SIZE + 1, b"DLE")])["find"](b"NEEDLE") == []


def test_find_equals_the_template_find_in_runs_limit_and_order():
    runs = [(0x1000, b"aaaa" * 5), (0x2000, b"xaax"), (0x3000, b"aa" * 20)]
    for needle in (b"aa", b"aaa", b"x", b"", b"zz"):
        expected = TEMPLATE["find_in_runs"](runs, needle)
        assert om.find_in_runs(runs, needle) == expected
        assert om.oracle_context(runs=runs)["find"](needle) == expected
    hits = om.find_in_runs(runs, b"aa")
    assert len(hits) == 16 and hits == sorted(hits)  # overlapping, first 16, in run order
    assert om.find_in_runs(runs, b"aa", 40) == TEMPLATE["find_in_runs"](runs, b"aa", 40)


def test_find_limit_reaches_find_and_ctx():
    ctx = om.oracle_context(runs=[(0, b"a" * 100)], find_limit=40)
    assert ctx["find_limit"] == 40 and len(ctx["find"](b"a")) == 40


def test_read_pads_gaps_with_zeros_and_spans_runs():
    ctx = om.oracle_context(runs=[(0x10, b"ABCD"), (0x18, b"EFGH")])
    assert ctx["read"](0x0E, 12) == b"\0\0ABCD\0\0\0\0EF"
    assert ctx["read"](0x100, 4) == bytes(4)
    assert ctx["read"](0x12, 0) == b""


def test_error_code_equals_the_template():
    for detail in ("no derived state resident; chain aes", "", "x" * 50 + " y", "A B; c"):
        assert om.error_code(detail) == TEMPLATE["error_code"](detail)
    assert om.ERROR_CODE_MAX == TEMPLATE["ERROR_CODE_MAX"]
    assert om.FIND_MAX_BYTES == TEMPLATE["FIND_MAX_BYTES"]


# -- sources -----------------------------------------------------------------------------

class _ChunkedSource:
    """iter_ranges like Vol3LayerSource: (va, length, bytes) in small adjacent chunks."""

    path = "/dumps/target.msl"

    def __init__(self, data: bytes, chunk: int = 4096):
        self.data, self.chunk, self.walks = data, chunk, 0

    def iter_ranges(self):
        self.walks += 1
        for offset in range(0, len(self.data), self.chunk):
            piece = self.data[offset:offset + self.chunk]
            yield BASE + offset, len(piece), piece


def test_source_is_read_lazily_once_and_merged():
    source = _ChunkedSource(_memory((SITE, KEY)))
    ctx = om.oracle_context(source)
    assert source.walks == 0 and ctx["layer"] == "/dumps/target.msl"
    assert ctx["find"](KEY) == [BASE + SITE]
    ctx["readable"]()
    ctx["read"](BASE, 4)
    assert source.walks == 1 and len(ctx["readable"]()) == 1


def test_a_start_end_offset_source_is_refused():
    class _Regioned:
        def iter_ranges(self):
            yield 0x1000, 0x2000, 0

    with pytest.raises(TypeError, match="runs="):
        om.oracle_context(_Regioned())["readable"]()


# -- derived-state through verify_with ---------------------------------------------------

def _aes_memory():
    """KEY at SITE, its natural AES schedule straddling the SPLIT run boundary."""
    schedule = aes.expand_key(KEY)
    return _memory((SITE, KEY), (SPLIT - 100, schedule))


def test_derived_state_aes_proves_the_planted_key_not_one_bit_off():
    ctx = om.oracle_context(runs=_split_runs(_aes_memory()), found=[KEY])
    proof = om.verify_with("derived-state", {"chain": "aes"}, KEY, ctx, offset=BASE + SITE)
    assert proof.proven and proof.outcome == "oracle:derived-state"
    assert proof.verdict.detail.startswith("derived-state:aes:")
    decoy = om.verify_with("derived-state", {"chain": "aes"}, _flip(KEY), ctx)
    assert decoy.outcome == "unverified" and decoy.verdict.status == "error"
    assert decoy.verdict.detail.startswith(ds.NO_STATE)


def test_derived_state_aes_in_a_large_pass_uses_the_sweep_and_still_proves():
    decoys = [hashlib.sha256(b"decoy %d" % i).digest() for i in range(300)]
    ctx = om.oracle_context(runs=_split_runs(_aes_memory()), found=[KEY] + decoys)
    oracle = ds.build_oracle({"chain": "aes"}, b"")
    verdicts = [oracle.verify(key, dict(ctx, offset=None, locators=()))
                for key in (KEY, decoys[0], _flip(KEY))]
    assert oracle._pass is not None and oracle._pass[2] is not None  # the NeedleSweep ran
    assert [v["status"] for v in verdicts] == ["proven", "error", "error"]
    assert all(v.get("undecided") for v in verdicts[1:])


def test_derived_state_hmac_sha256_midstate():
    needle = hkdf_midstate.pack_state(hkdf_midstate.hmac_sha256_midstates(KEY)[0], "little", 4)
    ctx = om.oracle_context(runs=_split_runs(_memory((SPLIT - 10, needle))))
    assert om.verify_with("derived-state", {"chain": "hmac-sha256"}, KEY, ctx).proven
    off = om.verify_with("derived-state", {"chain": "hmac-sha256"}, _flip(KEY), ctx)
    assert off.outcome == "unverified"


def test_derived_state_hkdf_sha256_content_key():
    prk = hmac.new(bytes(32), KEY, hashlib.sha256).digest()
    content = hkdf_midstate.hkdf_expand(prk, ds.GOCRYPTFS_INFOS[0].encode(), 32, "sha256")
    ctx = om.oracle_context(runs=_split_runs(_memory((0x8000, content))))
    assert om.verify_with("derived-state", {"chain": "hkdf-sha256"}, KEY, ctx).proven
    off = om.verify_with("derived-state", {"chain": "hkdf-sha256"}, _flip(KEY), ctx)
    assert off.outcome == "unverified"


def test_packet_residue_absent_is_unverified_never_rejected():
    ctx = om.oracle_context(runs=[(BASE, os.urandom(4096))], found=[KEY])
    proof = om.verify_with("packet-residue", {"protocol": "ssh", "role": "mac"}, KEY, ctx)
    assert proof.outcome == "unverified" and proof.verdict.status == "error"


# -- deadline ----------------------------------------------------------------------------

def test_past_deadline_reads_nothing_and_verifies_nothing(monkeypatch):
    walked = []

    def runs():
        walked.append(1)
        yield BASE, _aes_memory()

    monkeypatch.setattr(om, "time", SimpleNamespace(monotonic=lambda: 100.0))
    ctx = om.oracle_context(runs=runs(), deadline=99.0)
    proof = om.verify_with("derived-state", {"chain": "aes"}, KEY, ctx)
    assert proof.outcome == "unverified" and proof.verdict.status == "error"
    assert proof.verdict.detail.startswith("budget:")
    assert ctx["readable"]() == [] and walked == []


def test_deadline_stops_reading_between_runs(monkeypatch):
    clock = SimpleNamespace(now=0.0)
    monkeypatch.setattr(om, "time", SimpleNamespace(monotonic=lambda: clock.now))

    def runs():
        clock.now = 10.0  # the budget runs out while the first run is being read
        yield BASE, b"first"
        yield BASE + 0x1000, b"second"  # never reached: the deadline is checked first

    ctx = om.oracle_context(runs=runs(), deadline=5.0)
    assert ctx["readable"]() == [(BASE, b"first")]
    assert ctx["find"](b"second") == []


def test_size_cap_truncates_like_the_plugin():
    memory = om.MemoryRuns([(0, b"a" * 10), (100, b"b" * 10)], max_bytes=15)
    assert memory.readable() == [(0, b"a" * 10), (100, b"b" * 5)]
    assert memory.stopped == "size cap"
