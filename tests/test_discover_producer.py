"""``app.tools_discover.discover_keys_result``: the blind run, with fakes (plan J3).

The image differential (``sibling_diff_result``), the member memory reader and the oracle
suggestion are faked; the candidate sweep (derived-state oracles), block K's key scan,
the key slots, the verdict and the synthesis plan run for real over synthetic memory:
random filler per member with an AES-128 key schedule planted at a chosen VA.
"""

from __future__ import annotations

import hashlib
import json
import os
from types import SimpleNamespace

import pytest

from memdiver.app import tools_discover as T
from memdiver.core.service_errors import CapabilityError
from memdiver.core.service_result import ServiceResult
from memdiver.vol3plugins.linux.secrets import aes

BASE = 0x7F0000000000
SIZE = 1 << 14
REGION_VA = BASE + 0x1000
REGION2_VA = BASE + 0x2000
OUTSIDE_VA = BASE + 0x3000
REGION_LEN = 128           # the 176-byte schedule window never fits: one proof per key
OFFSET = 32
PIDS = [11, 12, 13]
KEYS = {pid: hashlib.sha256(b"discover key %d" % pid).digest()[:16] for pid in PIDS}
KEYS2 = {pid: hashlib.sha256(b"discover mac %d" % pid).digest()[:16] for pid in PIDS}


def _view(pid):
    return f"/views/{pid}.mdview"


def _memory(*placed):
    data = bytearray(os.urandom(SIZE))
    for va, blob in placed:
        data[va - BASE:va - BASE + len(blob)] = blob
    return [(BASE, bytes(data))]


def _row(rank, va):
    return {"rank": rank, "length": REGION_LEN, "slab_offset": 0x100 * rank,
            "members": [{"pid": pid, "va": va, "va_last": va + REGION_LEN - 1}
                        for pid in PIDS]}


@pytest.fixture
def world(monkeypatch):
    """``world["memory"][pid]`` -> runs; ``world["rows"]`` -> the differential's rows."""
    state = {"memory": {}, "rows": [_row(1, REGION_VA)], "synth": [], "suggest": []}

    def sibling_diff_result(image_path, **kwargs):
        state["selector"] = kwargs
        return ServiceResult.ok({
            "image": image_path, "capture_id": "ab" * 32, "isf": "/isf.json",
            "members": [{"pid": p, "comm": "dropbear", "view_path": _view(p)} for p in PIDS],
            "candidates": state["rows"], "num_candidates": len(state["rows"]),
            "regime": {"regime": "module_relative"}, "timings": {}})
    monkeypatch.setattr("memdiver.app.tools_sibling_diff.sibling_diff_result",
                        sibling_diff_result)
    monkeypatch.setattr(T, "_member_runs", lambda path: state["memory"][path])

    def suggest(path, **kwargs):
        state["suggest"].append((path, kwargs))
        return None, "fake: no signal"
    monkeypatch.setattr("memdiver.app.oracle_autoconfig.suggest_format_oracle", suggest)

    def synthesize(**kwargs):
        state["synth"].append(kwargs)
        return {"source": "PLUGIN SOURCE", "proven": True, "held_out_proven": True}
    monkeypatch.setattr("memdiver.app.vol3_synth.synthesize_vol3_plugin", synthesize)
    return state


def _plant(world, keys=KEYS, pids=PIDS, va=REGION_VA + OFFSET, extra=None):
    for pid in PIDS:
        placed = [(va, aes.expand_key(keys[pid]))] if pid in pids else []
        placed += list((extra or {}).get(pid, ()))
        world["memory"][_view(pid)] = _memory(*placed)


def _run(**options):
    options.setdefault("budget_s", None)
    return T.discover_keys_result(image_path="/img.lime", comm="dropbear", **options).payload


def _member(payload, pid):
    return next(m for m in payload["members"] if m["pid"] == pid)


def _key_rows(member):
    return [r for r in member["proven"] if r["schedule_of"] is None]


def test_recovered_with_both_sources_merged_and_slot_agreement(world):
    _plant(world)
    out = _run()
    assert out["verdict"] == "recovered" and out["sources"] == ["differential", "keyscan"]
    assert world["selector"]["comm"] == "dropbear"
    assert out["oracle"]["source"] == "default"
    assert out["oracle"]["chains"] == ["ds:aes", "ds:hmac-sha256", "ds:hkdf-sha256"]
    for pid in PIDS:
        rows = _key_rows(_member(out, pid))
        assert len(rows) == 1, rows
        row = rows[0]
        assert row["role"] == "ds:aes@r1+32/16" and row["va"] == REGION_VA + OFFSET
        assert row["sources"] == ["differential", "keyscan"] and row["key_kind"] == "enc"
        assert row["fingerprint"] == "%s/16" % KEYS[pid][:4].hex()
        assert row["agreement"]["agreed"] and not row["low_entropy"]
        assert _member(out, pid)["keyscan"]["complete"] is True
    assert [s["slot"] for s in out["key_slots"]] == ["enc@r1+32/16"]
    assert out["key_slots"][0]["agreed"] and out["key_slots"][0]["pids"] == PIDS
    assert out["synthesis"] is None


def test_no_key_bytes_in_the_output_unless_asked(world):
    _plant(world)
    text = json.dumps(_run(), default=str)
    assert not any(KEYS[pid].hex() in text for pid in PIDS)
    shown = _run(include_keys=True)
    assert {_key_rows(_member(shown, p))[0]["key_hex"] for p in PIDS} == {
        KEYS[p].hex() for p in PIDS}


def test_none_proven_when_everything_was_verified(world):
    _plant(world, pids=())
    out = _run()
    assert out["verdict"] == "none_proven"
    assert all(m["proven"] == [] and not m["budget_exhausted"] for m in out["members"])
    assert sum(_member(out, PIDS[0])["chains"]["ds:aes"]["outcomes"].values()) > 0


def test_inconclusive_when_the_budget_runs_out(world):
    _plant(world)
    out = _run(budget_s=1e-9)
    assert out["verdict"] == "inconclusive" and "budget" in out["verdict_reason"]
    member = _member(out, PIDS[0])
    assert member["budget_exhausted"] and member["not_verified"] > 0
    assert member["keyscan"]["complete"] is False


def test_keyscan_only_finds_a_key_outside_every_region(world):
    _plant(world, va=OUTSIDE_VA)
    out = _run(sources=["keyscan"])
    assert out["plan"] is None and out["verdict"] == "recovered"
    row = _key_rows(_member(out, PIDS[0]))[0]
    assert row["chain"] == "ks:aes" and row["rank"] is None and row["sources"] == ["keyscan"]
    assert row["va"] == OUTSIDE_VA and row["key_kind"] == "enc"
    assert out["key_slots"] == []           # no rank: no cross-member slot


def test_keyscan_only_maps_an_in_region_key_to_its_rank(world):
    _plant(world)
    row = _key_rows(_member(_run(sources=["keyscan"]), PIDS[1]))[0]
    assert (row["rank"], row["offset"], row["role"]) == (1, OFFSET, "ks:aes@r1+32/16")


def test_differential_only_skips_keyscan(world):
    _plant(world)
    out = _run(sources=["differential"])
    member = _member(out, PIDS[0])
    assert member["keyscan"] is None
    assert [r["sources"] for r in _key_rows(member)] == [["differential"]]


def test_explicit_derived_state_oracle_is_that_chain_only(world):
    _plant(world)
    out = _run(oracle_kind="derived-state", oracle_params={"chain": "aes"})
    assert out["oracle"]["source"] == "explicit" and out["oracle"]["chains"] == ["ds:aes"]
    assert world["suggest"] == []
    assert list(_member(out, PIDS[0])["chains"]) == ["ds:aes"]


def test_suggested_alternatives_add_chains_and_turn_residue_on(world, monkeypatch):
    from memdiver.app.oracle_autoconfig import FormatSuggestion, memory_only_alternatives
    suggestion = FormatSuggestion("x25519-pubkey", "wg", "medium",
                                  alternatives=memory_only_alternatives("x25519-pubkey"))
    monkeypatch.setattr("memdiver.app.oracle_autoconfig.suggest_format_oracle",
                        lambda path, **kw: (suggestion, "wg"))
    _plant(world)
    out = _run(max_regions=1)
    assert out["oracle"]["source"] == "suggested"
    assert out["oracle"]["chains"][-2:] == ["ds:chacha20-keystream", "pr:wireguard"]


def test_bad_inputs_are_refused(world):
    with pytest.raises(CapabilityError) as caught:
        T.discover_keys_result(image_path="/img.lime", comm="x", sources=["guess"])
    assert caught.value.code == "discover.invalid_sources"
    with pytest.raises(CapabilityError) as caught:
        T.discover_keys_result(image_path="/img.lime", dump_paths=["/a.msl", "/b.msl"])
    assert caught.value.code == "discover.input_form"
    with pytest.raises(CapabilityError) as caught:
        T.discover_keys_result(dump_paths=["/a.msl"])
    assert caught.value.code == "discover.too_few_dumps"


# --------------------------------------------------------------------------- synthesis


def test_synthesis_learns_from_n_minus_1_and_proves_the_held_out_pid(world):
    _plant(world)
    out = _run(synthesize=True, synth_name="dropbear_keys", synth_options={"case_dir": "c"})
    assert len(world["synth"]) == 1
    call = world["synth"][0]
    assert call["dump_paths"] == [_view(11), _view(12)] and call["prove_pids"] == [13]
    assert call["key_hex"] == [KEYS[11].hex(), KEYS[12].hex()]
    assert call["locator"] == "auto" and call["key_label"] == "enc_1"
    assert call["oracle_kind"] == "derived-state" and call["oracle_params"] == {"chain": "aes"}
    assert call["name"] == "dropbear_keys" and call["case_dir"] == "c"
    synthesis = out["synthesis"]
    assert synthesis["status"] == "done" and synthesis["held_out"] == 13
    assert synthesis["learners"] == [11, 12] and "source" not in synthesis["result"]
    assert not any(KEYS[p].hex() in json.dumps(out, default=str) for p in PIDS)


def test_synthesis_hold_out_choice(world):
    _plant(world)
    _run(synthesize=True, hold_out=11)
    call = world["synth"][0]
    assert call["prove_pids"] == [11] and call["key_hex"] == [KEYS[12].hex(), KEYS[13].hex()]


def test_synthesis_multi_key_uses_keys_with_labels_in_rank_order(world):
    world["rows"] = [_row(1, REGION_VA), _row(2, REGION2_VA)]
    _plant(world, extra={p: [(REGION2_VA, aes.expand_key(KEYS2[p]))] for p in PIDS})
    out = _run(synthesize=True)
    call = world["synth"][0]
    assert "key_hex" not in call
    assert [(k["label"], k["key_hex"]) for k in call["keys"]] == [
        ("enc_1", [KEYS[11].hex(), KEYS[12].hex()]),
        ("enc_2", [KEYS2[11].hex(), KEYS2[12].hex()])]
    assert call["keys"][0]["oracles"] == [{"kind": "derived-state", "params": {"chain": "aes"}}]
    assert [lab["slot"] for lab in out["synthesis"]["labels"]] == ["enc@r1+32/16",
                                                                   "enc@r2+0/16"]


def test_synthesis_refused_with_fewer_than_two_learners(world):
    _plant(world, pids=(11, 13))     # 12 has nothing proven; 13 is held out
    out = _run(synthesize=True)
    assert world["synth"] == []
    assert out["synthesis"]["status"] == "refused"
    assert out["synthesis"]["code"] == "discover.too_few_learners"
    assert out["synthesis"]["learners"] == [11] and out["verdict"] == "recovered"


def test_synthesis_refused_without_a_slot_common_to_every_learner(world):
    world["rows"] = [_row(1, REGION_VA), _row(2, REGION2_VA)]
    _plant(world, pids=(11, 13), extra={12: [(REGION2_VA, aes.expand_key(KEYS2[12]))]})
    out = _run(synthesize=True)
    assert out["synthesis"]["code"] == "discover.no_common_key"
    assert sorted(out["synthesis"]["left_out"]) == ["enc@r1+32/16", "enc@r2+0/16"]


def test_keyscan_only_key_without_a_rank_is_left_out_of_synthesis(world):
    _plant(world, va=OUTSIDE_VA)
    out = _run(sources=["keyscan"], synthesize=True)
    assert out["synthesis"]["code"] == "discover.no_common_key"


# --------------------------------------------------------------------------- dumps


def test_dumps_mode_uses_the_sibling_diff_ranking_and_member_vas(world, monkeypatch):
    from memdiver.app import tools_sibling_diff as sd
    paths = ["/d/a.msl", "/d/b.msl", "/d/c.msl"]
    built = []

    def build(view_paths, regime, frames, propagate):
        built.append((list(view_paths), regime, frames, propagate))
        return SimpleNamespace(alignment_report=SimpleNamespace(to_dict=lambda: {"m": 1}),
                               classification_counts=lambda: {}, size=0,
                               slab_to_va=lambda i, off: REGION_VA - 0x500 + off)
    region = SimpleNamespace(offset=0x500, length=REGION_LEN, to_dict=lambda: {
        "rank": 1, "offset": 0x500, "length": REGION_LEN})
    monkeypatch.setattr(sd, "_build", build)
    monkeypatch.setattr(sd, "_rank", lambda cm, classes: SimpleNamespace(
        regions=[region], stages=SimpleNamespace(to_dict=dict), thresholds={}))
    for index, path in enumerate(paths):
        world["memory"][path] = _memory((REGION_VA + OFFSET, aes.expand_key(KEYS[PIDS[index]])))
    out = T.discover_keys_result(dump_paths=paths, budget_s=None).payload
    assert built == [(paths, "auto", "all", True)]
    assert out["differential"]["mode"] == "dumps" and out["verdict"] == "recovered"
    assert [m["pid"] for m in out["members"]] == [0, 1, 2]
    assert [m["path"] for m in out["members"]] == paths
    assert out["key_slots"][0]["slot"] == "enc@r1+32/16"


def test_region_row_reports_va_last_per_member():
    from memdiver.app import tools_sibling_diff as sd
    from memdiver.core.image import sibling_diff as rules
    region = SimpleNamespace(offset=0x40, length=16,
                             to_dict=lambda: {"rank": 1, "offset": 0x40, "length": 16})
    cm = SimpleNamespace(slab_to_va=lambda i, off: -1 if i else 0x1000 + off)
    row = sd._region_row(region, cm, [7, 8], rules.ShareClassIndex([[], []]), False)
    assert row["members"][0] == {"pid": 7, "va": 0x1040, "va_hex": "0x1040",
                                 "share_class": None, "va_last": 0x104F}
    assert row["members"][1]["va"] is None and row["members"][1]["va_last"] is None
