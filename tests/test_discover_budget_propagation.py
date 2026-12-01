"""``memdiver vol3 discover``: native ``.msl`` is never refused, and ``--budget`` is a deadline.

Two faults found by running discover on the bundled samples:

* the default ``propagate=True`` refused every native ``.msl`` pair (exit 2, "propagate
  needs a VMA listing") -- now the differential runs without propagation and the payload
  carries a ``discover.propagation_skipped`` warning;
* ``--no-propagate --budget 120`` on the two gocryptfs slices did not finish in 900 s: the
  derived-state oracle prepared a whole pass (pure-Python HMAC/HKDF per window) before the
  first deadline check, keyscan got a fresh budget of its own, and the 171,695 proof rows of
  the all-zero HKDF salt key went through quadratic post-processing. Now one deadline per
  member covers every phase, a low-entropy key is one row with ``copies``, and the
  post-processing is linear.
"""

from __future__ import annotations

import gzip
import hashlib
import os
import sys
import time
from pathlib import Path

import pytest

from memdiver.app import tools_discover as T
from memdiver.core.service_errors import CapabilityError
from memdiver.engine import candidate_oracle as co
from memdiver.oracles.formats import derived_state as ds
from memdiver.vol3plugins.linux.secrets import aes, state_proof

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
SSH_PAIR = ("ssh_libssh_client.msl", "ssh_wolfssh_client.msl")
GOCRYPTFS_PAIR = ("gocryptfs_aes.msl", "gocryptfs_xchacha.msl")
BASE = 0x7F0000000000
KEY = hashlib.sha256(b"discover budget key").digest()[:16]


def _unpack(directory: Path, names) -> list:
    paths = []
    for name in names:
        target = directory / name
        if not target.exists():
            with gzip.open(str(SAMPLES / (name + ".gz")), "rb") as source:
                target.write_bytes(source.read())
        paths.append(str(target))
    return paths


@pytest.fixture(scope="module")
def ssh_pair(tmp_path_factory):
    return _unpack(tmp_path_factory.mktemp("ssh_pair"), SSH_PAIR)


@pytest.fixture(scope="module")
def gocryptfs_pair(tmp_path_factory):
    return _unpack(tmp_path_factory.mktemp("gocryptfs_pair"), GOCRYPTFS_PAIR)


# -- (1) native .msl: propagation falls back, never refuses ---------------------------------

def test_native_msl_pair_default_runs_without_propagation_and_warns(ssh_pair):
    payload = T.discover_keys_result(dump_paths=ssh_pair, budget_s=60).payload
    assert payload["differential"]["propagate"] is True
    assert payload["differential"]["propagate_effective"] is False
    [warning] = payload["warnings"]
    assert warning["code"] == T.PROPAGATION_SKIPPED == "discover.propagation_skipped"
    assert warning["details"]["cause"] == "consensus.propagation_unavailable"
    assert "native .msl" in warning["message"]
    assert payload["differential"]["alignment"]["method"] == "module_offset"
    assert payload["verdict"] == T.VERDICT_RECOVERED


def test_explicit_no_propagate_carries_no_warning(ssh_pair):
    payload = T.discover_keys_result(dump_paths=ssh_pair, propagate=False,
                                     sources=("keyscan",)).payload
    assert payload["warnings"] == []
    assert payload["differential"]["propagate"] is False
    assert payload["differential"]["propagate_effective"] is False


def test_an_unavailable_explicit_regime_is_still_refused(ssh_pair):
    """Only the propagation refusal falls back: an ``align_by`` the dumps cannot give is
    the build's refusal, as before."""
    with pytest.raises(CapabilityError) as err:
        T.discover_keys_result(dump_paths=ssh_pair, align_by="module_relative",
                               sources=("keyscan",))
    assert err.value.code == "consensus.alignment_unavailable"


def test_cli_prints_the_warning_and_exits_zero(ssh_pair, tmp_path, capsys, monkeypatch):
    from memdiver.cli.main import main
    out = tmp_path / "discover.json"
    monkeypatch.setattr(sys, "argv", ["memdiver", "vol3", "discover", *ssh_pair,
                                      "--source", "keyscan", "-o", str(out)])
    with pytest.raises(SystemExit) as exit_info:
        main()
    code, err = exit_info.value.code, capsys.readouterr().err
    assert code == 0, err
    assert "memdiver: warning discover.propagation_skipped:" in err
    assert out.is_file()


# -- (2) the budget is one wall-clock deadline per member -----------------------------------

def test_budget_bounds_the_run_on_the_gocryptfs_samples(gocryptfs_pair):
    """Before: --budget 120 did not finish in 900 s. Bound: differential + N x (budget +
    slack); the slack covers reading the member and one partial pass (measured < 2 s)."""
    budget, slack = 6.0, 8.0
    started = time.monotonic()
    payload = T.discover_keys_result(dump_paths=gocryptfs_pair, propagate=False,
                                     budget_s=budget).payload
    elapsed = time.monotonic() - started
    bound = payload["differential"]["seconds"] + len(gocryptfs_pair) * (budget + slack)
    assert elapsed < bound, (elapsed, bound)
    assert all(m["budget_exhausted"] for m in payload["members"])
    assert payload["verdict"] == T.VERDICT_RECOVERED  # keyscan ran first, inside the budget
    assert all(m["keyscan"]["complete"] for m in payload["members"])


def test_keyscan_and_the_sweep_share_one_member_deadline(monkeypatch):
    seen = {}
    monkeypatch.setattr(T, "_member_runs", lambda path: [(BASE, bytes(64))])

    def keyscan(runs, deadline):
        seen["keyscan"] = deadline
        return [], {"complete": True}
    monkeypatch.setattr(T, "_keyscan", keyscan)

    def sweep(one, memories, plan, deadline=None):
        seen["sweep"] = deadline
        return {"members": [{"pid": one["members"][0]["pid"], "proven": []}]}
    monkeypatch.setattr(co, "candidate_sweep", sweep)
    diff = T.Differential({"candidates": [], "members": [{"pid": 0}]}, [T.Member(0, "a")], {})
    run = T._Run(diff, T.OracleChoice([]), co.make_plan(), T.SOURCES, 30.0)
    before = time.monotonic()
    T._sweep_one(diff.members[0], run)
    # one member deadline: the sweep keeps all of it, keyscan stops at its share
    assert before + 30.0 <= seen["sweep"] <= time.monotonic() + 30.0
    share = T.KEYSCAN_BUDGET_SHARE * 30.0
    assert seen["sweep"] - seen["keyscan"] == pytest.approx(30.0 - share)


def test_candidate_sweep_deadline_caps_never_extends_the_plan_budget():
    memories = {1: [(BASE, os.urandom(1 << 12))]}
    diff = {"members": [{"pid": 1}],
            "candidates": [{"rank": 1, "length": 128, "members": [{"pid": 1, "va": BASE}]}]}
    passed = co.candidate_sweep(diff, memories, budget_s=None, deadline=time.monotonic() - 1)
    member = passed["members"][0]
    assert member["budget_exhausted"] and member["not_verified"] > 0
    assert sum(c["verified"] for c in member["chains"].values()) == 0
    unlimited = co.candidate_sweep(diff, memories, budget_s=None, deadline=None)["members"][0]
    assert not unlimited["budget_exhausted"] and unlimited["not_verified"] == 0


def test_a_stage_after_the_deadline_counts_its_windows_without_reading_them(monkeypatch):
    memories = {1: [(BASE, os.urandom(1 << 12))]}
    diff = {"members": [{"pid": 1}],
            "candidates": [{"rank": 1, "length": 256, "members": [{"pid": 1, "va": BASE}]}]}
    expected = co.candidate_sweep(diff, memories, budget_s=None)["members"][0]

    def no_read(*_a, **_k):
        raise AssertionError("windows read after the deadline")
    monkeypatch.setattr(co, "windows_of", no_read)
    late = co.candidate_sweep(diff, memories, budget_s=None,
                              deadline=time.monotonic() - 1)["members"][0]
    assert late["not_verified"] == sum(c["windows"] for c in expected["chains"].values())
    assert {k: c["windows"] for k, c in late["chains"].items()} == \
        {k: c["windows"] for k, c in expected["chains"].items()}


def test_derived_state_pass_stops_preparing_at_the_deadline(monkeypatch):
    """A pass past its deadline builds no sweep and computes no further needles; the verify
    falls back to ``find`` and still proves the key (the caller then stops the pass)."""
    keys = [KEY] + [os.urandom(16) for _ in range(ds.DEADLINE_CHECK_KEYS * 40)]
    data = bytearray(os.urandom(1 << 16))
    data[0x8000:0x8000 + 176] = aes.expand_key(KEY)
    runs = [(0x400000, bytes(data))]
    built, computed = [], []
    monkeypatch.setattr(ds._core(), "NeedleSweep", lambda *a: built.append(1))
    oracle = ds.build_oracle({"chain": "aes"}, b"")
    real = oracle._needles
    monkeypatch.setattr(oracle, "_needles", lambda key: computed.append(key) or real(key))
    ctx = {"found": tuple(keys), "pending": tuple(keys), "find_limit": 16,
           "readable": lambda: runs, "deadline": time.monotonic() - 1,
           "find": lambda n: [0x400000 + i for i in [bytes(data).find(n)] if i >= 0]}
    verdict = oracle.verify(KEY, dict(ctx, offset=0x400000 + 0x8000))
    assert verdict["status"] == "proven"
    assert built == [] and len(computed) == 1, "only the verified key's needles"


def test_needle_sweep_stops_at_its_deadline_and_says_so():
    runs = [(0, os.urandom(state_proof.SWEEP_CHECK_BYTES * 3))]
    needle = runs[0][1][-40:-8]
    done = state_proof.NeedleSweep(runs, [needle], 16)
    assert done.complete and done.find(needle) == [len(runs[0][1]) - 40]
    ticks = iter(range(10))
    cut = state_proof.NeedleSweep(runs, [needle], 16, deadline=1,
                                  clock=lambda: next(ticks))
    assert not cut.complete and cut.find(needle) == []


# -- the 171,695-row flood: one row per low-entropy key, linear post-processing ------------

def test_a_low_entropy_key_is_one_row_with_its_copies():
    zero_region = 128
    memories = {1: [(BASE, bytes(zero_region) + aes.expand_key(bytes(16))
                     + os.urandom(1 << 10))]}
    diff = {"members": [{"pid": 1}],
            "candidates": [{"rank": 1, "length": zero_region,
                            "members": [{"pid": 1, "va": BASE}]}]}
    member = co.candidate_sweep(diff, memories, chains=["aes"], budget_s=None,
                                lengths=[16])["members"][0]
    [row] = member["proven"]
    assert row["low_entropy"] and row["offset"] == 0
    assert row["copies"] == member["chains"]["ds:aes"]["proven"] == zero_region // 16


def test_discover_post_processing_is_linear_in_the_proof_rows():
    rows = [{"va": BASE + (i // 6) * 16, "length": (16, 20, 24, 32, 48, 64)[i % 6],
             "_key": bytes((16, 20, 24, 32, 48, 64)[i % 6]), "chain": "ds:hmac-sha256",
             "role": "r%d" % i, "rank": 1, "offset": (i // 6) * 16, "low_entropy": True,
             "key_id": "00", "sources": ["differential"]} for i in range(60000)]
    started = time.monotonic()
    T._annotate(rows)
    T._merge_keyscan(rows, [dict(rows[0], sources=["keyscan"], detail="d",
                                 fingerprint_natural="f")])
    members = [{"pid": 0, "proven": rows}, {"pid": 1, "proven": list(rows)}]
    slots = T.key_slots(members)
    T._wire_labels_and_oracles(members, slots, T.OracleChoice([]))
    T.synthesis_entries(members, slots, T.OracleChoice([]))
    assert time.monotonic() - started < 10.0, "quadratic: ~3.6e9 comparisons"


# -- the vol plugin logs the producer's warnings ----------------------------------------------

def test_vol_plugin_logs_the_producer_warnings(caplog):
    pytest.importorskip("volatility3")
    from memdiver.vol3plugins.memdiver import discover as DI
    warning = {"code": T.PROPAGATION_SKIPPED, "message": "pointer propagation skipped"}
    with caplog.at_level("WARNING"):
        DI.log_warnings({"warnings": [warning]})
    assert "discover.propagation_skipped" in caplog.text
