"""The recipe-v2 template with per-label oracle lists (R4d multi-key synthesis).

* the recipe keeps ``label_oracles`` only when set (single-key recipes stay byte-identical),
  validates it, and inlines every needed format ONCE;
* end to end over a fake process: four pointer paths, four labels, real oracles; each
  label is proven by the FIRST oracle of its list that proves it (Proven names it);
* the stage order (k-th oracle of every candidate before the (k+1)-th), the shared
  ``found``, and how an unproven candidate's verdict and Detail are settled;
* a candidate without a label falls back to the recipe's oracle;
* a pointer path's own ``key_length``.
"""

from __future__ import annotations

import hashlib
import struct
import sys
from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.vol3plugins.linux.secrets import aes, hkdf_midstate
from tests.test_vol3_plugin_v2_packet_residue import _residue

pytest.importorskip("volatility3")

BASE, DATA, HEAP = 0x5550_0000_0000, 0x5550_0000_1000, 0x5560_0000_0000
KEYS = {label: hashlib.sha256(label.encode()).digest()
        for label in ("enc_c2s", "mac_c2s", "mac_s2c", "enc_s2c")}
#: label -> (root slot offset in the module's data page, key offset in the heap)
SLOTS = {"enc_c2s": (0x10, 0x100), "mac_c2s": (0x18, 0x800), "mac_s2c": (0x20, 0x1000),
         "enc_s2c": (0x28, 0x1800)}
DERIVED_AES = vr.OracleSpec("derived-state", {"chain": "aes"})
DERIVED_HMAC = vr.OracleSpec("derived-state", {"chain": "hmac-sha256"})
RESIDUE = vr.OracleSpec("packet-residue", {"protocol": "ssh"})
CHAINS = {"enc_c2s": (DERIVED_AES, RESIDUE), "enc_s2c": (DERIVED_AES, RESIDUE),
          "mac_c2s": (DERIVED_HMAC, RESIDUE), "mac_s2c": (DERIVED_HMAC, RESIDUE)}


def _path(label, key_length=32):
    slot, _heap = SLOTS[label]
    return {"label": label, "module": "sshd", "build_id": None, "root_offset": 0x1000 + slot,
            "hops": [], "final_offset": 0, "key_length": key_length, "path": label}


def _recipe(chains=CHAINS, paths=None):
    paths = paths or [_path(label) for label in SLOTS]
    return vr.PluginRecipe(
        name="memdiver_multikey_synth", class_name="MemDiverSynthMultiKey",
        description="multi-key test",
        locators=(vr.Locator("pointer_path", {"paths": paths}),),
        decoder=vr.Decoder(0, 32), oracle=DERIVED_AES, label_oracles=chains)


class _ProcLayer:
    """Byte segments with a ``mapping`` (the template reads its runs for ``ctx``)."""

    def __init__(self, segments):
        self.segments = segments
        self.minimum_address = min(segments)
        self.maximum_address = max(s + len(d) for s, d in segments.items()) - 1

    def mapping(self, offset, length, ignore_errors=False):
        for start, data in sorted(self.segments.items()):
            lo, hi = max(start, offset), min(start + len(data), offset + length)
            if lo < hi:
                yield lo, hi - lo, lo, hi - lo, "phys"

    def read(self, offset, length, pad=False):
        from volatility3.framework import exceptions

        for start, data in self.segments.items():
            if start <= offset and offset + length <= start + len(data):
                return bytes(data[offset - start:offset - start + length])
        raise exceptions.InvalidAddressException("fake", offset, "unmapped")


def _process():
    """enc_c2s: its AES schedule; mac_c2s: its HMAC midstates; mac_s2c: only a plaintext
    packet residue (no midstates, like dropbear); enc_s2c: nothing at all."""
    data, heap = bytearray(0x1000), bytearray(0x4000)
    for label, (slot, at) in SLOTS.items():
        data[slot:slot + 8] = struct.pack("<Q", HEAP + at)
        heap[at:at + 32] = KEYS[label]
    heap[0x100:0x100 + 240] = aes.expand_key(KEYS["enc_c2s"])
    inner, outer = hkdf_midstate.hmac_sha256_midstates(KEYS["mac_c2s"])
    state = hkdf_midstate.pack_state(inner) + hkdf_midstate.pack_state(outer)
    heap[0x2000:0x2000 + len(state)] = state
    residue = _residue(KEYS["mac_s2c"])
    heap[0x3000:0x3000 + len(residue)] = residue
    maps = [(BASE, BASE + 0x1000, "/usr/sbin/sshd", True),
            (DATA, DATA + 0x1000, "/usr/sbin/sshd", True),
            (HEAP, HEAP + 0x4000, "[heap]", False)]
    return _ProcLayer({BASE: bytes(0x1000), DATA: bytes(data), HEAP: bytes(heap)}), maps


def _plugin(recipe, layer=None, maps=None):
    from memdiver.engine.vol3_verify import load_plugin_class

    cls = load_plugin_class(vr.render(recipe), "memdiver_multikey_%d" % id(recipe))
    plugin = cls.__new__(cls)
    plugin._context = SimpleNamespace(layers={"proc": layer})
    plugin._layer_maps = {"proc": maps}
    plugin._layer_sections = {"proc": None}
    plugin._budget_left, plugin._budget_skipped = None, 0
    return plugin, sys.modules[cls.__module__]


def _armed(plugin, module):
    """What ``_collect`` does before scanning (the recipe oracle without CLI overrides)."""
    default = plugin._load_oracle(module.RECIPE["oracle"])
    plugin._chains = plugin._load_chains(*default)
    return default


def _scan(recipe):
    layer, maps = _process()
    plugin, module = _plugin(recipe, layer, maps)
    default = _armed(plugin, module)
    candidates = {}
    plugin._pointer_path_locator("proc", recipe.locators[0].params, candidates, {"hits": 0})
    plugin._judge(candidates, *default, layer_name="proc")
    return {candidate.label: candidate for candidate in candidates.values()}


# -- recipe -------------------------------------------------------------------------------

def test_label_oracles_round_trip_and_are_omitted_when_empty():
    recipe = _recipe()
    assert vr.PluginRecipe.from_json(recipe.to_json()) == recipe
    assert recipe.to_dict()["label_oracles"]["mac_s2c"][1]["kind"] == "packet-residue"
    single = vr.PluginRecipe("a_b", "AB", "", recipe.locators, recipe.decoder, DERIVED_AES)
    assert "label_oracles" not in single.to_dict()


@pytest.mark.parametrize("bad", [{"enc": ()}, {"bad label;": (DERIVED_AES,)},
                                 {"enc": ({"kind": "derived-state"},)}])
def test_malformed_label_oracles_are_refused(bad):
    with pytest.raises(vr.RecipeError):
        _recipe(chains=bad)


def test_a_bad_path_key_length_is_refused():
    with pytest.raises(vr.RecipeError, match="key_length"):
        vr.render(_recipe(paths=[_path("enc_c2s", key_length=0)]))


def test_each_format_is_inlined_once_and_the_plugin_is_py38_clean():
    from tests.test_vol3plugins_import_rules import py38_violations

    recipe = _recipe()
    assert recipe.oracle_kinds() == ["derived-state", "packet-residue"]
    source = vr.render(recipe)
    assert py38_violations(source) == []
    for kind in ("derived-state", "packet-residue"):
        assert source.count('KIND = "%s"' % kind) == 1, kind


def test_equal_specs_are_armed_once_and_the_recipe_oracle_is_entry_zero():
    plugin, module = _plugin(_recipe())
    _armed(plugin, module)
    # labels in sorted order; a spec equal to the recipe oracle reuses entry 0
    assert [e["kind"] for e in plugin._entries] == ["derived-state", "packet-residue",
                                                    "derived-state"]
    assert plugin._chains == {"enc_c2s": [0, 1], "enc_s2c": [0, 1],
                              "mac_c2s": [2, 1], "mac_s2c": [2, 1]}


# -- end to end over a fake process -------------------------------------------------------

def test_each_label_is_proven_by_the_first_oracle_of_its_list_that_proves_it():
    found = _scan(_recipe())
    assert set(found) == set(KEYS)
    assert found["enc_c2s"].proven == "oracle:derived-state"
    assert "derived-state:aes" in found["enc_c2s"].detail
    assert found["mac_c2s"].proven == "oracle:derived-state"
    assert "derived-state:hmac-sha256" in found["mac_c2s"].detail
    assert found["mac_s2c"].proven == "oracle:packet-residue"  # stage 2: no midstates
    assert found["mac_s2c"].detail.startswith("packet-residue:A:")


def test_a_label_no_oracle_proves_is_unverified_and_names_every_reason():
    enc = _scan(_recipe())["enc_s2c"]
    assert enc.proven == "unverified"
    assert enc.detail.startswith("derived-state: no derived state resident")
    assert " | packet-residue: no packet residue matched" in enc.detail


def test_rows_show_label_oracle_and_detail():
    layer, maps = _process()
    plugin, module = _plugin(_recipe(), layer, maps)
    default = _armed(plugin, module)
    candidates = {}
    plugin._pointer_path_locator("proc", _recipe().locators[0].params, candidates, {})
    plugin._judge(candidates, *default, layer_name="proc")
    rows = {r[1]: r for r in _rows(plugin, candidates)}
    row = rows[KEYS["mac_s2c"].hex()]
    assert row[6] == "oracle:packet-residue"
    assert row[7].startswith("via pointer_path; path mac_s2c; packet-residue:A:")


def _rows(plugin, candidates):
    plugin.__class__.config = property(lambda self: {"show_unverified": True})
    return plugin._rows(candidates)


# -- stage order with scripted oracles ----------------------------------------------------

class _Scripted:
    """An oracle that answers from a table and records (kind, key label, found size)."""

    def __init__(self, kind, answers, log):
        self.kind, self.answers, self.log = kind, answers, log

    def verify(self, key, ctx):
        self.log.append((self.kind, key, len(ctx["found"])))
        status = self.answers.get(key, "error")
        if status == "undecided":
            return {"status": "error", "undecided": True, "detail": "%s: nothing" % self.kind}
        return {"status": status, "detail": "%s says %s" % (self.kind, status)}


def _scripted_plugin(chains, answers):
    plugin, module = _plugin(_recipe())
    log = []
    plugin._entries = [{"oracle": _Scripted(kind, answers.get(kind, {}), log), "kind": kind,
                        "error": None, "ctx": {}, "cost_us": None, "guessed": False}
                       for kind in ("first", "second", "third")]
    plugin._chains = chains
    return plugin, module, log


def _candidate(module, key, *labels):
    candidate = module.Candidate(key)
    candidate.add_site(len(key), len(key), 0.0, "pointer_path")
    for label in labels:
        candidate.add_label(label)
    return candidate


def test_stage_k_runs_before_stage_k_plus_1_and_found_holds_every_label():
    a, b = hashlib.sha256(b"a").digest(), hashlib.sha256(b"b").digest()
    plugin, module, log = _scripted_plugin(
        {"x": [0, 1], "y": [2, 1]},
        {"first": {a: "undecided"}, "third": {b: "undecided"}, "second": {a: "proven"}})
    candidates = {a: _candidate(module, a, "x"), b: _candidate(module, b, "y")}
    plugin._judge_chains(candidates, "proc")
    calls = [(kind, key) for kind, key, _n in log]
    assert calls[:2] == [("first", a), ("third", b)]  # stage 1, in entry order
    assert sorted(calls[2:]) == sorted([("second", a), ("second", b)])  # then stage 2
    assert all(n == 2 for _k, _key, n in log), "every stage sees both labels' keys"
    assert candidates[a].proven == "oracle:second"
    assert candidates[b].proven == "unverified"
    assert candidates[b].detail == "third: third: nothing | second: second says error"


def test_a_rejection_outranks_undecided_and_a_proof_stops_the_list():
    a = hashlib.sha256(b"a").digest()
    plugin, module, log = _scripted_plugin(
        {"x": [0, 1, 2]}, {"first": {a: "rejected"}, "second": {a: "undecided"},
                           "third": {a: "undecided"}})
    candidates = {a: _candidate(module, a, "x")}
    plugin._judge_chains(candidates, "proc")
    assert candidates[a].proven == "rejected" and len(log) == 3
    plugin, module, log = _scripted_plugin({"x": [0, 1, 2]}, {"first": {a: "proven"}})
    candidates = {a: _candidate(module, a, "x")}
    plugin._judge_chains(candidates, "proc")
    assert candidates[a].proven == "oracle:first" and len(log) == 1


def test_a_one_oracle_list_keeps_the_oracles_own_detail():
    a = hashlib.sha256(b"a").digest()
    plugin, module, _log = _scripted_plugin({"x": [1]}, {"second": {a: "undecided"}})
    candidates = {a: _candidate(module, a, "x")}
    plugin._judge_chains(candidates, "proc")
    assert (candidates[a].proven, candidates[a].detail) == ("unverified", "second: nothing")


def test_a_candidate_without_a_known_label_uses_the_recipe_oracle():
    a, b = hashlib.sha256(b"a").digest(), hashlib.sha256(b"b").digest()
    plugin, module, log = _scripted_plugin({"x": [2]}, {"first": {a: "proven", b: "proven"}})
    candidates = {a: _candidate(module, a), b: _candidate(module, b, "unknown_label")}
    plugin._judge_chains(candidates, "proc")
    assert {kind for kind, _key, _n in log} == {"first"}
    assert candidates[a].is_proven and candidates[b].is_proven


def test_a_paths_own_key_length_is_read():
    layer, maps = _process()
    recipe = _recipe(paths=[_path("enc_c2s", key_length=16)])
    plugin, _module = _plugin(recipe, layer, maps)
    candidates = {}
    plugin._pointer_path_locator("proc", recipe.locators[0].params, candidates, {})
    assert [c.key for c in candidates.values()] == [KEYS["enc_c2s"][:16]]


# -- a key is judged only with the memory of the scan target it was found in --------------

KA, KB, KC = (hashlib.sha256(name).digest() for name in (b"only-in-A", b"in-both", b"A-proves"))


class _PerTargetOracle:
    """Proves *key* only in the targets ``proves[key]`` names; logs every (layer, key)."""

    def __init__(self, proves):
        self.proves, self.log = proves, []

    def verify(self, key, ctx):
        self.log.append((ctx["layer"], key))
        if ctx["layer"] in self.proves.get(key, ()):
            return {"status": "proven", "detail": "state in %s" % ctx["layer"]}
        return {"status": "error", "undecided": True, "detail": "nothing here"}


def _collect_per_target(found, proves, chains):
    """``_collect`` over targets A, B whose pointer-path locator finds ``found[target]``."""
    plugin, module = _plugin(_recipe())
    oracle = _PerTargetOracle(proves)
    entry = {"oracle": oracle, "kind": "stub", "error": None, "ctx": {}, "cost_us": None,
             "guessed": False}

    def load_chains(*_default):
        plugin._entries = [entry]
        return {"x": [0]} if chains else {}

    def locate(layer_name, params, candidates, stats):
        for key in found[layer_name]:
            plugin._observe(candidates, layer_name, key, 0x1000, None, None,
                            "pointer_path", ("x",))
    plugin.__class__.config = property(lambda self: {})
    plugin._load_oracle = lambda spec=None: (oracle, "stub", None)
    plugin._load_chains = load_chains
    plugin._scan_targets = lambda: [("A", False, None), ("B", False, None)]
    plugin._pointer_path_locator = locate
    plugin._layer_scopes = {"A": "process:1", "B": "process:2"}
    plugin._oracle_ctx = lambda pending, layer_name, static=None: {
        "layer": layer_name, "found": tuple(c.key for c in pending)}
    candidates, _stats = plugin._collect()
    return candidates, oracle.log


@pytest.mark.parametrize("chains", [True, False], ids=["label-chains", "recipe-oracle"])
def test_a_candidate_is_judged_only_in_the_target_it_was_found_in(chains):
    candidates, log = _collect_per_target(
        {"A": [KA, KB, KC], "B": [KB]}, {KA: ["B"], KB: ["B"], KC: ["A"]}, chains)
    assert ("B", KA) not in log, "a key found only in A is not judged with B's memory"
    by_scope_and_key = {(c.scope, c.key): c for c in candidates.values()}
    assert by_scope_and_key["process:1", KA].proven == "unverified"
    assert by_scope_and_key["process:1", KB].proven == "unverified"
    assert by_scope_and_key["process:2", KB].is_proven
    assert by_scope_and_key["process:1", KC].is_proven and ("B", KC) not in log
    assert sorted(log) == sorted([("A", KA), ("A", KB), ("A", KC), ("B", KB)])


def test_same_value_and_address_in_two_targets_keep_separate_verdicts():
    for proves in (["A"], ["B"], ["A", "B"]):
        candidates, _log = _collect_per_target({"A": [KB], "B": [KB]}, {KB: proves}, True)
        assert [c.sites[0][0] for c in candidates.values()] == [0x1000, 0x1000]
        assert [c.is_proven for c in candidates.values()] == [name in proves for name in ("A", "B")]


def test_the_pass_ctx_names_its_pending_keys_and_the_find_limit():
    layer, maps = _process()
    plugin, module = _plugin(_recipe(), layer, maps)
    pending = [module.Candidate(KA), module.Candidate(KB)]
    ctx = plugin._oracle_ctx(pending, "proc")
    assert ctx["pending"] == ctx["found"] == (KA, KB)
    assert ctx["find_limit"] == module.FIND_MAX_HITS
    assert ctx["find"](KEYS["enc_c2s"]) == module.find_in_runs(ctx["readable"](), KEYS["enc_c2s"])
