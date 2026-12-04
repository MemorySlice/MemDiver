"""The ``scudo_block`` learner: a Scudo run's reference hits become the plugin's sites.

The inputs are the real artifacts of a Scudo run (``search_reduce`` +
``brute_force``) over the synthetic runs of ``tests/test_emit_scudo_e2e.py``.
The learner maps each verified hit back to its block, confirms the header and
the key bytes in the reference, and picks the memory-only proof chains that
prove the reference key. Nothing it learns is a key byte.
"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Dict

import pytest

from memdiver.architect import vol3_recipe_scudo as learner
from memdiver.architect.vol3_recipe import PluginRecipe, RecipeError
from tests.fixtures.generate_scudo_msl_fixtures import PRIMARY_NAME
from tests.test_emit_scudo_e2e import PAGE, real_key, write_large_app_run, write_runs

N_RUNS = 3


@pytest.fixture(scope="module")
def run(tmp_path_factory) -> Dict[str, Any]:
    from memdiver.app.tools_pipeline_run import pipeline_run

    root = tmp_path_factory.mktemp("scudo_learner")
    os.chmod(root, 0o700)
    runs = write_runs(root)
    oracle = root / "oracle.py"
    keys = [real_key(r).hex() for r in range(N_RUNS)]
    oracle.write_text(f"KEYS = {{bytes.fromhex(k) for k in {keys!r}}}\n"
                      "def verify(candidate):\n    return bytes(candidate[:32]) in KEYS\n")
    os.chmod(oracle, 0o600)
    out = root / "out"
    result = pipeline_run(dump_paths=runs, output_dir=str(out), oracle_path=str(oracle),
                          method="scudo", emit=False)
    assert result["verified_count"] >= 1
    (hits,) = out.rglob("hits.json")
    (candidates,) = out.rglob("candidates.json")
    return {"runs": runs, "hits": json.loads(hits.read_text()),
            "candidates": json.loads(candidates.read_text())}


def _learn(run, **kw):
    return learner.recipe_from_scudo_hits(run["runs"][0], kw.pop("hits", run["hits"]),
                                          kw.pop("candidates", run["candidates"]),
                                          name="scudo_learned", **kw)


def test_the_reference_hit_becomes_one_proven_site(run):
    recipe, extras = _learn(run)
    (site,) = extras["sites"]
    assert site.signature == "scudo:c3:o0:s40"
    assert site.keys == [{"label": "c3:o0:s40#0x0", "offset": 0, "length": 32}]
    assert site.chains == {"c3:o0:s40#0x0": ["aes"]}
    assert site.proof_mappings == ["[anon:cipher_state]"]
    assert extras["scope"] == {"arch": "arm64", "exe_path": "/system/bin/scudo_toy"}
    assert not [d for d in extras["diagnostics"] if d["severity"] != "info"]
    assert PluginRecipe.from_json(recipe.to_json()).to_json() == recipe.to_json()
    (locator,) = recipe.locators
    assert locator.kind == "scudo_block"
    assert locator.params["mapping_names"] == ["[anon:scudo:primary]"]
    assert [o.kind for o in recipe.label_oracles["c3:o0:s40#0x0"]] == ["derived-state"]


def test_no_key_byte_is_in_the_recipe(run):
    recipe, extras = _learn(run)
    text = recipe.to_json()
    assert real_key(0).hex() not in text
    import hashlib

    from memdiver.architect.vol3_recipe import key_id, provenance_matches_key

    assert extras["key_ids"] == [key_id(real_key(0))]  # domain-separated, never sha256(key)
    assert key_id(real_key(0)) != hashlib.sha256(real_key(0)).hexdigest()
    assert recipe.provenance["key_id_sha256"] == extras["key_ids"]
    assert provenance_matches_key(recipe.provenance, real_key(0))


def test_a_mask_is_attached_by_signature(run):
    mask = " ".join(["??"] * 32 + ["01"] * 8)
    recipe, extras = _learn(run, masks={"scudo:c3:o0:s40": mask})
    assert extras["sites"][0].mask == mask
    assert recipe.locators[0].params["sites"][0]["mask"] == mask


def test_candidates_of_another_method_are_refused(run):
    other = dict(run["candidates"], source="search-reduce")
    with pytest.raises(RecipeError, match="not from the Scudo method"):
        _learn(run, candidates=other)


def test_a_hit_the_reference_does_not_confirm_is_dropped_with_a_diagnostic(run):
    hits = copy.deepcopy(run["hits"])
    for hit in hits["hits"]:
        hit["key_hex"] = bytes(32).hex()  # bytes the block does not hold
    with pytest.raises(RecipeError, match="no verified hit lies in a Scudo block"):
        _learn(run, hits=hits)
    blocks, _diags = learner.blocks_from_hits(run["candidates"], hits)
    from memdiver.core.dump_source import open_dump

    with open_dump(Path(run["runs"][0])) as source:
        kept, diagnostics = learner.check_blocks(source, blocks)
    assert kept == []
    assert {d["code"] for d in diagnostics} == {learner.HIT_NOT_IN_BLOCK}
    assert "key bytes differ" in diagnostics[0]["message"]


def test_a_key_without_derived_state_keeps_its_site_unproven(run):
    """No memory chain proves the key: the site stays, as candidates only, with a warning."""
    recipe, extras = _learn(run, chains=("hmac-sha256",))
    (site,) = extras["sites"]
    assert site.chains in ({}, {"c3:o0:s40#0x0": []})
    codes = {d["code"] for d in extras["diagnostics"]}
    assert learner.NO_MEMORY_PROOF in codes
    assert not recipe.label_oracles.get("c3:o0:s40#0x0")


def test_the_proof_cap_is_the_plugin_cap():
    from memdiver.engine.oracle_memory import FIND_MAX_BYTES

    assert learner.PROOF_READ_BYTES == FIND_MAX_BYTES


def test_the_proof_reads_the_scudo_heap_before_file_memory(run, tmp_path, monkeypatch):
    """The apk pages fill the cap in address order: the heap goes first, the key is proven."""
    reference = write_large_app_run(tmp_path / "large_app.msl")
    monkeypatch.setattr(learner, "PROOF_READ_BYTES", 2 * PAGE)
    _recipe, extras = learner.recipe_from_scudo_hits(str(reference), run["hits"],
                                                     run["candidates"], name="large_app")
    (site,) = extras["sites"]
    assert site.chains == {"c3:o0:s40#0x0": ["aes"]}
    assert site.proof_mappings == [PRIMARY_NAME]
    (capped,) = [d for d in extras["diagnostics"] if d["code"] == learner.PROOF_READ_CAPPED]
    assert capped["severity"] == "info"
    assert capped["details"] == {"read": 2 * PAGE, "total": 4 * PAGE, "heap": 2 * PAGE,
                                 "cap": 2 * PAGE}
    assert learner.NO_MEMORY_PROOF not in {d["code"] for d in extras["diagnostics"]}


def test_a_cap_inside_the_heap_is_a_warning(run, tmp_path, monkeypatch):
    reference = write_large_app_run(tmp_path / "large_app.msl")
    monkeypatch.setattr(learner, "PROOF_READ_BYTES", PAGE)
    _recipe, extras = learner.recipe_from_scudo_hits(str(reference), run["hits"],
                                                     run["candidates"], name="large_app")
    (capped,) = [d for d in extras["diagnostics"] if d["code"] == learner.PROOF_READ_CAPPED]
    assert capped["severity"] == "warning"
    assert "did not read the whole Scudo heap" in capped["message"]


def test_an_uncapped_read_adds_no_cap_diagnostic(run):
    _recipe, extras = _learn(run)
    assert learner.PROOF_READ_CAPPED not in {d["code"] for d in extras["diagnostics"]}
