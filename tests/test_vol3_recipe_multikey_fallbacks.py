"""Multi-key recipes with per-label locator fallbacks (``fallbacks=True``).

A label falls back from a common module-rooted pointer path to a value-rooted path, then
to a labelled anchor; it is refused only when all three fail (every reason named), and
the recipe only when no label has any locator. ``fallbacks=False`` keeps today's recipe.
"""

from __future__ import annotations

import hashlib
from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.architect import vol3_recipe_multikey as mk
from memdiver.engine.pointer_paths import PointerPath, ValueRootedPath

pytest.importorskip("volatility3")

LABELS = ("enc_c2s", "mac_c2s", "mac_s2c", "enc_s2c")
KEYS = {label: hashlib.sha256(label.encode()).digest() for label in LABELS}
#: A low-entropy, non-degenerate structure around mac_s2c, identical in every capture.
STATIC = bytes([0x00, 0x01, 0x02, 0x03, 0x10, 0x11, 0x12, 0x13]) * 8


@pytest.fixture
def dumps(tmp_path):
    """Two flat captures; only mac_s2c sits between bytes equal in both."""
    paths = []
    for index in range(2):
        filler = hashlib.sha256(b"filler %d" % index).digest() * 4
        body = b""
        for label in LABELS:
            around = STATIC if label == "mac_s2c" else filler
            body += around + KEYS[label] + around
        path = tmp_path / f"dump{index}.bin"
        path.write_bytes(body)
        paths.append(str(path))
    return paths


def _label_of(keys):
    return next(label for label, key in KEYS.items() if key == keys[0])


@pytest.fixture
def learned(monkeypatch):
    """enc_c2s: a module-rooted path; mac_c2s: only a value-rooted one; the rest: none."""
    def module_paths(_self, keys):
        if _label_of(keys) == "enc_c2s":
            return SimpleNamespace(paths=[PointerPath("sshd", 0x1010, (0x18,), 8, 32)],
                                   reason=None)
        return SimpleNamespace(paths=[], reason="sources disagree on every module path")

    def value_paths(_self, keys):
        if _label_of(keys) == "mac_c2s":
            return SimpleNamespace(paths=[ValueRootedPath("sshd", 0x2040, 8, (), 0, 32)],
                                   reason=None)
        return SimpleNamespace(paths=[], reason="no value-rooted pointer path reaches it")
    monkeypatch.setattr(mk._IndexedSources, "learn", module_paths)
    monkeypatch.setattr(mk._IndexedSources, "learn_value", value_paths)


def _items(labels=LABELS):
    return [mk.LabelledKey(label, KEYS[label].hex(),
                           (mk.OracleRequest("derived-state", {"chain": "aes"}),))
            for label in labels]


def test_each_label_takes_the_first_locator_that_works(dumps, learned):
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, _items(), name="memdiver_fb",
                                                           fallbacks=True)
    assert [loc.kind for loc in recipe.locators] == ["pointer_path", "anchor_regex", "entropy"]
    paths = recipe.locators[0].params["paths"]
    assert [(p["label"], p.get("root", "module")) for p in paths] == [
        ("enc_c2s", "module"), ("mac_c2s", "value")]
    anchor = recipe.locators[1].params
    assert anchor["labels"] == ["mac_s2c"]
    assert (anchor["key_offset"], anchor["key_length"]) == (len(STATIC), 32)
    assert extras["label_locators"] == {"enc_c2s": "pointer_path", "mac_c2s": "value_path",
                                        "mac_s2c": "anchor"}
    assert list(recipe.label_oracles) == ["enc_c2s", "mac_c2s", "mac_s2c"]
    assert recipe.provenance["labels"]["mac_s2c"]["locator"] == "anchor"
    fallbacks = [d["details"]["label"] for d in extras["diagnostics"]
                 if d["code"] == mk.FALLBACK_LABEL_CODE]
    assert fallbacks == ["mac_c2s", "mac_s2c"]
    assert not any(KEYS[label].hex() in recipe.to_json() for label in LABELS)
    vr.render(recipe)  # renderable: the anchor's own key length is checked


def test_a_label_is_refused_only_when_all_three_fail_and_names_every_reason(dumps, learned):
    _recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, _items(), fallbacks=True)
    reason = extras["refused_labels"]["enc_s2c"]
    assert "pointer_path: no path" in reason and "sources disagree" in reason
    assert "value_path: no path" in reason and "anchor: too few static bytes" in reason
    assert set(extras["refused_labels"]) == {"enc_s2c"}


def test_an_anchor_only_label_set_needs_no_pointer_path_locator(dumps, learned):
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, _items(["mac_s2c"]),
                                                           fallbacks=True)
    assert [loc.kind for loc in recipe.locators] == ["anchor_regex", "entropy"]
    assert extras["pointer_paths"] == {"mac_s2c": []}
    vr.render(recipe)


def test_no_label_with_any_locator_raises_with_both_reasons(dumps):
    """Flat captures (no VMA listing): no path at all, and enc_s2c's context varies."""
    with pytest.raises(vr.NoPointerPathError) as caught:
        mk.recipe_from_labelled_pointer_paths(dumps, _items(["enc_s2c"]), fallbacks=True)
    text = str(caught.value)
    assert "or an anchor" in text and "VMA listing" in text and "anchor: too few" in text


def test_without_fallbacks_the_recipe_is_unchanged(dumps, learned):
    recipe, extras = mk.recipe_from_labelled_pointer_paths(dumps, _items())
    assert [loc.kind for loc in recipe.locators] == ["pointer_path", "entropy"]
    assert set(extras["refused_labels"]) == {"mac_c2s", "mac_s2c", "enc_s2c"}
    assert "label_locators" not in extras


def test_a_degenerate_anchor_is_refused(tmp_path, learned):
    paths = []
    for index in range(2):
        path = tmp_path / f"zero{index}.bin"
        path.write_bytes(bytes(64) + KEYS["mac_s2c"] + bytes(64))
        paths.append(str(path))
    with pytest.raises(vr.NoPointerPathError, match="degenerate"):
        mk.recipe_from_labelled_pointer_paths(paths, _items(["mac_s2c"]), fallbacks=True)


def test_value_root_paths_need_an_integer_value_offset():
    params = {"label": "x", "module": "sshd", "root": "value", "root_offset": 8, "hops": [],
              "final_offset": 0}
    with pytest.raises(vr.RecipeError, match="value_offset"):
        vr._check_pointer_paths(vr.Locator("pointer_path", {"paths": [params]}))
    with pytest.raises(vr.RecipeError, match="root must be"):
        vr._check_pointer_paths(vr.Locator("pointer_path", {"paths": [dict(params, root="x")]}))
