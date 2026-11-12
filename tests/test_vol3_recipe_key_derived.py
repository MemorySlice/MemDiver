"""Key-derived context (AES schedules, XTS halves, sha256(key)) never reaches a synthesized plugin."""

from __future__ import annotations

import hashlib
import os

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.vol3plugins.linux.secrets import aes

KEY = bytes(range(0x40, 0x60))  # 32-byte AES-256 key
# A crypto_tfm-like header (refcnt 1, node -1, alg pointer) in front of a crypto_aes_ctx.
HEADER = (bytes(16) + (1).to_bytes(8, "little") + (0xFFFFFFFF).to_bytes(8, "little") + bytes(8)
          + (0xFFFFFFFFC05189E0).to_bytes(8, "little") + bytes(8))


def _dump(tmp_path, key=KEY):
    ctx = aes.expand_key(key) + aes.kernel_key_dec(key) + (32).to_bytes(4, "little")
    path = tmp_path / ("tfm_%s.bin" % key[:2].hex())
    path.write_bytes(os.urandom(4096) + bytes(64) + HEADER + ctx + bytes(4096))
    return path


def _derived_grams(key):
    return {blob[i:i + 8].hex(" ") for _l, blob in vr.key_derived_material(key)
            for i in range(len(blob) - 7)}


def test_key_material_lists_schedules_halves_and_essiv_salt():
    labels = dict(vr.key_derived_material(KEY))
    assert labels["key aes key_enc"] == aes.expand_key(KEY)
    assert labels["sha256(key)"] == hashlib.sha256(KEY).digest()
    assert labels["key[:16] aes key_enc"] == aes.expand_key(KEY[:16])


def test_aes_schedule_beside_the_key_is_wildcarded_without_the_override(tmp_path):
    """Before: HighEntropyContextError, and with the override the schedule went in verbatim."""
    recipe, extras = vr.recipe_from_located_key([_dump(tmp_path)], KEY.hex(), oracle_kind=None)
    pattern = recipe.locators[0].params["pattern"].split()
    off = recipe.decoder.key_offset
    assert pattern[off:] == ["??"] * (len(pattern) - off)
    text = recipe.to_json()
    assert not any(g in text for g in _derived_grams(KEY))
    codes = {d["code"]: d["severity"] for d in extras["diagnostics"]}
    assert codes["vol3_recipe.key_derived_context"] == "warning"
    assert "vol3_recipe.high_entropy_context" not in codes


def test_override_does_not_bring_the_schedule_back(tmp_path):
    recipe, _ = vr.recipe_from_located_key([_dump(tmp_path)], KEY.hex(), oracle_kind=None,
                                           allow_high_entropy_context=True)
    assert not any(g in recipe.to_json() for g in _derived_grams(KEY))


def test_provenance_fingerprint_is_not_the_essiv_salt(tmp_path):
    recipe, _ = vr.recipe_from_located_key([_dump(tmp_path)], KEY.hex(), oracle_kind=None)
    text = recipe.to_json()
    assert hashlib.sha256(KEY).hexdigest() not in text
    assert recipe.provenance["key_id_sha256"] == [hashlib.sha256(vr.KEY_ID_PREFIX + KEY).hexdigest()]


def test_two_keys_keep_the_structural_header_and_drop_both_schedules(tmp_path):
    other = bytes(range(0x90, 0xB0))
    recipe, _ = vr.recipe_from_located_key([_dump(tmp_path), _dump(tmp_path, other)],
                                           [KEY.hex(), other.hex()], oracle_kind=None)
    pattern = recipe.locators[0].params["pattern"].split()
    off = recipe.decoder.key_offset
    assert " ".join(pattern[off - 16:off - 8]) == "e0 89 51 c0 ff ff ff ff"
    text = recipe.to_json()
    assert not any(g in text for g in _derived_grams(KEY) | _derived_grams(other))


# -- E2-FSYNTH: generic leak guard over every emitted artefact ---------------------

def _independent_derived(key):
    """Key-derived material computed here, not by the code under test."""
    parts = [key, hashlib.sha256(key).digest()]
    if len(key) in (32, 48, 64):
        parts += [key[:len(key) // 2], key[len(key) // 2:]]
    out = []
    for part in parts:
        out.append(part)
        if len(part) in (16, 24, 32):
            for schedule in (aes.expand_key(part), aes.kernel_key_dec(part)):
                out += [schedule, aes.swap_words(schedule)]
    return out


def _leaks(text, key):
    """Every 8-byte run of key-derived material that appears in ``text`` (hex/spaced/b64)."""
    import base64

    lowered = text.lower()
    found = []
    for blob in _independent_derived(key):
        for i in range(len(blob) - 7):
            gram = blob[i:i + 8]
            forms = (gram.hex(), gram.hex(" "), gram.hex().upper(), gram.hex(" ").upper())
            if any(form.lower() in lowered for form in forms):
                found.append(gram.hex())
    if base64.b64encode(key).decode() in text:
        found.append("b64(key)")
    return found


@pytest.mark.parametrize("key_length", [16, 24, 32, 64])
def test_no_key_derived_run_reaches_any_emitted_artefact(tmp_path, key_length):
    """Random key with its schedules (both word orders), XTS halves and sha256(key) + its
    schedules on both sides: no 8-byte run of any of it is in the .py, .yar or .recipe.json,
    even with the high-entropy override on (which at HEAD let the schedules in verbatim)."""
    key = os.urandom(key_length)
    # A schedule starts (key_dec of AES-128 ends) with the key itself; cut those copies so
    # the key is located ONCE: the single-window case that copied schedules verbatim.
    material = [m.replace(key, b"") for m in _independent_derived(key)[1:]]
    left = b"".join(material[len(material) // 2:])
    right = b"".join(material[:len(material) // 2])
    data = bytes(4096) + HEADER + left + key + right + HEADER[::-1] + bytes(4096)
    dump = tmp_path / "dump.bin"
    dump.write_bytes(data)
    recipe, extras = vr.recipe_from_located_key(
        [dump], key.hex(), oracle_kind=None, context=max(len(left), len(right)) + 64,
        min_static_ratio=0.0, allow_high_entropy_context=True)
    result = vr.emit(recipe, None, tmp_path / "out")
    artefacts = [result.path, result.path.with_name(result.path.stem + ".recipe.json")]
    artefacts += [result.yara_path] if result.yara_path else []
    for artefact in artefacts:
        assert _leaks(artefact.read_text(encoding="utf-8"), key) == [], artefact.name
    assert hashlib.sha256(key).hexdigest() not in result.path.read_text(encoding="utf-8")
    assert any(d["code"] == "vol3_recipe.key_derived_context" for d in extras["diagnostics"])
    assert any(d["code"] == "vol3_recipe.single_window" for d in extras["diagnostics"])
    # the structural header survives as the anchor
    assert HEADER[-16:].hex(" ") in recipe.locators[0].params["pattern"]


def test_key_id_and_legacy_provenance_both_match_the_key():
    key = os.urandom(32)
    assert vr.key_id(key) != hashlib.sha256(key).hexdigest()
    assert vr.provenance_matches_key({"key_id_sha256": [vr.key_id(key)]}, key)
    assert vr.provenance_matches_key({"key_sha256": [hashlib.sha256(key).hexdigest()]}, key)
    assert not vr.provenance_matches_key({"key_id_sha256": [vr.key_id(key)]}, key[::-1])


def test_the_committed_sample_recipe_still_loads_and_matches_by_its_legacy_field():
    import re
    from pathlib import Path

    source = (Path(__file__).resolve().parent.parent / "samples" / "plugins"
              / "memdiver_gocryptfs.recipe.json").read_text(encoding="utf-8")
    # The committed sample was regenerated with the domain-separated field (E3-SAMPLES) ...
    recipe = vr.PluginRecipe.from_json(source)
    assert recipe.provenance["key_id_sha256"] and "key_sha256" not in recipe.provenance
    assert vr.render(recipe)
    # ... and a recipe that still carries the legacy field loads and renders as before.
    legacy = vr.PluginRecipe.from_json(source.replace('"key_id_sha256"', '"key_sha256"'))
    assert legacy.provenance["key_sha256"] and "key_id_sha256" not in legacy.provenance
    assert vr.render(legacy)  # still renders
    assert re.fullmatch(r"[0-9a-f]{64}", legacy.provenance["key_sha256"][0])


@pytest.mark.parametrize("key_length, expected", [(16, 3.63), (24, 4.15), (32, 4.5), (64, 5.31)])
def test_entropy_threshold_follows_the_key_length(tmp_path, key_length, expected):
    """At HEAD every recipe got 4.5, which no 16-byte window can reach (max 4.0)."""
    assert vr.entropy_threshold_for(key_length) == pytest.approx(expected, abs=0.01)
    key = os.urandom(key_length)
    dump = tmp_path / "d.bin"
    dump.write_bytes(bytes(4096) + HEADER + key + HEADER + bytes(4096))
    recipe, _ = vr.recipe_from_located_key([dump], key.hex(), oracle_kind=None)
    entropy = [loc for loc in recipe.locators if loc.kind == "entropy"][0]
    assert entropy.params["threshold"] == vr.entropy_threshold_for(key_length)
    assert entropy.params["threshold"] < __import__("math").log2(key_length)
