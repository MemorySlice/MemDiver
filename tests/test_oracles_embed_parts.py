"""Minimal primitive embedding (``oracles.embed_parts``): a plugin carries only the reachable
definitions of each primitive, every kept line range pinned to the repository by its sha256.

* The cut keeps every non-definition statement and every definition reachable from the
  other blocks / templates (names, attributes, identifier strings); it is a concatenation
  of verbatim, ascending line ranges of the file.
* ``verify_parts`` detects drift of any embedded line and a tampered part; a change to a
  line that is not embedded is no drift of the plugin.
* A self-inspecting module is never cut; ``minimal=False`` keeps whole files (old shape).
* A cut bundle loads and proves (pure Python).

Synthetic data only; no key bytes are printed.
"""

from __future__ import annotations

import hashlib
import os
import shutil

from memdiver.architect import vol3_recipe as vr
from memdiver.oracles import embed
from memdiver.oracles import embed_parts as ep
from memdiver.oracles.formats import derived_state as ds
from memdiver.vol3plugins.linux.secrets import aes

AES_CHAIN = [({"chain": "aes"}, (32,))]


def _cut_bundle(**kwargs):
    return embed.render_bundle([embed.inline_source(ds.KIND, uses=AES_CHAIN)], **kwargs)


def _block(bundle, kind):
    return next(b for b in embed.extract_inlined(bundle) if b.kind == kind)


def test_aes_chain_bundle_cuts_aes_to_its_key_schedule():
    text = _block(_cut_bundle(minimal=True), "primitive:aes").text
    assert text.startswith(ep.PART_PREFIX)
    assert "def expand_key(" in text and "def swap_words(" in text
    assert "def gcm_decrypt(" not in text and "def xts_decrypt(" not in text
    whole = (embed.default_primitives_dir() / "aes.py").read_text(encoding="utf-8")
    assert len(text) < len(whole) // 2


def test_every_part_is_verbatim_lines_of_the_file_and_pinned():
    text = _block(_cut_bundle(minimal=True), "primitive:aes").text
    lines = (embed.default_primitives_dir() / "aes.py").read_text(encoding="utf-8").splitlines(True)
    parts = ep.split_parts(text)
    assert parts and [p[0] for p in parts] == ["aes.py"] * len(parts)
    for _name, start, end, sha, body in parts:
        assert body == "".join(lines[start - 1:end])
        assert sha == hashlib.sha256(body.encode("utf-8")).hexdigest()
    assert ep.verify_parts(text, embed.default_primitives_dir()) == []


def _copy_primitives(tmp_path):
    target = tmp_path / "secrets"
    shutil.copytree(embed.default_primitives_dir(), target,
                    ignore=shutil.ignore_patterns("__pycache__"))
    return target


def _edit_inside(path, marker):
    text = path.read_text(encoding="utf-8")
    at = text.index(marker)
    path.write_text(text[:at] + marker + "  # drift" + text[at + len(marker):], encoding="utf-8")


def test_drift_of_an_embedded_line_is_detected(tmp_path):
    text = _block(_cut_bundle(minimal=True), "primitive:aes").text
    copy = _copy_primitives(tmp_path)
    _edit_inside(copy / "aes.py", "def expand_key(key) -> bytes:")
    problems = ep.verify_parts(text, copy)
    assert problems and all("aes.py:" in p for p in problems)


def test_a_change_to_a_line_not_embedded_is_no_drift(tmp_path):
    text = _block(_cut_bundle(minimal=True), "primitive:aes").text
    copy = _copy_primitives(tmp_path)
    original = (copy / "aes.py").read_text(encoding="utf-8")
    marker = "def xts_decrypt("
    assert marker in original and marker not in text
    # Same line count: an edit inside a dropped definition shifts no kept range.
    (copy / "aes.py").write_text(original.replace(marker, "def xts_decrypt_(", 1), encoding="utf-8")
    assert ep.verify_parts(text, copy) == []


def test_a_tampered_part_fails_both_checks():
    bundle = _cut_bundle(minimal=True)
    text = _block(bundle, "primitive:aes").text
    at = text.index("def expand_key(")
    tampered = text[:at] + "def expand_kez(" + text[at + len("def expand_key("):]
    assert any("sha256" in p for p in ep.verify_parts(tampered, embed.default_primitives_dir()))
    assert not embed.verify_inlined(bundle.replace(text, tampered))


def test_malformed_part_headers_are_reported():
    assert ep.verify_parts(ep.PART_PREFIX + "aes.py:x-y sha256=00\n", embed.default_primitives_dir())
    assert ep.split_parts("x = 1\n") is None  # a whole module is no cut block


def test_a_self_inspecting_module_is_never_cut():
    text = "import sys\n\n\ndef used():\n    return 1\n\n\ndef unused():\n    return globals()\n"
    assert ep.minimal_primitive_text("m.py", text, {"used"}) is None
    plain = text.replace("globals()", "2")
    cut = ep.minimal_primitive_text("m.py", plain, {"used"})
    assert cut is not None and "def used(" in cut and "def unused(" not in cut


def test_reachability_follows_names_inside_kept_definitions():
    text = ("TABLE = (1, 2)\n\n\ndef _helper():\n    return TABLE\n\n\n"
            "def entry():\n    return _helper()\n\n\nclass Unused:\n    pass\n")
    assert ep.reachable_statements(text, {"entry"}) == [True, True, True, False]
    assert ep.reachable_statements(text, set()) == [True, False, False, False]


def test_minimal_false_keeps_whole_files():
    bundle = _cut_bundle(minimal=False)
    assert bundle == _cut_bundle()
    file_bytes = (embed.default_primitives_dir() / "aes.py").read_bytes()
    assert _block(bundle, "primitive:aes").sha256 == hashlib.sha256(file_bytes).hexdigest()
    assert "memdiver part" not in bundle


def test_a_cut_bundle_proves_an_aes_schedule_in_pure_python(monkeypatch):
    monkeypatch.setenv("MEMDIVER_PUREPY_CRYPTO", "1")
    bundle = _cut_bundle(minimal=True)
    assert embed.verify_inlined(bundle)
    namespace: dict = {}
    exec(compile(bundle, "<bundle>", "exec"), namespace)  # nosec B102 - our own bundle
    module = namespace["load_inlined"](ds.KIND, namespace[embed.BUNDLE_SOURCES_NAME])
    oracle = module.build_oracle({"chain": "aes"}, None)
    schedule = aes.expand_key(os.urandom(32))
    assert oracle.verify(schedule, {})["status"] == "proven"
    broken = schedule[:-1] + bytes([schedule[-1] ^ 1])
    assert oracle.verify(broken, {})["status"] != "proven"


def test_a_rendered_plugin_pins_every_cut_part_to_the_repository():
    recipe = vr.PluginRecipe(
        name="memdiver_parts_pin", class_name="MemDiverSynthPartsPin", description="parts pin",
        locators=(vr.Locator("entropy", {}),), decoder=vr.Decoder(0, 32),
        oracle=vr.OracleSpec("derived-state", {"chain": "aes"}))
    source = vr.render(recipe)
    assert embed.verify_inlined(source)
    cut = [b for b in embed.extract_inlined(source) if ep.split_parts(b.text) is not None]
    assert {b.kind for b in cut} >= {"primitive:aes"}
    for block in cut:
        assert ep.verify_parts(block.text, embed.default_primitives_dir()) == [], block.kind
    assert len(source.encode()) < len(vr.render(
        recipe, bundle=vr.oracle_bundle(recipe, minimal=False)).encode())


def test_oracle_blocks_stay_whole_files():
    block = _block(_cut_bundle(minimal=True), ds.KIND)
    with open(ds.__file__, "rb") as handle:
        assert block.sha256 == hashlib.sha256(handle.read()).hexdigest()
