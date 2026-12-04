"""Check that the pattern-export paths use recipe v2 by default.

Cover the shared builder and callers, anchor diagnostics, class
discovery, and the explicit v1 deprecation warning.
"""

from __future__ import annotations

import json
import warnings
from pathlib import Path

import pytest

from memdiver.architect import vol3_recipe as vr
from tests._emit_pins import embedded_recipe, synth_hit

#: A healthy pattern: static structure (several byte values) around a 16-byte key.
_TOKENS = " ".join(["de", "ad", "be", "ef"] * 4 + ["??"] * 16 + ["01", "02", "03", "04"] * 4)
PATTERN = {"name": "probe-pattern", "length": 48, "wildcard_pattern": _TOKENS,
           "static_ratio": 32 / 48}


def _degenerate_hits(tmp_path: Path):
    """A hit whose static neighbourhood is ONE repeated byte (filler, not structure)."""
    reference = bytearray(b"A" * 256)
    reference[100:132] = bytes(range(32))
    variance = [0.0] * 160
    variance[64:96] = [10000.0] * 32
    hit = {"offset": 100, "length": 32, "neighborhood_start": 36,
           "neighborhood_variance": variance}
    hits_path = tmp_path / "hits.json"
    hits_path.write_text(json.dumps({"hits": [hit]}))
    ref_path = tmp_path / "ref.bin"
    ref_path.write_bytes(bytes(reference))
    return hit, bytes(reference), hits_path, ref_path


# -- builder ------------------------------------------------------------------------

def test_recipe_from_pattern_defaults_to_the_patterns_own_locator():
    recipe = vr.recipe_from_pattern(dict(PATTERN, key_offset=16, key_length=16), name="p")
    assert (recipe.decoder.key_offset, recipe.decoder.key_length) == (16, 16)
    assert [loc.kind for loc in recipe.locators] == ["anchor_regex", "entropy"]
    assert recipe.locators[0].params["pattern"] == _TOKENS
    assert recipe.class_name == "MemDiverSynthP"


def test_recipe_from_pattern_without_a_locator_keys_the_whole_pattern():
    """What the v1 generator assumed: offset 0, the whole pattern."""
    recipe = vr.recipe_from_pattern(PATTERN, name="p")
    assert (recipe.decoder.key_offset, recipe.decoder.key_length) == (0, 48)


def test_recipe_from_pattern_keeps_an_identifier_class_name_and_derives_otherwise():
    assert vr.recipe_from_pattern(PATTERN, name="p", class_name="MyRule").class_name == "MyRule"
    assert vr.recipe_from_pattern(PATTERN, name="p",
                                  class_name="my rule").class_name == "MemDiverSynthMyRule"


def test_recipe_from_pattern_refuses_a_pattern_without_anchor_tokens():
    with pytest.raises(vr.RecipeError, match="no wildcard_pattern"):
        vr.recipe_from_pattern({"name": "x", "hex_pattern": "aa"}, name="x")


@pytest.mark.parametrize("text, expected", [
    ("aes256_key", "aes256_key"), ("probe-pattern", "probe_pattern"),
    ("9lives", "p_9lives"), (None, "memdiver_pattern"), ("", "memdiver_pattern"),
    ("chatgpt_Load-Cpu", "chatgpt_Load_Cpu"), ("Größe", "Gr__e")])
def test_recipe_name_for_returns_an_identifier(text, expected):
    assert vr.recipe_name_for(text) == expected
    assert vr.is_recipe_name(expected)


@pytest.mark.parametrize("text, ok", [
    ("memdiver_plugin", True), ("_x9", True), ("chatgpt_Load-Cpu", False),
    ("9lives", False), ("Größe", False), ("a b", False), ("name\n", False), ("", False)])
def test_is_recipe_name_accepts_only_an_ascii_identifier(text, ok):
    assert vr.is_recipe_name(text) is ok


# -- callers ------------------------------------------------------------------------

def test_export_service_renders_a_v2_plugin_with_the_callers_locator():
    from memdiver.app.export_service import _render_content

    source = _render_content(dict(PATTERN), "volatility3", key_offset=16, key_length=16)
    assert "(recipe v2)" in source
    decoder = embedded_recipe(source)["decoder"]
    assert (decoder["key_offset"], decoder["key_length"]) == (16, 16)
    compile(source, "<export>", "exec")


def test_export_service_maps_a_recipe_refusal_to_invalid_input():
    from memdiver.app.export_service import AnalysisServiceError, _render_content

    with pytest.raises(AnalysisServiceError, match="lies outside"):
        _render_content(dict(PATTERN), "vol3", key_offset=40, key_length=16)


def test_api_router_renders_v2_with_the_rule_name_as_class():
    from types import SimpleNamespace

    from memdiver.api.routers.architect import _render_export

    req = SimpleNamespace(pattern=dict(PATTERN), rule_name="ProbeRule",
                          description="probe", format="volatility3")
    content = _render_export(req, "volatility3", 16, 16)["content"]
    assert "class ProbeRule(interfaces.plugins.PluginInterface)" in content
    assert embedded_recipe(content)["decoder"]["key_offset"] == 16


def test_experiment_render_returns_none_when_the_recipe_refuses():
    from memdiver.app.experiment_orchestration import _experiment_render_plugin

    assert _experiment_render_plugin({"name": "x"}, "vol3") is None
    source = _experiment_render_plugin(dict(PATTERN, key_offset=16, key_length=16), "vol3")
    assert embedded_recipe(source)["provenance"] == {
        "generator": "memdiver.app.experiment_orchestration"}


def test_vol3_emit_defaults_to_v2_and_keeps_the_callers_class_name(tmp_path):
    from memdiver.engine.vol3_emit import emit_plugin_for_hit

    ref, hit, _ = synth_hit()
    path = emit_plugin_for_hit(hit, ref, "MyKey", tmp_path / "MyKey.py")
    source = path.read_text()
    assert "(recipe v2)" in source
    assert "class MyKey(interfaces.plugins.PluginInterface)" in source
    assert path.with_suffix(".recipe.json").is_file()


def test_degenerate_anchor_is_emitted_with_a_named_diagnostic(tmp_path):
    """No oracle: the filler anchor v1 emitted silently is emitted and REPORTED."""
    from memdiver.engine.vol3_emit import emit_plugin_for_hit

    hit, reference, _, _ = _degenerate_hits(tmp_path)
    diagnostics: list = []
    events: list = []
    path = emit_plugin_for_hit(hit, reference, "filler", tmp_path / "filler.py",
                               diagnostics=diagnostics, progress_callback=events.append)
    assert path.is_file()
    assert [d["code"] for d in diagnostics] == ["vol3_recipe.degenerate_anchor"]
    assert diagnostics[0]["severity"] == "warning"
    write = [e for e in events if e.stage == "emit_plugin:write"][0]
    assert write.extra["diagnostics"] == diagnostics


@pytest.mark.parametrize("hooked", [False, True])
def test_emit_plugin_producer_carries_the_diagnostic(tmp_path, hooked):
    """Both producer branches (file wrapper and hooked) feed CLI, MCP and the web run."""
    from memdiver.app import tools_pipeline

    _, _, hits_path, ref_path = _degenerate_hits(tmp_path)
    events: list = []
    result = tools_pipeline.emit_plugin(
        hits_path=str(hits_path), reference_path=str(ref_path), name="filler",
        output_dir=str(tmp_path / "out"),
        on_progress=(lambda *a, **k: events.append(k)) if hooked else None)
    assert [d["code"] for d in result["diagnostics"]] == ["vol3_recipe.degenerate_anchor"]


def test_emit_plugin_cli_prints_the_diagnostic(tmp_path, capsys):
    import argparse

    from memdiver.cli.pipeline import _cmd_emit_plugin

    _, _, hits_path, ref_path = _degenerate_hits(tmp_path)
    args = argparse.Namespace(
        hit=str(hits_path), reference=str(ref_path), name="filler",
        output=str(tmp_path / "filler.py"), description=None, hit_index=0,
        variance_threshold=None, key_file=None, passphrase=None, kem_key_file=None)
    assert _cmd_emit_plugin(args) == 0
    assert "warning [vol3_recipe.degenerate_anchor]" in capsys.readouterr().err


# -- vol3_subproc + scaffold + deprecation -------------------------------------------

def test_plugin_module_name_picks_the_plugin_class_of_a_v2_plugin(tmp_path):
    """A recipe-v2 plugin defines ``EntropyCapReached`` (and more) before its plugin."""
    from memdiver.engine.vol3_emit import emit_plugin_for_hit
    from memdiver.engine.vol3_subproc import plugin_module_name

    ref, hit, _ = synth_hit()
    path = emit_plugin_for_hit(hit, ref, "SubprocProbe", tmp_path / "subproc_probe.py")
    assert path.read_text().index("class EntropyCapReached") < path.read_text().index(
        "class SubprocProbe")
    assert plugin_module_name(path) == "subproc_probe.SubprocProbe"


def test_plugin_module_name_falls_back_to_the_first_class(tmp_path):
    from memdiver.engine.vol3_subproc import plugin_module_name

    path = tmp_path / "bare.py"
    path.write_text("class First(object):\n    pass\n\nclass Second(Base):\n    pass\n")
    assert plugin_module_name(path) == "bare.First"


@pytest.mark.parametrize("name", ["my plugin", "9lives", "a-b_c", "x"])
def test_scaffold_camel_class_name_matches_the_v1_rule(name):
    from memdiver.app.tools_vol3_dev import _camel_class_name
    from memdiver.architect.volatility3_exporter import _sanitize_class_name

    assert _camel_class_name(name) == _sanitize_class_name(name)


def test_v1_entry_points_warn_deprecated():
    from memdiver.architect.volatility3_exporter import Volatility3Exporter

    with pytest.warns(DeprecationWarning, match="recipe_from_pattern"):
        Volatility3Exporter.export(dict(PATTERN))


def test_migrated_callers_do_not_warn(tmp_path):
    from memdiver.app.export_service import _render_content
    from memdiver.engine.vol3_emit import emit_plugin_for_hit

    ref, hit, _ = synth_hit()
    with warnings.catch_warnings():
        warnings.simplefilter("error", DeprecationWarning)
        _render_content(dict(PATTERN), "volatility3", key_offset=16, key_length=16)
        emit_plugin_for_hit(hit, ref, "Quiet", tmp_path / "Quiet.py")
