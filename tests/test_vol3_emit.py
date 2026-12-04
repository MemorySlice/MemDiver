"""Tests for engine.vol3_emit — vol3 plugin emission from hits."""

import ast
import json

import pytest
import yara

from memdiver.engine.vol3_emit import emit_plugin_for_hit, emit_plugin_from_hits_file
from tests._emit_pins import embedded_recipe, emitted_requirements, synth_hit


def _embedded_yara_meta(plugin_source: str) -> dict:
    """Read and compile the embedded YARA rule and return its metadata.

    Use Python's syntax tree to extract the original rule string.
    """
    tree = ast.parse(plugin_source)
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        targets = [t.id for t in node.targets if isinstance(t, ast.Name)]
        if "YARA_RULE" in targets and isinstance(node.value, ast.Constant):
            rules = list(yara.compile(source=node.value.value))
            assert len(rules) == 1, f"expected one rule, got {len(rules)}"
            return dict(rules[0].meta)
    raise AssertionError("generated plugin has no YARA_RULE string assignment")


#: The synthetic hit builder now lives in ``tests/_emit_pins.py`` so
#: ``tests/test_vol3_emit_golden.py`` reuses the exact same construction (and so
#: it derives its neighborhood from ``DEFAULT_NEIGHBORHOOD_PAD`` instead of the
#: local ``64`` literal it used to hardcode, which meant a pad change left the
#: ``PATTERN_LENGTH = 160`` / ``KEY_OFFSET = 64`` assertions below green).
_synth_hit = synth_hit


def test_emit_for_hit_writes_parseable_plugin(tmp_path):
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py")
    src = out.read_text()
    ast.parse(src)
    assert "interfaces.plugins.PluginInterface" in src
    assert "YARA_RULE" in src
    assert "PATTERN_LENGTH = 160" in src


def test_emit_includes_key_offset_and_length(tmp_path):
    """Check the key locator in both generated plugin formats.

    The v2 recipe contains the locator. The v1 plugin declares
    offset and length as constants.
    """
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py")
    decoder = embedded_recipe(out.read_text())["decoder"]
    assert (decoder["key_offset"], decoder["key_length"]) == (64, 32)
    v1 = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "v1.py", template="v1")
    assert "KEY_OFFSET = 64" in v1.read_text()
    assert "KEY_LENGTH = 32" in v1.read_text()


def test_emit_yara_rule_carries_key_locator_metas(tmp_path):
    """Include the key offset and length in the embedded YARA rule.

    ``emit_plugin_for_hit`` knows the key's position exactly (the hit is what
    defined the neighborhood window), so the rule it emits must be
    indistinguishable from one exported through ``app.export_service`` --
    otherwise the same detector scores differently depending on the surface
    that emitted it (``engine.yara_scan`` lifts these metas into
    ``Match.key_offset``/``key_length``).
    """
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py")
    meta = _embedded_yara_meta(out.read_text())
    # key_offset is relative to the pattern window start: hit 256 - nb 192.
    assert meta["key_offset"] == 64
    assert meta["key_length"] == 32


def test_emit_yara_key_locator_agrees_with_plugin_constants(tmp_path):
    """The YARA metas and the plugin's key locator must not diverge (H13: the v2
    locator is the recipe decoder; v1 still states it as KEY_OFFSET/KEY_LENGTH)."""
    ref, hit, _ = _synth_hit(key_offset=512, key_length=16)
    src = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py").read_text()
    meta = _embedded_yara_meta(src)
    decoder = embedded_recipe(src)["decoder"]
    assert (decoder["key_offset"], decoder["key_length"]) == (
        meta["key_offset"], meta["key_length"])
    v1 = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "v1.py",
                             template="v1").read_text()
    meta = _embedded_yara_meta(v1)
    assert f"KEY_OFFSET = {meta['key_offset']}" in v1
    assert f"KEY_LENGTH = {meta['key_length']}" in v1


def test_emit_includes_vtypes(tmp_path):
    """Check that the v1 plugin embeds the key field in its VTYPES dictionary.

    The v2 template uses a separate inferred-fields artifact.
    """
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py", template="v1")
    src = out.read_text()
    assert "VTYPES = " in src
    assert "'key'" in src
    v2 = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "v2.py").read_text()
    assert "VTYPES = " not in v2


def test_emit_pid_is_an_optional_int_requirement(tmp_path):
    """Check the v1 PID requirement by its own AST declaration.

    It is an optional integer. Inspecting the declaration keeps the
    primary layer's required flag separate.
    """
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py", template="v1")
    reqs = emitted_requirements(out.read_text())

    # H13: pinned on the explicit v1 template (the v2 default's ``--pid`` is an
    # optional LIST, pinned in test_emit_requirement_map_is_pinned).
    assert "pid" in reqs, sorted(reqs)
    assert reqs["pid"]["kind"] == "Int"
    assert reqs["pid"]["optional"] is True
    # An explicit ``default=None``: the plugin's ``run()`` branches on
    # ``pid is not None``, so the default is part of the contract.
    assert reqs["pid"]["has_default"] is True
    assert reqs["pid"]["default"] is None
    # The claim the old test *thought* it was making, stated where it is true.
    assert reqs["primary"]["optional"] is False


def test_emit_requirement_map_is_pinned(tmp_path):
    """Check every declared requirement in the generated v1 and v2 plugins.

    In v1, the optional kernel requirement permits flat-dump scans.
    Volatility can fill it when the image has kernel symbols. The
    ``virtual`` option selects the configured translation layer. The
    default scan uses the lowest layer.
    """
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py", template="v1")
    reqs = emitted_requirements(out.read_text())

    assert list(reqs) == [
        "primary", "symbols", "kernel", "pid", "full_scan", "virtual",
    ]
    assert reqs == {
        "primary": {
            "kind": "TranslationLayer", "optional": False,
            "has_default": False, "default": None,
        },
        "symbols": {
            "kind": "SymbolTable", "optional": True,
            "has_default": False, "default": None,
        },
        "kernel": {
            "kind": "Module", "optional": True,
            "has_default": False, "default": None,
        },
        "pid": {
            "kind": "Int", "optional": True,
            "has_default": True, "default": None,
        },
        "full_scan": {
            "kind": "Boolean", "optional": True,
            "has_default": True, "default": False,
        },
        "virtual": {
            "kind": "Boolean", "optional": True,
            "has_default": True, "default": False,
        },
    }
    v2 = emitted_requirements(
        emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "v2.py").read_text())
    optional_list = {"kind": "List", "optional": True, "has_default": False, "default": None}
    optional_string = {"kind": "String", "optional": True, "has_default": False,
                       "default": None}
    off = {"kind": "Boolean", "optional": True, "has_default": True, "default": False}
    assert v2 == {
        "kernel": {"kind": "Module", "optional": True, "has_default": False, "default": None},
        "primary": {"kind": "PrimaryOrKernelLayer", "optional": None,
                    "has_default": False, "default": None},
        "pid": optional_list, "comm": optional_list,
        "oracle_sample": optional_string, "oracle_param": optional_list,
        "oracle_budget": optional_string,
        "exhaustive": off, "show_unverified": off,
        "view": {"kind": "Choice", "optional": True, "has_default": False, "default": None},
        "details": off, "export": off,
        "export_path": optional_string,
    }


def test_emit_output_columns_show_key(tmp_path):
    """Output columns should reference KeyOffset, KeyHex, KeyLength — not pattern length."""
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py")
    src = out.read_text()
    assert "KeyOffset" in src
    assert "KeyHex" in src
    assert "KeyLength" in src
    assert "KeyEntropy" in src
    assert "PatternOffset" in src


def test_emit_wildcards_the_key_region(tmp_path):
    ref, hit, _ = _synth_hit()
    out = emit_plugin_for_hit(hit, ref, "TestKey", tmp_path / "plugin.py")
    src = out.read_text()
    # The YARA_RULE r'''...''' block should contain ?? wildcards for the
    # volatile middle 32 bytes (pattern_generator represents volatile
    # bytes as `??`).
    assert "??" in src


def test_all_volatile_neighborhood_raises(tmp_path):
    ref = b"\x00" * 1024
    hit = {
        "offset": 256, "length": 32,
        "neighborhood_start": 192,
        "neighborhood_variance": [15000.0] * 160,
    }
    with pytest.raises(RuntimeError, match="insufficient static"):
        emit_plugin_for_hit(hit, ref, "AllVolatile", tmp_path / "bad.py")


def test_empty_neighborhood_raises(tmp_path):
    ref = b"\x00" * 1024
    hit = {
        "offset": 256, "length": 32,
        "neighborhood_start": 192,
        "neighborhood_variance": [],
    }
    with pytest.raises(ValueError, match="no neighborhood"):
        emit_plugin_for_hit(hit, ref, "Empty", tmp_path / "empty.py")


def test_neighborhood_exceeding_dump_raises(tmp_path):
    ref = b"\x00" * 128
    hit = {
        "offset": 100, "length": 32,
        "neighborhood_start": 0,
        "neighborhood_variance": [100.0] * 200,
    }
    with pytest.raises(ValueError, match="exceeds reference"):
        emit_plugin_for_hit(hit, ref, "TooBig", tmp_path / "big.py")


def test_emit_from_hits_file(tmp_path):
    ref, hit, _ = _synth_hit()
    hits_path = tmp_path / "hits.json"
    hits_path.write_text(json.dumps({"hits": [hit]}))
    out = emit_plugin_from_hits_file(hits_path, ref, "FromFile", tmp_path / "plugin.py")
    assert out.exists()
    ast.parse(out.read_text())


def test_emit_from_empty_hits_file_raises(tmp_path):
    hits_path = tmp_path / "empty.json"
    hits_path.write_text(json.dumps({"hits": []}))
    with pytest.raises(ValueError, match="no hits"):
        emit_plugin_from_hits_file(hits_path, b"\x00" * 100, "Empty", tmp_path / "x.py")


def test_hit_index_out_of_range_raises(tmp_path):
    ref, hit, _ = _synth_hit()
    hits_path = tmp_path / "hits.json"
    hits_path.write_text(json.dumps({"hits": [hit]}))
    with pytest.raises(ValueError, match="hit 5"):
        emit_plugin_from_hits_file(
            hits_path, ref, "Idx", tmp_path / "x.py", hit_index=5
        )
