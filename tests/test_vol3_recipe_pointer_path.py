"""The ``pointer_path`` locator: recipe validation, template locator, synthesis choice.

* the recipe accepts a ``pointer_path`` locator and refuses malformed paths;
* the rendered plugin stays stdlib + volatility3 and Python-3.8 clean;
* the template follows a path over a fake process layer, labels the row, and
  STOPS when a hop lands outside an anonymous mapping or in unmapped memory;
* ``app.vol3_synth_locator.choose_recipe``: auto falls back to the pointer
  path only for sibling process sources, an explicit pointer_path falls back
  to the anchor with a diagnostic, both failing raise the anchor's error;
* every surface forwards ``locator`` / ``key_label``.
"""

from __future__ import annotations

import hashlib
import json
import struct
import sys
from types import SimpleNamespace

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.app import vol3_synth_locator as loc

pytest.importorskip("volatility3")

KEY = hashlib.sha256(b"pointer path key").digest()
BASE, DATA, HEAP, OTHER = 0x5550_0000_0000, 0x5550_0000_1000, 0x5560_0000_0000, 0x7f00_0000_0000
PATH = {"label": "enc_c2s", "module": "sshd", "build_id": None, "root_offset": 0x1010,
        "hops": [0x18], "final_offset": 0x8, "path": "sshd+0x1010 -> +0x18 -> key+0x8"}


def _recipe(paths=(PATH,), with_entropy=False):
    locators = [vr.Locator("pointer_path", {"paths": [dict(p) for p in paths]})]
    if with_entropy:
        locators.append(vr.Locator("entropy", {"threshold": 4.5, "mode": "always",
                                               "step": 1, "max_candidates": 1000}))
    return vr.PluginRecipe(name="memdiver_ptr_synth", class_name="MemDiverSynthPtr",
                           description="pointer path test", locators=tuple(locators),
                           decoder=vr.Decoder(0, 32), oracle=None)


def _plugin_module(recipe):
    from memdiver.engine.vol3_verify import load_plugin_class

    cls = load_plugin_class(vr.render(recipe), "memdiver_ptr_%d" % id(recipe))
    return cls, sys.modules[cls.__module__]


class _Layer:
    """Byte segments; anything else raises InvalidAddressException."""

    def __init__(self, segments):
        self.segments = segments

    def read(self, offset, length, pad=False):
        from volatility3.framework import exceptions

        for start, data in self.segments.items():
            if start <= offset and offset + length <= start + len(data):
                return bytes(data[offset - start:offset - start + length])
        raise exceptions.InvalidAddressException("fake", offset, "unmapped")


def _process(obj_ptr=HEAP + 0x100):
    """sshd (header + data) and a heap: data+0x10 -> obj (+0x18) -> buffer, key at +0x8."""
    data, heap = bytearray(0x1000), bytearray(0x1000)
    data[0x10:0x18] = struct.pack("<Q", obj_ptr)
    heap[0x118:0x120] = struct.pack("<Q", HEAP + 0x400)
    heap[0x408:0x428] = KEY
    maps = [(BASE, BASE + 0x1000, "/usr/sbin/sshd", True),
            (DATA, DATA + 0x1000, "/usr/sbin/sshd", True),
            (HEAP, HEAP + 0x1000, "[heap]", False),
            (OTHER, OTHER + 0x1000, "/usr/lib/libc.so.6", True)]
    return _Layer({BASE: bytes(0x1000), DATA: data, HEAP: heap,
                   OTHER: bytes(0x1000)}), maps


def _locate(recipe, layer, maps):
    cls, module = _plugin_module(recipe)
    plugin = cls.__new__(cls)
    plugin._context = SimpleNamespace(layers={"proc": layer})
    plugin._layer_maps = {"proc": maps}
    candidates, stats = {}, {"hits": 0}
    plugin._pointer_path_locator("proc", recipe.locators[0].params, candidates, stats)
    return candidates, stats, plugin


# -- recipe ---------------------------------------------------------------------------

def test_pointer_path_is_an_implemented_locator_and_round_trips():
    recipe = _recipe()
    assert recipe.locators[0].implemented
    assert vr.PluginRecipe.from_json(recipe.to_json()).to_dict() == recipe.to_dict()


@pytest.mark.parametrize("bad", [
    {"paths": []}, {"paths": [dict(PATH, module="")]}, {"paths": [dict(PATH, label=None)]},
    {"paths": [dict(PATH, hops=["0x18"])]}, {"paths": [dict(PATH, root_offset=True)]}])
def test_malformed_pointer_paths_are_refused(bad):
    recipe = vr.PluginRecipe(name="x_y", class_name="XY", description="",
                             locators=(vr.Locator("pointer_path", bad),),
                             decoder=vr.Decoder(0, 32))
    with pytest.raises(vr.RecipeError):
        vr.render(recipe)


def test_rendered_plugin_is_stdlib_volatility3_and_py38_clean():
    from tests.test_vol3plugins_import_rules import py38_violations

    source = vr.render(_recipe())
    assert py38_violations(source) == []
    _cls, module = _plugin_module(_recipe())
    assert "pointer_path" in module.IMPLEMENTED_LOCATORS


# -- template locator -------------------------------------------------------------------

def test_the_template_follows_the_path_and_labels_the_candidate():
    layer, maps = _process()
    candidates, stats, _plugin = _locate(_recipe(), layer, maps)
    assert [c.key for c in candidates.values()] == [KEY] and stats["hits"] == 1
    candidate = next(iter(candidates.values()))
    assert candidate.labels == ["enc_c2s"] and candidate.locators == ["pointer_path"]
    assert candidate.sites[0][0] == HEAP + 0x408


def test_a_hop_into_unmapped_memory_stops_the_path():
    layer, maps = _process(obj_ptr=0x1234_0000_0000)  # nothing is mapped there
    candidates, stats, _plugin = _locate(_recipe(), layer, maps)
    assert candidates == {} and stats["stopped"] == 1


def test_a_hop_into_a_file_mapping_stops_the_path():
    layer, maps = _process(obj_ptr=OTHER + 0x10)
    candidates, stats, _plugin = _locate(_recipe(), layer, maps)
    assert candidates == {} and stats["stopped"] == 1


def test_an_unknown_module_yields_nothing():
    layer, maps = _process()
    candidates, _stats, _ = _locate(_recipe([dict(PATH, module="dropbear")]), layer, maps)
    assert candidates == {}


def test_a_different_readable_build_id_skips_the_module(monkeypatch):
    layer, maps = _process()
    cls, module = _plugin_module(_recipe())
    monkeypatch.setattr(module, "elf_build_id", lambda read, base: "bb")
    plugin = cls.__new__(cls)
    plugin._context = SimpleNamespace(layers={"proc": layer})
    plugin._layer_maps = {"proc": maps}
    stats = {}
    params = {"paths": [dict(PATH, build_id="aa")]}
    assert plugin._path_bases(layer, maps, params["paths"][0], stats) == []
    assert stats == {"build_id_mismatch": 1}
    assert plugin._path_bases(layer, maps, dict(PATH, build_id="bb"), {}) == [BASE]


def test_follow_and_mapping_helpers():
    _cls, module = _plugin_module(_recipe())
    maps = [(0x1000, 0x2000, "/bin/a", True), (0x3000, 0x4000, "", False)]
    assert module.module_bases(maps + [(0x500, 0x600, "/other/a", True)], "a") == {
        "/bin/a": 0x1000, "/other/a": 0x500}
    assert [module.mapping_kind(maps, a) for a in (0x1000, 0x3fff, 0x4000)] == [
        "file", "anon", None]
    memory = {0x1010: 0x3000, 0x3018: 0x3100}

    def kind_of(address):
        return module.mapping_kind(maps, address)
    path = {"root_offset": 0x10, "hops": [0x18], "final_offset": 4}
    assert module.follow_pointer_path(memory.get, kind_of, 0x1000, path) == (0x3104, None)
    assert module.follow_pointer_path(memory.get, kind_of, 0x9000, path) == (
        None, "root_unmapped")
    assert module.follow_pointer_path({0x1010: 0x3000}.get, kind_of, 0x1000, path) == (
        None, "unreadable")


def test_elf_build_id_parser_reads_the_gnu_note():
    _cls, module = _plugin_module(_recipe())
    note = struct.pack("<III", 4, 4, 3) + b"GNU\0" + b"\xde\xad\xbe\xef"
    header = bytearray(0x200)
    header[:6] = b"\x7fELF\x02\x01"
    header[32:40] = struct.pack("<Q", 64)
    header[54:58] = struct.pack("<HH", 56, 1)
    header[64:64 + 56] = struct.pack("<IIQQQQQQ", 4, 4, 0x100, 0x100, 0x100, len(note),
                                     len(note), 4)
    header[0x100:0x100 + len(note)] = note
    blob = bytes(header)

    def read(address, length):
        offset = address - 0x4000
        return blob[offset:offset + length] if 0 <= offset <= len(blob) - length else None
    assert module.elf_build_id(read, 0x4000) == "deadbeef"
    assert module.elf_build_id(lambda a, n: None, 0x4000) is None


def test_slice_mappings_come_from_the_msl_region_map():
    cls, _module = _plugin_module(_recipe())
    region = SimpleNamespace(start=0x1000, end=0x2000, path="/bin/a")
    anon = SimpleNamespace(start=0x3000, end=0x4000, path="")
    layer = SimpleNamespace(region_map=lambda: [region, anon])
    assert cls._slice_mappings(layer) == [(0x1000, 0x2000, "/bin/a", True),
                                          (0x3000, 0x4000, "", False)]
    assert cls._slice_mappings(object()) == []



def test_slice_mappings_take_file_backed_from_the_region_type():
    """An image-extracted ``.msl`` names its heap/anon regions: the type decides, not the path."""
    from memdiver.msl.enums import RegionType

    cls, module = _plugin_module(_recipe())
    rows = [SimpleNamespace(start=0x1000 * (i + 1), end=0x1000 * (i + 2), path=path,
                            region_type=int(kind))
            for i, (path, kind) in enumerate([
                ("/usr/bin/sshd", RegionType.IMAGE), ("/etc/x", RegionType.MAPPED_FILE),
                ("[heap]", RegionType.HEAP), ("Anonymous Mapping", RegionType.ANONYMOUS),
                ("[stack]", RegionType.STACK), ("/odd", RegionType.UNKNOWN)])]
    maps = cls._slice_mappings(SimpleNamespace(region_map=lambda: rows))
    assert [m[3] for m in maps] == [True, True, False, False, False, True]
    assert module.mapping_kind(maps, 0x3800) == "anon"  # [heap] is a pointer target
    assert set(module.MSL_FILE_REGION_TYPES) == {int(RegionType.IMAGE),
                                                 int(RegionType.MAPPED_FILE)}
    assert module.MSL_REGION_UNKNOWN == int(RegionType.UNKNOWN)

def test_over_a_flat_buffer_the_locator_is_skipped_and_entropy_still_finds_the_key():
    from memdiver.engine.vol3_verify import run_rows_over_buffer

    data = bytearray(0x8000)
    data[0x2000:0x2020] = KEY
    rows = run_rows_over_buffer(vr.render(_recipe(with_entropy=True)), bytes(data),
                                extra_config={"show_unverified": True})
    mine = [r for r in rows if r["KeyHex"] == KEY.hex()]
    assert mine and "via entropy" in mine[0]["Detail"] and "path " not in mine[0]["Detail"]


def test_rows_name_the_path_label_in_detail():
    layer, maps = _process()
    candidates, _stats, plugin = _locate(_recipe(), layer, maps)
    next(iter(candidates.values())).scope = "process:7"
    rows = type(plugin)._rows(SimpleNamespace(config={}), candidates)
    assert rows[0][7] == "via pointer_path; path enc_c2s" and rows[0][8] == "process:7"


# -- synthesis choice ---------------------------------------------------------------------

def _built(tag):
    return lambda: (tag, {"diagnostics": []})


def _fails(exc):
    def build():
        raise exc
    return build


def test_auto_uses_the_anchor_when_it_works():
    assert loc.choose_recipe("auto", _built("anchor"), _fails(AssertionError()),
                             lambda: True)[0] == "anchor"


def test_auto_falls_back_to_the_pointer_path_for_siblings_and_says_why():
    recipe, extras = loc.choose_recipe("auto", _fails(vr.RecipeError("too few static bytes")),
                                       _built("pointer"), lambda: True)
    assert recipe == "pointer"
    (diag,) = extras["diagnostics"]
    assert diag["code"] == loc.POINTER_PATH_CHOSEN_CODE and "too few static" in diag["message"]


def test_auto_without_siblings_raises_the_anchor_error():
    with pytest.raises(vr.RecipeError, match="too few"):
        loc.choose_recipe("auto", _fails(vr.RecipeError("too few")), _built("pointer"),
                          lambda: False)


def test_auto_with_both_failing_keeps_the_anchor_error_class_and_both_reasons():
    with pytest.raises(vr.HighEntropyContextError) as info:
        loc.choose_recipe("auto", _fails(vr.HighEntropyContextError("adjacent secret")),
                          _fails(vr.NoPointerPathError("different paths")), lambda: True)
    assert "adjacent secret" in str(info.value) and "different paths" in str(info.value)


def test_explicit_pointer_path_falls_back_to_the_anchor_with_a_warning():
    recipe, extras = loc.choose_recipe("pointer_path", _built("anchor"),
                                       _fails(vr.NoPointerPathError("no common path")),
                                       lambda: True)
    assert recipe == "anchor"
    assert extras["diagnostics"][0]["code"] == loc.POINTER_PATH_FALLBACK_CODE
    assert "no common path" in extras["diagnostics"][0]["message"]


def test_explicit_anchor_never_tries_pointer_paths():
    with pytest.raises(vr.RecipeError):
        loc.choose_recipe("anchor_regex", _fails(vr.RecipeError("x")),
                          _built("pointer"), lambda: True)


def test_an_unknown_locator_is_refused_before_any_dump_is_opened(tmp_path):
    from memdiver.app.vol3_synth import preflight_synthesize_vol3_plugin
    from memdiver.core.service_errors import CapabilityError

    with pytest.raises(CapabilityError) as info:
        preflight_synthesize_vol3_plugin(dump_paths=[str(tmp_path / "missing.msl")],
                                         key_hex="00" * 32, oracle_kind="derived-state",
                                         locator="yara")
    assert info.value.code == "synth.vol3_plugin.unknown_locator"


def test_recipe_from_pointer_paths_refuses_flat_dumps(tmp_path):
    dump = tmp_path / "flat.bin"
    dump.write_bytes(bytes(0x100) + KEY + bytes(0x100))
    with pytest.raises(vr.NoPointerPathError, match="VMA listing"):
        vr.recipe_from_pointer_paths([str(dump)], KEY.hex(), oracle_kind="derived-state")


def test_the_flat_refusal_names_every_qualifying_input_and_a_moduleless_minidump(
        tmp_path, monkeypatch):
    """Minidump ``.msl`` with a module list qualify (refusal text says so); one imported
    without a module list is named as such."""
    import contextlib

    from memdiver.core import module_relative
    from memdiver.msl import source_format

    flat = SimpleNamespace(format_name="msl", get_reader=lambda: "reader")
    monkeypatch.setattr(module_relative, "alignment_vmas", lambda source: None)
    monkeypatch.setattr(module_relative, "process_vmas", lambda source: None)
    monkeypatch.setattr(source_format, "reader_is_minidump_import", lambda reader: True)
    with pytest.raises(vr.NoPointerPathError) as info:
        with contextlib.ExitStack() as stack:
            vr._open_pointer_sources(stack, [str(tmp_path / "old.msl")], None,
                                     lambda path, **_kw: contextlib.nullcontext(flat))
    text = str(info.value)
    assert "minidump .msl with a module list" in text and "image-extracted .msl" in text
    assert "old.msl (a minidump .msl without a module list)" in text


def test_proven_full_image_rows_carry_the_path_label():
    from memdiver.app.vol3_synth import _synth_rows_proven

    rows = [{"KeyOffset": 1, "PatternOffset": 1, "Proven": "oracle:derived-state",
             "KeyHex": KEY.hex(), "Detail": "via pointer_path; path enc_c2s; derived-state:aes"},
            {"KeyOffset": 2, "PatternOffset": 2, "Proven": "oracle:derived-state",
             "KeyHex": KEY.hex(), "Detail": "via entropy; derived-state:aes"}]
    hits = _synth_rows_proven(rows, "derived-state", KEY)
    assert hits[0]["label"] == "enc_c2s" and "label" not in hits[1]


# -- surfaces -----------------------------------------------------------------------------

def test_cli_forwards_locator_and_key_label(monkeypatch, capsys):
    from memdiver.app import tools_pipeline
    from memdiver.cli import _build_parser, _cmd_vol3

    seen = {}
    monkeypatch.setattr(tools_pipeline, "synthesize_vol3_plugin",
                        lambda **kw: seen.update(kw) or {"proven": True, "proven_hits": 0,
                                                         "verdicts": [], "diagnostics": []})
    _cmd_vol3(_build_parser().parse_args(
        ["vol3", "synthesize", "d", "--name", "n", "--oracle-kind", "k", "--key-hex", "11",
         "--locator", "pointer_path", "--key-label", "enc_c2s"]))
    assert (seen["locator"], seen["key_label"]) == ("pointer_path", "enc_c2s")


def test_rest_forwards_locator_and_key_label():
    from memdiver.api.routers.vol3 import SynthesizeRequest, _synth_kwargs

    req = SynthesizeRequest(dump_paths=["d"], name="n", oracle_kind="k", secret_hex="11",
                            locator="pointer_path", key_label="mac_s2c")
    kwargs = _synth_kwargs(req)
    assert (kwargs["locator"], kwargs["key_label"]) == ("pointer_path", "mac_s2c")
    assert _synth_kwargs(SynthesizeRequest(dump_paths=["d"], name="n", oracle_kind="k",
                                           secret_hex="11"))["locator"] == "auto"


def test_mcp_tool_exposes_locator_and_key_label():
    import inspect

    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    server = create_server()
    tools = {t.name: t for t in server._tool_manager.list_tools()}
    params = inspect.signature(tools["synthesize_vol3_plugin"].fn).parameters
    assert params["locator"].default == "auto" and params["key_label"].default is None
    assert json.dumps(loc.SYNTH_LOCATORS)
