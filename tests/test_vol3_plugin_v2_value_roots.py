"""The recipe-v2 template's per-label fallbacks: value-rooted pointer paths and labelled anchors.

* ``root: value``: every pointer-aligned occurrence of ``module base + value_offset`` in
  ANONYMOUS memory is a root (``slot = tag + root_offset``); an unaligned copy, a copy in a
  file mapping and a different build-id are not; the walk is capped;
* an ``anchor_regex`` locator with ``labels`` / ``key_length`` cuts that many key bytes and
  labels its candidates, so the label's oracle chain judges them (rows say ``path <label>``).
"""

from __future__ import annotations

import struct

import pytest

from memdiver.architect import vol3_recipe as vr
from memdiver.vol3plugins.linux.secrets import aes
from tests.test_vol3_plugin_v2_multikey import BASE, DERIVED_AES, HEAP, _plugin, _ProcLayer

pytest.importorskip("volatility3")

KEY = bytes(range(0xA0, 0xC0))
TAG_OFFSET = 0x40       # module-relative, in the r-- first page
OBJ, KEY_AT = 0x2000, 0x100


def _value_path(**over):
    path = {"label": "enc_1", "root": "value", "module": "app", "build_id": None,
            "value_offset": TAG_OFFSET, "root_offset": 8, "hops": [], "final_offset": 0,
            "key_length": 32, "path": "[app+0x40]@T+0x8 -> key+0x0"}
    path.update(over)
    return path


def _recipe(paths):
    return vr.PluginRecipe(
        name="memdiver_value_roots", class_name="MemDiverSynthValueRoots", description="t",
        locators=(vr.Locator("pointer_path", {"paths": paths}),), decoder=vr.Decoder(0, 32),
        oracle=DERIVED_AES, label_oracles={"enc_1": (DERIVED_AES,)})


def _process(extra_tags=()):
    """A type-tagged heap object [tag][ptr -> key]; *extra_tags*: heap offsets of more tags."""
    heap, data = bytearray(0x4000), bytearray(0x1000)
    tag = BASE + TAG_OFFSET
    heap[OBJ:OBJ + 16] = struct.pack("<QQ", tag, HEAP + KEY_AT)
    heap[KEY_AT:KEY_AT + 32] = KEY
    for at in extra_tags:
        heap[at:at + 8] = struct.pack("<Q", tag)
    data[0x10:0x18] = struct.pack("<Q", tag)  # a copy in the module's data: not a root
    maps = [(BASE, BASE + 0x1000, "/opt/app", True),
            (BASE + 0x1000, BASE + 0x2000, "/opt/app", True), (HEAP, HEAP + 0x4000, "[heap]", False)]
    return _ProcLayer({BASE: bytes(0x1000), BASE + 0x1000: bytes(data), HEAP: bytes(heap)}), maps


def _locate(paths, extra_tags=()):
    layer, maps = _process(extra_tags)
    recipe = _recipe(paths)
    plugin, module = _plugin(recipe, layer, maps)
    candidates, stats = {}, {}
    plugin._pointer_path_locator("proc", recipe.locators[0].params, candidates, stats)
    return candidates, stats, module


def test_a_value_root_reaches_the_key_from_its_type_tag():
    candidates, stats, _module = _locate([_value_path()])
    assert [c.key for c in candidates.values()] == [KEY] and next(iter(candidates.values())).labels == ["enc_1"]
    assert stats["value_roots"] == 1 and stats["hits"] == 1


def test_unaligned_and_file_backed_tag_copies_are_not_roots():
    candidates, stats, _module = _locate([_value_path()], extra_tags=(0x3003,))
    assert [c.key for c in candidates.values()] == [KEY] and stats["value_roots"] == 1


def test_every_aligned_anonymous_tag_is_followed_up_to_the_cap():
    _candidates, stats, module = _locate([_value_path()], extra_tags=(0x3000, 0x3010))
    assert stats["value_roots"] == 3 and stats["stopped"] == 2  # their next qword is no pointer
    roots = module.find_value_roots([(HEAP, bytes(16) + struct.pack("<Q", 7) * 3)], 7,
                                    lambda _a: "anon", limit=2)
    assert roots == [HEAP + 16, HEAP + 24]


def test_a_module_root_path_is_unchanged_and_a_wrong_root_offset_finds_nothing():
    candidates, _stats, _module = _locate([_value_path(root_offset=0x10)])
    assert candidates == {}
    module_path = _value_path(root="module", root_offset=0x1000 + 0x10)
    del module_path["value_offset"]
    assert _locate([module_path])[1].get("value_roots") is None


ANCHOR_HEADER = bytes([0x4d, 0x44, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06])


def _anchor_recipe(key_length=16, wildcards=16):
    pattern = " ".join("%02x" % b for b in ANCHOR_HEADER) + " ??" * wildcards
    anchor = vr.Locator("anchor_regex", {"pattern": pattern, "static_ratio": 0.33,
                                         "max_hits": 16, "alignment": 1, "key_offset": 8,
                                         "key_length": key_length, "labels": ["enc_1"]})
    return vr.PluginRecipe(
        name="memdiver_labelled_anchor", class_name="MemDiverSynthLabelledAnchor",
        description="t", locators=(anchor,), decoder=vr.Decoder(0, 32), oracle=DERIVED_AES,
        label_oracles={"enc_1": (DERIVED_AES,)})


def test_a_labelled_anchor_cuts_its_own_key_length_and_its_label_proves_it():
    from memdiver.engine.vol3_verify import run_rows_over_buffer

    key = KEY[:16]
    data = bytes(0x200) + ANCHOR_HEADER + key + aes.expand_key(key)[16:] + bytes(0x200)
    rows = run_rows_over_buffer(vr.render(_anchor_recipe()), data)
    row = next(r for r in rows if r["KeyHex"] == key.hex())
    assert row["KeyLength"] == 16 and row["Proven"] == "oracle:derived-state"
    assert "path enc_1" in row["Detail"]


def test_an_anchor_whose_key_overruns_its_pattern_is_refused():
    with pytest.raises(vr.RecipeError, match=r"key \[8, \+24\) lies outside"):
        vr.render(_anchor_recipe(key_length=24, wildcards=16))
