"""``vol3_recipe.LOCATOR_SPECS`` / ``POINTER_PATH_ROOT_CHECKS`` cannot drift from the template.

The builder declares each locator kind (and pointer-path root) once, in a table; the v2
template (left untouched so plugins stay byte-identical) keeps its own literal
``IMPLEMENTED_LOCATORS`` and its own ``if/elif`` dispatch. These tests parse the template
TEXT and compare, so adding a kind on one side only fails here.
"""

from __future__ import annotations

import ast
import re

import pytest

from memdiver.architect import vol3_recipe as vr

TEMPLATE = vr.TEMPLATE_PATH.read_text(encoding="utf-8")
THREAD_FRAGMENT = vr.THREAD_TEMPLATE_PATH.read_text(encoding="utf-8")


def _template_implemented_locators() -> tuple:
    match = re.search(r"^IMPLEMENTED_LOCATORS = (\(.*\))$", TEMPLATE, re.MULTILINE)
    assert match, "template lost its IMPLEMENTED_LOCATORS line"
    return ast.literal_eval(match.group(1))


def test_table_kinds_equal_the_templates_implemented_locators():
    assert vr.IMPLEMENTED_LOCATORS == _template_implemented_locators()


def test_template_dispatches_exactly_the_implemented_kinds():
    dispatched = set(re.findall(r'locator\["kind"\] == "(\w+)"', TEMPLATE))
    assert dispatched == set(vr.IMPLEMENTED_LOCATORS)


def test_reserved_kinds_are_known_but_not_implemented():
    assert set(vr.RESERVED_LOCATORS).isdisjoint(vr.IMPLEMENTED_LOCATORS)
    assert set(vr.LOCATOR_SPECS) == set(vr.IMPLEMENTED_LOCATORS + vr.RESERVED_LOCATORS)
    for kind in vr.RESERVED_LOCATORS:
        assert not vr.Locator(kind).implemented


@pytest.mark.parametrize("kind", vr.IMPLEMENTED_LOCATORS)
def test_every_declared_param_is_read_by_the_template(kind):
    missing = [p for p in vr.LOCATOR_SPECS[kind].params if f'"{p}"' not in TEMPLATE]
    assert not missing, f"{kind}: params not read by the template: {missing}"


def test_only_anchor_regex_is_an_anchor():
    assert [k for k, s in vr.LOCATOR_SPECS.items() if s.anchor] == ["anchor_regex"]


def test_root_table_equals_the_roots_the_template_dispatches():
    text = TEMPLATE + THREAD_FRAGMENT + vr._THREAD_DISPATCH
    roots = set()
    for default, compared in re.findall(
            r'path\.get\("root"(?:, "(\w+)")?\) [!=]= "(\w+)"', text):
        roots.update(r for r in (default, compared) if r)
    assert roots == set(vr.POINTER_PATH_ROOTS)
    assert vr.POINTER_PATH_ROOTS == ("module", "value", "thread")


def test_engine_root_names_are_table_keys():
    from memdiver.engine import pointer_paths

    assert pointer_paths.ROOT_THREAD in vr.POINTER_PATH_ROOT_CHECKS


def _pointer_recipe(paths):
    return vr.PluginRecipe(
        name="t", class_name="T", description="",
        locators=(vr.Locator("pointer_path", {"paths": paths}),),
        decoder=vr.Decoder(0, 32))


@pytest.mark.parametrize("path, message", [
    ({"root": "bogus", "label": "k", "root_offset": 0, "final_offset": 0},
     "needs 'module' and 'label'"),
    ({"root": "bogus", "module": "m", "label": "k", "root_offset": 0, "final_offset": 0},
     "root must be one of ('module', 'value', 'thread')"),
    ({"root": "value", "module": "m", "label": "k", "root_offset": 0, "final_offset": 0},
     "a value root needs an integer value_offset"),
    ("not-a-dict", "needs 'module' and 'label'"),
])
def test_root_dispatch_keeps_the_check_order(path, message):
    with pytest.raises(vr.RecipeError, match=re.escape(message)):
        vr.render(_pointer_recipe([path]))


def test_anchor_checked_before_pointer_path_whatever_the_locator_order():
    recipe = vr.PluginRecipe(
        name="t", class_name="T", description="",
        locators=(vr.Locator("pointer_path", {"paths": []}),
                  vr.Locator("anchor_regex", {"pattern": "?? ??"})),
        decoder=vr.Decoder(0, 2))
    with pytest.raises(vr.RecipeError, match="no static byte"):
        vr.render(recipe)


def test_candidate_key_lengths_come_from_the_table():
    recipe = vr.PluginRecipe(
        name="t", class_name="T", description="",
        locators=(vr.Locator("anchor_regex", {"pattern": "aa ?? ??", "key_length": 2,
                                              "key_offset": 1}),
                  vr.Locator("entropy", {}),
                  vr.Locator("pointer_path", {"paths": [{"key_length": 48}, {}]})),
        decoder=vr.Decoder(1, 1))
    assert vr._candidate_key_lengths(recipe) == (1, 2, 48)
