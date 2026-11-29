"""Compare heap policy and view names across interfaces.

* ``heap_policy`` (off / annotate / mask / user_data): owner
  ``engine.candidate_pipeline.HEAP_POLICIES``.
* view modes (raw / vas / va): owner ``core.dump_source.ViewMode``.

Both are re-typed in the CLI, API models, MCP prose, TypeScript and the en
locale. Known drift today is listed in ``KNOWN_GAPS`` (shrink-only).
"""

from __future__ import annotations

import typing

import pytest

from memdiver.app import tools_consensus, tools_heap, tools_keyfinders
from memdiver.cli._shared import HEAP_POLICY_CHOICES
from memdiver.core.dump_source import ViewMode
from memdiver.engine.candidate_pipeline import HEAP_POLICIES
from tests._drift_guard import (
    FRONTEND_SRC,
    assert_gaps,
    cli_choice_sets,
    en_locale,
    iter_cli_actions,
    mcp_tools,
    read_text,
    ts_declaration_tokens,
)

POLICIES = set(HEAP_POLICIES)
VIEWS = set(typing.get_args(ViewMode))

#: ``--view`` options on the byte-view commands that are free-form strings
#: (argparse would accept any word, so a typo only failed deep inside the
#: producer). Empty: locate-key, locate-field-pairs, scan-yara, verify-plugin and
#: export-key-pattern now take ``app.vocabulary.VIEW_MODES`` as choices.
KNOWN_GAPS: set = set()

#: ``--view`` options that are NOT the raw/vas/va byte view (different meaning).
OTHER_MEANING = {
    "image open": "kernel/physical/process image view",
    "vol3 run": ".mdview descriptor path",
    "vol3 check": ".mdview descriptor path",
    "vol3 write-config": ".mdview descriptor path",
    "vol3 source put": ".mdview descriptor path",
    "vol3 fixture put": ".mdview descriptor path",
    "vol3 fixture run": ".mdview descriptor path",
}

#: Commands whose view is legitimately a strict subset.
SUBSET_VIEWS = {"inspect page-states": {"va", "vas"}}


# -- heap policy ------------------------------------------------------------------


def test_policy_python_copies_equal_owner():
    assert tuple(tools_keyfinders.HEAP_POLICIES) == tuple(HEAP_POLICIES)
    assert tuple(HEAP_POLICY_CHOICES) == tuple(HEAP_POLICIES)


def test_every_cli_heap_policy_option_equals_owner():
    sets = cli_choice_sets("--heap-policy")
    assert sets, "no --heap-policy options found; the probe is blind"
    assert {c: sorted(v) for c, v in sets.items() if v != POLICIES} == {}


def test_cli_keys_scan_help_names_every_policy():
    from memdiver.cli.main import build_parser

    helps = [a.help or "" for p, a in iter_cli_actions(build_parser())
             if "--heap-policy" in a.option_strings]
    assert helps and all(all(w in h for w in POLICIES) for h in helps)


def test_mcp_heap_policy_prose_names_every_policy():
    pytest.importorskip("mcp")
    bad = {t.name: sorted(w for w in POLICIES if w not in (t.description or ""))
           for t in mcp_tools() if "heap_policy" in (t.parameters or {}).get("properties", {})}
    assert bad, "no MCP tool takes heap_policy; the probe is blind"
    assert {k: v for k, v in bad.items() if v} == {}


def test_openapi_heap_policy_enums_equal_owner():
    from memdiver.api.main import create_app

    props = {name: schema["properties"]["heap_policy"]
             for name, schema in create_app().openapi()["components"]["schemas"].items()
             if "heap_policy" in schema.get("properties", {})}
    assert props, "no heap_policy property in the OpenAPI document; the probe is blind"
    # Every heap_policy is a schema enum (app.vocabulary.HeapPolicyName), in owner order;
    # an optional one (the pipeline's ReduceParams: null = automatic) is anyOf[enum, null].
    def enum_of(prop):
        options = [o for o in prop.get("anyOf", [prop]) if o.get("type") != "null"]
        return options[0].get("enum") if len(options) == 1 else None

    assert {n: enum_of(p) for n, p in props.items()
            if enum_of(p) != list(HEAP_POLICIES)} == {}


def test_mcp_heap_policy_enums_equal_owner():
    pytest.importorskip("mcp")
    enums = {t.name: t.parameters["properties"]["heap_policy"].get("enum")
             for t in mcp_tools() if "heap_policy" in (t.parameters or {}).get("properties", {})}
    assert enums, "no MCP tool takes heap_policy; the probe is blind"
    assert {n: e for n, e in enums.items() if e != list(HEAP_POLICIES)} == {}


def test_frontend_policy_copies_equal_owner():
    copies = {
        "types.ts HEAP_POLICIES": ts_declaration_tokens(
            FRONTEND_SRC / "api" / "types.ts", r"export const HEAP_POLICIES\s*="),
        "keyfinders.ts HeapPolicy": ts_declaration_tokens(
            FRONTEND_SRC / "api" / "keyfinders.ts", r"export type HeapPolicy\s*="),
        "KeyFindersPanel.tsx HEAP_POLICIES": ts_declaration_tokens(
            FRONTEND_SRC / "components" / "keyfinders" / "KeyFindersPanel.tsx",
            r"const HEAP_POLICIES[^=]*="),
    }
    assert {k: sorted(v) for k, v in copies.items() if v != POLICIES} == {}


def test_en_policy_labels_cover_every_policy():
    heap = en_locale("keyfinders")["heap"]
    assert set(heap["policy"]) == POLICIES
    assert set(heap["policyHint"]) == POLICIES


# -- view modes ----------------------------------------------------------------------


def test_backend_view_copies_equal_owner():
    assert set(tools_heap.HEAP_VIEWS) == VIEWS
    assert set(tools_consensus.NAVIGABLE_VIEWS) == VIEWS


def _in_owner_order(views) -> list:
    return [v for v in typing.get_args(ViewMode) if v in views]


def test_cli_view_options_equal_owner():
    from memdiver.cli.main import build_parser

    actual_gaps, wrong = set(), {}
    for path, action in iter_cli_actions(build_parser()):
        cmd = " ".join(path)
        if "--view" not in action.option_strings or cmd in OTHER_MEANING:
            continue
        if action.choices is None:
            actual_gaps.add(f"cli --view free-form: {cmd}")
        elif list(action.choices) != _in_owner_order(SUBSET_VIEWS.get(cmd, VIEWS)):
            # One order everywhere (ViewMode declaration order), so every
            # command's --help lists the views the same way.
            wrong[cmd] = list(action.choices)
    assert wrong == {}
    assert_gaps(actual_gaps, KNOWN_GAPS, "CLI --view choices")


def test_openapi_view_enums_equal_owner():
    from memdiver.api.main import create_app

    spec = create_app().openapi()
    found = []

    def walk(node):
        if isinstance(node, dict):
            if node.get("name") == "view" and "schema" in node:
                found.append(node["schema"])
            for key, value in node.items():
                if key == "view" and isinstance(value, dict):
                    found.append(value)
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(spec)
    enums = [e for s in found
             for e in [s.get("enum")] + [a.get("enum") for a in s.get("anyOf", [])] if e]
    assert enums, "no view enum found in the OpenAPI document; the probe is blind"
    allowed = [VIEWS, {"va", "vas"}]
    assert [e for e in enums if set(e) not in allowed] == []


def test_frontend_view_copies_equal_owner():
    src = FRONTEND_SRC
    copies = {
        "api/client.ts DumpViewMode": ts_declaration_tokens(
            src / "api" / "client.ts", r"export type DumpViewMode\s*="),
        "stores/hex-store.ts HexViewMode": ts_declaration_tokens(
            src / "stores" / "hex-store.ts", r"export type HexViewMode\s*="),
        "api/aligned-window.ts AlignedWindowView": ts_declaration_tokens(
            src / "api" / "aligned-window.ts", r"export type AlignedWindowView\s*="),
        "hooks/useMslViewSizes.ts KNOWN_VIEWS": ts_declaration_tokens(
            src / "hooks" / "useMslViewSizes.ts", r"const KNOWN_VIEWS[^=]*="),
        "utils/apply-hits.ts HIT_VIEWS": ts_declaration_tokens(
            src / "utils" / "apply-hits.ts", r"const HIT_VIEWS[^=]*="),
        "components/hex/HexToolbar.tsx ALL_VIEWS": ts_declaration_tokens(
            src / "components" / "hex" / "HexToolbar.tsx", r"const ALL_VIEWS[^=]*="),
    }
    assert {k: sorted(v) for k, v in copies.items() if v != VIEWS} == {}


def test_frontend_types_view_unions_equal_owner():
    import re

    source = read_text(FRONTEND_SRC / "api" / "types.ts")
    unions = re.findall(r'view\?: ((?:"[a-z]+"\s*\|\s*)+"[a-z]+")', source)
    assert unions, "no `view?:` unions found in types.ts; the probe is blind"
    assert [u for u in unions if set(re.findall(r'"([a-z]+)"', u)) != VIEWS] == []
