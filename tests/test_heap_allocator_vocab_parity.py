"""Compare allocator names across the CLI, API, MCP server, and Web UI.

The canonical vocabulary is ``memdiver.heap.model.AllocatorKind`` (a closed
Enum). Adding an allocator used to be silent in ~26 places (CLI choices, API
prose, MCP prose, TypeScript tuple + union, i18n labels, opt-in subsets). Each
copy is checked here, so a copy that is missed fails loudly.

Known drift today is listed in ``KNOWN_GAPS`` (shrink-only: fixing a gap makes
the second assertion fail until its entry is deleted).

Related: ``tests/test_cli_heap_policy.py`` (CLI choices are valid hints),
``tests/test_keylog_label_parity.py`` (the pattern this file follows).
"""

from __future__ import annotations

import re

import pytest

from memdiver.app._pipeline_heap import USER_DATA_ALLOCATORS
from memdiver.cli import _shared
from memdiver.cli._shared import (
    ALLOCATOR_CHOICES,
    CONSENSUS_BEGIN_ALLOCATOR_CHOICES,
    PIPELINE_ALLOCATOR_CHOICES,
    SEARCH_REDUCE_ALLOCATOR_CHOICES,
)
from memdiver.engine.pointer_alignment import WINDOWS_HEAP_KINDS
from memdiver.heap.model import AllocatorKind
from tests._drift_guard import (
    FRONTEND_SRC,
    assert_gaps,
    cli_choice_sets,
    en_locale,
    mcp_tools,
    read_text,
    ts_declaration_tokens,
)

ALL_KINDS = {k.value for k in AllocatorKind}
#: What a caller may ask for: every kind but the detector's "I do not know".
CONCRETE_KINDS = ALL_KINDS - {"unknown"}

#: (surface, kind) pairs that are missing today. Each reason is the audit fact.
KNOWN_GAPS: dict = {
    # Empty: the MCP allocator prose (S4 in the audit) is now generated from the
    # allocator registry (mcp_server/server.py fill_allocator_prose).
}

#: The per-kind decision table: is the kind user_data-capable (heap_policy
#: ``user_data`` keeps/flags its chunk payloads)? A NEW allocator has no row,
#: so adding one forces this explicit decision.
USER_DATA_DECISION = {
    "ptmalloc2": True,
    "cpython": True,
    "segment_heap": True,
    "nt_heap": True,
    "libmalloc": False,
    "dlmalloc": False,
    "scudo": False,
    "mallocng": False,
    "jemalloc": False,
    "golang": True,
    "generic": False,
}


def _names(text: str, kinds) -> set:
    return {k for k in kinds if re.search(rf"(?<![A-Za-z0-9_]){k}(?![A-Za-z0-9_])", text)}


# -- Python copies --------------------------------------------------------------


def test_cli_allocator_choices_equal_enum():
    assert set(ALLOCATOR_CHOICES) - {"auto"} == CONCRETE_KINDS
    # Order too: the audit relies on enum order == choice order for the --help text.
    enum_order = [k.value for k in AllocatorKind if k.value != "unknown"]
    assert list(ALLOCATOR_CHOICES) == ["auto"] + enum_order


def test_cli_derived_choice_tuples_extend_the_base():
    assert PIPELINE_ALLOCATOR_CHOICES == ALLOCATOR_CHOICES + ("off",)
    assert set(SEARCH_REDUCE_ALLOCATOR_CHOICES) - {"auto", "off"} <= CONCRETE_KINDS
    # ``windows_heap`` / ``go_heap`` select the Windows heap-block / Go
    # heap-slot collect session (pipelines, not heap kinds: the parsers detect).
    assert set(CONSENSUS_BEGIN_ALLOCATOR_CHOICES) - {"auto", "off", "windows_heap",
                                                     "go_heap"} <= CONCRETE_KINDS
    assert "windows_heap" in CONSENSUS_BEGIN_ALLOCATOR_CHOICES
    assert "go_heap" in CONSENSUS_BEGIN_ALLOCATOR_CHOICES
    assert _shared.HEAP_POLICY_CHOICES  # imported so a rename here is loud


def test_every_cli_allocator_option_uses_a_known_choice_set():
    allowed = {
        frozenset(ALLOCATOR_CHOICES),
        frozenset(PIPELINE_ALLOCATOR_CHOICES),
        frozenset(SEARCH_REDUCE_ALLOCATOR_CHOICES),
        frozenset(CONSENSUS_BEGIN_ALLOCATOR_CHOICES),
    }
    stray = {cmd: sorted(c) for cmd, c in cli_choice_sets("--allocator").items()
             if frozenset(c) not in allowed}
    assert not stray, f"--allocator choices not derived from cli/_shared.py: {stray}"


def test_user_data_allocators_subset_of_enum_and_decision_table():
    assert set(USER_DATA_ALLOCATORS) <= CONCRETE_KINDS
    assert set(USER_DATA_DECISION) == CONCRETE_KINDS, (
        "a new allocator needs an explicit user_data decision in USER_DATA_DECISION: "
        f"missing {sorted(CONCRETE_KINDS - set(USER_DATA_DECISION))}, "
        f"stale {sorted(set(USER_DATA_DECISION) - CONCRETE_KINDS)}"
    )
    assert {k for k, v in USER_DATA_DECISION.items() if v} == set(USER_DATA_ALLOCATORS)


def test_windows_heap_kinds_subset_of_enum():
    assert set(WINDOWS_HEAP_KINDS) <= ALL_KINDS


# -- prose copies (API + MCP) -----------------------------------------------------


def _api_allocator_descriptions():
    from memdiver.api.main import create_app

    schemas = create_app().openapi()["components"]["schemas"]
    for name, schema in schemas.items():
        prop = schema.get("properties", {}).get("allocator")
        if prop and "description" in prop:
            yield f"api:{name}", prop["description"]


def test_api_allocator_prose_names_every_kind():
    descriptions = list(_api_allocator_descriptions())
    assert descriptions, "no API allocator descriptions found; the probe is blind"
    actual = {(surface, k) for surface, text in descriptions
              for k in CONCRETE_KINDS - _names(text, CONCRETE_KINDS)}
    assert_gaps(actual, {g for g in KNOWN_GAPS if g[0].startswith("api:")},
                "API allocator prose")


#: Allocator enums that are deliberately NOT the full vocabulary: the pipeline's
#: Scudo method selector (``ScudoParams.allocator``: ``auto`` | ``scudo``) and the
#: Windows heap method's parser hint (``auto`` | ``segment_heap`` | ``nt_heap``) and
#: the Go heap method's selector (``GoHeapParams.allocator``: ``auto`` | ``golang``).
_SUBSET_ALLOCATOR_ENUMS = {frozenset({"auto", "scudo"}),
                           frozenset({"auto", "segment_heap", "nt_heap"}),
                           frozenset({"auto", "golang"})}
_SENTINELS = {"auto", "off"}


def _openapi_allocator_enums():
    from memdiver.api.main import create_app

    spec = create_app().openapi()
    for name, schema in spec["components"]["schemas"].items():
        prop = schema.get("properties", {}).get("allocator") or {}
        if "enum" in prop:
            yield f"schema:{name}", prop["enum"]
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            for param in op.get("parameters", []):
                if param.get("name") == "allocator" and "enum" in param.get("schema", {}):
                    yield f"{method.upper()} {path}", param["schema"]["enum"]


def test_api_allocator_enums_equal_vocabulary():
    enums = list(_openapi_allocator_enums())
    assert enums, "no allocator enum in the OpenAPI document; the probe is blind"
    bad = {where: e for where, e in enums
           if frozenset(e) not in _SUBSET_ALLOCATOR_ENUMS
           and (set(e) - _SENTINELS != CONCRETE_KINDS or "auto" not in e)}
    assert bad == {}


def test_mcp_allocator_enums_equal_vocabulary():
    pytest.importorskip("mcp")
    enums = {t.name: t.parameters["properties"]["allocator"].get("enum")
             for t in mcp_tools() if "allocator" in (t.parameters or {}).get("properties", {})}
    assert enums, "no MCP tool takes allocator; the probe is blind"
    assert {n: e for n, e in enums.items()
            if not e or (frozenset(e) not in _SUBSET_ALLOCATOR_ENUMS
                         and set(e) - _SENTINELS != CONCRETE_KINDS)} == {}


def _mcp_allocator_prose_gaps():
    gaps = set()
    for tool in mcp_tools():
        if "allocator" not in (tool.parameters or {}).get("properties", {}):
            continue
        text = tool.description or ""
        if "ptmalloc2" not in text:
            continue  # this tool does not spell out an allocator list at all
        gaps |= {(f"mcp:{tool.name}", k) for k in CONCRETE_KINDS - _names(text, CONCRETE_KINDS)}
    return gaps


def test_mcp_allocator_prose_names_every_kind():
    pytest.importorskip("mcp")
    assert_gaps(_mcp_allocator_prose_gaps(),
                {g for g in KNOWN_GAPS if g[0].startswith("mcp:")},
                "MCP allocator prose")


def test_mcp_user_data_prose_names_every_user_data_allocator():
    pytest.importorskip("mcp")
    bad = {}
    for tool in mcp_tools():
        text = tool.description or ""
        if "ptmalloc2, cpython, segment_heap" in text:
            missing = set(USER_DATA_ALLOCATORS) - _names(text, USER_DATA_ALLOCATORS)
            if missing:
                bad[tool.name] = sorted(missing)
    assert not bad, f"user_data allocator prose lists a strict subset: {bad}"


# -- TypeScript + i18n copies ---------------------------------------------------------


def test_frontend_heap_allocators_tuple_equals_enum():
    tokens = ts_declaration_tokens(FRONTEND_SRC / "api" / "heap.ts",
                                   r"export const HEAP_ALLOCATORS\s*=")
    assert tokens == ALL_KINDS, (
        f"only in TS: {sorted(tokens - ALL_KINDS)}; only in backend: {sorted(ALL_KINDS - tokens)}"
    )


def test_frontend_allocator_union_is_derived_from_the_tuple():
    # `HeapAllocatorKind` is `(typeof HEAP_ALLOCATORS)[number]`, so it cannot
    # drift from the tuple (which `test_frontend_heap_allocators_tuple_equals_enum`
    # pins to the backend enum). A hand-listed union would be a second copy.
    source = read_text(FRONTEND_SRC / "api" / "types.ts")
    assert re.search(
        r"export type HeapAllocatorKind\s*=\s*\(typeof HEAP_ALLOCATORS\)\[number\]\s*;", source
    ), "HeapAllocatorKind must be derived from the HEAP_ALLOCATORS tuple"


def test_frontend_chunk_field_tables_only_name_real_allocators():
    source = read_text(FRONTEND_SRC / "components" / "heap" / "chunk-fields.ts")
    block = re.search(r"const PREFERRED_FIELDS[^=]*=\s*\{(.*?)\n\};", source, re.DOTALL)
    assert block, "PREFERRED_FIELDS table not found"
    keys = set(re.findall(r"^  ([a-z0-9_]+):", block.group(1), re.MULTILINE))
    assert keys and keys <= ALL_KINDS, sorted(keys - ALL_KINDS)
    windows = ts_declaration_tokens(FRONTEND_SRC / "components" / "heap" / "chunk-fields.ts",
                                    r"const WINDOWS_HEAP_KINDS[^=]*=")
    assert windows == set(WINDOWS_HEAP_KINDS)


def test_en_allocator_labels_cover_every_kind():
    heap = en_locale("heap")
    labels = set(heap["allocators"])
    assert labels == ALL_KINDS | {"auto"}, (
        f"only in en/heap.json: {sorted(labels - ALL_KINDS - {'auto'})}; "
        f"missing: {sorted(ALL_KINDS | {'auto'} - labels)}"
    )


def test_en_allocator_field_labels_name_real_allocators():
    field_labels = en_locale("heap")["inspector"]["allocatorFieldLabels"]
    assert set(field_labels) <= ALL_KINDS
