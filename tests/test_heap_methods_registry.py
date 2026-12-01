"""The heap-method registry (``app.heap_methods``) and every surface built on it.

Each heap-block method (Scudo, Windows heap, Go heap) is declared once; these
tests pin that each declaration is complete and agrees with its producer
module, and that every surface's list of heap methods IS the registry's.
"""

from __future__ import annotations

import typing

import pytest

from memdiver.app import heap_methods as hm
from memdiver.app import vocabulary
from memdiver.core.service_errors import CapabilityError

SPECS = pytest.mark.parametrize("spec", hm.HEAP_METHODS, ids=lambda s: s.name)
NAMES = set(hm.HEAP_METHOD_NAMES)


# ---------------------------------------------------------------------------
# Each spec is complete
# ---------------------------------------------------------------------------


def test_registry_order_is_the_vocabulary_order():
    assert tuple(s.name for s in hm.HEAP_METHODS) == vocabulary.HEAP_METHOD_NAMES
    assert len(NAMES) == len(hm.HEAP_METHODS) == 3


@SPECS
def test_every_text_field_is_filled(spec):
    for value in (spec.name, spec.labels.prefix, spec.labels.title, spec.labels.msl_reason,
                  spec.option_title, spec.compares, spec.plugin_message,
                  spec.session_label, spec.producer_module, spec.producer_name,
                  spec.validator_name):
        assert isinstance(value, str) and value.strip()


@SPECS
def test_allocators_start_with_auto_and_default_params_use_it(spec):
    assert spec.allocators[0] == hm.DEFAULT_HEAP_ALLOCATOR == "auto"
    assert len(set(spec.allocators)) == len(spec.allocators)
    assert spec.default_params() == {"allocator": "auto"}


@SPECS
def test_codes_are_namespaced_by_the_label_prefix(spec):
    prefix = spec.labels.prefix
    assert spec.plugin_code == f"{prefix}.plugin_unsupported"
    assert spec.option_code == f"{prefix}.unsupported_option"
    assert spec.wrong_allocator_code == f"{prefix}.wrong_allocator"
    assert spec.source == f"search-reduce:{prefix}"


@SPECS
def test_producer_and_validator_resolve_to_callables(spec):
    assert callable(spec.producer())
    assert spec.producer().__name__ == spec.producer_name
    assert callable(getattr(spec.module(), spec.validator_name))


@SPECS
def test_producer_module_constants_come_from_the_spec(spec):
    module = spec.module()
    assert module._LABELS is spec.labels
    assert module.PLUGIN_UNSUPPORTED_CODE == spec.plugin_code
    assert module.PLUGIN_UNSUPPORTED_MESSAGE == spec.plugin_message
    assert module.UNSUPPORTED_OPTION_CODE == spec.option_code
    assert module.WRONG_ALLOCATOR_CODE == spec.wrong_allocator_code


def test_producer_public_choices_and_sources_are_the_registry_ones():
    from memdiver.app import goheap_reduce, tools_pipeline_android, tools_pipeline_windows

    assert tools_pipeline_windows.WINHEAP_ALLOCATORS == vocabulary.WINHEAP_ALLOCATOR_CHOICES
    assert goheap_reduce.GOHEAP_ALLOCATORS == vocabulary.GOHEAP_ALLOCATOR_CHOICES
    assert tools_pipeline_android.SCUDO_SOURCE == "search-reduce:scudo"
    assert tools_pipeline_windows.WINHEAP_SOURCE == "search-reduce:winheap"
    assert goheap_reduce.GOHEAP_SOURCE == "search-reduce:goheap"


def test_lookup_helpers():
    assert hm.heap_method_spec("go_heap").name == "go_heap"
    assert hm.find_heap_method("positional") is None
    assert hm.find_heap_method(None) is None
    with pytest.raises(KeyError):
        hm.heap_method_spec("positional")


def test_method_labels_stays_importable_from_heap_block_reduce():
    from memdiver.app.heap_block_reduce import MethodLabels

    assert MethodLabels is hm.MethodLabels


@SPECS
def test_validate_dumps_refuses_with_the_method_namespace(spec, tmp_path):
    missing = [str(tmp_path / "a.msl"), str(tmp_path / "b.msl")]
    with pytest.raises(CapabilityError) as exc_info:
        spec.validate_dumps(missing, missing[0], [32])
    assert exc_info.value.code.startswith(f"{spec.labels.prefix}.")


# ---------------------------------------------------------------------------
# Every surface's method list equals the registry
# ---------------------------------------------------------------------------


def test_vocabulary_lists_are_derived_from_the_registry():
    assert vocabulary.CONSENSUS_BEGIN_ALLOCATOR_CHOICES[-3:] == hm.HEAP_METHOD_NAMES
    assert set(vocabulary.PIPELINE_METHOD_CHOICES) - {"auto", "positional"} == NAMES
    # The published REST/MCP enum keeps its historical order.
    assert vocabulary.PIPELINE_METHOD_CHOICES == (
        "auto", "positional", "windows_heap", "go_heap", "scudo")


def test_heap_block_options_and_auto_detection_cover_the_registry():
    from memdiver.app.heap_block_options import HEAP_BLOCK_METHODS
    from memdiver.app.pipeline_method import AUTO_METHODS, METHOD_POSITIONAL

    assert set(HEAP_BLOCK_METHODS) == NAMES
    assert set(AUTO_METHODS) - {METHOD_POSITIONAL} == NAMES


def test_runner_reads_each_heap_method_from_its_params_key():
    from memdiver.app.pipeline import pipeline_runner as pr

    for name in hm.HEAP_METHOD_NAMES:
        assert pr._heap_method_of({name: {"allocator": "auto"}}) == name
        assert pr._method_record({name: {}})["method_effective"] == name
    assert pr._heap_method_of({}) is None


def test_router_params_models_match_the_registry():
    from memdiver.api.routers import pipeline as router

    assert set(router._HEAP_METHOD_PARAMS) == NAMES
    fields = router.PipelineRunRequest.model_fields
    for name, model in router._HEAP_METHOD_PARAMS.items():
        assert name in fields
        allowed = typing.get_args(model.model_fields["allocator"].annotation)
        assert set(allowed) == set(hm.heap_method_spec(name).allocators)
        assert model().allocator == hm.DEFAULT_HEAP_ALLOCATOR


def test_cli_collect_sessions_cover_the_registry():
    from memdiver.cli import consensus
    from memdiver.cli._scudo_report import FUNNEL_PRINTERS
    from memdiver.cli.pipeline import _collect_session_reducers

    assert set(_collect_session_reducers()) == NAMES | {consensus.STATE_MODE_HEAP_AUTO}
    assert consensus.COLLECT_STATE_MODES == (*hm.HEAP_METHOD_NAMES,
                                             consensus.STATE_MODE_HEAP_AUTO)
    assert set(FUNNEL_PRINTERS) == NAMES
    assert {consensus.STATE_MODE_SCUDO, consensus.STATE_MODE_WINHEAP,
            consensus.STATE_MODE_GOHEAP} == NAMES
    assert set(consensus._HEAP_BLOCK_SESSION_LABELS) == NAMES - {"scudo"}


@SPECS
def test_cli_session_label_is_the_spec_label(spec):
    from memdiver.cli.consensus import _collect_session_label

    assert _collect_session_label(spec.name) == spec.session_label


@SPECS
def test_cli_session_plugin_refusal_is_the_spec_refusal(spec):
    from memdiver.cli.pipeline import _session_plugin_refusal

    assert _session_plugin_refusal(spec.name) == (spec.plugin_code, spec.plugin_message)
    assert _session_plugin_refusal("welford") is None


def test_mcp_pipeline_run_publishes_the_registry_methods():
    pytest.importorskip("mcp")
    from memdiver.mcp_server.server import create_server

    tools = {t.name: t for t in create_server()._tool_manager.list_tools()}
    enum = tools["pipeline_run"].parameters["properties"]["method"]["enum"]
    assert set(enum) - {"auto", "positional"} == NAMES
