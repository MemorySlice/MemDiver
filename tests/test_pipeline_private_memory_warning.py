"""The positional pipeline's consensus says when it drops non-co-located heaps.

``pipeline run --method positional`` over minidump-imported Windows ``.msl``
slices builds its consensus with :class:`MslIncrementalBuilder` (region key +
page offset). A private region keys by type, size and ordinal, so separate
processes' heaps of different sizes share no key and are dropped. The
VA-keyed builds already warned (``alignment.private_memory_not_comparable``);
these tests pin that the builder, the pipeline's consensus stage, the run
verdict and the library / CLI ``pipeline_run`` payload carry the same warning.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

from memdiver.app.pipeline.private_memory_remedy import (
    REMEDY_EXPLICIT_POSITIONAL,
    REMEDY_NO_HEAP_METHOD,
    REMEDY_POSITIONAL_OPTIONS,
    pipeline_remedy,
    with_pipeline_remedy,
)
from memdiver.app.pipeline.run_verdict import consensus_warnings, run_verdict
from memdiver.app.pipeline_method import resolve_pipeline_method
from memdiver.core.private_memory_alignment import (
    PRIVATE_MEMORY_NOT_COMPARABLE,
    REMEDY_HEAP_METHOD,
    region_map_private_memory_diagnostic,
    with_remedy,
)
from memdiver.core.region_align import (
    ALIGNMENT_MODULE_OFFSET,
    DumpRegionMap,
    NormalizedRegion,
)
from memdiver.engine.consensus_msl import MslIncrementalBuilder

from tests.test_minidump_alignment_windows import IMAGE_SIZE, PAGE
from tests.test_private_memory_alignment import _note, _process_msl

#: Heap pages per process: different sizes give every heap its own region key.
HEAP_PAGES = (4, 5, 6)
REJECT_ALL_ORACLE = "def verify(candidate):\n    return False\n"


@pytest.fixture
def unequal_heaps(tmp_path) -> List[str]:
    """Three processes of one boot: shared module bases, heaps of distinct size and VA."""
    return [
        str(_process_msl(tmp_path, f"p{i}", 0x2000_0000 + i * 0x100_0000, private_pages=pages))
        for i, pages in enumerate(HEAP_PAGES)
    ]


@pytest.fixture
def equal_heaps(tmp_path) -> List[str]:
    """The same processes with equal-size heaps: one key, compared positionally."""
    return [str(_process_msl(tmp_path, f"e{i}", 0x2000_0000 + i * 0x100_0000)) for i in range(3)]


def _builder_diagnostics(paths: List[str]) -> tuple:
    from memdiver.app.composition import open_dump

    sources = [open_dump(Path(p)) for p in paths]
    for src in sources:
        src.open()
    try:
        return MslIncrementalBuilder.from_sources(sources).diagnostics
    finally:
        for src in sources:
            src.close()


# -- builder -----------------------------------------------------------------------


def test_builder_warns_when_heaps_share_no_key(unequal_heaps):
    note = _note(_builder_diagnostics(unequal_heaps))
    assert note is not None and note.severity.value == "warning"
    dropped = [pages * PAGE for pages in HEAP_PAGES]
    captured = sum(2 * IMAGE_SIZE + d for d in dropped)
    assert note.details["alignment"] == ALIGNMENT_MODULE_OFFSET
    assert note.details["dropped_bytes_per_dump"] == dropped
    assert note.details["dropped_bytes"] == sum(dropped)
    assert note.details["captured_bytes"] == captured
    assert note.details["dropped_fraction"] == round(sum(dropped) / captured, 4)
    # Outside a pipeline run: the generic (case 4) remedy, ending the message.
    assert note.details["remedy_code"] == REMEDY_HEAP_METHOD
    assert note.details["remedy_params"] == {}
    assert note.message.endswith(note.details["remedy"])
    assert "method windows_heap" in note.details["remedy"]
    assert "--" not in note.details["remedy"]  # flag syntax is added by the CLI only
    assert "known-key route (anchor or keylog)" in note.details["remedy"]


def test_builder_silent_when_the_heaps_align_by_key(equal_heaps):
    assert _note(_builder_diagnostics(equal_heaps)) is None


# -- shared detection over region-keyed maps ------------------------------------------


def _region_map_case(kept_pages: List[int]):
    """One two-page private region; *kept_pages* are the page offsets aligned."""
    from memdiver.core.module_relative import AlignmentVma

    vma = AlignmentVma(0x5000, 0x7000, "", False, False)
    source = SimpleNamespace(format_name="view", supports_va_alignment=True, vmas=lambda: [vma])
    region = NormalizedRegion(
        key="anon:private:0x2000:0",
        captured_pages={0: b"", PAGE: b""},
        page_size=PAGE,
        source_base_addr=0x5000,
        region_type=0,
    )
    rmap = DumpRegionMap(0, {region.key: region})
    kept = [SimpleNamespace(key=region.key, page_offset=off) for off in kept_pages]
    return region_map_private_memory_diagnostic(
        [source, source],
        [rmap, rmap],
        kept,
        [2 * PAGE, 2 * PAGE],
        alignment=ALIGNMENT_MODULE_OFFSET,
    )


def test_region_map_detection_counts_each_page_of_a_partly_kept_region():
    note = _region_map_case([0])
    assert note is not None
    assert note.details["dropped_bytes_per_dump"] == [PAGE, PAGE]
    assert _region_map_case([0, PAGE]) is None


# -- run verdict -------------------------------------------------------------------


def _diagnostic_dict(code: str) -> Dict[str, Any]:
    return {"code": code, "message": "m", "severity": "warning", "details": {}}


def test_consensus_warnings_keep_only_the_private_memory_code():
    summary = {
        "consensus": {
            "diagnostics": [
                _diagnostic_dict("classification_basis_mixed"),
                _diagnostic_dict(PRIVATE_MEMORY_NOT_COMPARABLE),
            ]
        }
    }
    assert consensus_warnings(summary) == [_diagnostic_dict(PRIVATE_MEMORY_NOT_COMPARABLE)]
    assert consensus_warnings({}) == []
    assert consensus_warnings({"consensus": {"diagnostics": None}}) == []


def test_run_verdict_appends_the_consensus_warning(tmp_path):
    hits = tmp_path / "hits.json"
    hits.write_text('{"hits": [], "brute_force_verified_count": 0}')
    summary = {
        "hits_path": str(hits),
        "consensus": {"diagnostics": [_diagnostic_dict(PRIVATE_MEMORY_NOT_COMPARABLE)]},
    }
    verdict = run_verdict(summary, escalate=False, pcap=False, expected_keys=1)
    assert [w["code"] for w in verdict["warnings"]] == [
        "pipeline.keys_short",
        PRIVATE_MEMORY_NOT_COMPARABLE,
    ]


# -- pipeline (library + CLI) -----------------------------------------------------------


@pytest.fixture
def reject_all_oracle(tmp_path) -> str:
    oracle = tmp_path / "oracle.py"
    oracle.write_text(REJECT_ALL_ORACLE)
    os.chmod(oracle, 0o600)
    return str(oracle)


def test_consensus_stage_carries_the_warning(tmp_path, unequal_heaps):
    from memdiver.app.tools_pipeline import consensus

    result = consensus(
        dump_paths=unequal_heaps, output_dir=str(tmp_path / "c"), persist_welford=True
    )
    assert _note(result["diagnostics"])["details"]["alignment"] == ALIGNMENT_MODULE_OFFSET


def test_positional_pipeline_run_reports_the_warning(tmp_path, unequal_heaps, reject_all_oracle):
    from memdiver.app.tools_pipeline_run import pipeline_run

    payload = pipeline_run(
        dump_paths=unequal_heaps,
        output_dir=str(tmp_path / "run"),
        oracle_path=reject_all_oracle,
        method="positional",
        emit=False,
        escalate=False,
    )
    note = _note(payload["warnings"])
    assert note is not None and note["severity"] == "warning"
    assert note["details"]["dropped_bytes_per_dump"] == [p * PAGE for p in HEAP_PAGES]
    assert _note(payload["summary"]["consensus"]["diagnostics"]) == note
    # Case 1: the caller named positional.
    assert payload["method_source"] == "explicit"
    assert note["details"]["remedy_code"] == REMEDY_EXPLICIT_POSITIONAL
    assert note["message"].endswith(note["details"]["remedy"])
    assert "method auto" in note["message"] and "windows_heap" in note["message"]
    assert "anchor or keylog" not in note["message"]


def test_auto_pipeline_run_without_a_parsed_heap_says_no_heap_method_fits(
    tmp_path, unequal_heaps, reject_all_oracle
):
    """Case 3: auto kept positional because the Windows heap check failed."""
    from memdiver.app.tools_pipeline_run import pipeline_run

    payload = pipeline_run(
        dump_paths=unequal_heaps,
        output_dir=str(tmp_path / "run"),
        oracle_path=reject_all_oracle,
        emit=False,
        escalate=False,
    )
    assert (payload["method_effective"], payload["method_source"]) == ("positional", "auto")
    note = _note(payload["warnings"])
    assert note["details"]["remedy_code"] == REMEDY_NO_HEAP_METHOD
    assert note["details"]["remedy_params"] == {
        "reason": payload["method_reason"],
        "reason_code": payload["method_reason_code"],
        "reason_params": payload["method_reason_params"]}
    assert payload["method_reason_code"] == "method.windows_mixed_cohort"
    assert payload["method_reason"] in note["message"]
    assert "known-key route (anchor or keylog)" in note["message"]
    assert _note(payload["summary"]["consensus"]["diagnostics"]) == note


# -- remedy choice from the method record ------------------------------------------------


def test_positional_options_remedy_names_the_options(unequal_heaps):
    """Case 2: auto fell back to positional because positional-only options were set."""
    record = resolve_pipeline_method(None, unequal_heaps,
                                     positional_options=["nsweep", "region_filter"])
    code, text, params = pipeline_remedy(record)
    assert code == REMEDY_POSITIONAL_OPTIONS
    assert params == {"options": ["nsweep", "region_filter"]}
    assert "nsweep, region_filter" in text and "windows_heap" in text


def test_explicit_positional_remedy():
    record = resolve_pipeline_method("positional", [])
    assert pipeline_remedy(record)[0] == REMEDY_EXPLICIT_POSITIONAL


@pytest.mark.parametrize("record", [
    {"method_effective": "windows_heap", "method_source": "auto", "method_reason": "x"},
    {"method_effective": "positional"},
    {},
])
def test_no_pipeline_remedy_keeps_the_generic_one(record):
    """Case 4 (no positional method record) and heap-method runs keep the generic remedy."""
    assert pipeline_remedy(record) is None
    generic = {"code": PRIVATE_MEMORY_NOT_COMPARABLE, "message": "m", "details": {}}
    assert with_pipeline_remedy([generic], record) == [generic]


def test_with_pipeline_remedy_swaps_only_the_private_memory_remedy():
    generic = with_remedy({"code": PRIVATE_MEMORY_NOT_COMPARABLE, "message": "Dropped.",
                           "details": {"dropped_fraction": 0.5}},
                          REMEDY_HEAP_METHOD, "Generic remedy.")
    other = _diagnostic_dict("classification_basis_mixed")
    record = {"method_effective": "positional", "method_source": "explicit"}
    fitted, untouched = with_pipeline_remedy([generic, other], record)
    assert untouched == other
    assert fitted["message"] == f"Dropped. {fitted['details']['remedy']}"
    assert "Generic remedy." not in fitted["message"]
    assert fitted["details"]["dropped_fraction"] == 0.5
    assert fitted["details"]["remedy_code"] == REMEDY_EXPLICIT_POSITIONAL


def test_positional_pipeline_run_cli_prints_the_warning(
    monkeypatch, capsys, tmp_path, unequal_heaps, reject_all_oracle
):
    from memdiver.cli.main import main

    monkeypatch.setattr(
        sys,
        "argv",
        [
            "memdiver",
            "pipeline",
            "run",
            *unequal_heaps,
            "--output-dir",
            str(tmp_path / "cli"),
            "--oracle",
            reject_all_oracle,
            "--method",
            "positional",
            "--no-emit",
        ],
    )
    with pytest.raises(SystemExit):
        main()
    err = capsys.readouterr().err
    assert "memdiver pipeline run: warning: Heap and private memory" in err
    assert "re-run with method auto" in err
