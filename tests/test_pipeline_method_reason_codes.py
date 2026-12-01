"""The structured method reason: ``method_reason_code`` + ``method_reason_params``.

Every branch of ``app.pipeline_method`` names its reason with a stable code
(``REASON_CODES``) and the params a surface words it from; the English
``method_reason`` stays as the fallback. The private-memory remedy and the CLI
hint are chosen from codes, never from the English sentence.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.app.pipeline.private_memory_remedy import (
    REMEDY_EXPLICIT_POSITIONAL,
    REMEDY_NO_HEAP_METHOD,
    REMEDY_POSITIONAL_OPTIONS,
    pipeline_remedy,
)
from tests.test_pipeline_method_auto import (  # noqa: F401 - fixtures
    SCUDO_KEY,
    encrypted_scudo_runs,
    glibc_runs,
    go_runs,
    raw_dumps,
    scudo_runs,
    unnamed_scudo_runs,
    untyped_go_runs,
    win_runs,
    write_android_scudo_run,
)

def _found(paths) -> Dict[str, Any]:
    return pm.detect_pipeline_method(paths)


def _assert(found: Dict[str, Any], method: str, code: str, params: Dict[str, Any]) -> None:
    assert (found["method"], found["reason_code"], found["reason_params"]) == (
        method, code, params)
    record = pm.auto_method_record(found)
    assert record["method_reason_code"] == code
    assert record["method_reason_params"] == params
    assert record["method_reason"] == found["reason"]  # the English fallback stays


def _name(path: str) -> str:
    return Path(path).name


# -- one test per detection branch ----------------------------------------------------------


def test_requested():
    record = pm.resolve_pipeline_method("go_heap", [])
    assert (record["method_reason_code"], record["method_reason_params"]) == (
        pm.REASON_REQUESTED, {})


def test_positional_options(win_runs):  # noqa: F811
    record = pm.resolve_pipeline_method(None, win_runs, positional_options=("plugin", "reduce"))
    assert record["method_reason_code"] == pm.REASON_POSITIONAL_OPTIONS
    assert record["method_reason_params"] == {"options": ["plugin", "reduce"]}


def test_too_few_dumps(win_runs):  # noqa: F811
    _assert(_found(win_runs[:1]), pm.METHOD_POSITIONAL, pm.REASON_TOO_FEW_DUMPS, {"count": 1})


def test_not_msl(raw_dumps):  # noqa: F811
    _assert(_found(raw_dumps), pm.METHOD_POSITIONAL, pm.REASON_NOT_MSL, {"dump": "raw_0.bin"})


def test_encrypted(encrypted_scudo_runs):  # noqa: F811
    _assert(_found(encrypted_scudo_runs), pm.METHOD_POSITIONAL, pm.REASON_ENCRYPTED,
            {"dump": _name(encrypted_scudo_runs[0]), "tag_status": "missing_key"})


@pytest.mark.parametrize("fixture", ["glibc_runs", "unnamed_scudo_runs"])
def test_no_heap_fits(request, fixture):
    runs = request.getfixturevalue(fixture)
    _assert(_found(runs), pm.METHOD_POSITIONAL, pm.REASON_NO_HEAP_FITS,
            {"dump": _name(runs[0])})


def test_windows_heap(win_runs):  # noqa: F811
    _assert(_found(win_runs), pm.METHOD_WINDOWS_HEAP, pm.REASON_WINDOWS_HEAP,
            {"heap_kinds": ["segment_heap"]})


def test_windows_mixed_cohort(win_runs, raw_dumps):  # noqa: F811
    _assert(_found([win_runs[0], raw_dumps[0]]), pm.METHOD_POSITIONAL,
            pm.REASON_WINDOWS_MIXED_COHORT, {"offenders": ["raw_0.bin"]})


def test_go_heap(go_runs):  # noqa: F811
    _assert(_found(go_runs), pm.METHOD_GO_HEAP, pm.REASON_GO_HEAP, {"go_version": "go1.22.2"})


def test_go_heap_also_scudo(go_runs, monkeypatch):  # noqa: F811
    from memdiver.heap.allocators import scudo

    monkeypatch.setattr(scudo, "has_primary_mapping", lambda ctx: True)
    found = _found(go_runs)
    _assert(found, pm.METHOD_GO_HEAP, pm.REASON_GO_HEAP_ALSO_SCUDO, {"go_version": "go1.22.2"})


def test_go_no_runtime_metadata(untyped_go_runs):  # noqa: F811
    _assert(_found(untyped_go_runs), pm.METHOD_POSITIONAL, pm.REASON_GO_NO_RUNTIME_METADATA,
            {"dump": _name(untyped_go_runs[0])})


def test_go_mixed_cohort(go_runs, raw_dumps):  # noqa: F811
    _assert(_found([go_runs[0], raw_dumps[1]]), pm.METHOD_POSITIONAL,
            pm.REASON_GO_MIXED_COHORT, {"offenders": ["raw_1.bin"]})


def test_scudo(scudo_runs):  # noqa: F811
    _assert(_found(scudo_runs), pm.METHOD_SCUDO, pm.REASON_SCUDO, {"os": "android"})


def test_scudo_not_detected(scudo_runs, monkeypatch):  # noqa: F811
    from types import SimpleNamespace

    from memdiver.heap import detect
    from memdiver.heap.model import AllocatorKind

    monkeypatch.setattr(detect, "detect_allocator",
                        lambda source, *a, **kw: SimpleNamespace(best=AllocatorKind.PTMALLOC2))
    _assert(_found(scudo_runs), pm.METHOD_POSITIONAL, pm.REASON_SCUDO_NOT_DETECTED,
            {"dump": _name(scudo_runs[0]), "detected": "ptmalloc2"})


def test_scudo_mixed_cohort(scudo_runs, tmp_path):  # noqa: F811
    locked = str(write_android_scudo_run(tmp_path / "locked.msl", 1, key=SCUDO_KEY))
    _assert(_found([scudo_runs[0], locked]), pm.METHOD_POSITIONAL,
            pm.REASON_SCUDO_MIXED_COHORT, {"offenders": ["locked.msl"]})


def test_every_reason_code_has_a_test():
    """Each ``REASON_<NAME>`` in ``REASON_CODES`` has its ``test_<name>`` above."""
    names = [n for n in pm.__all__ if n.startswith("REASON_") and n != "REASON_CODES"]
    assert {getattr(pm, n) for n in names} == set(pm.REASON_CODES)
    assert len(pm.REASON_CODES) == len(set(pm.REASON_CODES))
    source = Path(__file__).read_text(encoding="utf-8")
    for name in names:
        assert f"def test_{name[len('REASON_'):].lower()}(" in source, name
    assert all(code.startswith("method.") for code in pm.REASON_CODES)


def test_detect_heap_method_and_suggest_carry_the_code(scudo_runs, glibc_runs):  # noqa: F811
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    moved = pm.detect_heap_method([glibc_runs[0], scudo_runs[1]], scudo_runs[1])
    assert moved["reason_code"] == pm.REASON_SCUDO_MIXED_COHORT
    assert moved["reason_params"] == {"offenders": ["glibc_0.msl"]}
    assert suggest_pipeline_method(scudo_runs)["reason_code"] == pm.REASON_SCUDO


# -- remedies chosen from the code -----------------------------------------------------------


def _auto_positional(code, reason: str, params: Dict[str, Any]) -> Dict[str, Any]:
    return {"method_effective": "positional", "method_source": "auto",
            "method_reason": reason, "method_reason_code": code,
            "method_reason_params": params}


def test_the_positional_options_remedy_comes_from_the_code_not_the_text():
    record = _auto_positional(pm.REASON_POSITIONAL_OPTIONS, "worded differently",
                              {"options": ["nsweep"]})
    code, text, params = pipeline_remedy(record)
    assert (code, params) == (REMEDY_POSITIONAL_OPTIONS, {"options": ["nsweep"]})
    assert "nsweep" in text


def test_a_reason_that_merely_reads_like_options_is_no_options_remedy():
    reason = pm.POSITIONAL_OPTIONS_REASON + "plugin"
    record = _auto_positional(pm.REASON_NO_HEAP_FITS, reason, {"dump": "a.msl"})
    code, _text, params = pipeline_remedy(record)
    assert code == REMEDY_NO_HEAP_METHOD
    assert params == {"reason": reason, "reason_code": pm.REASON_NO_HEAP_FITS,
                      "reason_params": {"dump": "a.msl"}}


def test_an_explicit_positional_record_gets_the_explicit_remedy():
    assert pipeline_remedy(pm.explicit_method_record("positional"))[0] == (
        REMEDY_EXPLICIT_POSITIONAL)


# -- the CLI hint chosen from remedy_code --------------------------------------------------


def test_cli_hint_comes_from_the_remedy_code():
    from memdiver.cli.consensus import _HEAP_METHOD_CLI_HINT, _cli_hint
    from memdiver.core.private_memory_alignment import REMEDY_HEAP_METHOD

    coded = {"message": "m. remedy", "details": {"remedy": "remedy",
                                                   "remedy_code": REMEDY_HEAP_METHOD}}
    assert _cli_hint(coded) == _HEAP_METHOD_CLI_HINT
    # A pipeline remedy has no CLI route: the message already ends with it.
    piped = {"message": "m. r", "details": {"remedy": "r",
                                            "remedy_code": REMEDY_NO_HEAP_METHOD}}
    assert _cli_hint(piped) is None
    # An uncoded remedy (classification_basis_mixed) is the hint itself.
    assert _cli_hint({"message": "m", "details": {"remedy": "re-import"}}) == "re-import"
    assert _cli_hint({"message": "m", "details": {}}) is None
