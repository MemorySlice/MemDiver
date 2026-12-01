"""The heap-auto collect session: ``consensus-begin --allocator auto`` (no ``--size``).

The session records ``{"allocator": "auto", "method": "auto"}`` and defers the
heap method to ``search-reduce``, where ``app.pipeline_method.detect_heap_method``
picks Windows heap, Go heap or Scudo from the collected dumps; the session is
then reduced exactly as a session begun with that allocator (the candidates are
byte-identical to the forced session's). A cohort that fits no heap method is
refused with ``consensus.no_heap_method`` -- except an encrypted cohort or a Scudo
heap without the named primary mapping, which falls back to the Scudo session
(detection on the decrypted reference). The candidates.json records the
resolved method at its top level (``method_effective`` / ``method_source`` /
``method_reason``, the ``pipeline run`` summary's vocabulary): ``auto`` + the
detector's reason for a heap-auto session, ``explicit`` + ``requested`` for a
forced one -- the only keys in which the two outputs differ. A state written before heap-auto
(``allocator: auto`` and no ``method``) stays the Scudo session, and a forced
``--allocator scudo`` is unchanged.

The dumps are the synthetic fixtures of ``tests/fixtures`` (no real dump bytes).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List

import pytest

from memdiver.app import goheap_reduce, tools_pipeline_android, tools_pipeline_windows
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from tests.fixtures.generate_scudo_msl_fixtures import write_android_scudo_runs
from tests.fixtures.generate_winheap_msl_fixtures import write_winheap_msl_runs
from tests.test_goheap_reduce import write_go_runs

N_RUNS = 3


@pytest.fixture(scope="module")
def scudo_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_android_scudo_runs(tmp_path_factory.mktemp("scudo"), N_RUNS)]


@pytest.fixture(scope="module")
def win_runs(tmp_path_factory) -> List[str]:
    return [str(p) for p in write_winheap_msl_runs(tmp_path_factory.mktemp("win"), N_RUNS)]


@pytest.fixture(scope="module")
def go_runs(tmp_path_factory) -> List[str]:
    return write_go_runs(tmp_path_factory.mktemp("go"), N_RUNS)


@pytest.fixture
def unnamed_scudo_runs(tmp_path) -> List[str]:
    """Scudo-shaped dumps whose VAS map names no Scudo primary: no heap method."""
    return [
        str(p) for p in write_android_scudo_runs(tmp_path / "unnamed", N_RUNS, primary_name=None)
    ]


@pytest.fixture
def not_scudo(monkeypatch):
    """The allocator detector sees no Scudo heap: the Scudo fall-back refuses."""
    import types

    from memdiver.heap import detect as heap_detect
    from memdiver.heap.model import AllocatorKind

    monkeypatch.setattr(heap_detect, "detect_allocator",
                        lambda _src: types.SimpleNamespace(best=AllocatorKind.PTMALLOC2))


def _parse(argv):
    from memdiver.cli.main import _build_parser

    return _build_parser().parse_args(argv)


def _run_cli(monkeypatch, argv) -> int:
    """Through ``main()``: the dispatch table AND the CapabilityError backstop."""
    import logging

    from memdiver.cli import main

    monkeypatch.setattr(logging.getLogger("memdiver"), "handlers", [])
    monkeypatch.setattr(sys, "argv", ["memdiver", *argv])
    with pytest.raises(SystemExit) as exc_info:
        main()
    return exc_info.value.code


def _collect(monkeypatch, tmp_path, paths, allocator="auto", name="s.json") -> Path:
    state = tmp_path / name
    assert (
        _run_cli(monkeypatch, ["consensus-begin", "--state", str(state), "--allocator", allocator])
        == 0
    )
    for path in paths:
        assert _run_cli(monkeypatch, ["consensus-add", "--state", str(state), path]) == 0
    return state


def _search_reduce(monkeypatch, state, reference, out) -> int:
    return _run_cli(
        monkeypatch,
        ["search-reduce", "--state", str(state), "--reference-dump", reference, "-o", str(out)],
    )


METHOD_FIELDS = ("method_effective", "method_source", "method_reason",
                 "method_reason_code", "method_reason_params")
#: ``method_reason_code`` of each heap method's auto pick (``app.pipeline_method``).
AUTO_REASON_CODES = {"scudo": "method.scudo", "windows_heap": "method.windows_heap",
                     "go_heap": "method.go_heap"}
REQUESTED = {"method_reason": "requested", "method_reason_code": "method.requested",
             "method_reason_params": {}}


def _split_method(payload: dict) -> tuple:
    """``(method fields, everything else)`` of a candidates.json payload."""
    fields = {k: payload[k] for k in METHOD_FIELDS if k in payload}
    rest = {k: v for k, v in payload.items() if k not in METHOD_FIELDS}
    return fields, rest


def _without_method(state: Path) -> Path:
    """Rewrite *state* as an older version wrote ``--allocator auto``: no ``method``."""
    payload = json.loads(state.read_text())
    payload.pop("method", None)
    state.write_text(json.dumps(payload))
    return state


# -- begin --------------------------------------------------------------------------------


def test_auto_without_size_writes_a_heap_auto_state(tmp_path, capsys):
    from memdiver.cli.consensus import (
        STATE_MODE_HEAP_AUTO,
        _cmd_consensus_begin,
        _load_consensus_state,
    )

    state = tmp_path / "s.json"
    assert (
        _cmd_consensus_begin(
            _parse(["consensus-begin", "--state", str(state), "--allocator", "auto"])
        )
        == 0
    )
    mode, payload = _load_consensus_state(state)
    assert mode == STATE_MODE_HEAP_AUTO
    assert payload == {"allocator": "auto", "num_dumps": 0, "dump_paths": [], "method": "auto"}
    assert "Begun heap-auto" in capsys.readouterr().out


def test_forced_scudo_still_writes_the_scudo_state(tmp_path):
    from memdiver.cli.consensus import (
        STATE_MODE_SCUDO,
        _cmd_consensus_begin,
        _load_consensus_state,
    )

    state = tmp_path / "s.json"
    assert (
        _cmd_consensus_begin(
            _parse(["consensus-begin", "--state", str(state), "--allocator", "scudo"])
        )
        == 0
    )
    mode, payload = _load_consensus_state(state)
    assert mode == STATE_MODE_SCUDO
    assert payload == {"allocator": "scudo", "num_dumps": 0, "dump_paths": []}


def test_auto_with_size_stays_a_welford_session(tmp_path):
    from memdiver.cli.consensus import (
        STATE_MODE_WELFORD,
        _cmd_consensus_begin,
        _load_consensus_state,
    )

    state = tmp_path / "w.json"
    assert (
        _cmd_consensus_begin(
            _parse(
                ["consensus-begin", "--state", str(state), "--size", "16", "--allocator", "auto"]
            )
        )
        == 0
    )
    mode, payload = _load_consensus_state(state)
    assert mode == STATE_MODE_WELFORD and "method" not in payload


@pytest.mark.parametrize(
    "payload, mode",
    [
        ({"allocator": "auto", "num_dumps": 0, "dump_paths": []}, "scudo"),
        ({"allocator": "auto", "num_dumps": 0, "dump_paths": [], "method": "auto"}, "heap_auto"),
        ({"allocator": "scudo", "num_dumps": 0, "dump_paths": []}, "scudo"),
        ({"allocator": "go_heap", "num_dumps": 0, "dump_paths": []}, "go_heap"),
    ],
)
def test_the_state_discriminant(payload, mode):
    from memdiver.cli.consensus import _consensus_state_mode

    assert _consensus_state_mode(payload) == mode


# -- add / finalize -----------------------------------------------------------------------


def test_add_collects_and_finalize_reports_the_heap_auto_session(
    scudo_runs,
    tmp_path,
    monkeypatch,
):
    state = _collect(monkeypatch, tmp_path, scudo_runs)
    out = tmp_path / "finalize.json"
    assert _run_cli(monkeypatch, ["consensus-finalize", "--state", str(state), "-o", str(out)]) == 0
    assert json.loads(out.read_text()) == {
        "mode": "heap_auto",
        "allocator": "auto",
        "num_dumps": N_RUNS,
        "dump_paths": scudo_runs,
        "method": "auto",
    }


# -- search-reduce resolves the method ------------------------------------------------------


@pytest.mark.parametrize(
    "runs_fixture, method",
    [
        ("scudo_runs", "scudo"),
        ("win_runs", "windows_heap"),
        ("go_runs", "go_heap"),
    ],
)
def test_search_reduce_resolves_the_heap_method_and_matches_the_forced_session(
    request,
    runs_fixture,
    method,
    tmp_path,
    monkeypatch,
    capsys,
):
    runs = request.getfixturevalue(runs_fixture)
    auto_out, forced_out = tmp_path / "auto.json", tmp_path / "forced.json"
    auto_state = _collect(monkeypatch, tmp_path, runs, name="auto.json.state")
    forced_state = _collect(monkeypatch, tmp_path, runs, allocator=method, name="forced.json.state")
    capsys.readouterr()
    assert _search_reduce(monkeypatch, auto_state, runs[0], auto_out) == 0
    err = capsys.readouterr().err
    assert f"memdiver: heap method {method} (auto): " in err
    assert _search_reduce(monkeypatch, forced_state, runs[0], forced_out) == 0
    auto_method, auto_rest = _split_method(json.loads(auto_out.read_text()))
    forced_method, forced_rest = _split_method(json.loads(forced_out.read_text()))
    assert auto_rest == forced_rest
    reason = err.split(f"memdiver: heap method {method} (auto): ", 1)[1].splitlines()[0]
    assert {k: v for k, v in auto_method.items() if k != "method_reason_params"} == {
        "method_effective": method,
        "method_source": "auto",
        "method_reason": reason,
        "method_reason_code": AUTO_REASON_CODES[method],
    }
    assert isinstance(auto_method["method_reason_params"], dict)
    assert reason  # the detector's reason, the same text stderr printed
    assert forced_method == {"method_effective": method, "method_source": "explicit",
                             **REQUESTED}


@pytest.mark.parametrize(
    "runs_fixture, method",
    [
        ("scudo_runs", "scudo"),
        ("win_runs", "windows_heap"),
        ("go_runs", "go_heap"),
    ],
)
def test_the_method_fields_sit_ahead_of_the_regions(
    request,
    runs_fixture,
    method,
    tmp_path,
    monkeypatch,
):
    """Additive: every producer key is kept, the method fields precede ``regions``."""
    runs = request.getfixturevalue(runs_fixture)
    state = _collect(monkeypatch, tmp_path, runs)
    out = tmp_path / "c.json"
    assert _search_reduce(monkeypatch, state, runs[0], out) == 0
    keys = list(json.loads(out.read_text()))
    assert keys[-1] == "regions"
    assert keys[-6:-1] == list(METHOD_FIELDS)
    assert {"source", "version", "totals"} <= set(keys)


def test_search_reduce_resolves_against_a_non_first_reference(
    scudo_runs,
    tmp_path,
    monkeypatch,
    capsys,
):
    state = _collect(monkeypatch, tmp_path, scudo_runs)
    capsys.readouterr()
    assert _search_reduce(monkeypatch, state, scudo_runs[1], tmp_path / "c.json") == 0
    assert "memdiver: heap method scudo (auto): " in capsys.readouterr().err


def test_a_cohort_fitting_no_heap_method_is_refused(
    unnamed_scudo_runs,
    not_scudo,
    tmp_path,
    monkeypatch,
    capsys,
):
    state = _collect(monkeypatch, tmp_path, unnamed_scudo_runs)
    capsys.readouterr()
    out = tmp_path / "c.json"
    assert _search_reduce(monkeypatch, state, unnamed_scudo_runs[0], out) != 0
    err = capsys.readouterr().err
    assert "Traceback" not in err and not out.exists()
    assert "no heap method fits" in err
    assert "neither a Windows .msl with a parsed heap" in err  # the detector's reason
    assert "--size" in err and "--allocator scudo" in err


def test_the_no_heap_method_refusal_is_coded(unnamed_scudo_runs, not_scudo, tmp_path,
                                             monkeypatch):
    from memdiver.cli.pipeline import NO_HEAP_METHOD_CODE, _cmd_search_reduce

    state = _collect(monkeypatch, tmp_path, unnamed_scudo_runs)
    with pytest.raises(CapabilityError) as exc_info:
        _cmd_search_reduce(
            _parse(
                [
                    "search-reduce",
                    "--state",
                    str(state),
                    "--reference-dump",
                    unnamed_scudo_runs[0],
                    "-o",
                    str(tmp_path / "c.json"),
                ]
            )
        )
    err = exc_info.value
    assert err.code == NO_HEAP_METHOD_CODE == "consensus.no_heap_method"
    assert err.category is ErrorCategory.PRECONDITION
    assert "neither a Windows .msl" in err.details["reason"]


def test_a_session_of_one_dump_is_refused_as_no_heap_method(
    scudo_runs,
    tmp_path,
    monkeypatch,
):
    from memdiver.cli.pipeline import NO_HEAP_METHOD_CODE, _cmd_search_reduce

    state = _collect(monkeypatch, tmp_path, scudo_runs[:1])
    with pytest.raises(CapabilityError) as exc_info:
        _cmd_search_reduce(
            _parse(
                [
                    "search-reduce",
                    "--state",
                    str(state),
                    "--reference-dump",
                    scudo_runs[0],
                    "-o",
                    str(tmp_path / "c.json"),
                ]
            )
        )
    assert exc_info.value.code == NO_HEAP_METHOD_CODE
    assert "at least two dumps" in str(exc_info.value)


def test_a_reference_outside_the_session_is_refused(
    scudo_runs,
    win_runs,
    tmp_path,
    monkeypatch,
):
    from memdiver.cli.pipeline import _cmd_search_reduce

    state = _collect(monkeypatch, tmp_path, scudo_runs)
    with pytest.raises(CapabilityError) as exc_info:
        _cmd_search_reduce(
            _parse(
                [
                    "search-reduce",
                    "--state",
                    str(state),
                    "--reference-dump",
                    win_runs[0],
                    "-o",
                    str(tmp_path / "c.json"),
                ]
            )
        )
    assert exc_info.value.code == "pipeline.reference_not_in_dumps"


# -- legacy + forced sessions are unchanged ------------------------------------------------


def test_a_legacy_auto_state_is_still_the_scudo_session(
    scudo_runs,
    tmp_path,
    monkeypatch,
    capsys,
):
    """No ``method`` key: the Scudo producer runs (no heap-method line) as before."""
    legacy = _without_method(_collect(monkeypatch, tmp_path, scudo_runs, name="legacy.json"))
    forced = _collect(monkeypatch, tmp_path, scudo_runs, allocator="scudo", name="f.json")
    capsys.readouterr()
    legacy_out, forced_out = tmp_path / "legacy_c.json", tmp_path / "forced_c.json"
    assert _search_reduce(monkeypatch, legacy, scudo_runs[0], legacy_out) == 0
    assert "heap method" not in capsys.readouterr().err
    assert _search_reduce(monkeypatch, forced, scudo_runs[0], forced_out) == 0
    legacy_payload = json.loads(legacy_out.read_text())
    assert legacy_payload == json.loads(forced_out.read_text())
    assert _split_method(legacy_payload)[0] == {
        "method_effective": "scudo",
        "method_source": "explicit",
        **REQUESTED,
    }


def test_a_forced_scudo_session_skips_the_method_detector(
    scudo_runs,
    tmp_path,
    monkeypatch,
    capsys,
):
    import memdiver.app.pipeline_method as pm

    def _forbidden(*_a, **_kw):
        raise AssertionError("a forced Scudo session must not run heap-method detection")

    monkeypatch.setattr(pm, "detect_heap_method", _forbidden)
    state = _collect(monkeypatch, tmp_path, scudo_runs, allocator="scudo")
    assert _search_reduce(monkeypatch, state, scudo_runs[0], tmp_path / "c.json") == 0


# -- the Scudo fall-back (an encrypted cohort, an unnamed Scudo primary) ---------------------


FALLBACK_LINE = "memdiver: heap method scudo (auto): fell back to Scudo detection"


def _assert_scudo_fallback(out: Path, forced_out: Path) -> None:
    """*out* is the forced Scudo session's candidates, recorded as an auto fall-back."""
    fields, rest = _split_method(json.loads(out.read_text()))
    assert rest == _split_method(json.loads(forced_out.read_text()))[1]
    assert fields["method_effective"] == "scudo" and fields["method_source"] == "auto"
    assert fields["method_reason"].startswith("fell back to Scudo detection with key material")


def test_an_unnamed_scudo_primary_falls_back_to_the_scudo_session(
    unnamed_scudo_runs,
    tmp_path,
    monkeypatch,
    capsys,
):
    """No ``[anon:scudo:primary]`` name: the Scudo session finds the heap via anon mappings."""
    state = _collect(monkeypatch, tmp_path, unnamed_scudo_runs)
    forced = _collect(monkeypatch, tmp_path, unnamed_scudo_runs, allocator="scudo",
                      name="f.json")
    capsys.readouterr()
    out, forced_out = tmp_path / "c.json", tmp_path / "forced_c.json"
    assert _search_reduce(monkeypatch, state, unnamed_scudo_runs[0], out) == 0
    assert FALLBACK_LINE in capsys.readouterr().err
    assert _search_reduce(monkeypatch, forced, unnamed_scudo_runs[0], forced_out) == 0
    _assert_scudo_fallback(out, forced_out)


@pytest.fixture
def encrypted_scudo(tmp_path):
    """``(paths, key_file)``: an AES-256-GCM Scudo cohort and its key."""
    import os

    from memdiver.msl import crypto
    from memdiver.msl.enums import EncAlgo

    if not crypto.cipher_is_available(EncAlgo.AES_256_GCM):
        pytest.skip("AES-256-GCM backend not installed")
    key = os.urandom(32)
    key_file = tmp_path / "content.key"
    key_file.write_bytes(key)
    paths = write_android_scudo_runs(tmp_path / "enc", N_RUNS, key=key)
    return [str(p) for p in paths], str(key_file)


def test_an_encrypted_scudo_cohort_is_detected_with_key_material(
    encrypted_scudo,
    tmp_path,
    monkeypatch,
    capsys,
):
    paths, key_file = encrypted_scudo
    state = _collect(monkeypatch, tmp_path, paths)
    forced = _collect(monkeypatch, tmp_path, paths, allocator="scudo", name="f.json")
    capsys.readouterr()
    out, forced_out = tmp_path / "c.json", tmp_path / "forced_c.json"
    argv = ["search-reduce", "--reference-dump", paths[0], "--key-file", key_file]
    assert _run_cli(monkeypatch, [*argv, "--state", str(state), "-o", str(out)]) == 0
    # The detector opens the cohort with --key-file, so Scudo is found directly (no fall-back).
    assert "memdiver: heap method scudo (auto)" in capsys.readouterr().err
    assert _run_cli(monkeypatch, [*argv, "--state", str(forced), "-o", str(forced_out)]) == 0
    fields, rest = _split_method(json.loads(out.read_text()))
    assert rest == _split_method(json.loads(forced_out.read_text()))[1]
    assert fields["method_effective"] == "scudo" and fields["method_source"] == "auto"


@pytest.mark.parametrize("code", ["method.encrypted", "method.no_heap_fits",
                                  "method.scudo_mixed_cohort"])
def test_the_fallback_hands_the_scudo_producer_auto_and_the_key(code, tmp_path, monkeypatch):
    import memdiver.app.pipeline_method as pm
    from memdiver.cli import pipeline as cli_pipeline
    from memdiver.cli._scudo_report import FUNNEL_PRINTERS

    seen = {}
    monkeypatch.setattr(pm, "detect_heap_method", lambda *_a, **_kw: {
        "method": "positional", "reason": "why", "reason_code": code, "reason_params": {}})
    monkeypatch.setattr(cli_pipeline, "_run_heap_block_session",
                        lambda _p, args, state, allocator, record: seen.update(
                            allocator=allocator, key_file=args.key_file, record=record) or {})
    monkeypatch.setitem(FUNNEL_PRINTERS, "scudo", lambda *_a: None)
    key = tmp_path / "k.key"
    key.write_bytes(b"\x01" * 32)
    args = _parse(["search-reduce", "--state", str(tmp_path / "s.json"), "--reference-dump",
                   "r.msl", "--key-file", str(key), "-o", str(tmp_path / "c.json")])
    assert cli_pipeline._search_reduce_heap_auto(args, {"dump_paths": ["r.msl", "b.msl"]}) == 0
    assert seen["allocator"] == "auto" and seen["key_file"] == str(key)
    assert seen["record"]["method_effective"] == "scudo"
    assert seen["record"]["method_source"] == "auto"


@pytest.mark.parametrize("code", ["method.windows_mixed_cohort",
                                  "method.go_no_runtime_metadata", "method.not_msl"])
def test_other_no_heap_reasons_still_refuse_without_the_fallback(code, tmp_path, monkeypatch):
    import memdiver.app.pipeline_method as pm
    from memdiver.cli import pipeline as cli_pipeline

    monkeypatch.setattr(pm, "detect_heap_method", lambda *_a, **_kw: {
        "method": "positional", "reason": "why", "reason_code": code, "reason_params": {}})

    def _forbidden(*_a, **_kw):
        raise AssertionError("no Scudo fall-back for " + code)

    monkeypatch.setattr(cli_pipeline, "_run_heap_block_session", _forbidden)
    args = _parse(["search-reduce", "--state", str(tmp_path / "s.json"), "--reference-dump",
                   "r.msl", "-o", str(tmp_path / "c.json")])
    with pytest.raises(CapabilityError) as exc_info:
        cli_pipeline._search_reduce_heap_auto(args, {"dump_paths": ["r.msl", "b.msl"]})
    assert exc_info.value.code == cli_pipeline.NO_HEAP_METHOD_CODE


# -- guards -------------------------------------------------------------------------------


def test_brute_force_refuses_a_heap_auto_session_as_its_state(
    scudo_runs,
    tmp_path,
    monkeypatch,
):
    from memdiver.cli.pipeline import _refuse_scudo_session_as_state

    state = _collect(monkeypatch, tmp_path, scudo_runs)
    with pytest.raises(CapabilityError) as exc_info:
        _refuse_scudo_session_as_state(str(state))
    err = exc_info.value
    assert err.code == "consensus.heap_auto_plugin_unsupported"
    assert err.category is ErrorCategory.INVALID_INPUT
    assert "heap-auto session" in str(err)
    assert "Run brute-force without --state" in str(err)


@pytest.mark.parametrize(
    "allocator, module",
    [
        ("scudo", tools_pipeline_android),
        ("windows_heap", tools_pipeline_windows),
        ("go_heap", goheap_reduce),
    ],
)
def test_brute_force_still_refuses_each_forced_session_by_its_method(
    allocator,
    module,
    tmp_path,
    monkeypatch,
):
    from memdiver.cli.pipeline import _refuse_scudo_session_as_state

    state = _collect(monkeypatch, tmp_path, [], allocator=allocator)
    with pytest.raises(CapabilityError) as exc_info:
        _refuse_scudo_session_as_state(str(state))
    assert exc_info.value.code == module.PLUGIN_UNSUPPORTED_CODE


def test_a_legacy_auto_state_is_refused_as_a_scudo_session(tmp_path, monkeypatch):
    from memdiver.cli.pipeline import _refuse_scudo_session_as_state

    state = _without_method(_collect(monkeypatch, tmp_path, []))
    with pytest.raises(CapabilityError) as exc_info:
        _refuse_scudo_session_as_state(str(state))
    assert exc_info.value.code == tools_pipeline_android.PLUGIN_UNSUPPORTED_CODE


def test_bad_allocator_refusal_names_auto_as_the_heap_method_picker(tmp_path):
    from memdiver.cli.consensus import _cmd_consensus_begin

    with pytest.raises(CapabilityError) as exc_info:
        _cmd_consensus_begin(
            _parse(
                ["consensus-begin", "--state", str(tmp_path / "s.json"), "--allocator", "ptmalloc2"]
            )
        )
    assert exc_info.value.code == "consensus.bad_scudo_allocator"
    assert "--allocator auto (pick Windows heap, Go heap or Scudo" in str(exc_info.value)


# -- heap-auto detection sees the key material ---------------------------------------------

def test_heap_auto_detection_gets_the_search_reduce_key_material(monkeypatch, tmp_path):
    """search-reduce's --key-file reaches the heap-auto detector (an encrypted Windows or
    Go cohort is probed decrypted); without key flags the detector gets ``None``."""
    import argparse

    from memdiver.app import pipeline_method
    from memdiver.cli import pipeline as cli_pipeline

    seen = []

    def fake_detect(paths, reference, *, key_material=None):
        seen.append(key_material)
        raise RuntimeError("stop after detection")

    monkeypatch.setattr(pipeline_method, "detect_heap_method", fake_detect)
    key = tmp_path / "k.key"
    key.write_bytes(b"\x01" * 32)
    state = {"dump_paths": ["a.msl", "b.msl"]}
    for key_file, keyed in ((str(key), True), (None, False)):
        args = argparse.Namespace(reference_dump="a.msl", key_file=key_file, passphrase=None,
                                  kem_key_file=None)
        with pytest.raises(RuntimeError, match="stop after detection"):
            cli_pipeline._search_reduce_heap_auto(args, state)
        assert (seen[-1] is not None) is keyed
