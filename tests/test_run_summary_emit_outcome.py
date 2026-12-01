"""The persisted emit outcome: ``auto`` fallback, per-dump key proofs and emit warnings.

The live ``summary["emit"]`` carries them (``app.pipeline.emit_proven``); the persisted
task record (``app.pipeline.run_summary.record_summary``) keeps them so a reload repaints
the result view, never with key bytes or per-dump VAs. The runner exposes the emit
stage's own warnings under ``summary["emit"]["warnings"]`` as well as in the run verdict.
"""

from __future__ import annotations

import json

from memdiver.app.pipeline.emit_proven import (
    FALLBACK_ANCHOR,
    REFUSAL_SYNTHESIS,
    SELF_TEST_UNPROVEN,
    TEMPLATE_ANCHOR,
    TEMPLATE_PROVEN,
)
from memdiver.app.pipeline.pipeline_runner import _attach_emit_warnings
from memdiver.app.pipeline.run_summary import record_summary

KEY_ROW = {"index": 0, "dump_path": "/d/a.msl", "proof": "brute_force", "detail": "verified",
           "key_id": "0123456789abcdef", "sample_path": "/d/s", "chain": None,
           "vas": ["0x7f001000"], "key_hex": "aa" * 32}
FALLBACK = {"code": FALLBACK_ANCHOR, "severity": "warning", "cause": REFUSAL_SYNTHESIS,
            "cause_detail": None, "message": "emitted the anchor plugin"}


def _fallback_emit() -> dict:
    return {"template": TEMPLATE_ANCHOR, "template_requested": "auto", "plugin_path": "/p.py",
            "fallback": dict(FALLBACK), "keys": [dict(KEY_ROW)]}


def test_fallback_and_keys_are_persisted():
    out = record_summary({"emit": _fallback_emit()})["emit"]
    assert out["template"] == TEMPLATE_ANCHOR and out["template_requested"] == "auto"
    assert out["fallback"] == FALLBACK
    assert out["keys"] == [{"index": 0, "dump_path": "/d/a.msl", "proof": "brute_force",
                            "detail": "verified", "key_id": "0123456789abcdef", "chain": None}]


def test_persisted_keys_carry_no_key_bytes_or_addresses():
    blob = json.dumps(record_summary({"emit": _fallback_emit()}))
    assert "aa" * 32 not in blob and "key_hex" not in blob and "0x7f001000" not in blob


def test_emit_warnings_are_persisted():
    emit = {"template": TEMPLATE_PROVEN, "proven": False,
            "warnings": [{"code": "c", "severity": "warning", "message": "m", "extra": 1},
                         {"message": "no code"}]}
    assert record_summary({"emit": emit})["emit"]["warnings"] == [
        {"code": "c", "severity": "warning", "message": "m"}]


def test_a_plain_successful_emit_is_still_not_persisted():
    assert record_summary({"emit": {"template": TEMPLATE_PROVEN, "proven": True}}) is None


def test_attach_emit_warnings_copies_the_fallback_warning():
    summary = {"emit": _fallback_emit()}
    _attach_emit_warnings(summary)
    assert summary["emit"]["warnings"] == [FALLBACK]


def test_attach_emit_warnings_leaves_an_info_fallback_unchanged():
    emit = {**_fallback_emit(), "fallback": {**FALLBACK, "severity": "info"}}
    summary = {"emit": emit}
    _attach_emit_warnings(summary)
    assert "warnings" not in summary["emit"]


def test_attach_emit_warnings_without_emit_is_a_no_op():
    summary: dict = {}
    _attach_emit_warnings(summary)
    assert summary == {}


def test_attach_emit_warnings_for_an_unproven_plugin():
    summary = {"emit": {"template": TEMPLATE_PROVEN, "proven": False,
                        "targets": ["a", "b"], "proven_targets": ["a"]}}
    _attach_emit_warnings(summary)
    assert [w["code"] for w in summary["emit"]["warnings"]] == [SELF_TEST_UNPROVEN]


def test_live_key_rows_carry_each_dumps_key_and_the_record_drops_it():
    """The live ``emit.keys`` row names its dump's key (the web export dialog prefills
    every dump's own key from it); the persisted task record never keeps it."""
    from memdiver.app.pipeline.emit_peers import DumpKey

    proven = DumpKey(1, "/d/b.msl", "format_oracle", "proven", key=bytes([0xbb]) * 32)
    unproven = DumpKey(2, "/d/c.msl", "none", "none proven")
    live = [proven.to_live_dict(), unproven.to_live_dict()]
    assert [row["key_hex"] for row in live] == ["bb" * 32, None]
    assert "key_hex" not in proven.to_dict()
    persisted = record_summary({"emit": {**_fallback_emit(), "keys": live}})["emit"]["keys"]
    assert all("key_hex" not in row for row in persisted)
