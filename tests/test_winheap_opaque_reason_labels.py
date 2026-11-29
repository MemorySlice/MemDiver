"""Drift guard: every Windows heap opaque-area reason has an en UI label.

The web UI shows ``opaque.by_reason`` keys through
``pipeline:run.windowsHeapFunnel.opaqueReasons.<reason>`` and falls back to a
humanised raw name, so a new backend reason without a label would never fail
on its own. This reads the reason constants from the engine and checks the
en locale (the frontend mirror is ``WINHEAP_OPAQUE_REASONS``, guarded by
``tests/frontend/i18n/winheap-opaque-reason-keys.test.ts``).
"""
from __future__ import annotations

import json

from memdiver.engine import winheap_block_consensus as winheap
from tests._paths import REPO_ROOT

EN_PIPELINE = REPO_ROOT / "frontend" / "src" / "i18n" / "locales" / "en" / "pipeline.json"


def _backend_reasons() -> set[str]:
    return {getattr(winheap, name) for name in winheap.__all__ if name.startswith("OPAQUE_")}


def _en_labels() -> dict:
    data = json.loads(EN_PIPELINE.read_text(encoding="utf-8"))
    return data["run"]["windowsHeapFunnel"]["opaqueReasons"]


def test_backend_exports_the_known_reasons():
    assert _backend_reasons() == {
        "opaque_range", "lfh_subsegment_undecoded", "allocation_state_unknown",
    }


def test_every_backend_reason_has_an_en_label():
    labels = _en_labels()
    missing = sorted(_backend_reasons() - labels.keys())
    assert not missing, f"opaque reasons with no en label: {missing}"
    for reason in _backend_reasons():
        assert labels[reason].strip() and labels[reason] != reason


def test_no_en_label_is_dead():
    assert sorted(_en_labels().keys() - _backend_reasons()) == []
