"""A failed or unreadable dump probe in ``app.pipeline_method``.

* a probe row carrying ``error`` is never memoized: a transient failure is
  probed again, while a successful probe stays a memo hit;
* an encrypted (no key) Windows ``.msl`` reference is reported as
  ``method.encrypted`` -- not as a mixed Windows cohort -- and its heap is not
  scanned.

The dump sources are fakes (``open_dump`` / ``platform_of`` / ``scan_blocks``
monkeypatched); the files exist only so the probe can stat them.
"""

from __future__ import annotations

import contextlib
import types
from pathlib import Path
from typing import Dict, List

import pytest

from memdiver.app import pipeline_method as pm
from memdiver.msl.enums import TagStatus


class _FakeSource:
    format_name = "msl"

    def __init__(self, tag_status: TagStatus) -> None:
        self.tag_status = tag_status


@pytest.fixture
def windows_cohort(tmp_path, monkeypatch) -> Dict[str, object]:
    """Two fake Windows ``.msl`` paths; the fake's tag status and scan are settable."""
    import memdiver.core.dump_source as dump_source
    import memdiver.engine.winheap_block_consensus as wbc
    import memdiver.heap.platform as platform

    fake = {"opens": 0, "scans": 0, "tag_status": TagStatus.NOT_ENCRYPTED, "fail": False}

    @contextlib.contextmanager
    def fake_open(_path, **_kw):
        fake["opens"] += 1
        yield _FakeSource(fake["tag_status"])

    def fake_scan(_source):
        fake["scans"] += 1
        if fake["fail"]:
            raise OSError("transient read failure")
        return types.SimpleNamespace(allocator="nt", heap_kinds=["nt"], blocks=5)

    monkeypatch.setattr(dump_source, "open_dump", fake_open)
    monkeypatch.setattr(platform, "platform_of", lambda _s: types.SimpleNamespace(os="windows"))
    monkeypatch.setattr(wbc, "scan_blocks", fake_scan)
    paths: List[str] = []
    for i in range(2):
        path = Path(tmp_path, f"w{i}.msl")
        path.write_bytes(b"x")
        paths.append(str(path))
    fake["paths"] = paths
    return fake


def test_a_transient_probe_failure_is_probed_again(windows_cohort):
    paths = windows_cohort["paths"]
    windows_cohort["fail"] = True
    assert pm.detect_pipeline_method(paths)["reason_code"] == pm.REASON_WINDOWS_MIXED_COHORT
    windows_cohort["fail"] = False
    opens = windows_cohort["opens"]
    assert pm.detect_pipeline_method(paths)["reason_code"] == pm.REASON_WINDOWS_HEAP
    assert windows_cohort["opens"] - opens == 2  # both dumps re-probed, no cache_clear


def test_a_successful_probe_is_still_memoized(windows_cohort):
    paths = windows_cohort["paths"]
    assert pm.detect_pipeline_method(paths)["method"] == pm.METHOD_WINDOWS_HEAP
    opens = windows_cohort["opens"]
    assert pm.detect_pipeline_method(paths)["method"] == pm.METHOD_WINDOWS_HEAP
    assert windows_cohort["opens"] == opens


def test_a_failed_probe_row_still_reports_its_error(windows_cohort):
    windows_cohort["fail"] = True
    row = pm._dump_probe(windows_cohort["paths"][0], full=True)
    assert row["error"] == "OSError: transient read failure"
    assert row["path"] == windows_cohort["paths"][0]


def test_an_encrypted_windows_reference_is_reported_as_encrypted(windows_cohort):
    windows_cohort["tag_status"] = TagStatus.MISSING_KEY
    windows_cohort["fail"] = True  # an unreadable heap would fail to scan
    found = pm.detect_pipeline_method(windows_cohort["paths"])
    assert found["method"] == pm.METHOD_POSITIONAL
    assert found["reason_code"] == pm.REASON_ENCRYPTED
    assert found["reason_params"] == {"dump": "w0.msl",
                                      "tag_status": TagStatus.MISSING_KEY.value}
    assert windows_cohort["scans"] == 0


def test_every_msl_probe_row_records_its_tag_status(windows_cohort):
    row = pm._dump_probe(windows_cohort["paths"][0], full=False)
    assert row["tag_status"] == TagStatus.NOT_ENCRYPTED.value
    assert row["blocks"] == 5
