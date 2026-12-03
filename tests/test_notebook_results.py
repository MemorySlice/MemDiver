"""Regression coverage for explicit saves to the project database."""

import pytest

from memdiver.engine.project_db import HAS_DUCKDB, ProjectDB


@pytest.mark.skipif(not HAS_DUCKDB, reason="ProjectDB dependencies unavailable")
def test_notebook_results_reopen_and_failed_writes_are_atomic(tmp_path):
    path = tmp_path / "project.duckdb"
    view = {"version": 1, "scope": "view", "views": {"variance": {"values": [0.0, 1.0]}}}
    notebook = {**view, "scope": "notebook", "workspace": {"mode": "research"}}

    with ProjectDB(path) as database:
        view_id = database.save_notebook_result("Experiment", view)
        notebook_id = database.save_notebook_result("Experiment", notebook)
        with pytest.raises(ValueError):
            database.save_notebook_result("Invalid", {"value": float("nan")})

    with ProjectDB(path) as database:
        assert {row[0] for row in database.list_notebook_results()} == {view_id, notebook_id}
        assert database.load_notebook_result(view_id) == view
        assert database.load_notebook_result(notebook_id) == notebook


def test_research_windows_use_shared_length_and_each_library_hit_offset(tmp_path):
    from types import SimpleNamespace

    from memdiver.ui.views import research

    first = tmp_path / "first.raw"
    second = tmp_path / "second.raw"
    first.write_bytes(b"xxKEY")
    second.write_bytes(b"xKEYyy")
    state = SimpleNamespace(selected_phase="post_handshake", normalize_phases=False)
    runs = [
        SimpleNamespace(run_number=index, get_dump_for_phase=lambda _, path=path: SimpleNamespace(path=path))
        for index, path in enumerate([first, second], 1)
    ]
    selection = {"Library": "first", "Byte offset": 2, "First run": "1", "Second run": "2"}
    variance = research.compute(research.VARIANCE, state, selection, runs, [])
    assert variance["offset"] == 2
    assert len(variance["values"]) == 3
    diff = research.compute(research.DIFF, state, selection, runs, [])
    assert [bytes.fromhex(value) for value in diff["windows"]] == [b"KEY", b"EYy"]

    reports = [
        SimpleNamespace(library=path.stem, hits=[
            SimpleNamespace(secret_type="test", offset=offset, length=3, dump_path=path)
        ])
        for path, offset in [(first, 2), (second, 1)]
    ]
    selection["Secret type"] = "test"
    comparison = research.compute(research.LIBRARIES, state, selection, runs, reports)
    for window in comparison["windows"]:
        index = window["offset"] - window["start"]
        assert bytes.fromhex(window["data"])[index:index + 3] == b"KEY"


def test_notebook_wizard_renders_before_a_dataset_is_selected(monkeypatch, tmp_path):
    import importlib.util
    from pathlib import Path

    pytest.importorskip("marimo")
    monkeypatch.setenv("XDG_DATA_HOME", str(tmp_path))
    path = Path(__file__).resolve().parents[1] / "run.py"
    spec = importlib.util.spec_from_file_location("memdiver_notebook_smoke", path)
    notebook = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(notebook)

    outputs, _ = notebook.app.run()
    assert any("Step 1: Input Type" in getattr(output, "text", "") for output in outputs)


def test_phase_lifecycle_counts_missing_captures(tmp_path):
    from memdiver.ui.state import AppState
    from memdiver.ui.views import research

    library = tmp_path / "TLS13" / "default" / "testlib"
    for run_number in (1, 2):
        run = library / f"testlib_run_13_{run_number}"
        run.mkdir(parents=True)
        (run / "keylog.csv").write_text(
            "line\nCLIENT_RANDOM " + "aa" * 32 + " " + "bb" * 48 + "\n"
        )
        (run / "20240101_120000_000001_post_handshake.dump").write_bytes(b"\xbb" * 48)
        if run_number == 1:
            (run / "20240101_120000_000001_pre_handshake.dump").write_bytes(bytes(48))

    state = AppState()
    state.dataset_root = str(tmp_path)
    state.protocol_name = "TLS"
    state.protocol_version = "13"
    state.scenario = "default"
    state.keylog_filename = "keylog.csv"
    runs = research.discover(state, "testlib")
    result = research.compute(research.LIFECYCLE, state, {"Library": "testlib"}, runs, [])
    assert result["run_count"] == 2
    assert result["coverage"] == {"pre_handshake": 1, "post_handshake": 2}
    assert result["presence"] == {
        "pre_handshake": {}, "post_handshake": {"CLIENT_RANDOM": True},
    }
