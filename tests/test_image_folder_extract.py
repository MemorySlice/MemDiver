from pathlib import Path
from types import SimpleNamespace

import pytest

from memdiver.app import image_folder_extract as batch
from memdiver.core.service_errors import CapabilityError


@pytest.fixture
def cohort(tmp_path, monkeypatch):
    folder = tmp_path / "captures"
    folder.mkdir()
    files = [folder / f"{name}.lime" for name in ("first", "second")]
    for image in files:
        image.write_bytes(b"LiME test")
    profile = tmp_path / "profile.json"
    profile.write_text("{}")
    writes = []
    attempts = []

    monkeypatch.setattr(batch.tools_image, "file_sha256", lambda path: "profile-hash")
    monkeypatch.setattr(batch.tools_image, "_profiled_context",
                        lambda image, *_: (image, SimpleNamespace(sha256="profile-hash")))

    def facts(context, *, comm):
        pid = 11 if context == files[0] else 22
        return [SimpleNamespace(pid=pid, comm=comm, exe_path="/bin/target")], {}, {}

    monkeypatch.setattr("memdiver.core.image.siblings.collect_task_facts", facts)

    def open_view(image, view, *, pid, isf, out_path):
        Path(out_path).write_text(str(pid))

    def extract(view_path, out_path, *, checkpoint):
        pid = int(Path(view_path).read_text())
        attempts.append(pid)
        Path(out_path).write_bytes(b"MEMSLICE")
        checkpoint()
        writes.append(pid)
        return SimpleNamespace(payload={"captured_bytes": 4096, "state_bytes": {"captured": 4096}})

    monkeypatch.setattr(batch.tools_image, "image_open_view_result", open_view)
    monkeypatch.setattr(batch.tools_image, "image_extract_process_result", extract)

    def run(*, cancel=None, progress=None):
        return batch.extract_image_folder(
            str(folder), captures=list(map(str, files)), isf=str(profile),
            process_name="target", binary_path="/bin/target", read_roots=[str(tmp_path)],
            destination=str(tmp_path / "out"), cancel=cancel, progress=progress).payload

    return SimpleNamespace(run=run, files=files, writes=writes, attempts=attempts, tmp_path=tmp_path)


def test_cancelled_capture_is_rebuilt_and_completed_capture_is_reused(cohort):
    with pytest.raises(CapabilityError) as error:
        cohort.run(cancel=lambda: 22 in cohort.attempts)
    assert error.value.code == "cancelled"
    assert cohort.writes == [11]
    assert len(list((cohort.tmp_path / "out").iterdir())) == 1

    result = cohort.run()
    assert result["complete"]
    assert [row["reused"] for row in result["captures"]] == [True, False]
    assert cohort.writes == [11, 22]
    for row in result["captures"]:
        assert Path(row["view_path"]).is_file()
        assert Path(row["output_path"]).is_file()


def test_capture_failure_keeps_completed_artifact_for_retry(cohort, monkeypatch):
    extract = batch.tools_image.image_extract_process_result

    def fail_second(view_path, out_path, *, checkpoint):
        if Path(view_path).read_text() == "22":
            raise ValueError("test unreadable page")
        return extract(view_path, out_path, checkpoint=checkpoint)

    monkeypatch.setattr(batch.tools_image, "image_extract_process_result", fail_second)
    events = []
    result = cohort.run(progress=lambda pct, _, detail: events.append((pct, detail)))
    assert [pct for pct, _ in events] == [0, 0.5, 0.5, 1]
    assert [detail["status"] for _, detail in events] == ["running", "ready", "running", "failed"]
    assert events[1][1]["captured_bytes"] == 4096
    assert events[-1][1]["error"] == "test unreadable page"
    assert not result["complete"]
    assert result["captures"][0]["error"] is None
    assert result["captures"][1]["error"] == "test unreadable page"
    assert Path(result["captures"][0]["output_path"]).is_file()

    monkeypatch.setattr(batch.tools_image, "image_extract_process_result", extract)
    retried = cohort.run()
    assert retried["complete"]
    assert retried["captures"][0]["reused"]
