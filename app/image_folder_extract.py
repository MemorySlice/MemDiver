"""Process-view extraction for a selected memory-image cohort."""

import hashlib
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory

from memdiver.app import tools_image
from memdiver.core.image.capture_folder import MAX_CAPTURE_IMAGES, capture_images
from memdiver.core.path_sandbox import admit
from memdiver.core.service_errors import CapabilityError, ErrorCategory, invalid_input
from memdiver.core.service_result import ServiceResult


def _fingerprint(path: Path) -> tuple[int, int, int, int]:
    stat = path.stat()
    return stat.st_size, stat.st_mtime_ns, stat.st_dev, stat.st_ino


def _check_cancel(cancel) -> None:
    if cancel and cancel():
        raise CapabilityError("Image extraction cancelled", category=ErrorCategory.PRECONDITION,
                              code="cancelled")


def _extract_one(image: Path, profile: Path, profile_hash: str, process_name: str,
                 binary_path: str, destination: Path, roots: list[Path], cancel) -> dict:
    from memdiver.core.image.siblings import collect_task_facts

    fingerprint = _fingerprint(image)
    context, resolved = tools_image._profiled_context(image, str(profile), roots)
    if resolved.sha256 != profile_hash:
        raise invalid_input("Kernel profile changed during extraction", "capture_profile_changed")
    tasks, _, duplicates = collect_task_facts(context, comm=process_name)
    pids = {task.pid for task in tasks if task.comm == process_name and task.exe_path == binary_path}
    pids.update(pid for pid, original in duplicates.items() if original in pids)
    if len(pids) != 1:
        raise invalid_input("Expected one process matching the name and executable path",
                            "capture_process_ambiguous")
    pid = next(iter(pids))
    identity = [str(image), fingerprint, str(profile), profile_hash, process_name, binary_path, pid]
    key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    canonical = destination / key
    result_path = canonical / "result.json"
    result = {"path": str(image), "pid": pid, "view_path": str(canonical / "process.mdview"),
              "output_path": str(canonical / "process.msl"), "size": fingerprint[0],
              "mtime_ns": str(fingerprint[1]), "error": None}
    if canonical.is_symlink():
        raise invalid_input("Extraction output is a symbolic link", "capture_output_symlink")
    if result_path.is_file() and Path(result["view_path"]).is_file() and Path(result["output_path"]).is_file():
        return {**result, **json.loads(result_path.read_text()), "reused": True}

    _check_cancel(cancel)
    with TemporaryDirectory(prefix=f".{key}-", dir=destination, ignore_cleanup_errors=True) as temporary:
        stage = Path(temporary) / "ready"
        stage.mkdir()
        view_path = stage / "process.mdview"
        tools_image.image_open_view_result(str(image), "process", pid=pid,
                                           isf=str(profile), out_path=str(view_path))
        _check_cancel(cancel)
        payload = tools_image.image_extract_process_result(
            str(view_path), str(stage / "process.msl"), checkpoint=lambda: _check_cancel(cancel)).payload
        if not payload["captured_bytes"]:
            raise invalid_input("The target process has no captured pages", "capture_no_pages")
        if _fingerprint(image) != fingerprint or tools_image.file_sha256(profile) != profile_hash:
            raise invalid_input("The image or profile changed during extraction", "capture_input_changed")
        availability = {"captured_bytes": payload["captured_bytes"], "state_bytes": payload["state_bytes"]}
        (stage / "result.json").write_text(json.dumps(availability), encoding="utf-8")
        _check_cancel(cancel)
        try:
            os.rename(stage, canonical)
        except OSError:
            if canonical.is_symlink() or not result_path.is_file():
                raise
        return {**result, **availability, "reused": False}


def extract_image_folder(path: str, *, captures: list[str], isf: str, process_name: str,
                         binary_path: str, read_roots: list[str], destination: str,
                         include_ambiguous: bool = False, progress=None, cancel=None) -> ServiceResult:
    """Extract the matching process from each selected memory image.

    Require distinct images from the folder inventory and a readable kernel
    profile. Match one process per image by name and executable path. Save
    the process view and extracted capture in *destination*.

    Return one result per image in input order. The result sets ``complete``
    only when all images succeed. Cancellation raises ``CapabilityError``
    and can leave completed output on disk.
    """
    roots = [Path(root) for root in read_roots]
    folder = admit(path, roots).resolve()
    profile = admit(isf, roots).resolve()
    if not (folder.is_dir() and profile.is_file() and process_name.strip() and binary_path.strip()):
        raise invalid_input("Provide an image folder, profile, process name and executable path",
                            "capture_extraction_inputs")
    inventory, _ = capture_images(folder, include_ambiguous=include_ambiguous)
    chosen = [admit(path, roots).resolve() for path in captures]
    if (not chosen or len(chosen) > MAX_CAPTURE_IMAGES or len(chosen) != len(set(chosen))
            or any(path not in inventory for path in chosen)):
        raise invalid_input("Select distinct memory images from the capture folder",
                            "capture_extraction_selection")

    output = Path(destination)
    output.mkdir(parents=True, exist_ok=True)
    profile_hash = tools_image.file_sha256(profile)
    rows = []
    for index, image in enumerate(chosen):
        _check_cancel(cancel)
        if progress:
            progress(index / len(chosen), image.name, {"path": str(image), "status": "running"})
        try:
            rows.append(_extract_one(image, profile, profile_hash, process_name,
                                     binary_path, output, roots, cancel))
        except CapabilityError as error:
            if error.code == "cancelled":
                raise
            rows.append({"path": str(image), "error": error.message, "error_code": error.code})
        except Exception as error:
            rows.append({"path": str(image), "error": str(error) or type(error).__name__})
        if progress:
            row = rows[-1]
            detail = {"path": str(image), "status": "ready" if row["error"] is None else "failed"}
            detail.update({key: row[key] for key in ("error", "captured_bytes", "reused") if key in row})
            progress((index + 1) / len(chosen), image.name, detail)
    return ServiceResult.ok({"path": str(folder), "captures": rows,
                             "complete": all(row["error"] is None for row in rows)})
