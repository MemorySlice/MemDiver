"""Inspect memory images, create views, and extract process captures.

The routes can also inventory capture folders, find sibling processes,
and compare sibling memory. Background operations return a task ID and
status. Follow progress on the task WebSocket. The completed task has
an ``image_result`` artifact.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter
from pydantic import Field

from memdiver.api.path_policy import admit_read_path, allowed_roots
from memdiver.api.dependencies import task_manager_or_503
from memdiver.api.routers._common import StrictModel, submit_job
from memdiver.api.routers.annotations import contained_case_dir
from memdiver.app import tools_image
from memdiver.core.constants import memdiver_home
from memdiver.core.image.capture_folder import MAX_CAPTURE_IMAGES
from memdiver.core.path_sandbox import is_bare_case_name
from memdiver.core.service_errors import CapabilityError

router = APIRouter()

_RUNNER = "memdiver.app.pipeline.image_task_runner.run_image_job"


class ProfileRequest(StrictModel):
    image_path: str
    isf: Optional[str] = None
    allow_pakunoda: bool = True


class OpenViewRequest(StrictModel):
    image_path: Optional[str] = None
    view_path: Optional[str] = None
    view: str
    pid: Optional[int] = None
    isf: Optional[str] = None
    case_dir: Optional[str] = None
    out_path: Optional[str] = None
    no_profile: bool = False
    paging: Optional[Dict[str, Any]] = None
    draft: Optional[str] = None
    draft_version: Optional[str] = None


class ExtractRequest(StrictModel):
    view_path: str
    out_path: str


class CaptureFolderRequest(StrictModel):
    path: str
    isf: Optional[str] = None
    process_name: Optional[str] = None
    binary_path: Optional[str] = None
    include_ambiguous: bool = False


class ExtractFolderRequest(StrictModel):
    path: str
    captures: list[str] = Field(min_length=1, max_length=MAX_CAPTURE_IMAGES)
    isf: str
    process_name: str
    binary_path: str
    include_ambiguous: bool = False


class SiblingsRequest(StrictModel):
    image_path: str
    isf: Optional[str] = None
    comm: Optional[str] = None
    min_members: int = 1
    include_parent: bool = False
    accounting: bool = True
    open_views: bool = False
    case_dir: Optional[str] = None
    split_families: bool = True


class SiblingDiffRequest(StrictModel):
    image_path: str
    isf: Optional[str] = None
    comm: Optional[str] = None
    pids: Optional[List[int]] = None
    group: Optional[int] = None
    include_parent: bool = False
    frames: str = "private"
    top: int = 50
    align_by: str = "auto"
    propagate: bool = True
    case_dir: Optional[str] = None


def _contained(path: Optional[str]) -> Optional[str]:
    """Resolve a supplied write path against the permitted roots."""
    return contained_case_dir(path) if path else None


def _case_target(case_dir: Optional[str]) -> Optional[str]:
    """Return a case name as supplied or check an explicit directory as a write path."""
    if not case_dir or not case_dir.strip() or is_bare_case_name(case_dir):
        return case_dir or None
    return _contained(case_dir)


def _submit(job: str, args: Dict[str, Any]) -> Dict[str, Any]:
    return submit_job(task_manager_or_503(), "image", _RUNNER, {"job": job, "args": args})


@router.get("/probe")
def probe_image(image_path: str, banners: bool = False, isf: Optional[str] = None):
    """Report the image size and physical layers, with kernel banners on request."""
    return tools_image.image_probe_result(image_path, banners, isf).payload


@router.post("/profile")
def profile_image(req: ProfileRequest):
    """Start profile resolution and return the task identifier."""
    return _submit("profile", {"image_path": req.image_path, "isf": req.isf,
                               "allow_pakunoda": req.allow_pakunoda})


@router.post("/capture-folder")
def capture_folder(req: CaptureFolderRequest):
    """Submit a capture-folder inventory and optional profile or process checks."""
    args = req.model_dump()
    args["path"] = str(admit_read_path(req.path))
    if req.isf:
        args["isf"] = str(admit_read_path(req.isf))
    args["read_roots"] = [str(root) for root in allowed_roots()]
    return _submit("capture_folder", args)


@router.post("/open-view")
def open_view(req: OpenViewRequest):
    """Submit a job to write a view descriptor.

    A process view can inherit the image and profile from a source
    kernel descriptor.
    """
    case_dir = _case_target(req.case_dir)
    if req.view_path and not (req.case_dir or req.out_path):
        source = admit_read_path(req.view_path).resolve()
        candidate = source.parent.parent
        if source.parent.name == "views" and (candidate / "case.json").is_file():
            try:
                case_dir = contained_case_dir(str(candidate))
            except CapabilityError:
                # A read-only source case can still produce views in the default case.
                pass
    return _submit("open_view", {
        "image_path": req.image_path, "view": req.view, "pid": req.pid, "isf": req.isf,
        "case_dir": case_dir, "out_path": _contained(req.out_path),
        "no_profile": req.no_profile, "paging": req.paging, "draft": req.draft,
        "draft_version": req.draft_version, "view_path": req.view_path,
        "source_read_roots": [str(root) for root in allowed_roots()] if req.view_path else None})


@router.get("/processes")
def list_processes(view_path: str, limit: int = tools_image.DEFAULT_PROCESS_LIMIT,
                   source: Literal["pslist", "pstree", "psscan", "pidhashtable"] = "pslist"):
    """List processes from a profiled view using the selected inventory source."""
    if source == "pslist":
        return tools_image.image_processes_result(view_path, limit).payload
    return tools_image.image_process_source_result(view_path, limit, source).payload


@router.post("/extract-process")
def extract_process(req: ExtractRequest):
    """Submit the job that extracts a process view into an ``.msl``."""
    return _submit("extract_process", {"view_path": req.view_path,
                                       "out_path": _contained(req.out_path)})


@router.post("/extract-folder")
def extract_folder(req: ExtractFolderRequest):
    """Start process extraction for the selected images and return the task identifier."""
    args = req.model_dump()
    args["path"] = str(admit_read_path(req.path))
    args["isf"] = str(admit_read_path(req.isf))
    args["captures"] = [str(admit_read_path(path)) for path in req.captures]
    args["read_roots"] = [str(root) for root in allowed_roots()]
    args["destination"] = contained_case_dir(str(memdiver_home() / "capture-extractions"))
    return _submit("extract_folder", args)


@router.get("/siblings")
def list_siblings(image_path: str, isf: Optional[str] = None, comm: Optional[str] = None,
                  min_members: int = 1, include_parent: bool = False,
                  accounting: bool = True, split_families: bool = True):
    """List sibling groups and optionally collect frame accounting."""
    return tools_image.image_siblings_result(
        image_path, isf, comm, min_members, include_parent, accounting,
        split_families=split_families).payload


@router.post("/siblings")
def siblings_job(req: SiblingsRequest):
    """Submit the sibling job (may write one ``.mdview`` per member with ``open_views``)."""
    return _submit("siblings", {
        "image_path": req.image_path, "isf": req.isf, "comm": req.comm,
        "min_members": req.min_members, "include_parent": req.include_parent,
        "accounting": req.accounting, "open_views": req.open_views,
        "case_dir": _case_target(req.case_dir), "split_families": req.split_families})


@router.post("/sibling-diff")
def sibling_diff_job(req: SiblingDiffRequest):
    """Submit the sibling-differential job (writes one ``.mdview`` per member)."""
    return _submit("sibling_diff", {
        "image_path": req.image_path, "isf": req.isf, "comm": req.comm, "pids": req.pids,
        "group": req.group, "include_parent": req.include_parent, "frames": req.frames,
        "top": req.top, "align_by": req.align_by, "propagate": req.propagate,
        "case_dir": _case_target(req.case_dir)})
