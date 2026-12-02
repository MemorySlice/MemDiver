"""Inspect memory images, create views, and extract process captures.

The routes can also inventory capture folders, find sibling processes,
and compare sibling memory. Background operations return a task ID and
status. Follow progress on the task WebSocket. The completed task has
an ``image_result`` artifact.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, Query
from pydantic import Field

from memdiver.api.path_policy import admit_read_path, allowed_roots
from memdiver.api.dependencies import task_manager_or_503
from memdiver.api.routers._common import StrictModel, submit_job
from memdiver.api.routers.annotations import contained_case_dir
from memdiver.app import tools_image, tools_ram_map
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
def probe_image(image_path: str, banners: bool = False, isf: Optional[str] = None,
                validate_isf: bool = False):
    """Report image details, optionally scanning banners or validating a supplied ISF."""
    return tools_image.image_probe_result(image_path, banners, isf, validate_isf=validate_isf).payload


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


@router.get("/banner")
def kernel_banner(view_path: str):
    """Read the banner at the kernel symbol in a profiled view."""
    return tools_image.image_banner_result(view_path, admit_read_path).payload


class ImageHexTargetRequest(StrictModel):
    view_path: str
    address: str = Field(max_length=18)
    space: Literal["physical", "kernel_va", "process_va"]
    length: int = Field(default=1, ge=1, le=1024)
    pid: Optional[int] = Field(default=None, ge=0, lt=2**31)
    capture_id: Optional[str] = None


@router.post("/hex-target")
def image_hex_target(req: ImageHexTargetRequest):
    """Locate a result's exact address in a compatible hex view of the same capture."""
    from memdiver.core.image.ram_map_navigation import resolve_location
    from memdiver.app.windows_image_location import windows_physical_address

    start = tools_image.parse_address(req.address, "invalid_image_location", "address")
    if start < 0 or start + req.length > 2**64:
        raise tools_image.invalid_input("Invalid image address range.", "invalid_image_location")
    path, case_dir = tools_ram_map.ram_map_inputs(
        req.view_path, admit_read_path, contained_case_dir, address_space=False)
    return resolve_location(path, case_dir, start, req.length, req.space, req.pid, req.capture_id,
                            translate_image_va=windows_physical_address)


@router.get("/translate")
def translate_view_range(view_path: str, va: Optional[str] = None, length: Optional[int] = None,
                         len_: Optional[int] = Query(None, alias="len"),
                         offset: Optional[int] = None,
                         coordinate: Optional[Literal["va", "vas"]] = None):
    """Translate a view's virtual range to physical addresses and image offsets.

    The range starts at ``va`` (``0x…``), or at the hex view's ``offset`` in its
    ``coordinate`` (``va`` / ``vas``), which the server maps to an address (the
    client never applies a coordinate itself). ``length`` is the primary name (the
    one every surface uses); ``len`` is kept only as a compatibility alias for
    older clients and loses to ``length`` when both are sent. Default 1.
    """
    size = length if length is not None else (len_ if len_ is not None else 1)
    return tools_image.image_translate_result(view_path, va, size, admit_read=admit_read_path,
                                              offset=offset, coordinate=coordinate).payload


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


#: Largest result-page ``offset`` a RAM-map listing accepts (DuckDB OFFSET is signed 64-bit).
_MAX_RAM_MAP_OFFSET = 2**31 - 1


def _ram_map_inputs(view_path: str):
    """Resolve a RAM-map view under the API read policy and case write roots."""
    return tools_ram_map.ram_map_inputs(view_path, admit_read_path, contained_case_dir)


class RamMapBuildRequest(StrictModel):
    view_path: str


@router.post("/ram-map/build")
def build_ram_map(req: RamMapBuildRequest):
    view_path, case_dir = _ram_map_inputs(req.view_path)
    return _submit("ram_map", {"view_path": view_path, "case_dir": str(case_dir)})


@router.get("/ram-map")
def ram_map_status(view_path: str):
    from memdiver.core.image import ram_map

    view_path, case_dir = _ram_map_inputs(view_path)
    _, _, index = ram_map.index_path(view_path, case_dir)
    return {**ram_map.coverage(view_path), "ready": index.is_file()}


@router.get("/ram-map/tiles")
def ram_map_tiles(view_path: str, start: int, width: int, buckets: int,
                  offset: int = 0, search: str = "", sharing: Literal["all", "single", "multiple"] = "all"):
    from memdiver.core.image import ram_map

    if not (0 <= start < 2**52 and 1 <= width <= 2**52 and 1 <= buckets <= 256
            and start + width * buckets <= 2**53 and 0 <= offset <= _MAX_RAM_MAP_OFFSET
            and len(search) <= 256):
        raise tools_image.invalid_input("Invalid RAM map viewport.", "invalid_ram_map_window")
    view_path, case_dir = _ram_map_inputs(view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        return ram_map.viewport(db, start, width, buckets, offset, search, sharing)


@router.get("/ram-map/page")
def ram_map_page(view_path: str, pfn: int, offset: int = 0):
    from memdiver.core.image import ram_map

    if not (0 <= pfn < 2**52 and 0 <= offset <= _MAX_RAM_MAP_OFFSET):
        raise tools_image.invalid_input("Invalid RAM map page.", "invalid_ram_map_page")
    view_path, case_dir = _ram_map_inputs(view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        return ram_map.inspect(db, pfn, offset)


@router.get("/ram-map/project")
def ram_map_project(view_path: str, pid: int, virtual_address: str, length: int):
    from memdiver.core.image import ram_map

    try:
        start = int(virtual_address, 16)
    except ValueError:
        start = -1
    if not (0 <= start < 2**64 and 1 <= length <= 1024 * 1024 and start + length <= 2**64
            and 0 <= pid < 2**31):
        raise tools_image.invalid_input("Invalid process virtual range.", "invalid_ram_map_range")
    view_path, case_dir = _ram_map_inputs(view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        return ram_map.project(db, pid, start, length)


def _finding_range(address, length):
    try:
        start = int(address, 16)
    except ValueError:
        start = -1
    if not (0 <= start < 2**64 and 1 <= length <= 1024 * 1024 and start + length <= 2**64):
        raise tools_image.invalid_input("Invalid finding range.", "invalid_ram_map_range")
    return start


def _finding_projection(view_path, case_dir, source_view_path):
    from memdiver.core.image import ram_map
    from memdiver.core.image.view_descriptor import ViewKind

    source_path, source = tools_ram_map._admit_view_files(source_view_path, admit_read_path)
    _, descriptor, target = ram_map.index_path(view_path, case_dir)
    if source.image_sha256 != descriptor.image_sha256:
        raise tools_image.invalid_input("This finding belongs to another image.", "ram_map_image_mismatch")
    _, _, source_index = ram_map.index_path(str(source_path), case_dir)
    if source.view is ViewKind.PHYSICAL:
        return ram_map.physical_fragments
    if source.view is ViewKind.PROCESS and source_index == target:
        return lambda db, start, length: ram_map.project(db, source.pid, start, length)
    raise tools_image.invalid_input("This finding needs a physical address or a matching process profile.",
                                    "ram_map_finding_unavailable")


@router.get("/ram-map/finding")
def ram_map_finding(view_path: str, source_view_path: str, address: str, length: int):
    from memdiver.core.image import ram_map

    start = _finding_range(address, length)
    view_path, case_dir = _ram_map_inputs(view_path)
    project = _finding_projection(view_path, case_dir, source_view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        return project(db, start, length)


class RamMapFindingRange(StrictModel):
    address: str = Field(max_length=18)
    length: int = Field(ge=1, le=1024 * 1024)


class RamMapFindingsRequest(StrictModel):
    view_path: str
    source_view_path: str
    findings: List[RamMapFindingRange] = Field(max_length=16)
    pid: Optional[int] = Field(default=None, ge=0, lt=2**31)


@router.post("/ram-map/findings")
def ram_map_findings(req: RamMapFindingsRequest):
    from memdiver.core.image import ram_map

    ranges = [(_finding_range(item.address, item.length), item.length) for item in req.findings]
    view_path, case_dir = _ram_map_inputs(req.view_path)
    project = _finding_projection(view_path, case_dir, req.source_view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        projected = [project(db, start, length) for start, length in ranges]
        return ram_map.finding_attribution(db, projected, req.pid)


@router.get("/ram-map/bytes")
def ram_map_bytes(view_path: str, pfn: int):
    from memdiver.core.image import ram_map

    if not 0 <= pfn < 2**52:
        raise tools_image.invalid_input("Invalid RAM map page.", "invalid_ram_map_page")
    view_path, case_dir = _ram_map_inputs(view_path)
    ram_map.index_path(view_path, case_dir)
    return ram_map.page_bytes(view_path, pfn)


@router.get("/ram-map/overlap")
def ram_map_overlap(view_path: str, left_pid: int, right_pid: int):
    from memdiver.core.image import ram_map, ram_map_relationships

    if not all(0 <= pid < 2**31 for pid in (left_pid, right_pid)) or left_pid == right_pid:
        raise tools_image.invalid_input("Choose two distinct process IDs.", "invalid_ram_map_pair")
    view_path, case_dir = _ram_map_inputs(view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        return ram_map_relationships.overlap(db, left_pid, right_pid)


class RamMapHexRequest(StrictModel):
    view_path: str
    address: str = Field(max_length=18)
    length: int = Field(ge=1, le=1024 * 1024)
    pid: Optional[int] = Field(default=None, ge=0, lt=2**31)


@router.post("/ram-map/hex-target")
def ram_map_hex_target(req: RamMapHexRequest):
    from memdiver.core.image.ram_map_navigation import resolve

    try:
        start = int(req.address, 16)
    except ValueError:
        start = -1
    if not (0 <= start < 2**64 and start + req.length <= 2**64):
        raise tools_image.invalid_input("Invalid image address range.", "invalid_ram_map_range")
    view_path, case_dir = _ram_map_inputs(req.view_path)
    return resolve(view_path, case_dir, start, req.length, req.pid)


class RamMapCompareRequest(StrictModel):
    view_path: str
    before_view_path: Optional[str] = None
    after_view_path: str
    mode: Literal["physical", "virtual", "artifact"] = "physical"
    before_address: str
    after_address: Optional[str] = None
    length: int = Field(ge=1, le=256 * 1024)
    confirmed_alignment: bool


@router.post("/ram-map/compare")
def ram_map_compare(req: RamMapCompareRequest):
    return tools_ram_map.compare_captures(
        view_path=req.view_path, before_view_path=req.before_view_path,
        after_view_path=req.after_view_path, mode=req.mode,
        before_address=req.before_address, after_address=req.after_address,
        length=req.length, confirmed_alignment=req.confirmed_alignment,
        resolve_inputs=_ram_map_inputs)


@router.get("/ram-map/evidence")
def ram_map_evidence(view_path: str, pfn: int):
    from memdiver.core.image import ram_map
    from memdiver.core.image.ram_map_evidence import inspect_evidence

    if not 0 <= pfn < 2**52:
        raise tools_image.invalid_input("Invalid RAM map page.", "invalid_ram_map_page")
    view_path, case_dir = _ram_map_inputs(view_path)
    _, _, index = ram_map.index_path(view_path, case_dir)
    observed = False
    if index.is_file():
        with ram_map.open_index(view_path, case_dir) as db:
            observed = db.execute("SELECT EXISTS (SELECT 1 FROM frames WHERE pfn = ?)", [pfn]).fetchone()[0]
    result = inspect_evidence(view_path, pfn)
    return {**result, "conflict": bool(observed and result["free"])}


@router.get("/ram-map/annotations")
def ram_map_annotations(view_path: str, start: str, end: str, offset: int = 0):
    from contextlib import nullcontext

    from memdiver.analysis.record_store import AnalysisRecord
    from memdiver.core.image import ram_map
    from memdiver.core.image.ram_map_annotations import matching_annotations

    try:
        low, high = int(start, 16), int(end, 16)
    except ValueError:
        low = high = -1
    if not (0 <= low < high <= 2**64 and 0 <= offset <= 100_000):
        raise tools_image.invalid_input("Invalid annotation range.", "invalid_ram_map_range")
    view_path, case_dir = _ram_map_inputs(view_path)
    _, descriptor, index = ram_map.index_path(view_path, case_dir)
    record = AnalysisRecord(tools_ram_map._annotation_case(view_path, case_dir, admit_read_path))
    admit_read_path(record.path_for(descriptor.capture_id))
    entries = record.latest(descriptor.capture_id)
    context = ram_map.open_index(view_path, case_dir) if index.is_file() else nullcontext()
    with context as db:
        return matching_annotations(entries, descriptor.capture_id, low, high, db, offset)
