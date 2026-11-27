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


def _ram_map_inputs(view_path: str):
    from pathlib import Path

    path, descriptor = tools_image._read_descriptor(str(admit_read_path(view_path)))
    admit_read_path(descriptor.image_path(path))
    isf = descriptor.isf_path(path)
    if isf:
        admit_read_path(isf)
    case = path.parent.parent
    if case.name == "ram-map":
        case = case.parent
    def writable_case(candidate):
        root = Path(contained_case_dir(str(candidate)))
        workspace = root / "ram-map"
        if Path(contained_case_dir(str(workspace))) != workspace:
            raise tools_image.invalid_input("The RAM map workspace is redirected.", "ram_map_workspace")
        return root

    if path.parent.name == "views" and (case / "case.json").is_file():
        try:
            return str(path), writable_case(case)
        except CapabilityError:
            pass
    return str(path), writable_case(memdiver_home() / "cases" / "ram-map")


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
            and start + width * buckets <= 2**53 and offset >= 0 and len(search) <= 256):
        raise tools_image.invalid_input("Invalid RAM map viewport.", "invalid_ram_map_window")
    view_path, case_dir = _ram_map_inputs(view_path)
    with ram_map.open_index(view_path, case_dir) as db:
        return ram_map.viewport(db, start, width, buckets, offset, search, sharing)


@router.get("/ram-map/page")
def ram_map_page(view_path: str, pfn: int, offset: int = 0):
    from memdiver.core.image import ram_map

    if not (0 <= pfn < 2**52 and offset >= 0):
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

    source_path, source = tools_image._read_descriptor(str(admit_read_path(source_view_path)))
    admit_read_path(source.image_path(source_path))
    isf = source.isf_path(source_path)
    if isf:
        admit_read_path(isf)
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
    from memdiver.core.image import ram_map, ram_map_compare as comparison
    from memdiver.core.image.adapters import PhysicalAdapter
    from memdiver.core.image.context import get_image_context
    from memdiver.core.image.view_descriptor import ViewKind
    from volatility3.framework.exceptions import InvalidAddressException

    if not req.confirmed_alignment:
        raise tools_image.invalid_input("Confirm the capture and coordinate alignment.",
                                        "ram_map_alignment_required")
    if req.mode != "physical" and req.after_address is None:
        raise tools_image.invalid_input("Specify the address in capture B.",
                                        "invalid_ram_map_range")
    try:
        before_address = int(req.before_address, 16)
        after_address = int(req.after_address or req.before_address, 16)
    except ValueError:
        raise tools_image.invalid_input("Use hexadecimal comparison addresses.",
                                        "invalid_ram_map_range") from None
    if any(not 0 <= address <= 2**64 - req.length for address in (before_address, after_address)):
        raise tools_image.invalid_input("Invalid address range.", "invalid_ram_map_range")
    if req.mode == "physical" and before_address != after_address:
        raise tools_image.invalid_input("Physical comparison requires the same address in both images.",
                                        "ram_map_alignment_required")

    def evidence(view_path, address):
        view, case = _ram_map_inputs(view_path)
        path, descriptor, index = ram_map.index_path(view, case)
        adapter = PhysicalAdapter(get_image_context(descriptor.image_path(path), descriptor.image_sha256))

        def read(physical, length):
            try:
                content = adapter.read(physical, length)
            except InvalidAddressException:
                return None
            return content if len(content) == length else None

        if req.mode != "virtual":
            spans = comparison.physical_fragments(adapter.runs(), address, req.length)
            if not index.is_file():
                return descriptor, spans, read, None, True

        with ram_map.open_index(view, case) as db:
            if req.mode == "virtual":
                if descriptor.view is not ViewKind.PROCESS:
                    raise tools_image.invalid_input("Virtual comparison requires two process views.",
                                                    "ram_map_process_views_required")
                spans = comparison.fragments(
                    ram_map.project(db, descriptor.pid, address, req.length), address, "virtual")
                mapped = {
                    pfn for item in spans
                    for pfn in range(item.physical // ram_map.PAGE,
                                     (item.physical + item.length - 1) // ram_map.PAGE + 1)
                }
            else:
                mapped = comparison.observed_frames(db, address, req.length)
            partial = bool(db.execute("SELECT 1 FROM spaces WHERE state = 'partial' LIMIT 1").fetchone())
        return descriptor, spans, read, mapped, partial

    anchor_view, _ = _ram_map_inputs(req.view_path)
    _, anchor = tools_image._read_descriptor(anchor_view)
    source_a = (req.before_view_path or req.view_path) if req.mode == "virtual" else req.view_path
    left, before, read_before, mapped_before, partial_before = evidence(source_a, before_address)
    if left.capture_id != anchor.capture_id:
        raise tools_image.invalid_input("The process view for capture A belongs to another image.",
                                        "ram_map_image_mismatch")
    right, after, read_after, mapped_after, partial_after = evidence(req.after_view_path, after_address)
    if left.capture_id == right.capture_id:
        raise tools_image.invalid_input("Select two different captures.", "ram_map_same_capture")
    result = comparison.compare_fragments(req.length, before, after, read_before, read_after,
                                          mapped_before, mapped_after)
    return {**result, "before_capture": left.capture_id, "after_capture": right.capture_id,
            "partial_attribution": partial_before or partial_after,
            "before_address": hex(before_address), "after_address": hex(after_address)}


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
    record = AnalysisRecord(case_dir)
    admit_read_path(record.path_for(descriptor.capture_id))
    entries = record.latest(descriptor.capture_id)
    context = ram_map.open_index(view_path, case_dir) if index.is_file() else nullcontext()
    with context as db:
        return matching_annotations(entries, descriptor.capture_id, low, high, db, offset)
