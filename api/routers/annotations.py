"""Read and update a capture's versioned annotation record.

Each route takes a case directory and capture ID. When the read sandbox
is enabled, list requests use its permitted roots. Add, supersede, and
retract requests require the case directory to be inside a write root.
The service appends a record for each update.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from memdiver.api.config import get_settings
from memdiver.app import tools_annotations
from memdiver.core.constants import memdiver_home
from memdiver.core.path_sandbox import contain_write_target

router = APIRouter()


class _CaseRequest(BaseModel):
    # Unknown fields are an error, not silently dropped: a misspelled field name
    # would otherwise turn into a default value with a 200 (cf. the
    # aligned-window anchor_path/dump_path drift bug).
    model_config = ConfigDict(extra="forbid")

    case_dir: str
    capture_id: str
    author: str = "human"


class AddRequest(_CaseRequest):
    kind: str = "annotation"
    locations: List[Dict[str, Any]] = Field(default_factory=list)
    label: str = ""
    payload: Dict[str, Any] = Field(default_factory=dict)
    support: List[Dict[str, str]] = Field(default_factory=list)
    length: Optional[int] = None


class SupersedeRequest(_CaseRequest):
    entry_id: str
    kind: Optional[str] = None
    locations: Optional[List[Dict[str, Any]]] = None
    label: Optional[str] = None
    payload: Optional[Dict[str, Any]] = None
    support: Optional[List[Dict[str, str]]] = None
    length: Optional[int] = None


class RetractRequest(_CaseRequest):
    entry_id: str
    reason: str = ""


def _write_roots() -> List[Path]:
    # Delegates to the shared helper (also used by the MCP write guard).
    from memdiver.api.read_roots import write_roots

    return write_roots()
    # Historical inline computation, kept for reference:
    # roots = [memdiver_home()]
    # upload_dir = get_settings().upload_dir
    # if upload_dir is not None:
    #     roots.append(Path(upload_dir))
    # return roots


def contained_case_dir(case_dir: str) -> str:
    """Resolve *case_dir* within a configured write root.

    On path denial, the API error handler returns HTTP 403 with the error
    code and category.
    """
    return contain_write_target(case_dir, _write_roots(),
                                field="case_dir / out_path", example_name="out/result")


@router.get("")
def list_annotations(case_dir: str, capture_id: str, kind: Optional[str] = None,
                     include_superseded: bool = False):
    """List entries for *capture_id* and filter by *kind* if supplied.

    Set *include_superseded* to include historical entries.
    """
    return tools_annotations.annotations_list_result(
        case_dir, capture_id, kind, include_superseded).payload


@router.post("/add")
def add_annotation(req: AddRequest):
    """Append one entry to the capture's analysis record."""
    return tools_annotations.annotations_add_result(
        contained_case_dir(req.case_dir), req.capture_id, req.kind, req.author,
        req.locations, req.label, req.payload, req.support, req.length).payload


@router.post("/supersede")
def supersede_annotation(req: SupersedeRequest):
    """Append a replacement for the requested entry and inherit omitted fields."""
    changes = req.model_dump(exclude_none=True, include=set(
        tools_annotations.SUPERSEDABLE_FIELDS))
    return tools_annotations.annotations_supersede_result(
        contained_case_dir(req.case_dir), req.capture_id, req.entry_id, req.author,
        **changes).payload


@router.post("/retract")
def retract_annotation(req: RetractRequest):
    """Withdraw ``entry_id`` by appending a retraction entry."""
    return tools_annotations.annotations_retract_result(
        contained_case_dir(req.case_dir), req.capture_id, req.entry_id, req.author,
        req.reason).payload
