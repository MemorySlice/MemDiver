"""Create, inspect, query, and populate analysis cases.

Case routes expose the manifest, table schemas, and annotation captures.
Query accepts one read-only SELECT statement. Context lookup returns
the records that contain the requested location. Export submits a task
whose result includes an ``image_result`` artifact.

Read routes use the read sandbox when it is configured. The create and
export routes check directory paths against the write roots.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter
from pydantic import Field

from memdiver.api.dependencies import task_manager_or_503
from memdiver.api.read_roots import sandbox_roots
from memdiver.api.routers._common import StrictModel, submit_job
from memdiver.api.routers.annotations import contained_case_dir
from memdiver.app import tools_case
from memdiver.core.path_sandbox import is_bare_case_name

router = APIRouter()


_RUNNER = "memdiver.app.pipeline.image_task_runner.run_image_job"


class InitRequest(StrictModel):
    case: str


class QueryRequest(StrictModel):
    case_dir: str
    sql: str
    limit: int = tools_case.DEFAULT_QUERY_LIMIT
    params: List[Any] = Field(default_factory=list)


class ContextAtRequest(StrictModel):
    case_dir: str
    location: Dict[str, Any]
    length: int = 1
    dump_path: Optional[str] = None
    tables: Optional[List[str]] = None


class ExportRequest(StrictModel):
    case_dir: str
    dump_path: str
    what: List[str] = Field(default_factory=lambda: ["auto"])
    run_id: Optional[str] = None


def _init_target(case: str) -> str:
    """Pass through a case name or blank input. Check other values as write paths."""
    if not case.strip() or is_bare_case_name(case):
        return case
    return contained_case_dir(case)


@router.post("/init")
def init_case(req: InitRequest):
    """Create a case or open the case already at the target."""
    return tools_case.case_init_result(_init_target(req.case)).payload


@router.get("/status")
def case_status(case_dir: str):
    """Return the manifest, table counts, and annotation captures."""
    return tools_case.case_status_result(case_dir).payload


@router.get("/manifest")
def case_manifest(case_dir: str):
    """List the case records and artifacts visible under the configured read policy."""
    return tools_case.case_manifest_result(case_dir, read_roots=sandbox_roots()).payload


@router.get("/schema")
def case_schema(case_dir: str):
    """Report each table's columns, location mappings, and row count."""
    return tools_case.case_schema_result(case_dir).payload


@router.post("/query")
def case_query(req: QueryRequest):
    """Run one read-only SELECT over the case tables."""
    return tools_case.case_query_result(
        req.case_dir, req.sql, req.limit, req.params).payload


@router.post("/context-at")
def context_at(req: ContextAtRequest):
    """Return the records that contain the requested location, outermost first."""
    return tools_case.context_at_result(
        req.case_dir, req.location, req.length, req.dump_path, req.tables).payload


@router.post("/export")
def export_case(req: ExportRequest):
    """Submit the job that exports a dump's tables into the case."""
    manager = task_manager_or_503()
    args = {"case_dir": contained_case_dir(req.case_dir), "dump_path": req.dump_path,
            "what": list(req.what), "run_id": req.run_id}
    return submit_job(manager, "image", _RUNNER, {"job": "case_export", "args": args})
