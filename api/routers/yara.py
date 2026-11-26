"""Check, store, and run YARA rules against individual captures.

The check route reports compiler errors in a successful response with
``valid`` set to false. The scan route reads captured bytes in the requested
view or window. Results include coverage and completion fields. Scans
above the synchronous byte limit and requests with ``async`` set to true
return a task ID and status.

The rule routes manage the per-user library and case rule stores. Check
and scan requests can supply a stored rule name or inline rule source.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import APIRouter
from pydantic import Field

from memdiver.api.dependencies import task_manager_or_503
from memdiver.api.routers._common import SYNC_MAX_BYTES, StrictModel, submit_job
from memdiver.api.routers.image import _case_target
from memdiver.app import scan_plan, tools_yara, tools_yara_rules

router = APIRouter()

_RUNNER = "memdiver.app.pipeline.yara_task_runner.run_yara_job"


class CheckRequest(StrictModel):
    rule_source: Optional[str] = None
    rule_name: Optional[str] = None
    case_dir: Optional[str] = None


class ScanRequest(StrictModel):
    dump_path: str
    rule_source: Optional[str] = None
    rule_name: Optional[str] = None
    case_dir: Optional[str] = None
    view: Optional[str] = None
    offset: Optional[int] = None
    length: Optional[int] = None
    limit: int = tools_yara.DEFAULT_LIMIT
    timeout_s: int = tools_yara.DEFAULT_TIMEOUT_S
    async_: bool = Field(default=False, alias="async")


@router.post("/check")
def check_rule(req: CheckRequest):
    """Compile the rule and report its names, or the failing line."""
    return tools_yara.yara_check_result(
        req.rule_source, req.rule_name, _case_target(req.case_dir)).payload


def _scan_kwargs(req: ScanRequest) -> Dict[str, Any]:
    return {"dump_path": req.dump_path, "rule_source": req.rule_source, "view": req.view,
            "offset": req.offset, "length": req.length, "limit": req.limit,
            "timeout_s": req.timeout_s, "rule_name": req.rule_name,
            "case_dir": _case_target(req.case_dir)}


def _is_long_scan(req: ScanRequest) -> bool:
    return req.async_ or scan_plan.scan_size(
        req.dump_path, req.view, req.offset, req.length,
        check=tools_yara._check_view) > SYNC_MAX_BYTES


@router.post("/scan")
def scan_dump(req: ScanRequest):
    """Scan captured bytes or submit a job when requested or above the byte limit."""
    kwargs = _scan_kwargs(req)
    if _is_long_scan(req):
        return submit_job(task_manager_or_503(), "yara", _RUNNER, {"args": kwargs})
    return tools_yara.yara_scan_dump_result(**kwargs).payload


class RulePutRequest(StrictModel):
    rule_source: str
    scope: Optional[str] = None
    case_dir: Optional[str] = None


@router.get("/rules")
def list_rules(case_dir: Optional[str] = None):
    """List metadata for library rules and, if supplied, rules in the case directory."""
    return tools_yara_rules.yara_rule_list_result(_case_target(case_dir)).payload


@router.get("/rules/{name}")
def get_rule(name: str, case_dir: Optional[str] = None, scope: Optional[str] = None):
    """Return a stored rule. The default scope checks the case before the library."""
    return tools_yara_rules.yara_rule_get_result(
        name, _case_target(case_dir), scope).payload


@router.put("/rules/{name}")
def put_rule(name: str, req: RulePutRequest):
    """Check and store a rule, including a draft that fails compilation."""
    return tools_yara_rules.yara_rule_put_result(
        name, req.rule_source, req.scope, _case_target(req.case_dir)).payload


@router.delete("/rules/{name}")
def delete_rule(name: str, scope: Optional[str] = None,
                case_dir: Optional[str] = None):
    """Remove a rule from the selected scope and retain its last source in history."""
    return tools_yara_rules.yara_rule_delete_result(
        name, scope, _case_target(case_dir)).payload
