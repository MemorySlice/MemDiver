"""Run and manage Volatility 3 plugins through the API.

Use memory image views for in-process plugin runs. Import external
results or register a run in a case to query and annotate its rows.
The plugin source and fixture routes keep versioned case records.
Loading user plugin source executes Python in the server process.

Long runs can use background jobs. Discovery always uses a job.
Synthesis submits a job for full images, additional proof targets,
review-only requests, or an explicit asynchronous request. Check
each target's result before interpreting a proof verdict.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter
from fastapi.responses import FileResponse
from pydantic import Field

from memdiver.api.dependencies import task_manager_or_503
from memdiver.api.models import KeyMaterialFields
from memdiver.api.routers._common import StrictModel, submit_job
from memdiver.api.routers.image import _case_target, _contained
from memdiver.api.services.key_material import decode_key_material
from memdiver.app.discover_surface import check_discover_dumps, checked_synth_options
from memdiver.app.tools_discover import DEFAULT_TOP as DISCOVER_DEFAULT_TOP
from memdiver.app.tools_discover import SOURCES as DISCOVER_SOURCES
from memdiver.engine.candidate_oracle import DEFAULT_BUDGET_S as DISCOVER_DEFAULT_BUDGET_S
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.app.vol3_surface_limits import (
    MAX_EXEC_TIMEOUT_S,
    REFEREE_MAX_CAPTURES,
    SYNTH_MAX_DUMPS,
    SYNTH_MAX_FIELD_VIEWS,
    check_referee_request,
    check_synth_request,
    synth_verification_targets,
)
from memdiver.app import (
    vol3_exports,
    vol3_view_exec,
    tools_case,
    tools_pipeline,
    tools_vol3,
    tools_vol3_dev,
    tools_vol3_fixtures,
    tools_vol3_referee,
    tools_vol3_sources,
)

router = APIRouter()

_RUNNER = "memdiver.app.pipeline.vol3_task_runner.run_vol3_job"
_SYNTH_RUNNER = "memdiver.app.pipeline.vol3_synth_task_runner.run_synth_job"
#: Job kind of a background synthesis; its artifact is ``vol3_synth_result``.
SYNTH_JOB_KIND = "vol3_synth"
_DISCOVER_RUNNER = "memdiver.app.pipeline.vol3_discover_task_runner.run_discover_job"
_EXEC_VIEW_RUNNER = "memdiver.app.pipeline.vol3_exec_view_task_runner.run_exec_view_job"
#: Job kind of a background plugin run on a view; its artifact is ``vol3_exec_view_result``.
EXEC_VIEW_JOB_KIND = "vol3_exec_view"
#: Job kind of a background blind run; its artifact is ``vol3_discover_result``.
DISCOVER_JOB_KIND = "vol3_discover"
#: A run within both bounds is answered inline; beyond either it becomes a job.
SYNC_MAX_TIMEOUT_S = 30.0
SYNC_MAX_LIMIT = 10_000


class DescribeRequest(StrictModel):
    plugin: str = ""
    source: Optional[str] = None
    source_name: Optional[str] = None
    source_sha256: Optional[str] = None
    case_dir: Optional[str] = None


class RunRequest(StrictModel):
    view_path: str
    plugin: str = ""
    args: Dict[str, Any] = Field(default_factory=dict)
    case_dir: Optional[str] = None
    limit: int = SYNC_MAX_LIMIT
    timeout_s: float = SYNC_MAX_TIMEOUT_S
    max_rows: int = tools_vol3.DEFAULT_MAX_ROWS
    column_map: Optional[Dict[str, Optional[str]]] = None
    source: Optional[str] = None
    source_name: Optional[str] = None
    source_sha256: Optional[str] = None
    out_dir: Optional[str] = None
    async_: bool = Field(default=False, alias="async")


class QueryRequest(StrictModel):
    case_dir: str
    sql: Optional[str] = None
    saved: Optional[str] = None
    params: List[Any] = Field(default_factory=list)
    limit: int = tools_case.DEFAULT_QUERY_LIMIT


class AnnotateRequest(StrictModel):
    case_dir: str
    table: str
    run_id: str
    column: str
    rows: Optional[List[int]] = None
    label_column: Optional[str] = None
    author: str = "tool:vol3"


class ScaffoldRequest(StrictModel):
    name: str
    os_family: str = "linux"
    description: str = ""
    per_process: bool = True


class CheckRequest(StrictModel):
    source: Optional[str] = None
    source_name: Optional[str] = None
    case_dir: Optional[str] = None
    view_path: Optional[str] = None


class SourcePutRequest(StrictModel):
    case_dir: str
    source: str
    view_path: Optional[str] = None


class FixturePutRequest(StrictModel):
    case_dir: str
    view_path: str
    expect: List[Dict[str, Any]]
    plugin: str = ""
    source_name: Optional[str] = None
    args: Dict[str, Any] = Field(default_factory=dict)


class FixtureRunRequest(StrictModel):
    case_dir: str
    view_path: Optional[str] = None
    limit: int = tools_vol3_fixtures.DEFAULT_FIXTURE_ROWS
    timeout_s: float = tools_vol3_fixtures.DEFAULT_FIXTURE_TIMEOUT_S
    register_run: bool = False


class ImportRequest(StrictModel):
    case_dir: str
    path: str
    table: str
    capture_id: str
    image_sha256: Optional[str] = None
    locations: Optional[Dict[str, str]] = None
    format: str = "auto"


class WriteConfigRequest(StrictModel):
    view_path: str
    out_path: str
    plugin: str = "linux.pslist.PsList"
    source: Optional[str] = None
    source_name: Optional[str] = None
    case_dir: Optional[str] = None


def _run_kwargs(req: RunRequest) -> Dict[str, Any]:
    return {"view_path": req.view_path, "plugin": req.plugin, "args": req.args,
            "case_dir": _case_target(req.case_dir), "limit": req.limit,
            "timeout_s": req.timeout_s, "max_rows": req.max_rows,
            "column_map": req.column_map, "source": req.source,
            "source_name": req.source_name, "source_sha256": req.source_sha256, "out_dir": _contained(req.out_dir)}


def _is_long_run(req: RunRequest) -> bool:
    return (req.async_ or req.timeout_s > SYNC_MAX_TIMEOUT_S
            or req.limit > SYNC_MAX_LIMIT)


@router.get("/plugins")
def list_plugins(os_family: str = "linux", detailed: bool = False,
                 view_path: Optional[str] = None, case_dir: Optional[str] = None):
    """The bundled plugins of one OS family.

    ``detailed=true`` adds the MemDiver and case plugins (run by ``vol`` in a
    subprocess) and gives every entry ``runner`` and ``source``; ``view_path``
    then picks the OS family from the view's profile (``msl.*`` only for an
    ``.msl``).
    """
    if not detailed:
        return tools_vol3.vol3_plugins_result(os_family).payload
    from memdiver.api.path_policy import allowed_roots

    return vol3_view_exec.vol3_plugin_catalog_result(
        os_family, view_path=view_path, case_dir=_case_target(case_dir) if case_dir else None,
        read_roots=allowed_roots()).payload


@router.post("/describe")
def describe_plugin(req: DescribeRequest):
    """A plugin's user requirements."""
    return tools_vol3.vol3_describe_result(
        req.plugin, req.source, source_name=req.source_name, case_dir=req.case_dir,
        source_sha256=req.source_sha256).payload


@router.post("/run")
def run_plugin(req: RunRequest):
    """Run a plugin inline or submit a job.

    Use a job when requested or when the timeout or collection limit
    exceeds the synchronous limits.
    """
    kwargs = _run_kwargs(req)
    if _is_long_run(req):
        return submit_job(task_manager_or_503(), "vol3", _RUNNER, {"args": kwargs})
    return tools_vol3.vol3_run_result(**kwargs).payload


@router.post("/query")
def query_case(req: QueryRequest):
    """SQL or a saved query over a case; neither lists the saved queries."""
    return tools_vol3.vol3_query_result(
        req.case_dir, req.sql, req.saved, req.params, req.limit).payload


@router.post("/annotate")
def annotate_run(req: AnnotateRequest):
    """Append annotations for selected rows with a valid location."""
    return tools_vol3.vol3_annotate_result(
        _case_target(req.case_dir) or req.case_dir, req.table, req.run_id, req.column,
        rows=req.rows, label_column=req.label_column, author=req.author).payload


@router.post("/scaffold")
def scaffold_plugin(req: ScaffoldRequest):
    """Generate source for a new plugin."""
    return tools_vol3_dev.vol3_scaffold_result(
        req.name, os_family=req.os_family, description=req.description,
        per_process=req.per_process).payload


@router.post("/check")
def check_plugin(req: CheckRequest):
    """Load plugin source and report its description or a structured failure."""
    return tools_vol3_dev.vol3_check_result(
        req.source, req.view_path, source_name=req.source_name, case_dir=req.case_dir).payload


@router.post("/import")
def import_table(req: ImportRequest):
    """Register an external vol3 output file as a case table."""
    return tools_vol3_dev.vol3_import_parquet_result(
        _case_target(req.case_dir) or req.case_dir, req.path, table=req.table,
        capture_id=req.capture_id, image_sha256=req.image_sha256,
        locations=req.locations, format=req.format).payload


@router.post("/write-config")
def write_config(req: WriteConfigRequest):
    """Write a ``config.json`` reproducing the view's stack for a plugin."""
    return tools_vol3_dev.vol3_write_config_result(
        req.view_path, _contained(req.out_path) or req.out_path, req.plugin,
        source=req.source, source_name=req.source_name,
        case_dir=_case_target(req.case_dir)).payload


def _case(case_dir: str) -> str:
    return _case_target(case_dir) or case_dir


@router.get("/sources")
def list_sources(case_dir: str):
    """Stored user plugin sources of a case (metadata only)."""
    return tools_vol3_sources.vol3_source_list_result(_case(case_dir)).payload


@router.get("/sources/{name}/versions")
def source_versions(name: str, case_dir: str):
    return tools_vol3_sources.registered_source_versions(_case(case_dir), name)


@router.get("/sources/{name}")
def get_source(name: str, case_dir: str, origin: Optional[str] = None):
    """One stored plugin source with its metadata (``origin`` picks a side on a name clash)."""
    return tools_vol3_sources.vol3_source_get_result(_case(case_dir), name, origin).payload


@router.put("/sources/{name}")
def put_source(name: str, req: SourcePutRequest):
    """Store plugin source in the case, then check it (the check runs the source's module code)."""
    return tools_vol3_sources.vol3_source_put_result(
        _case(req.case_dir), name, req.source, req.view_path).payload


@router.get("/fixtures")
def list_fixtures(case_dir: str):
    """Stored plugin fixtures of a case."""
    return tools_vol3_fixtures.vol3_fixture_list_result(_case(case_dir)).payload


@router.put("/fixtures/{name}")
def put_fixture(name: str, req: FixturePutRequest):
    """Store a plugin fixture (validated predicates; an overwrite keeps the old one)."""
    return tools_vol3_fixtures.vol3_fixture_put_result(
        _case(req.case_dir), name, view_path=req.view_path, expect=req.expect,
        plugin=req.plugin, source_name=req.source_name, args=req.args).payload


@router.post("/fixtures/{name}/run")
def run_fixture(name: str, req: FixtureRunRequest):
    """Run a stored fixture and save the verdict if the capture ID is available."""
    return tools_vol3_fixtures.vol3_fixture_run_result(
        _case(req.case_dir), name, view_path=req.view_path, limit=req.limit,
        timeout_s=req.timeout_s, register_run=req.register_run).payload


class HuntSignatureRequest(StrictModel):
    task_id: str
    offset: int = Field(ge=0)
    length: int = Field(ge=1, le=160)
    threshold: float = Field(ge=0, le=16256.25)


class FieldVerificationView(StrictModel):
    view_path: str
    sample_path: str


class NegativeVerificationCapture(StrictModel):
    dump_path: str


class SynthesizeRequest(StrictModel, KeyMaterialFields):
    """Select findings, evidence, and verification targets for synthesis.

    The secret fields identify the findings. Inherited key material
    opens encrypted capture containers.
    """

    dump_paths: List[str] = Field(min_length=1, max_length=SYNTH_MAX_DUMPS)
    name: str
    #: Optional only with ``keys`` (a label's own oracles / ``keys_kind`` presets).
    oracle_kind: str = ""
    secret_hex: Union[str, List[str]] = ""
    hit: Optional[Dict[str, Any]] = None
    oracle_sample_path: Union[None, str, List[Optional[str]]] = None
    oracle_params: Optional[Dict[str, Any]] = None
    context: int = tools_pipeline.SYNTH_DEFAULT_CONTEXT
    case_dir: Optional[str] = None
    verify_on: List[str] = Field(default_factory=lambda: list(tools_pipeline.SYNTH_VERIFY_TARGETS))
    full_image: Optional[str] = None
    pid: Optional[int] = None
    full_image_sample: Optional[str] = None
    full_image_secret_hex: str = ""
    symbol_dirs: List[str] = Field(default_factory=list)
    #: Held-out mode: also prove on these pids of the image (see the producer).
    prove_pids: List[int] = Field(default_factory=list)
    #: Held-out mode: also prove on these captures the plugin did not learn from
    #: (read-sandboxed like every other path field; see the producer).
    prove_paths: List[str] = Field(default_factory=list, max_length=SYNTH_MAX_DUMPS)
    #: How the plugin finds the key: auto | anchor_regex | pointer_path (see the producer).
    locator: str = "auto"
    key_label: Optional[str] = None
    #: Multi-key synthesis: ONE plugin for several labelled keys (see the producer).
    #: Entries use the producer's field names (``key_hex`` there is the SECRET).
    keys: Optional[List[Dict[str, Any]]] = None
    keys_kind: Optional[str] = None
    vol_bin: Optional[str] = None
    vol_python: Optional[str] = None
    allow_high_entropy_context: bool = False
    review_only: bool = False
    hunt_signature: Optional[HuntSignatureRequest] = None
    field_views: List[FieldVerificationView] = Field(default_factory=list, max_length=SYNTH_MAX_FIELD_VIEWS)
    negative_control: Optional[NegativeVerificationCapture] = None
    async_: bool = Field(default=False, alias="async")


class RegisterReviewedSourceRequest(StrictModel):
    task_id: str
    case_dir: str
    expected_sha256: Optional[str] = None
    expected_version: Optional[int] = None


@router.post("/sources/register")
def register_reviewed_source(req: RegisterReviewedSourceRequest):
    import hashlib
    import json

    from memdiver.analysis.case import existing_case_dir
    from memdiver.api.services.artifact_store import ArtifactStoreError
    from memdiver.core.service_errors import invalid_input

    case = existing_case_dir(_case(req.case_dir))
    if case is None:
        raise invalid_input("Registration requires an existing case", "plugin.review_case_required")
    manager = task_manager_or_503()
    run = manager.get(req.task_id)
    if (run is None or run.kind != SYNTH_JOB_KIND or run.status.value != "succeeded"
            or run.params.get("registration_case") != case):
        raise invalid_input("Select a completed review for this case", "plugin.review_required")
    spec = next((artifact for artifact in run.artifacts if artifact.name == "vol3_synth_result"), None)
    if spec is None:
        raise invalid_input("The reviewed artifact is unavailable", "plugin.review_missing")
    try:
        raw = manager.artifact_store._resolve(req.task_id, spec.relpath, require_file=True).read_bytes()
    except (ArtifactStoreError, OSError) as error:
        raise invalid_input("The reviewed artifact is unavailable", "plugin.review_missing") from error
    if not spec.sha256 or hashlib.sha256(raw).hexdigest() != spec.sha256:
        raise invalid_input("The reviewed artifact has changed", "plugin.artifact_changed")
    return tools_vol3_sources.register_reviewed_source(
        case, req.task_id, json.loads(raw), req.expected_sha256, req.expected_version)


@router.delete("/sources/{name}")
def remove_registered_source(name: str, case_dir: str, expected_sha256: str, expected_version: int):
    return tools_vol3_sources.remove_registered_source(_case(case_dir), name, expected_sha256, expected_version)


class DiscoverRequest(StrictModel):
    """Select a sibling group or at least two capture inputs for discovery.

    The saved result identifies keys by ID and fingerprint.
    """

    image_path: Optional[str] = None
    isf: Optional[str] = None
    comm: Optional[str] = None
    pids: Optional[List[int]] = None
    group: Optional[int] = None
    include_parent: bool = False
    dump_paths: Optional[List[str]] = None
    top: int = DISCOVER_DEFAULT_TOP
    align_by: str = "auto"
    propagate: bool = True
    case_dir: Optional[str] = None
    sources: List[str] = Field(default_factory=lambda: list(DISCOVER_SOURCES))
    oracle_kind: str = ""
    oracle_params: Optional[Dict[str, Any]] = None
    oracle_sample_path: Optional[str] = None
    image_sample: Optional[bool] = None
    residue: Optional[bool] = None
    unaligned: bool = False
    lengths: Optional[List[int]] = None
    budget_s: Optional[float] = DISCOVER_DEFAULT_BUDGET_S
    max_regions: Optional[int] = None
    synthesize: bool = False
    synth_name: str = "memdiver_discovered"
    #: Member id (the dump index with ``dump_paths``, the pid with ``image_path``), else the
    #: process pid of exactly one member; default the last member. The result's
    #: ``synthesis.plugin_path`` names the plugin (a temp dir unless ``synth_options.case_dir``).
    hold_out: Optional[int] = None
    synth_options: Optional[Dict[str, Any]] = None


class ExecRequest(StrictModel):
    plugin: str
    image_path: str
    plugin_dirs: List[str] = Field(default_factory=list)
    symbol_dirs: List[str] = Field(default_factory=list)
    args: List[str] = Field(default_factory=list)
    include_memdiver_plugins: bool = True
    timeout_s: int = Field(default=tools_vol3_dev.DEFAULT_EXEC_TIMEOUT_S, ge=1,
                           le=MAX_EXEC_TIMEOUT_S)
    max_rows: int = tools_vol3_dev.DEFAULT_EXEC_MAX_ROWS
    vol_bin: Optional[str] = None
    vol_python: Optional[str] = None
    out_dir: Optional[str] = None
    #: A pipeline run whose emitted plugin to run: the server resolves its folder
    #: (first ``-p`` entry) from the task, and ``image_path`` must be one of its dumps.
    task_id: Optional[str] = None


class ExecViewRequest(StrictModel):
    """Run a plugin by name on the image of a kernel, process or image ``.mdview``."""

    plugin: str
    view_path: str
    args: List[str] = Field(default_factory=list)
    #: Overrides the server-owned ``-s`` directory built from the view's ISF.
    symbol_dirs: List[str] = Field(default_factory=list)
    plugin_dirs: List[str] = Field(default_factory=list)
    #: The case whose registered plugins (the catalogue's ``case`` group) join ``-p``.
    case_dir: Optional[str] = None
    timeout_s: int = Field(default=tools_vol3_dev.DEFAULT_EXEC_TIMEOUT_S, ge=1,
                           le=MAX_EXEC_TIMEOUT_S)
    max_rows: int = tools_vol3_dev.DEFAULT_EXEC_MAX_ROWS
    vol_bin: Optional[str] = None
    vol_python: Optional[str] = None
    out_dir: Optional[str] = None
    async_: bool = Field(default=False, alias="async")


class RefereeRequest(StrictModel):
    plugin: str
    corpus: str
    spec: Optional[Union[str, Dict[str, Any]]] = None
    pid_filter: List[int] = Field(default_factory=list)
    capture_filter: List[str] = Field(default_factory=list)
    timeout_s: int = Field(default=tools_vol3_referee.DEFAULT_TIMEOUT_S, ge=1, le=MAX_EXEC_TIMEOUT_S)


@router.get("/plugin-dir")
def plugin_dir():
    """The installed ``memdiver/vol3plugins`` directory, for ``vol -p``."""
    return tools_pipeline.vol3_plugin_dir()


def _synth_kwargs(req: SynthesizeRequest) -> Dict[str, Any]:
    """Resolve the case and prepare synthesis arguments before decoding job state."""
    from memdiver.analysis.case import existing_case_dir
    from memdiver.api.path_policy import admit_read_path

    return {"dump_paths": list(req.dump_paths), "name": req.name, "key_hex": req.secret_hex,
            "hit": req.hit, "oracle_kind": req.oracle_kind,
            "oracle_sample_path": req.oracle_sample_path, "oracle_params": req.oracle_params,
            "context": req.context, "case_dir": existing_case_dir(_case_target(req.case_dir)),
            "verify_on": tuple(req.verify_on), "full_image": req.full_image, "pid": req.pid,
            "vol_bin": req.vol_bin, "vol_python": req.vol_python,
            "allow_high_entropy_context": req.allow_high_entropy_context,
            "full_image_sample": req.full_image_sample,
            "full_image_key_hex": req.full_image_secret_hex,
            "symbol_dirs": list(req.symbol_dirs), "prove_pids": list(req.prove_pids) or None,
            "prove_paths": [str(admit_read_path(p)) for p in req.prove_paths] or None,
            "locator": req.locator, "key_label": req.key_label,
            "keys": req.keys, "keys_kind": req.keys_kind}


def _validate_hunt_signature(req: SynthesizeRequest) -> None:
    if req.hunt_signature is None:
        return
    from pathlib import Path

    from memdiver.api.path_policy import allowed_roots
    from memdiver.api.routers.pipeline import _resolve_consensus_state_path
    from memdiver.app.hunt_signature import signature_matches
    from memdiver.core.service_errors import invalid_input

    selection = req.hunt_signature
    manager = task_manager_or_503()
    run = manager.get(selection.task_id)
    if not run or run.kind != "pipeline" or run.status.value != "succeeded":
        raise invalid_input("Select a completed hunt with a saved finding", "signature_run_missing")
    state = _resolve_consensus_state_path(manager, selection.task_id, run)
    if state is None:
        raise invalid_input("This hunt has no saved consensus", "signature_alignment_missing")
    expected = [Path(path).resolve() for path in run.params.get("source_paths", [])]
    actual = [Path(path).resolve() for path in req.dump_paths]
    if actual != expected:
        raise invalid_input("Use the capture cohort from the selected hunt", "signature_cohort_changed")
    if req.allow_high_entropy_context:
        raise invalid_input("Hunt synthesis requires the adjacent-secret check", "signature_blocked")
    result = signature_matches(state, selection.offset, selection.length, selection.threshold, allowed_roots())
    if not result["captures"] or any(row["status"] != "match" for row in result["captures"]):
        raise invalid_input("The selected pattern must match the aligned captures", "signature_match_failed")


def _verification_targets(req: SynthesizeRequest) -> Dict[str, Any]:
    from memdiver.api.path_policy import admit_read_path

    return synth_verification_targets(
        field_views=[entry.model_dump() for entry in req.field_views],
        negative_control=req.negative_control.model_dump() if req.negative_control else None,
        dump_paths=req.dump_paths,
        keys=req.keys,
        full_image=req.full_image,
        full_image_sample=req.full_image_sample,
        admit_read=admit_read_path,
    )

def _is_synth_job(req: SynthesizeRequest) -> bool:
    """Check whether this synthesis must run as a background job."""
    return bool(req.review_only or req.async_ or req.full_image or req.prove_pids or req.prove_paths
                or req.field_views or req.negative_control)


@router.post("/synthesize")
def synthesize_plugin(req: SynthesizeRequest):
    """Build a plugin from the selected findings and check its evidence.

    Prepare and validate the selected targets before submitting a job.
    Review-only mode requires an existing case and leaves the plugin
    for a separate registration step.
    """
    check_synth_request(req.dump_paths, req.full_image, req.full_image_sample)
    _validate_hunt_signature(req)
    wire_km = {"passphrase": req.passphrase, "key_hex": req.key_hex,
               "kem_key_hex": req.kem_key_hex}
    km = decode_key_material(**wire_km) or {}  # malformed hex: a 400 now, not a failed job
    kwargs = {**_synth_kwargs(req), **_verification_targets(req)}
    if _is_synth_job(req):
        registration_case = kwargs["case_dir"] if req.review_only else None
        if req.review_only:
            if registration_case is None:
                from memdiver.core.service_errors import invalid_input
                raise invalid_input("Review for registration requires an existing case", "plugin.review_case_required")
            kwargs["case_dir"] = None
        tools_pipeline.preflight_synthesize_vol3_plugin(**kwargs, key_material=km)
        return submit_job(task_manager_or_503(), SYNTH_JOB_KIND, _SYNTH_RUNNER,
                          {"kwargs": kwargs, "key_material_hex": wire_km,
                           **({"registration_case": registration_case} if req.review_only else {}),
                           **({"source_hunt_id": req.hunt_signature.task_id} if req.hunt_signature else {})})
    return tools_pipeline.synthesize_vol3_plugin(**kwargs, key_material=km)


def _discover_kwargs(req: DiscoverRequest) -> Dict[str, Any]:
    """Validate the discovery inputs and prepare the job arguments."""
    check_discover_dumps(req.dump_paths)
    kwargs = req.model_dump(exclude={"synth_options"})
    kwargs["case_dir"] = _case_target(req.case_dir)
    kwargs["synth_options"] = checked_synth_options(_contained_synth_case(req.synth_options)) or None
    return kwargs


def _contained_synth_case(options: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """``synth_options`` with its ``case_dir`` held to the write roots like the top-level one."""
    if not options or not options.get("case_dir"):
        return options
    return {**options, "case_dir": _case_target(options["case_dir"])}


@router.post("/discover")
def discover_keys(req: DiscoverRequest):
    """Submit candidate discovery and verification as a background job.

    The task reports progress and writes a ``vol3_discover_result`` artifact.
    """
    kwargs = _discover_kwargs(req)
    if bool(kwargs["image_path"]) == bool(kwargs["dump_paths"]):
        raise CapabilityError("give exactly one of image_path (+ a group selector) or "
                              "dump_paths", category=ErrorCategory.INVALID_INPUT,
                              code="discover.input_form")
    return submit_job(task_manager_or_503(), DISCOVER_JOB_KIND, _DISCOVER_RUNNER,
                      {"kwargs": kwargs})


@router.post("/exec")
def exec_plugin(req: ExecRequest):
    """Run a named plugin with the selected Volatility launcher.

    Report a plugin failure in the returned result.
    """
    plugin_dirs, resolved_image = req.plugin_dirs, None
    if req.task_id is not None:
        from memdiver.api.emitted_plugin import run_plan_for_task

        plugin_dirs, resolved_image = run_plan_for_task(
            task_manager_or_503(), req.task_id, req.plugin, req.image_path, req.plugin_dirs)
    return tools_vol3_dev.vol3_exec_result(
        req.plugin, req.image_path, plugin_dirs=plugin_dirs, resolved_image=resolved_image,
        symbol_dirs=req.symbol_dirs, args=req.args,
        include_memdiver_plugins=req.include_memdiver_plugins, timeout_s=req.timeout_s,
        max_rows=req.max_rows, vol_bin=req.vol_bin, vol_python=req.vol_python,
        out_dir=_contained(req.out_dir)).payload


def _exec_view_kwargs(req: ExecViewRequest) -> Dict[str, Any]:
    from memdiver.api.path_policy import allowed_roots

    return {"plugin": req.plugin, "view_path": req.view_path, "args": list(req.args),
            "symbol_dirs": list(req.symbol_dirs), "plugin_dirs": list(req.plugin_dirs),
            "timeout_s": req.timeout_s, "max_rows": req.max_rows, "vol_bin": req.vol_bin,
            "vol_python": req.vol_python, "out_dir": _contained(req.out_dir),
            "case_dir": _case_target(req.case_dir), "read_roots": allowed_roots()}


def _is_long_exec(req: ExecViewRequest) -> bool:
    return req.async_ or req.timeout_s > SYNC_MAX_TIMEOUT_S


@router.post("/exec-view")
def exec_plugin_on_view(req: ExecViewRequest):
    """Run a named plugin under stock ``vol`` on the image behind a view.

    The view's ISF is the symbol directory unless ``symbol_dirs`` overrides
    it; a process view adds ``--pid`` when the plugin takes one. An image view
    (e.g. a Windows image with its kernel ISF) is read only this way. A run with
    ``async`` or a timeout above the synchronous limit becomes a job after the
    view, its image and its profile are checked.
    """
    kwargs = _exec_view_kwargs(req)
    if not _is_long_exec(req):
        return vol3_view_exec.vol3_exec_view_result(**kwargs).payload
    vol3_view_exec.preflight_exec_view(
        req.plugin, req.view_path, args=req.args, symbol_dirs=req.symbol_dirs,
        plugin_dirs=req.plugin_dirs, vol_bin=req.vol_bin, vol_python=req.vol_python,
        read_roots=kwargs["read_roots"], case_dir=kwargs["case_dir"])
    job_kwargs = {**kwargs, "read_roots": [str(root) for root in kwargs["read_roots"]]}
    return submit_job(task_manager_or_503(), EXEC_VIEW_JOB_KIND, _EXEC_VIEW_RUNNER,
                      {"kwargs": job_kwargs})


@router.get("/exports/{run_id}/{name}")
def download_exec_export(run_id: str, name: str):
    """Serve one file an ``exec-view`` run wrote into its server-owned export directory.

    Only a plain file name inside that run's own directory is served; a
    traversal, a symlink or an unknown run is refused.
    """
    path = vol3_exports.resolve_export(run_id, name)
    return FileResponse(path, media_type="application/octet-stream", filename=path.name)


@router.post("/referee")
def referee_plugin(req: RefereeRequest):
    """Score a named plugin against the selected corpus sidecars.

    At most four captures are accepted. The request runs synchronously.
    """
    check_referee_request(req.spec, req.timeout_s)
    return tools_vol3_referee.referee_result(
        req.plugin, req.corpus, req.spec, pid_filter=req.pid_filter, timeout=req.timeout_s,
        capture_filter=req.capture_filter, max_captures=REFEREE_MAX_CAPTURES,
        allow_plugin_files=False).payload
