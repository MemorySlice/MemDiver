"""Submit analysis pipelines and inspect their results.

A run uses selected capture files and an armed oracle or packet
capture. The task ID gives access to progress, stage artifacts,
and the run result. Additional routes inspect saved neighborhoods,
refine the consensus, infer fields, and resolve source locations.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field, field_validator

from memdiver.api.routers._common import submit_job
from memdiver.architect import vol3_recipe
from memdiver.api.dependencies import (
    oracle_registry_or_503 as _oracle_registry_or_503,
    task_manager_or_503 as _task_manager_or_503,
)
from memdiver.api.services.artifact_store import (
    ArtifactNotFound,
    ArtifactStoreError,
    InvalidArtifactName,
)
from memdiver.api.services.oracle_registry import (
    OracleNotArmed,
    OracleNotFound,
    OracleRegistryError,
)
from memdiver.engine.capture_session import ImageContributionIssue
from memdiver.api.models import MemoryOverrideFields, MixedCohortFields, RegionFilterFields
from memdiver.api.region_filter_resolution import request_region_filter
from memdiver.api.services.task_manager import TERMINAL_STATUSES
from memdiver.app.pipeline.pipeline_runner import get_pipeline_stages
from memdiver.app.pipeline.run_setup import (
    checked_oracle_samples, heap_methods_given, positional_only_options, prepare_pipeline_run,
)
from memdiver.app.vocabulary import (
    DEFAULT_CANDIDATE_ORDER,
    DEFAULT_ESCALATE,
    CandidateOrderName,
    GoHeapAllocatorName,
    HeapPolicyName,
    PipelineMethodName,
    WinHeapAllocatorName,
)
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.engine.brute_force import DEFAULT_NEIGHBORHOOD_PAD

logger = logging.getLogger("memdiver.api.routers.pipeline")

router = APIRouter()


# ------------------------------------------------------------------
# pydantic models
# ------------------------------------------------------------------


class ReduceParams(BaseModel):
    alignment: int = 8
    block_size: int = 32
    density_threshold: float = 0.5
    #: ``None`` (default): the floor scales with the dump count
    #: (``default_floor_for_n``). A number is used as given.
    min_variance: Optional[float] = None
    #: ``rank`` (default): floor kept, strongest candidates first. ``offset``:
    #: floor kept, offset order. ``variance``: floor forced to 0.
    order: CandidateOrderName = DEFAULT_CANDIDATE_ORDER
    entropy_window: int = 32
    entropy_threshold: float = 4.5
    min_region: int = 16
    #: How the reduce stage treats the consensus stage's heap roles
    #: (``heap_roles.npz``; see ``engine.candidate_heap``). Forwarded to
    #: ``tools_pipeline.search_reduce``; "mask" without heap roles fails the
    #: run with a PRECONDITION error. The nsweep / escalate / auto-floor reduce
    #: paths have no heap roles and drop it (``pipeline_runner``). ``None``
    #: (not given): ``user_data`` when the floor resolves to 0 on a
    #: user-data-ready allocator, else ``annotate``
    #: (``app.pipeline.heap_policy_auto``); an explicit value always wins.
    heap_policy: Optional[HeapPolicyName] = None


class BruteForceParams(BaseModel):
    key_sizes: List[int] = Field(default_factory=lambda: [32])
    stride: int = 1
    # 0 = auto (engine.brute_force.resolve_jobs): serial for a small or
    # first-hit sweep, a small pool for a large exhaustive one. Explicit >0 wins.
    jobs: int = 0
    exhaustive: bool = True
    top_k: int = 10


class NSweepParams(BaseModel):
    n_values: List[int]
    reduce_kwargs: Optional[ReduceParams] = None
    key_sizes: List[int] = Field(default_factory=lambda: [32])
    stride: int = 1
    exhaustive: bool = True


class ScudoParams(BaseModel):
    """Select the Scudo chunk comparison method.

    Automatic selection requires Scudo detection on the first dump.
    """

    # Not ``ScudoAllocatorName``: the published enum keeps its historical order.
    allocator: Literal["scudo", "auto"] = "auto"


class WindowsHeapParams(BaseModel):
    """Select the Windows heap-block comparison method.

    ``auto`` detects the heap kind per dump; ``segment_heap`` / ``nt_heap``
    force a parser (each still composes the other kind's blocks).
    """

    allocator: WinHeapAllocatorName = "auto"


class GoHeapParams(BaseModel):
    """Select the Go heap-slot comparison method (``app.goheap_reduce``).

    Go heap slots of separately started processes are paired by span, then
    by anchor label, then by block signature; live and freed slots alike.
    """

    allocator: GoHeapAllocatorName = "auto"


#: ``PipelineRunRequest.method``: ``auto`` (or unset) picks from the dumps. The
#: shared vocabulary (``app.vocabulary.PIPELINE_METHOD_CHOICES``), so the web
#: enum is the library / CLI / MCP one.
PipelineRunMethod = PipelineMethodName


class MethodSuggestionRequest(BaseModel):
    """Dumps to probe for ``POST /api/pipeline/method-suggestion``.

    ``key_file`` / ``passphrase`` / ``kem_key_file`` are ``PipelineRunRequest``'s
    decryption inputs: an encrypted ``.msl`` cohort is probed decrypted, so the
    hint names the method the keyed run picks. The key files are read paths.
    """

    dump_paths: List[str] = Field(min_length=1, max_length=500)
    key_file: Optional[str] = None
    passphrase: Optional[str] = None
    kem_key_file: Optional[str] = None


class EmitParams(BaseModel):
    #: The plugin's module (``<name>.py``) and class: a Python identifier, checked
    #: here so a bad name is a 422 at submit, not a failed run after the memory
    #: proof. Blank means the default.
    name: str = "memdiver_plugin"
    description: Optional[str] = None
    hit_index: int = 0
    min_static_ratio: float = 0.3
    variance_threshold: Optional[float] = None
    #: ``"auto"`` (default): the proven plugin when the run allows it, else the
    #: anchor plugin with the reason in ``summary["emit"]["fallback"]``
    #: (``pipeline.emit.anchor_fallback``). ``"anchor"``: the variance-anchor plugin
    #: (no oracle). ``"proven"``: a plugin synthesized with the run's first-party
    #: format oracle inlined from one key per capture (``app.pipeline.emit_proven``);
    #: anything that prevents it is a named refusal in ``summary["emit"]``, never a
    #: silent anchor.
    template: Literal["auto", "anchor", "proven"] = "auto"
    #: Scudo plugin (``scudo_block``) test pass of a pcap run: one capture or ``None``
    #: per source dump. Unset: each dump's capture with the same stem, the run's own
    #: capture for the reference. Ignored by the positional templates.
    test_pcaps: Optional[List[Optional[str]]] = None

    @field_validator("name")
    @classmethod
    def _plugin_name_is_identifier(cls, value: str) -> str:
        name = value.strip() or "memdiver_plugin"
        if not vol3_recipe.is_recipe_name(name):
            # No echo of the value: the 422 handler never quotes request input.
            raise ValueError("the plugin name must be a Python identifier (ASCII letters, "
                             "digits and '_', not starting with a digit), e.g. my_plugin "
                             "rather than my-plugin: it names the plugin's module and class")
        return name


class RefineRequest(BaseModel):
    additional_paths: List[str] = Field(..., min_length=1)
    #: Per-side context width for the hit neighborhoods re-sliced after the
    #: fold. Imported from ``engine.brute_force`` rather than hardcoded so the
    #: web surface can never disagree with the brute-force engine about how
    #: wide an emitted window is.
    neighborhood_pad: int = Field(DEFAULT_NEIGHBORHOOD_PAD, ge=0)


class RefineResponse(BaseModel):
    num_dumps: int
    static_count: int
    dynamic_count: int
    #: The variance threshold used to classify static vs dynamic bytes
    #: (``PLUGIN_STATIC_THRESHOLD``), surfaced so callers stop hardcoding it.
    variance_threshold: float
    #: Each entry also carries a ``fields`` list (inferred field structure) so
    #: the frontend consumes it instead of recomputing ``infer_fields``.
    hit_neighborhoods: List[Dict[str, Any]]


class InferFieldsRequest(BaseModel):
    neighborhood_variance: List[float]
    neighborhood_start: int
    offset: int
    length: int
    variance_threshold: Optional[float] = None


class HuntExtractionEvidence(BaseModel):
    image: str
    artifact: str | None = None
    pid: int | None = Field(default=None, gt=0)
    excluded: bool = False
    failed: bool = False
    contribution_issue: ImageContributionIssue | None = None
    captured_bytes: int | None = Field(default=None, ge=0)
    reused: bool | None = None


class PipelineRunRequest(RegionFilterFields, MemoryOverrideFields, MixedCohortFields):
    source_paths: List[str] = Field(..., min_length=1)
    image_extraction: list[HuntExtractionEvidence] | None = None
    #: Exactly one oracle source must be supplied: an armed BYO oracle from the
    #: registry (``oracle_id``) OR a pcap/pcapng of the same TLS session
    #: (``pcap_path``), which routes the brute-force stage through MemDiver's
    #: first-party trusted pcap oracle. ``tls_client_random`` (hex) optionally
    #: restricts pcap matching to one session. ``pcap_max_records`` /
    #: ``pcap_max_challenges`` size the pcap oracle's verification work (records
    #: per direction / total challenges); ``None`` keeps the defaults, and
    #: ``POST /api/pcaps/validate`` reports the caps a capture actually loses
    #: records to (``caps`` + ``records_truncated``).
    oracle_id: Optional[str] = None
    #: One oracle sample path (or ``null``) per source path, for a first-party
    #: format oracle: a dump with its own sample has its key proven by that oracle
    #: for the proven plugin, a dump without one by its memory alone. ``null`` /
    #: unset: only the armed oracle's own sample (the first dump's).
    oracle_samples: Optional[List[Optional[str]]] = None
    pcap_path: Optional[str] = None
    tls_client_random: Optional[str] = None
    pcap_max_records: Optional[int] = Field(default=None, ge=1)
    pcap_max_challenges: Optional[int] = Field(default=None, ge=1)
    reduce: ReduceParams = Field(default_factory=ReduceParams)
    brute_force: BruteForceParams = Field(default_factory=BruteForceParams)
    nsweep: Optional[NSweepParams] = None
    #: The library / CLI / MCP boolean is accepted too and normalised by
    #: ``_emit_flag``: after validation this is an ``EmitParams`` or ``None``.
    emit: EmitParams | bool | None = Field(
        default=None,
        description="true = plugin with defaults, false/null = no plugin")
    #: On by default (``DEFAULT_ESCALATE``); ``false`` turns the floor-free
    #: fall-through off. It runs when brute force verifies no key, or fewer
    #: distinct keys than ``expected_keys``.
    escalate: bool = DEFAULT_ESCALATE
    escalate_oracle_budget: Optional[int] = None
    #: The MINIMUM number of distinct keys the run should find ("at least N").
    #: Fewer verified keys trigger escalation, which then keeps every
    #: additional key it verifies. ``None`` keeps the old trigger (escalate
    #: only on zero verified hits).
    expected_keys: Optional[int] = Field(
        default=None, ge=1,
        description=("At least this many distinct keys are expected. Escalation "
                     "also runs when brute force verified fewer, and keeps every "
                     "additional distinct key it verifies (not just the missing "
                     "count). Unset: escalate only when brute force verified no key."))
    scudo: Optional[ScudoParams] = None
    #: The Windows heap-block method; mutually exclusive with ``scudo`` and ``go_heap``.
    windows_heap: Optional[WindowsHeapParams] = None
    #: The Go heap-slot method; mutually exclusive with the other two.
    go_heap: Optional[GoHeapParams] = None
    #: The reduction method. Unset or ``auto``: a method params object above
    #: selects it, else ``app.pipeline_method`` picks one from the dumps
    #: (``positional`` whenever a positional-only option is set). The run
    #: summary records ``method_effective`` / ``method_source`` / ``method_reason``.
    method: Optional[PipelineRunMethod] = None
    #: Decryption inputs of an encrypted ``.msl`` cohort, the library / CLI / MCP
    #: names: a 32-byte raw content-key file, an Argon2id passphrase, a KEM
    #: recipient private-key file. The two key files are read paths (the path
    #: sandbox admits them like ``source_paths``); the task record redacts the
    #: passphrase (``api.services.task_manager.SECRET_PARAM_KEYS``).
    key_file: Optional[str] = None
    passphrase: Optional[str] = None
    kem_key_file: Optional[str] = None

    @field_validator("emit", mode="before")
    @classmethod
    def _emit_flag(cls, value: Any) -> Any:
        """Accept the library / CLI / MCP boolean ``emit`` too.

        ``false`` declines the plugin exactly like leaving it unset (it neither
        pins ``positional`` under ``auto`` nor is refused with a heap method);
        ``true`` requests it with the default ``EmitParams``
        (``app.heap_block_options.plugin_requested``).
        """
        if value is False:
            return None
        return {} if value is True else value
    # ``region_filter`` / ``session_name`` come from ``RegionFilterFields``:
    # the analysis-time region view filter for the consensus stage
    # (``"heap,stack"``; ``.msl`` sources only), normalised to the
    # ``RegionSelection.to_note()`` form; ``None`` analyses every region, and
    # an unset field defaults to the named session's persisted filter.


class AutoFloorRunRequest(BaseModel):
    """Inputs for ``POST /api/pipeline/auto-floor`` (mirrors the CLI).

    ``variance_path`` is a ``.npy`` array (the consensus stage's
    ``consensus/variance.npy`` artifact, or any equivalent), ``reference_dump``
    is one dump whose bytes index-align with the variance, and ``oracle_id``
    names an armed BYO oracle in the registry. Optional ``passphrase`` /
    ``key_hex`` / ``kem_key_hex`` decrypt an encrypted ``.msl`` reference.
    """

    variance_path: str
    reference_dump: str
    oracle_id: str
    num_dumps: int = Field(..., ge=1)
    reduce: ReduceParams = Field(default_factory=ReduceParams)
    key_sizes: List[int] = Field(default_factory=lambda: [32])
    stride: int = 1
    coverage: Optional[float] = None
    correspondence: Optional[float] = None
    filter_recall: Optional[float] = None
    min_coverage: float = 0.80
    phi0_method: str = "pmin"
    p_min: float = 0.35
    positive_control_hex: Optional[str] = None
    passphrase: Optional[str] = None
    key_hex: Optional[str] = None
    kem_key_hex: Optional[str] = None


class PipelineRunResponse(BaseModel):
    task_id: str
    status: str
    #: ``None`` for a pcap-oracle run (there is no BYO oracle file to hash).
    oracle_sha256: Optional[str] = None
    #: The reduction method the run uses, resolved before the job is submitted
    #: (``app.pipeline_method``): the same record the run summary carries at
    #: ``done``, announced up front so a client can lay out the run's stages
    #: (a heap method has no separate consensus stage) before any event.
    method_effective: Optional[str] = None
    method_source: Optional[str] = None
    #: English sentence; ``method_reason_code`` / ``method_reason_params`` are
    #: the same reason, structured (``app.pipeline_method.REASON_CODES``).
    method_reason: Optional[str] = None
    method_reason_code: Optional[str] = None
    method_reason_params: Optional[Dict[str, Any]] = None


# ------------------------------------------------------------------
# helpers
# ------------------------------------------------------------------


def _store_task_dir(manager, task_id: str) -> Optional[Path]:
    """Return the task directory under the artifact store root if available."""
    store = getattr(manager, "artifact_store", None)
    root = getattr(store, "root", None)
    if root is None:
        return None
    return Path(root) / task_id


def _task_artifact_dir_hint(task) -> Optional[Path]:
    """Read an explicit task artifact directory if one is present."""
    if isinstance(task, dict):
        value = task.get("artifact_dir")
    else:
        value = getattr(task, "artifact_dir", None)
    return Path(value) if value else None


def _resolve_consensus_state_path(manager, task_id: str, task) -> Optional[Path]:
    """Find the saved consensus state file.

    Check a registered artifact, the conventional task path, and an
    explicit artifact directory in that order. Return ``None`` if absent.
    """
    candidates: List[Path] = []

    store_dir = _store_task_dir(manager, task_id)
    if store_dir is not None:
        # 1. Derive from a registered artifact spec if present.
        for spec in getattr(task, "artifacts", []) or []:
            relpath = getattr(spec, "relpath", None)
            name = getattr(spec, "name", None)
            if name == "consensus_state" or (
                relpath
                and Path(relpath).as_posix().endswith("consensus/state.json")
            ):
                candidates.append(store_dir / relpath)
        # 2. Conventional location under the store's task dir.
        candidates.append(store_dir / "consensus" / "state.json")

    # 3. Backward-compat: an explicit artifact_dir hint on the task.
    hint = _task_artifact_dir_hint(task)
    if hint is not None:
        candidates.append(hint / "consensus" / "state.json")

    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def _build_worker_params(
    request: PipelineRunRequest,
    oracle_path: Optional[Path],
    task_root: Path,
    oracle_config: Optional[Dict[str, Any]] = None,
) -> dict:
    """Build worker inputs from the validated request and selected oracle configuration.

    If extraction evidence is supplied, the included outputs must match
    the source files in order and have successful process IDs.
    """
    reduce_kwargs = request.reduce.model_dump()
    bf_kwargs = request.brute_force.model_dump()
    worker: dict = {
        "task_root": str(task_root),
        "source_paths": list(request.source_paths),
        # Request value wins; otherwise the named session's persisted filter.
        "region_filter": request_region_filter(request),
        # ``oracle_path`` is ``None`` for a pcap-oracle run; the worker routes
        # the brute-force stage through the first-party trusted pcap oracle.
        "oracle_path": str(oracle_path) if oracle_path is not None else None,
        # One top-level key, not a copy inside ``brute_force`` and another
        # inside ``nsweep``: the config belongs to the oracle, and the
        # brute_force / nsweep / escalate stages all load that same oracle file.
        # ``None`` (a pcap run, or an oracle needing no config) leaves every
        # producer on its existing ``oracle_config_path`` behaviour.
        "oracle_config": dict(oracle_config) if oracle_config else None,
        "pcap_path": request.pcap_path,
        "tls_client_random": request.tls_client_random,
        "pcap_max_records": request.pcap_max_records,
        "pcap_max_challenges": request.pcap_max_challenges,
        "reduce_kwargs": reduce_kwargs,
        "brute_force": bf_kwargs,
    }
    # ``escalate``, ``nsweep`` and the method record come from the shared run
    # setup (``app.pipeline.run_setup``): the endpoint adds its worker_fields().
    if isinstance(request.emit, EmitParams):
        worker["emit"] = request.emit.model_dump()
    if request.oracle_samples:
        worker["oracle_samples"] = list(request.oracle_samples)
    worker["escalate_oracle_budget"] = request.escalate_oracle_budget
    worker["expected_keys"] = request.expected_keys
    # Memory-budget override for the consensus stage (runner reads
    # ``params["force_memory"]`` and forwards it as the producer's ``force=``).
    worker["force_memory"] = request.force_memory
    # Cohort-mix override for the consensus + n-sweep stages (``cohort.mixed``).
    worker["mixed_ok"] = request.mixed_ok
    if request.scudo is not None:
        worker["scudo"] = request.scudo.model_dump()
    if request.windows_heap is not None:
        worker["windows_heap"] = request.windows_heap.model_dump()
    if request.go_heap is not None:
        worker["go_heap"] = request.go_heap.model_dump()
    if request.image_extraction is not None:
        inputs = [entry for entry in request.image_extraction if not entry.excluded]
        if [entry.artifact for entry in inputs] != request.source_paths or any(entry.pid is None or entry.failed for entry in inputs):
            raise HTTPException(status_code=400, detail="Extraction evidence must match the hunt inputs in order")
        worker["image_extraction"] = [entry.model_dump() for entry in request.image_extraction]
    return worker


#: Each heap-block method's params model; the request field is the method's
#: name (``app.heap_methods``), so the three optional objects stay on the wire.
_HEAP_METHOD_PARAMS = {"scudo": ScudoParams, "windows_heap": WindowsHeapParams,
                       "go_heap": GoHeapParams}


def _positional_only_options(request: PipelineRunRequest) -> List[str]:
    """Names of the requested options that only mean something positionally.

    ``"plugin"`` first when the request asks for the plugin
    (``app.pipeline.run_setup.positional_only_options``).
    """
    from memdiver.app.heap_block_options import plugin_requested

    return positional_only_options(
        plugin=plugin_requested(request.emit),
        nsweep=request.nsweep is not None,
        # Only an EXPLICIT request: escalation is on by default, and a
        # heap-block method simply runs without it (``resolve_escalate``).
        escalate=_explicit_escalate(request) is True,
        region_filter=request_region_filter(request) is not None,
        reduce=bool(request.reduce.model_fields_set),
    )


def _explicit_escalate(request: PipelineRunRequest) -> Optional[bool]:
    """``escalate`` as the caller set it, ``None`` when left at its default."""
    return request.escalate if "escalate" in request.model_fields_set else None


def _explicit_nsweep(request: PipelineRunRequest) -> Optional[Dict[str, Any]]:
    """The N-sweep fields the caller set; the shared setup inherits the rest."""
    if request.nsweep is None:
        return None
    dumped = request.nsweep.model_dump()
    return {name: dumped[name] for name in request.nsweep.model_fields_set}


def _requested_method(request: PipelineRunRequest) -> Optional[str]:
    """The explicitly requested method, ``None`` for auto; refuses a conflict.

    A run selects at most one method: two heap params objects, or a ``method``
    naming another method than the params object given, are refused.
    """
    given = heap_methods_given(dict(request))
    named = request.method if request.method not in (None, "auto") else None
    methods = sorted(set(given) | ({named} if named else set()))
    if len(methods) > 1:
        raise CapabilityError(
            f"choose one pipeline method: {' and '.join(methods)} were both given",
            category=ErrorCategory.INVALID_INPUT,
            code="pipeline.method_conflict",
            details={"methods": methods},
        )
    return methods[0] if methods else None


def _prepare_run(request: PipelineRunRequest) -> tuple:
    """``(request with its method's params set, prepared run)`` (``app.pipeline.run_setup``).

    The method, the heap-block refusals, escalation and the N-sweep inheritance
    are decided by the setup the library / CLI / MCP ``pipeline_run`` shares,
    so every surface answers a request alike.
    """
    prepared = prepare_pipeline_run(
        sources=request.source_paths, method=_requested_method(request),
        positional_options=_positional_only_options(request),
        escalate=_explicit_escalate(request),
        # REST: an unset ``emit`` is no plugin (``EmitParams`` or ``None``).
        emit=isinstance(request.emit, EmitParams),
        brute_force=request.brute_force.model_dump(),
        reduce_kwargs=request.reduce.model_dump(),
        nsweep=_explicit_nsweep(request), mixed_ok=request.mixed_ok,
        key_inputs={"key_file": request.key_file, "passphrase": request.passphrase,
                    "kem_key_file": request.kem_key_file},
        emit_template=request.emit.template if isinstance(request.emit, EmitParams) else None)
    method = prepared.heap_method
    if method is not None and getattr(request, method) is None:
        request = request.model_copy(update={method: _HEAP_METHOD_PARAMS[method]()})
    return request, prepared


# ------------------------------------------------------------------
# routes
# ------------------------------------------------------------------


def _checked_oracle_samples(request: PipelineRunRequest, oracle_path: Optional[Path],
                            oracle_config: Optional[Dict[str, Any]]) -> PipelineRunRequest:
    """*request* with its ``oracle_samples`` checked and ``~``-expanded (400 when refused).

    The library's check (``app.pipeline.run_setup.checked_oracle_samples``): a
    first-party format oracle, one entry per source, every sample present.
    """
    if not request.oracle_samples:
        return request
    from memdiver.app.pipeline.emit_proven import first_party_format_kind
    try:
        samples = checked_oracle_samples(
            request.oracle_samples, request.source_paths,
            first_party_format_kind(oracle_path, oracle_config),
            oracle_hint="first-party, armed as format:<KIND>")
    except CapabilityError as exc:
        raise HTTPException(status_code=400, detail=exc.message) from exc
    return request.model_copy(update={"oracle_samples": samples})


@router.post("/run", response_model=PipelineRunResponse)
def run_pipeline_endpoint(request: PipelineRunRequest):
    """Start an analysis pipeline job and return its task identifier.

    Select one verification source, either a packet capture or a registered
    oracle. The registered oracle must be armed before the request.
    """
    manager = _task_manager_or_503()

    # Exactly one oracle source: an armed BYO oracle (oracle_id) or a pcap.
    if bool(request.oracle_id) == bool(request.pcap_path):
        raise HTTPException(
            status_code=400,
            detail="provide exactly one of oracle_id or pcap_path",
        )

    oracle_path: Optional[Path] = None
    oracle_sha256: Optional[str] = None
    oracle_config: Optional[Dict[str, Any]] = None
    if request.pcap_path:
        # Existence check only, deliberately. This is a READ of a capture the
        # operator chose, which is the accepted, documented risk class for this
        # localhost API (api/main.py, handoff O-15) — and
        # docs/oracle/pcap_oracle.md documents typing a server-side path as an
        # alternative to uploading. POST /api/pcaps/validate applies the same
        # rule so the arm step and the run step cannot disagree about which
        # captures are usable. Do NOT add upload_dir containment here without
        # also changing /validate and that doc.
        if not Path(request.pcap_path).is_file():
            raise HTTPException(
                status_code=400,
                detail=f"pcap not found: {request.pcap_path}",
            )
    else:
        registry = _oracle_registry_or_503()
        try:
            entry = registry.require_armed(request.oracle_id)
        except OracleNotFound as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except OracleNotArmed as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except OracleRegistryError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        oracle_path = entry.path
        oracle_sha256 = entry.sha256
        # The configuration the user confirmed at arm time — and that arm()
        # already replayed through the strict sandbox — travels with the run.
        # Without it a Shape-2 oracle (``build_oracle(config)`` reading a
        # required key) arms cleanly and then dies in the worker on ``{}``.
        oracle_config = entry.config

    for p in request.source_paths:
        if not Path(p).is_file():
            raise HTTPException(
                status_code=400,
                detail=f"source path not found: {p}",
            )
    request = _checked_oracle_samples(request, oracle_path, oracle_config)

    request, prepared = _prepare_run(request)

    # Seed the UI progress stages from the real pipeline registry (in
    # execution order) rather than a hardcoded literal, so a stage added via
    # ``register_stage`` shows up in progress tracking automatically. The two
    # optional stages are gated by the same request params the runner's
    # ``Stage.enabled`` predicates check (``state.nsweep_params`` /
    # ``state.emit_params``); every other (always-enabled) stage is kept.
    optional_stage_present = {
        # A seeded stage that never runs would stay "pending" for the whole run.
        "consensus": prepared.heap_method is None,
        "nsweep": prepared.nsweep is not None,
        "emit_plugin": prepared.emit,
        # Escalation needs an oracle FILE; a pcap run never reaches it.
        "escalate": prepared.escalate and bool(request.oracle_id),
    }
    stage_names = [
        stage.name
        for stage in get_pipeline_stages()
        if optional_stage_present.get(stage.name, True)
    ]

    worker_params = _build_worker_params(
        request,
        oracle_path=oracle_path,
        task_root=manager.artifact_store.root,
        oracle_config=oracle_config,
    )
    worker_params.update(prepared.worker_fields())
    submitted = submit_job(manager, "pipeline",
                           "memdiver.app.pipeline.pipeline_runner.run_pipeline",
                           worker_params, stage_names=stage_names)
    return PipelineRunResponse(**submitted, oracle_sha256=oracle_sha256,
                               **prepared.method_record)


@router.post("/method-suggestion")
async def suggest_method_endpoint(body: MethodSuggestionRequest):
    """The method a run left on ``auto`` picks for these dumps (``windows_heap``,
    ``go_heap``, ``scudo`` or ``positional``).

    Informational and read-only: every dump (and key file) must be readable
    under the read-path policy and exist, then the heap probe runs off the event
    loop, decrypting an encrypted cohort with the given key inputs.
    """
    from memdiver.api.path_policy import admit_read_path
    from memdiver.app.tools_pipeline_windows import suggest_pipeline_method

    paths = [str(admit_read_path(path)) for path in body.dump_paths]
    for path in paths:
        if not Path(path).is_file():
            raise HTTPException(status_code=400, detail=f"dump not found: {path}")
    key_files = {name: str(admit_read_path(value)) for name, value in
                 (("key_file", body.key_file), ("kem_key_file", body.kem_key_file))
                 if value}
    return await asyncio.to_thread(suggest_pipeline_method, paths,
                                   passphrase=body.passphrase, **key_files)


@router.post("/auto-floor")
def run_auto_floor_endpoint(request: AutoFloorRunRequest):
    """Select a variance floor with an armed oracle and return the verdict.

    Use the saved variance and its matching reference dump. The request
    runs synchronously.
    """
    from memdiver.core.key_material import from_hex
    from memdiver.app.pipeline.pipeline_runner import run_auto_floor_stage

    registry = _oracle_registry_or_503()
    try:
        entry = registry.require_armed(request.oracle_id)
    except OracleNotFound as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except OracleNotArmed as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    except OracleRegistryError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not Path(request.variance_path).is_file():
        raise HTTPException(
            status_code=400,
            detail=f"variance array not found: {request.variance_path}",
        )
    if not Path(request.reference_dump).is_file():
        raise HTTPException(
            status_code=400,
            detail=f"reference dump not found: {request.reference_dump}",
        )

    # Mirror the CLI: auto_floor owns min_variance (it sweeps it), so pass the
    # rest of the reduce params through untouched.
    reduce_kwargs = request.reduce.model_dump()
    reduce_kwargs.pop("min_variance", None)

    try:
        positive_control = (
            bytes.fromhex(request.positive_control_hex)
            if request.positive_control_hex
            else None
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=400, detail="Invalid positive_control_hex encoding"
        ) from exc

    key_material = from_hex(
        request.passphrase, request.key_hex, request.kem_key_hex
    )

    try:
        result = run_auto_floor_stage(
            variance_path=request.variance_path,
            reference_path=request.reference_dump,
            num_dumps=request.num_dumps,
            oracle_path=str(entry.path),
            # Same gap the /run path had: ``run_auto_floor_stage`` already
            # accepts the parsed config, it was simply never handed the one the
            # arm step validated, so a Shape-2 oracle built with ``{}`` here.
            oracle_config=entry.config,
            reduce_kwargs=reduce_kwargs,
            key_sizes=request.key_sizes,
            stride=request.stride,
            coverage=request.coverage,
            correspondence=request.correspondence,
            filter_recall=request.filter_recall,
            min_coverage=request.min_coverage,
            phi0_method=request.phi0_method,
            p_min=request.p_min,
            positive_control=positive_control,
            key_material=key_material,
        )
    except (OSError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return {"oracle_sha256": entry.sha256, **result.to_dict()}


@router.get("/runs/{task_id}")
def get_run(task_id: str):
    """Return the TaskRecord for a pipeline task (stages + artifacts)."""
    manager = _task_manager_or_503()
    record = manager.get(task_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown task: {task_id}")
    return record.to_dict()


@router.delete("/runs/{task_id}")
def cancel_run(task_id: str):
    """Request cancellation or report that the task already ended."""
    manager = _task_manager_or_503()
    record = manager.get(task_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown task: {task_id}")
    if record.status in TERMINAL_STATUSES:
        return {"task_id": task_id, "cancelled": False,
                "status": record.status.value}
    manager.cancel(task_id)
    return {"task_id": task_id, "cancelled": True}


@router.get("/runs/{task_id}/emitted-plugin")
def get_emitted_plugin(task_id: str):
    """The run's emitted Volatility 3 plugin: folder, vol name, proof, one entry per dump."""
    from memdiver.api.emitted_plugin import emitted_plugin_for_run

    return emitted_plugin_for_run(_task_manager_or_503(), task_id)


@router.get("/runs/{task_id}/artifacts/{name}")
def download_artifact(task_id: str, name: str):
    """Serve a registered artifact via FileResponse, traversal-guarded."""
    manager = _task_manager_or_503()
    record = manager.get(task_id)
    if record is None:
        raise HTTPException(status_code=404, detail=f"unknown task: {task_id}")
    spec = next((a for a in record.artifacts if a.name == name), None)
    if spec is None:
        raise HTTPException(
            status_code=404,
            detail=f"artifact not found: {name}",
        )
    # Prefer the ArtifactStore's validated opener. Fall back to a
    # direct resolve against the task dir if the store does not yet
    # know about the spec (e.g. task registered artifacts via the
    # TaskManager but not the store — current worker path).
    store = manager.artifact_store
    try:
        full_path = store.open(task_id, name)
    except ArtifactNotFound:
        # Route the fallback through the store's validated resolver so it
        # enforces the same traversal *and* symlink guards as store.open()
        # — a plain resolve()+relative_to would happily serve an in-tree
        # symlink that points outside the task dir.
        try:
            full_path = store._resolve(
                task_id, spec.relpath, require_file=True
            )
        except ArtifactNotFound as exc:
            raise HTTPException(
                status_code=404, detail="artifact file missing"
            ) from exc
        except (InvalidArtifactName, ArtifactStoreError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (ArtifactStoreError, InvalidArtifactName) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return FileResponse(
        full_path,
        media_type=spec.media_type,
        filename=Path(spec.relpath).name,
    )


@router.post("/runs/{task_id}/refine", response_model=RefineResponse)
async def refine_consensus(task_id: str, body: RefineRequest):
    """Add dumps to the saved consensus and return updated variance statistics.

    The work saves the updated state and recomputes neighborhoods for
    saved hits.
    """
    import json

    import numpy as np

    from memdiver.app.composition import open_dump
    from memdiver.app.pipeline.escalation_hits import final_hits_path
    from memdiver.app.tools_fields import infer_fields_result
    from memdiver.core.variance import WelfordVariance
    from memdiver.engine.vol3_emit import PLUGIN_STATIC_THRESHOLD

    manager = _task_manager_or_503()
    task = manager.get(task_id)
    if task is None:
        raise HTTPException(404, f"task {task_id} not found")

    # Find the consensus state.json written by the pipeline worker under
    # the task's artifact directory (artifact_store.root / task_id).
    state_path = _resolve_consensus_state_path(manager, task_id, task)

    if state_path is None:
        raise HTTPException(
            400,
            "consensus state not found for this task "
            "— was the pipeline run completed?",
        )

    def _refine_sync() -> tuple[int, int, int, List[Dict[str, Any]]]:
        """Fold captures and save variance state in the background thread.

        Skip captures that are shorter than the stored consensus width.
        """
        state = json.loads(state_path.read_text())
        mean = np.load(state["mean_path"])
        m2 = np.load(state["m2_path"])
        welford = WelfordVariance.from_state(mean, m2, int(state["num_dumps"]))

        # Validate and fold each additional dump
        for p in body.additional_paths:
            path = Path(p).expanduser()
            if not path.exists():
                raise HTTPException(400, f"dump not found: {p}")
            # A filtered consensus has filtered-view offsets: fold the new dump
            # through the SAME view filter (absent key = unfiltered, as before).
            with open_dump(path, region_filter=state.get("region_filter")) as src:
                data = src.read_all()[: welford.size]
            if len(data) < welford.size:
                continue  # skip short dumps
            welford.add_dump(data)

        # Save updated state
        new_mean, new_m2, new_n = welford.state_arrays()
        np.save(state["mean_path"], new_mean)
        np.save(state["m2_path"], new_m2)
        state["num_dumps"] = new_n
        state_path.write_text(json.dumps(state, indent=2))

        # Update variance.npy
        variance = welford.variance()
        variance_path = state_path.parent / "variance.npy"
        np.save(variance_path, variance)

        # Compute classification counts
        static_count = int(np.sum(variance <= PLUGIN_STATIC_THRESHOLD))
        dynamic_count = int(np.sum(variance > PLUGIN_STATIC_THRESHOLD))

        # Extract neighborhood slices for known hits
        hit_neighborhoods: List[Dict[str, Any]] = []
        # The run's final hit set (escalate/hits.json when the escalation added keys).
        hits_path = final_hits_path(state_path.parent.parent)
        if hits_path.exists():
            hits_data = json.loads(hits_path.read_text())
            for hit in hits_data.get("hits", []):
                offset = int(hit["offset"])
                length = int(hit["length"])
                nb_pad = body.neighborhood_pad
                start = max(0, offset - nb_pad)
                end = min(len(variance), offset + length + nb_pad)
                # Use the post-fold variance (welford.variance()), NOT the
                # stale pre-fold local m2 array — the new dumps were folded
                # into welford._m2, so m2[start:end]/new_n would be wrong.
                nb_var = variance[start:end].astype(np.float32).tolist()
                nb_static = sum(
                    1 for v in nb_var if v <= PLUGIN_STATIC_THRESHOLD
                )
                # Attach inferred field structure via the shared app producer so
                # the frontend consumes ``fields`` instead of recomputing it.
                fields = infer_fields_result(
                    neighborhood_variance=nb_var,
                    neighborhood_start=start,
                    offset=offset,
                    length=length,
                )
                hit_neighborhoods.append(
                    {
                        "offset": offset,
                        "neighborhood_start": start,
                        "neighborhood_variance": nb_var,
                        "static_count": nb_static,
                        "dynamic_count": len(nb_var) - nb_static,
                        "fields": fields,
                    }
                )
        return new_n, static_count, dynamic_count, hit_neighborhoods

    new_n, static_count, dynamic_count, hit_neighborhoods = await asyncio.to_thread(
        _refine_sync
    )

    return RefineResponse(
        num_dumps=new_n,
        static_count=static_count,
        dynamic_count=dynamic_count,
        variance_threshold=PLUGIN_STATIC_THRESHOLD,
        hit_neighborhoods=hit_neighborhoods,
    )


@router.post("/infer-fields")
def infer_fields_endpoint(body: InferFieldsRequest):
    """Infer fields from the supplied hit and neighborhood variance.

    Return the fields and the threshold used.
    """
    from memdiver.app.tools_fields import infer_fields_result
    from memdiver.engine.vol3_emit import PLUGIN_STATIC_THRESHOLD

    fields = infer_fields_result(
        neighborhood_variance=body.neighborhood_variance,
        neighborhood_start=body.neighborhood_start,
        offset=body.offset,
        length=body.length,
        variance_threshold=body.variance_threshold,
    )
    threshold = (
        body.variance_threshold
        if body.variance_threshold is not None
        else PLUGIN_STATIC_THRESHOLD
    )
    return {"fields": fields, "variance_threshold": threshold}


@router.get("/runs/{task_id}/neighborhood")
async def get_neighborhood(
    task_id: str, offset: int, length: int = 32,
    neighborhood_pad: int = DEFAULT_NEIGHBORHOOD_PAD,
):
    """Return the variance slice around a specific offset from the consensus state.

    ``neighborhood_pad`` is the per-side context width; it defaults to
    ``engine.brute_force.DEFAULT_NEIGHBORHOOD_PAD`` so this endpoint returns
    exactly the window ``brute-force`` would have attached to a hit.
    """
    import json

    import numpy as np

    if neighborhood_pad < 0:
        raise HTTPException(400, "neighborhood_pad must be >= 0")

    manager = _task_manager_or_503()
    task = manager.get(task_id)
    if task is None:
        raise HTTPException(404, f"task {task_id} not found")

    state_path = _resolve_consensus_state_path(manager, task_id, task)
    if state_path is None:
        raise HTTPException(400, "consensus state not found")

    state = json.loads(state_path.read_text())
    n = int(state["num_dumps"])
    if n == 0:
        return {
            "offset": offset,
            "length": length,
            "variance": [],
            "num_dumps": 0,
        }

    m2 = np.load(state["m2_path"], mmap_mode="r")
    nb_pad = neighborhood_pad
    start = max(0, offset - nb_pad)
    end = min(len(m2), offset + length + nb_pad)
    variance_slice = (
        m2[start:end].astype(np.float32) / float(n)
    ).tolist()

    return {
        "offset": offset,
        "neighborhood_start": start,
        "num_dumps": n,
        "variance": variance_slice,
    }


@router.get("/runs/{task_id}/reference-location")
def get_reference_location(task_id: str, offset: int, length: int = 32, view_path: Optional[str] = None):
    """Resolve an aligned hit to its source capture or original process view."""
    if offset < 0 or not 1 <= length <= 4096:
        raise HTTPException(400, "Invalid finding range")
    from memdiver.api.path_policy import allowed_roots
    from memdiver.app.hunt_location import reference_location

    manager = _task_manager_or_503()
    task = manager.get(task_id)
    if task is None:
        raise HTTPException(404, f"task {task_id} not found")
    state = _resolve_consensus_state_path(manager, task_id, task)
    return {"location": reference_location(
        state.with_name("reference_locations.json"), offset, length, allowed_roots(), view_path
    ) if state is not None else None}


@router.get("/runs/{task_id}/signature-preview")
def get_signature_preview(task_id: str, offset: int, length: int, threshold: float = 2000.0,
                          match_captures: bool = False):
    from memdiver.api.path_policy import allowed_roots
    from memdiver.app.hunt_signature import signature_matches, signature_preview

    manager = _task_manager_or_503()
    task = manager.get(task_id)
    if task is None:
        raise HTTPException(404, f"task {task_id} not found")
    state = _resolve_consensus_state_path(manager, task_id, task)
    if state is None:
        raise HTTPException(404, "No saved consensus is available for this hunt")
    if match_captures:
        return signature_matches(state, offset, length, threshold, allowed_roots())
    return signature_preview(state, offset, length, threshold)


class RunHistoryRequest(BaseModel):
    source_paths: List[str] = Field(min_length=1, max_length=500)


@router.post("/run-history")
def list_cohort_runs(body: RunHistoryRequest):
    """List saved and active hunts for exactly the selected capture cohort."""
    from memdiver.api.path_policy import admit_read_path

    chosen = sorted(str(admit_read_path(path).resolve()) for path in body.source_paths)
    records = sorted(
        (record for record in _task_manager_or_503().list_tasks() if record.kind == "pipeline"),
        key=lambda record: record.created_at, reverse=True,
    )
    output = []
    for record in records:
        sources = record.params.get("source_paths") or []
        if len(sources) != len(chosen) or sorted(str(Path(path).resolve()) for path in sources) != chosen:
            continue
        output.append({"task_id": record.task_id, "status": record.status.value,
                       "created_at": record.created_at, "capture_count": len(sources)})
        if len(output) == 100:
            break
    return {"runs": output}
