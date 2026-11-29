"""Pydantic v2 request/response models for the MemDiver API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator

from memdiver.app.tools_consensus import (
    DEFAULT_REGIONS_PER_PAGE,
    MAX_REGIONS_PER_PAGE,
)
from memdiver.app.tools_pipeline import DEFAULT_MAX_RETURNED_REGIONS
from memdiver.app.vocabulary import (
    DEFAULT_CANDIDATE_ORDER,
    HeapPolicyName,
    PipelineAllocatorName,
)
from memdiver.core.input_schemas import OUTPUT_FORMATS
from memdiver.engine.consensus_reference import ReferenceStatus
from memdiver.engine.key_location import (
    DEFAULT_KEY_CONTEXT,
    DEFAULT_MAX_KEY_OFFSETS,
)
from memdiver.heap.registry import describe_allocators


class ScanRequest(BaseModel):
    """Request body for dataset scanning."""

    root: str
    keylog_filename: str = "keylog.csv"
    protocols: list[str] | None = None


class AnalyzeRequestAPI(BaseModel):
    """Request body for library analysis."""

    library_dirs: list[str]
    phase: str
    protocol_version: str
    keylog_filename: str = "keylog.csv"
    template_name: str = "Auto-detect"
    max_runs: int = 10
    normalize: bool = False
    expand_keys: bool = True
    algorithms: list[str] | None = None
    #: Bypass the memory-budget guard (see :class:`MemoryOverrideFields`).
    force_memory: bool = Field(
        default=False,
        description="Bypass the memory-budget guard (HTTP 507 otherwise).",
    )


class KeyMaterialFields(BaseModel):
    """Supply optional decryption material for a Memory Slice container.

    Use a UTF-8 passphrase, a hexadecimal symmetric key, or a
    hexadecimal KEM private key. Search and synthesis requests use
    separate fields for the secret under analysis.
    """

    passphrase: str | None = None
    key_hex: str | None = None
    kem_key_hex: str | None = None


def validate_region_filter(value):
    """Normalize the region selection to the stored note, or ``None``.

    An all-category selection is unfiltered. An invalid selection
    raises ``ValueError``.
    """
    from memdiver.core.region_view_filter import region_filter_note
    return region_filter_note(value)


class RegionFilterFields(BaseModel):
    """Select an analysis-time region filter or inherit it from a saved session.

    An explicit value takes priority, including null or ``all`` to
    disable filtering.
    """

    #: Analysis-time region view filter (``"heap,stack"``), ``.msl`` only.
    region_filter: str | None = None
    #: Saved session whose ``region_filter`` is the default for this request.
    session_name: str | None = None

    @field_validator("region_filter", mode="before")
    @classmethod
    def _check_region_filter(cls, value):
        return validate_region_filter(value)


class MemoryOverrideFields(BaseModel):
    """Allow a request to override the memory budget check.

    A request that exceeds the budget returns HTTP 507 unless the
    caller sets ``force_memory``.
    """

    force_memory: bool = Field(
        default=False,
        description=(
            "Bypass the memory-budget guard and run even when the estimated "
            "peak memory exceeds the budget (HTTP 507 otherwise)."
        ),
    )


class HeapAllocatorFields(BaseModel):
    """Select the parser for consensus heap annotations.

    Use ``auto`` to detect it or ``off`` to skip annotation. The other
    choices come from the registered allocators.
    """

    allocator: PipelineAllocatorName = Field(
        default="auto",
        # The list is the allocator registry's, so it never misses a kind.
        description=(
            "Allocator for the non-destructive heap-role annotation: auto, "
            f"{describe_allocators()}, or off (no heap analysis)."
        ),
    )


class KeylogAnchorFields(BaseModel):
    """Mixin: the ``keylog`` anchor mode (NSS key log -> per-dump anchors).

    ``keylog`` is ``{"path"}`` | ``{"text"}`` (one shared key log) |
    ``{"per_dump": {dump_path: keylog_path}}``; see ``app.keylog_input``.
    """

    keylog: dict | None = None
    anchor_label: str | None = None
    related_labels: list[str] | None = None


class MixedCohortFields(BaseModel):
    """Allow an explicit override of the declared cohort check."""

    mixed_ok: bool = Field(
        default=False,
        description=(
            "Allow dumps from different experiment cohorts in one consensus "
            "(refused with code cohort.mixed otherwise)."
        ),
    )


class ConsensusBuildOptions(BaseModel):
    align_by: str = "auto"
    frames: str = "all"
    propagate: bool = False


class ConsensusRequest(KeyMaterialFields, RegionFilterFields, MemoryOverrideFields,
                       HeapAllocatorFields, MixedCohortFields, ConsensusBuildOptions):
    """Request body for consensus matrix computation."""

    dump_paths: list[str]
    normalize: bool = False


class ConsensusPropagationSupportRequest(KeyMaterialFields, RegionFilterFields):
    """Would ``POST /consensus`` accept ``propagate=True`` (``align_by=auto``) here?"""

    dump_paths: list[str]


class ConsensusPropagationSupportResponse(BaseModel):
    """``available`` plus, when it is False, the refusal the build would raise."""

    available: bool
    code: str | None = None
    message: str | None = None


class AlignedWindowKey(KeyMaterialFields):
    """Supply decryption material for one named capture in an aligned window."""

    dump_path: str


class AlignedWindowRequest(RegionFilterFields, MemoryOverrideFields, HeapAllocatorFields,
                           MixedCohortFields):
    """Select a window in an aligned capture set.

    Use a registered consensus ID or supply capture paths. The
    anchor path identifies the capture whose view coordinates
    the offset uses. Key material can be supplied per capture.
    """

    consensus_id: str | None = None
    dump_paths: list[str] | None = None
    #: ``"dump"`` reads ``anchor_path`` + ``view`` + ``offset``; ``"slab"``
    #: reads ``slab_offset`` and needs no dump. Each REQUIRES its own field —
    #: the route 400s rather than defaulting, see ``_aligned_window_anchor``.
    anchor: Literal["dump", "slab"] = "dump"
    #: The anchor dump. Note the RESPONSE still spells its anchor block's path
    #: ``anchor.dump_path``; only this request field carries the anchor name.
    anchor_path: str | None = None
    view: Literal["va", "vas", "raw"] = "va"
    offset: int = 0
    slab_offset: int | None = None
    length: int = 1024
    #: Subset of the build to return, as dump paths or build-order indices.
    dumps: list[str | int] | None = None
    normalize: bool = False
    classify: bool = True
    include_bytes: bool = True
    keys: list[AlignedWindowKey] = Field(default_factory=list)


class AnchorConsensusRequest(KeylogAnchorFields, MixedCohortFields):
    """Request body for ``POST /api/analysis/consensus/anchor``.

    Exactly ONE of ``anchors`` (``[{dump_path, va}]`` or ``[{dump_path,
    offset}]``), ``needles`` (``{dump_path: hex}``) or ``keylog``. See
    ``app.tools_consensus.anchor_consensus_result``.
    """

    dump_paths: list[str] | None = None
    anchors: list[dict] | None = None
    needles: dict[str, str] | None = None
    occurrence: int = Field(default=0, ge=0)
    delta_start: int = -256
    length: int = Field(default=768, ge=1)
    min_instances: int | None = None
    include_bytes: bool = False


class XrefPointersRequest(BaseModel):
    """Request body for ``POST /api/inspect/xref/pointers``.

    Target interval ``[target_va - span_before, target_va + span_after)``. See
    ``app.tools_xref.xref_pointers_result``.
    """

    dump_path: str
    target_va: int
    span_before: int = Field(default=0, ge=0)
    span_after: int = Field(default=1, ge=1)
    word_size: int = 8
    alignment: int = Field(default=8, ge=1)
    max_refs: int = Field(default=1000, ge=1)
    exclude_target: bool = False


class ConsensusRegionsRequest(RegionFilterFields, MemoryOverrideFields, HeapAllocatorFields,
                              MixedCohortFields):
    """Select ranges from a registered or newly built consensus.

    Use a consensus ID or supply capture paths. Omit classes to
    select structural, pointer, and key candidate bytes together.
    An anchor path and view can supply navigation offsets.
    """

    consensus_id: str | None = None
    dump_paths: list[str] | None = None
    #: Class names ("invariant"/"structural"/"pointer"/"key_candidate"), raw
    #: integer codes as strings, or the ``"non_invariant"`` union alias.
    classes: list[str] | None = None
    min_length: int = 8
    max_length: int = 0
    #: Row order. ``"offset"`` is address order; the length sorts answer "show me
    #: the biggest key candidates first", which is how an analyst who knows a
    #: secret's size actually looks for it.
    sort: Literal["offset", "length_desc", "length_asc"] = "offset"
    #: EXCLUSIVE cursor — the previous page's ``next_after``. Its UNIT follows
    #: ``sort``: an aligned-space offset for ``"offset"``, a rank index for the
    #: sorts. OPAQUE to clients, which only ever hand it back or compare it
    #: to ``-1``; nothing may do arithmetic on it.
    after: int = -1
    limit: int = Field(DEFAULT_REGIONS_PER_PAGE, ge=1, le=MAX_REGIONS_PER_PAGE)
    #: The dump whose coordinate the jump offsets are expressed in. Spelled
    #: ``anchor_path`` for the reason :class:`AlignedWindowRequest` documents.
    anchor_path: str | None = None
    anchor_view: Literal["va", "vas", "raw"] = "va"
    include_anchor_offsets: bool = True
    normalize: bool = False
    keys: list[AlignedWindowKey] = Field(default_factory=list)


class ConsensusReferenceRequest(RegionFilterFields, MemoryOverrideFields, HeapAllocatorFields,
                                MixedCohortFields, ConsensusBuildOptions):
    consensus_id: str | None = None
    dump_paths: list[str] | None = None
    normalize: bool = False
    keys: list[AlignedWindowKey] = Field(default_factory=list)


class ConsensusReferenceRowsRequest(ConsensusReferenceRequest):
    after: int = -1
    limit: int = 100


class ConsensusReferenceCheckRequest(ConsensusReferenceRequest):
    build_id: str
    source_row: int
    byte_offset: int
    target_row: int


class ConsensusReferenceLocation(BaseModel):
    dump_path: str
    view: Literal["raw", "vas", "va"]
    va: str
    offset: int | None


class ConsensusReferenceRow(BaseModel):
    slab_offset: int
    length: int
    label: str
    state: str
    members: list[ConsensusReferenceLocation]


class ConsensusReferenceReason(BaseModel):
    """Why a propagated build lists no reference rows (e.g. all window-bounded)."""

    code: str
    message: str
    details: dict[str, int] = Field(default_factory=dict)


class ConsensusReferenceRowsResponse(BaseModel):
    build_id: str
    total: int
    next_after: int | None
    rows: list[ConsensusReferenceRow]
    reason: ConsensusReferenceReason | None = None


class ConsensusReferenceObservation(BaseModel):
    dump_index: int
    status: ReferenceStatus
    target_offset: int | None
    source: ConsensusReferenceLocation
    expected_target: ConsensusReferenceLocation


class ConsensusReferenceCheckResponse(BaseModel):
    build_id: str
    source_row: int
    byte_offset: int
    target_row: int
    observed_members: int
    total_members: int
    members: list[ConsensusReferenceObservation]


class AnalysisCandidatesRequest(KeyMaterialFields, RegionFilterFields, MemoryOverrideFields,
                                HeapAllocatorFields):
    """Select and rank candidate regions without an oracle.

    The producer chooses the default variance floor based on the
    requested classes.
    """

    dump_paths: list[str]
    classes: list[str] | None = None
    min_variance: float | None = None
    min_region: int = 16
    max_region: int = 0
    alignment: int = 8
    block_size: int = 32
    density_threshold: float = 0.5
    entropy_window: int = 32
    entropy_threshold: float = 4.5
    order: str = DEFAULT_CANDIDATE_ORDER
    max_returned: int = DEFAULT_MAX_RETURNED_REGIONS
    normalize: bool = False
    project_id: str = ""
    #: "annotate" (default, non-destructive: each region gains ``heap``),
    #: "mask" (allocator metadata removed, ``stages.heap_masked``),
    #: "user_data" (only chunk user data kept, freed flagged,
    #: ``stages.heap_outside_user_data``) or "off" (``app.vocabulary``).
    heap_policy: HeapPolicyName = "annotate"
    #: Consensus regime (NOT ``alignment``, the integer byte alignment): auto |
    #: virtual_address | module_relative | module_offset | file_offset.
    align_by: str = "auto"
    #: "all" (default) or "private" (process views of one image only).
    frames: str = "all"
    #: Append pointer-propagated heap objects (VA / module_relative builds).
    propagate: bool = False
    #: "first" (default) or "all": entropy over every member's bytes.
    entropy_from: str = "first"


class KeySecretFields(KeyMaterialFields):
    """Accept a search secret as hex, a key-log line, or a typed secret object.

    The producer checks that the request supplies one form.
    Locate-key can also supply a packet capture field.
    """

    secret_hex: str = ""
    keylog_line: str = ""
    secret: dict | None = None


class LocateKeyRequest(KeySecretFields, HeapAllocatorFields):
    """Search one or more captures for a known value.

    Supply one of the literal secret fields or a packet capture field.
    Separate key material opens encrypted containers.
    """

    dump_paths: list[str]
    # ``{"pcap_path", "field_id", "client_random"?}``. A plain dict ON PURPOSE,
    # not a nested model: a misspelt key then reaches the producer, which
    # refuses it BY NAME as INVALID_INPUT (400) — the same message the CLI and
    # MCP surfaces give — instead of a generic 422 from Pydantic. The pcap path
    # is existence-checked by the producer only, like every other pcap route
    # (read paths on this localhost API are an accepted risk: ``api/main.py``,
    # handoff item O-15).
    pcap_field: dict[str, str] | None = None
    view: str | None = None
    max_offsets: int = DEFAULT_MAX_KEY_OFFSETS


class KeyPatternRequest(KeySecretFields):
    """Generate a pattern from the area around a supplied secret.

    The default output is YARA. Window bytes are included by default
    for the comparison view.
    """

    dump_paths: list[str]
    context: int = DEFAULT_KEY_CONTEXT
    format: str = "yara"
    name: str = "memdiver_key_pattern"
    min_static_ratio: float = 0.3
    view: str | None = None
    output_dir: str | None = None
    include_window_hex: bool = True
    max_offsets: int = DEFAULT_MAX_KEY_OFFSETS


class AnalyzeFileRequest(KeyMaterialFields):
    """Request body for single-file analysis."""

    dump_path: str
    algorithms: list[str] = ["entropy_scan", "pattern_match", "structure_scan"]
    user_regex: str | None = None
    custom_patterns: list[dict] | None = None


class ConvergenceRequest(MemoryOverrideFields):
    """Request body for convergence sweep analysis."""

    dump_paths: list[str]
    n_values: list[int] | None = None
    normalize: bool = False
    max_fp: int = 0


class VerifyKeyRequest(KeyMaterialFields):
    """Request body for candidate key decryption verification."""

    dump_path: str
    offset: int
    length: int = 32
    ciphertext_hex: str
    include_coverage: bool = False
    iv_hex: str | None = None
    nonce_hex: str | None = None
    aad_hex: str | None = None
    tag_hex: str | None = None
    cipher: str = "AES-256-CBC"
    # Byte view ``offset`` addresses ("raw" / "vas" / "va"); None = the dump's
    # default view (the historical behaviour).
    view: Literal["raw", "vas", "va"] | None = None


class VerifyCoverageRequest(KeyMaterialFields):
    dump_path: str
    offset: int = Field(ge=0)
    length: int = Field(ge=1, le=4096)
    view: Literal["raw", "vas", "va"] | None = None


class AutoExportRequest(KeyMaterialFields, MemoryOverrideFields):
    """Request body for auto-detect key region and export."""

    dump_paths: list[str]
    format: str = "volatility3"
    name: str = "memdiver_pattern"
    align: bool = True
    context: int = 32


class ManualExportRequest(KeyMaterialFields):
    """Generate a pattern from a caller-selected offset and length.

    Use the capture's packed memory offset for Memory Slice or a
    file offset for raw captures. The route returns the pattern in
    the response.
    """

    dump_paths: list[str]
    offset: int
    length: int
    format: str = "volatility3"
    name: str = "memdiver_pattern"
    min_static_ratio: float = 0.3


class ExportKeylogRequest(BaseModel):
    """Request body for Wireshark NSS key-log export from recovered secrets.

    ``secrets`` is a list of ``{secret_type, client_random, secret}`` dicts
    (``client_random`` / ``secret`` are hex strings). ``output_path`` is an
    optional server-side path to also write the key log to.
    """

    secrets: list[dict]
    output_path: str | None = None


class BatchJobDTO(BaseModel):
    """Store serializable inputs for one batch job.

    The worker converts directory strings to paths and validates
    them when building the analysis request.
    """

    library_dirs: list[str] = Field(..., min_length=1)
    phase: str = Field(..., min_length=1)
    protocol_version: str = Field(..., min_length=1)
    keylog_filename: str = "keylog.csv"
    template_name: str = "Auto-detect"
    max_runs: int = Field(default=10, ge=1)
    normalize: bool = False
    expand_keys: bool = True
    algorithms: list[str] | None = None


class BatchRunRequest(BaseModel):
    """Request body for ``POST /api/analysis/batch``."""

    jobs: list[BatchJobDTO] = Field(..., min_length=1)
    output_format: str = "json"
    workers: int = Field(default=1, ge=1, le=32)

    @field_validator("output_format")
    @classmethod
    def _validate_output_format(cls, v: str) -> str:
        """Require a supported batch output format before submitting a job."""
        if v not in OUTPUT_FORMATS:
            raise ValueError(f"output_format {v!r} not in {set(OUTPUT_FORMATS)}")
        return v


class BatchRunResponse(BaseModel):
    """Response for a freshly-submitted batch task."""

    task_id: str
    status: str


class AnalysisRunResponse(BaseModel):
    """Return the newly submitted analysis task ID and status.

    Read progress from its WebSocket and the result from the
    ``analysis_result`` artifact.
    """

    task_id: str
    status: str


class ImportProvenanceRecord(BaseModel):
    """One IMPORT_PROVENANCE block (spec §11, 0x0030) with its note parsed.

    ``note`` is the raw stored text; the remaining fields are what
    ``msl.region_select.parse_provenance_note`` extracts from it and are
    ``None`` / empty when the note does not record them.
    """

    source_format: int
    source_format_name: str
    tool_name: str
    import_time_ns: int
    orig_file_size: int
    source_hash: str
    note: str
    base_note: str = ""
    selected_categories: list[str] | None = None
    selection_all: bool = False
    writable_only: bool = False
    module_globs: list[str] = Field(default_factory=list)
    excluded_regions: int | None = None
    excluded_bytes: int | None = None
    fallback_all: bool = False
    materialized: bool = False
    orig_eoc_hash: str | None = None
    dropped_key_hints: int | None = None
    #: The note carries ``region_names=1``: the file's VAS_MAP mapping names
    #: are trusted for name-based classification (e.g. ``runtime``).
    region_names: bool = False


class ImportProvenanceResponse(BaseModel):
    """``GET /api/inspect/import-provenance`` body; empty for non-.msl dumps."""

    provenance: list[ImportProvenanceRecord] = Field(default_factory=list)
