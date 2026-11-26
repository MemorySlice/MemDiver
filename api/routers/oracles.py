"""Manage, arm, and test verification oracles over HTTP.

Uploads and copied examples require a configured oracle directory.
They enter the registry unarmed. Built-in format oracles can be
registered without an oracle directory. Arming checks that the
observed digest still matches the registered oracle.

A dry run checks caller-supplied samples. A smoke test selects
dump samples and can use a recorded positive control.
"""

from __future__ import annotations

import base64
import logging
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from pydantic import BaseModel, Field

from memdiver.api.config import env_pinned, get_settings
from memdiver.api.dependencies import oracle_registry_or_503 as _registry
from memdiver.api.oracle_dir import (
    default_oracle_dir,
    validate_candidate,
    write_user_oracle_dir,
)
from memdiver.api.services.oracle_registry import (
    OracleDisabled,
    OracleNotArmed,
    OracleNotFound,
    OracleRegistryError,
    OracleShaMismatch,
)
from memdiver.app.oracle_autoconfig import suggest_example_config
from memdiver.app.tools_format_oracle import (
    list_format_oracles_result,
    suggest_format_oracle_result,
)

logger = logging.getLogger("memdiver.api.routers.oracles")

router = APIRouter()

#: The variable that pins the oracle dir outside the UI's control.
ENV_VAR = "MEMDIVER_ORACLE_DIR"


def _map_registry_error(exc: OracleRegistryError) -> HTTPException:
    if isinstance(exc, OracleDisabled):
        return HTTPException(status_code=503, detail=str(exc))
    if isinstance(exc, OracleNotFound):
        return HTTPException(status_code=404, detail=str(exc))
    if isinstance(exc, OracleShaMismatch):
        return HTTPException(status_code=409, detail=str(exc))
    if isinstance(exc, OracleNotArmed):
        return HTTPException(status_code=409, detail=str(exc))
    return HTTPException(status_code=400, detail=str(exc))


# ----- models --------------------------------------------------------------


class ArmRequest(BaseModel):
    sha256: str = Field(..., min_length=64, max_length=64)
    config: Optional[Dict[str, Any]] = Field(
        None,
        description=(
            "The oracle's own parameters (Shape 2). Sent here rather than on a "
            "separate endpoint because arming is already the user-intent gate: "
            "the config is stored and then replayed through the strict "
            "sandboxed load, so the same click that says 'run this' is the one "
            "that proves it loads. Omit to keep whatever is already stored."
        ),
    )


class LoadExampleRequest(BaseModel):
    """Body for ``POST /api/oracles/examples/{filename}/load`` (all optional)."""

    config: Optional[Dict[str, Any]] = None
    description: Optional[str] = None


class SuggestConfigRequest(BaseModel):
    """Select ordered source dumps for a bundled example's configuration suggestion."""

    source_paths: List[str] = Field(default_factory=list)


class AddFormatOracleRequest(BaseModel):
    """Body for ``POST /api/oracles/formats/{kind}``: the evidence, one of two ways.

    ``oracle_sample_path`` is a READ path (sandbox-checked by name): a ready
    sample blob, or the artefact it is packed from (a gocryptfs vault file or
    directory, a raw LUKS header). ``sample_b64`` is the blob itself.
    """

    oracle_sample_path: Optional[str] = None
    sample_b64: Optional[str] = None
    params: Optional[Dict[str, Any]] = None
    description: Optional[str] = None


class SuggestFormatOracleRequest(BaseModel):
    """Body for ``POST /api/oracles/formats/suggest``."""

    dump_path: str = Field(..., min_length=1)


class DryRunRequest(BaseModel):
    samples_b64: List[str] = Field(..., max_length=64)


class SmokeTestRequest(BaseModel):
    """Select real dump samples and an optional positive control for a smoke test."""

    source_paths: List[str] = Field(..., min_length=1, max_length=64)
    key_size: int = Field(32, ge=1, le=512)
    negatives: int = Field(15, ge=1, le=63)
    include_positive_control: bool = True
    # Fixes the random offsets, so a test can assert on them. The UI omits it.
    seed: Optional[int] = None


class PositiveControlModel(BaseModel):
    """Record whether the oracle accepted the positive control.

    A null status means the control could not be tested.
    """

    present: bool
    index: Optional[int] = None
    ok: Optional[bool] = None
    error: Optional[str] = None
    source: Optional[str] = None
    provenance_label: Optional[str] = None
    reason: Optional[str] = None


class NegativeSummary(BaseModel):
    count: int
    accepted: int
    rejected: int
    errors: int
    key_size: int
    low_entropy_included: int
    offsets: List[int]


class DumpSummary(BaseModel):
    path: str
    format: str
    view: str
    size: int


class SmokeTestResponse(BaseModel):
    """Everything ``dry-run`` reports, plus what makes the result readable.

    No sample bytes are ever included: the positive control IS the run's
    master key, so echoing the samples back would hand it to any HTTP client.
    """

    oracle_id: str
    samples: int
    passes: int
    fails: int
    errors: int
    per_call_us_avg: float
    results: List[Dict[str, Any]]
    positive: PositiveControlModel
    negatives: NegativeSummary
    dump: Optional[DumpSummary]
    verdict: Literal[
        "discriminates",
        "never_accepts",
        "accepts_noise",
        "no_positive_control",
        "inconclusive",
    ]
    caveats: List[str]


class EnableRequest(BaseModel):
    """Body for ``POST /api/oracles/enable``; the whole body is optional."""

    path: Optional[str] = Field(
        None,
        description=(
            "Absolute directory to store oracles in; defaults to the "
            "per-user default_oracle_dir()"
        ),
    )


def _active_oracle_dir() -> Optional[Path]:
    """Return the live registry directory, or the configured path before startup."""
    try:
        registry = _registry()
    except HTTPException:
        # Registry singleton not built yet (server still starting). Fall back
        # to the configured value rather than failing the status call.
        return get_settings().oracle_dir
    try:
        return registry.require_enabled()
    except OracleRegistryError:
        return None


def _status() -> dict:
    """Build the oracle-directory status payload the UI renders."""
    path = _active_oracle_dir()
    pinned = env_pinned(ENV_VAR)
    if path is None:
        source = None
    elif pinned:
        source = "env"
    else:
        source = "user_config"
    # Orphans are reported, never cleaned up on the way past: a stray file is
    # the user's, and nothing that merely *reads* status should delete it.
    # DELETE /api/oracles/orphans is the user-initiated counterpart.
    try:
        orphans = _registry().orphan_files()
    except HTTPException:
        orphans = []
    return {
        "enabled": path is not None,
        "path": str(path) if path is not None else None,
        "source": source,
        "env_pinned": pinned,
        "default_path": str(default_oracle_dir()),
        "orphans": orphans,
    }


# ----- routes --------------------------------------------------------------


@router.get("/examples")
def list_examples():
    registry = _registry()
    return {"examples": registry.list_examples()}


@router.post("/examples/{filename}/load")
def load_example_oracle(filename: str, request: Optional[LoadExampleRequest] = None):
    """Copy a bundled example into the oracle directory and register it unarmed.

    Use the same validation as a user upload.
    """
    registry = _registry()
    try:
        registry.require_enabled()
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    try:
        entry = registry.load_example(
            filename,
            config=request.config if request is not None else None,
            description=request.description if request is not None else None,
        )
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    return entry.to_dict()


@router.post("/examples/{filename}/suggest-config")
def suggest_example_config_endpoint(
    filename: str, request: Optional[SuggestConfigRequest] = None
):
    """Suggest configuration from the selected captures.

    Return an empty configuration when a value cannot be derived.
    An unknown example name raises a registry error.
    """
    registry = _registry()
    try:
        example = registry.find_example(filename)
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    suggestion = suggest_example_config(
        Path(example["path"]),
        request.source_paths if request is not None else [],
    )
    return asdict(suggestion)


@router.get("/formats")
def list_format_oracles():
    """The shipped format oracles with their static facts."""
    return list_format_oracles_result().payload


@router.post("/formats/suggest")
def suggest_format_oracle_endpoint(request: SuggestFormatOracleRequest):
    """Which format oracle fits ``dump_path``, and why (``suggestion`` may be null)."""
    return suggest_format_oracle_result(request.dump_path).payload


@router.post("/formats/{kind}")
def add_format_oracle(kind: str, request: Optional[AddFormatOracleRequest] = None):
    """Register format oracle ``kind`` as an unarmed entry (see the module doc)."""
    registry = _registry()
    body = request or AddFormatOracleRequest()
    try:
        entry = registry.add_format(
            kind,
            params=body.params,
            sample_path=body.oracle_sample_path,
            sample_b64=body.sample_b64,
            description=body.description,
        )
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    return entry.to_dict()


@router.get("")
def list_oracles():
    registry = _registry()
    return {"oracles": [e.to_dict() for e in registry.list_entries()]}


# Both routes below are declared ahead of every ``/{oracle_id}`` path on
# purpose: FastAPI matches in declaration order, so a later literal segment
# would otherwise be swallowed as an oracle id.


@router.delete("/orphans")
def prune_orphan_oracles():
    """Remove files that have no matching registry metadata."""
    registry = _registry()
    # ``OracleDisabled`` must surface as the 503 every other writing endpoint
    # gives, not escape as an unhandled 500. ``prune_orphans`` re-checks it.
    try:
        registry.require_enabled()
        removed = registry.prune_orphans()
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    return {"removed": removed}


@router.get("/status")
def oracle_status():
    """Report whether storage is enabled and where the setting came from."""
    return _status()


@router.post("/enable")
def enable_oracles(request: Optional[EnableRequest] = None):
    """Validate and save the user's oracle directory choice.

    Apply it to the live registry after saving. If the environment
    controls the setting, return HTTP 409.
    """
    registry = _registry()  # 503 early, before anything is written

    if env_pinned(ENV_VAR):
        raise HTTPException(
            status_code=409,
            detail=(
                f"oracle_dir is pinned by {ENV_VAR}; "
                "unset it to configure the directory from the UI"
            ),
        )

    raw = (request.path if request is not None else None) or str(default_oracle_dir())
    try:
        resolved = validate_candidate(raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    write_user_oracle_dir(resolved)

    # Mutate the cached Settings IN PLACE — never get_settings.cache_clear().
    # get_settings() is @lru_cache(maxsize=1) and ApiTokenAuthMiddleware plus
    # the startup ArtifactStore hold a reference to this exact instance.
    get_settings().oracle_dir = resolved
    registry.enable(resolved)
    logger.info("oracle_dir enabled at %s", resolved)

    return _status()


@router.post("/upload")
async def upload_oracle(
    file: UploadFile = File(...),
    description: Optional[str] = Form(None),
):
    registry = _registry()
    try:
        registry.require_enabled()
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    content = await file.read()
    if not content:
        raise HTTPException(status_code=400, detail="empty upload")
    if len(content) > 1_000_000:
        raise HTTPException(status_code=413, detail="oracle file too large (>1 MB)")
    try:
        entry = registry.upload(
            filename=file.filename or "oracle.py",
            content=content,
            description=description,
        )
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    return entry.to_dict()


@router.post("/{oracle_id}/arm")
def arm_oracle(oracle_id: str, request: ArmRequest):
    registry = _registry()
    try:
        entry = registry.arm(oracle_id, request.sha256, config=request.config)
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    return entry.to_dict()


@router.post("/{oracle_id}/dry-run")
def dry_run_oracle(oracle_id: str, request: DryRunRequest):
    registry = _registry()
    try:
        samples = [base64.b64decode(s, validate=True) for s in request.samples_b64]
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=400,
                            detail=f"invalid base64 sample: {exc}")
    try:
        return registry.dry_run(oracle_id, samples=samples)
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)


@router.post("/{oracle_id}/smoke-test", response_model=SmokeTestResponse)
def smoke_test_oracle(oracle_id: str, request: SmokeTestRequest):
    """Check the oracle with samples from the selected dumps.

    Include a recorded positive control when requested and available.
    The check can run before arming.
    """
    registry = _registry()
    try:
        return registry.smoke_test(
            oracle_id,
            source_paths=request.source_paths,
            key_size=request.key_size,
            negatives=request.negatives,
            include_positive_control=request.include_positive_control,
            seed=request.seed,
        )
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)


@router.delete("/{oracle_id}")
def delete_oracle(oracle_id: str):
    registry = _registry()
    try:
        registry.delete(oracle_id)
    except OracleRegistryError as exc:
        raise _map_registry_error(exc)
    return {"oracle_id": oracle_id, "deleted": True}
