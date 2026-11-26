"""Upload, inspect, and verify packet captures.

Keep uploaded captures for future verification. The paired field
search uses the matching capture for each dump.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Annotated, Dict, List, Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field, SecretStr

from memdiver.api.config import Settings
from memdiver.api.dependencies import get_api_settings, upload_dir_or_409
from memdiver.api.path_safety import ensure_within
from memdiver.api.storage_quota import prune_dir_to_quota
# The producer's own default, imported rather than re-literalled so the
# route's ``max_offsets`` cannot drift from the value every other surface
# defaults to.
from memdiver.engine.key_location import DEFAULT_MAX_KEY_OFFSETS

logger = logging.getLogger("memdiver.api.routers.pcaps")

router = APIRouter()

PCAP_UPLOAD_MAX_BYTES = 512 * 1024 ** 2

ALLOWED_PCAP_SUFFIXES = (".pcap", ".pcapng", ".cap")


def _prune_pcap_dir(pcap_dir: Path, quota_bytes: int, keep: Path) -> None:
    """Prune the oldest uploads by modification time.

    Keep the current upload. A nonpositive quota disables pruning.
    """
    # The LRU logic is shared with the imported-dump directory; see
    # api/storage_quota.py. Kept behind this name so the existing callers and
    # tests that reach for ``_prune_pcap_dir`` are unaffected.
    prune_dir_to_quota(pcap_dir, quota_bytes, keep=keep, label="pcap")


@router.post("/upload")
async def upload_pcap(
    file: UploadFile = File(...),
    settings: Settings = Depends(get_api_settings),
    upload_dir: Path = Depends(upload_dir_or_409),
):
    """Save a packet capture to the configured upload directory.

    Require an accepted filename suffix. The upload limit is 512 MiB.
    Remove a partial file if the upload fails.
    """
    suffix = Path(file.filename or "upload").suffix.lower()
    if suffix not in ALLOWED_PCAP_SUFFIXES:
        raise HTTPException(
            status_code=400,
            detail=f"unsupported capture suffix {suffix!r}; "
            f"expected one of {', '.join(ALLOWED_PCAP_SUFFIXES)}",
        )

    try:
        pcap_dir = ensure_within(upload_dir, upload_dir / "pcaps")
    except ValueError as exc:
        # Defensive: a planted symlink at upload_dir/pcaps escaping the base
        # would otherwise surface as a 500. Mirror validate_pcap's 400 handling
        # without disclosing the resolved absolute base path.
        raise HTTPException(
            status_code=400,
            detail="upload directory misconfigured: pcaps path escapes the upload directory",
        ) from exc
    pcap_dir.mkdir(parents=True, exist_ok=True)

    # upload_dir/pcaps/ is persisted (the verification pipeline re-reads
    # pcap_path later) but bounded: after the write we LRU-prune the dir back
    # under settings.pcap_quota_bytes (see _prune_pcap_dir).
    dest = pcap_dir / f"{uuid4().hex}{suffix}"
    size = 0
    try:
        # Create the destination already-0o600 (owner-only) via a custom opener
        # so the secret capture never briefly exists world/group-readable under
        # the process umask. O_EXCL guards against clobbering a pre-existing
        # name (the uuid makes a collision practically impossible anyway).
        def _open_private(path, flags):
            return os.open(
                path, flags | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
            )

        with open(dest, "wb", opener=_open_private) as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > PCAP_UPLOAD_MAX_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail="pcap exceeds 512 MiB cap",
                    )
                out.write(chunk)
    except BaseException:
        dest.unlink(missing_ok=True)
        raise

    # Bound the persisted pcaps dir: evict oldest captures (never `dest`) once
    # the aggregate exceeds the quota. Best-effort — a prune hiccup must not
    # fail an otherwise-successful upload.
    _prune_pcap_dir(pcap_dir, settings.pcap_quota_bytes, keep=dest)

    return {"pcap_path": str(dest), "filename": file.filename, "size": size}


class ValidatePcapRequest(BaseModel):
    """Select a capture and any record or challenge limits.

    Enable field or protocol inventory only when needed. Each option
    can read the capture again.
    """

    pcap_path: str
    pcap_max_records: Optional[int] = Field(default=None, ge=1)
    pcap_max_challenges: Optional[int] = Field(default=None, ge=1)
    include_fields: bool = False
    detect_protocols: bool = False


@router.post("/validate")
def validate_pcap(
    body: ValidatePcapRequest,
    settings: Settings = Depends(get_api_settings),
):
    """Inspect the TLS sessions in an existing packet capture.

    The path can come from an upload or a server-side file. Return
    HTTP 400 if it does not identify a file.
    """
    from memdiver.app.tools_pipeline import inspect_pcap

    pcap_path = Path(body.pcap_path).expanduser()
    if not pcap_path.is_file():
        raise HTTPException(status_code=400, detail="capture not found")

    return inspect_pcap(
        pcap_path=str(pcap_path),
        pcap_max_records=body.pcap_max_records,
        pcap_max_challenges=body.pcap_max_challenges,
        include_fields=body.include_fields,
        detect_protocols=body.detect_protocols,
    )


class LocateFieldPairsRequest(BaseModel):
    """Select explicit dump and capture pairs or a list of dumps for discovery.

    The default field is the client random.
    """

    pairs: Optional[List[Dict[str, str]]] = None
    dump_paths: Optional[List[str]] = None
    field_id: str = "client_random"
    view: Optional[str] = None
    max_offsets: int = Field(default=DEFAULT_MAX_KEY_OFFSETS, ge=1)
    pcap_max_records: Optional[int] = Field(default=None, ge=1)
    pcap_max_challenges: Optional[int] = Field(default=None, ge=1)


@router.post("/locate-field")
def locate_field(body: LocateFieldPairsRequest):
    """Search each dump for the chosen field from its own packet capture."""
    from memdiver.app.tools_pipeline import locate_field_across_pairs

    return locate_field_across_pairs(
        pairs=body.pairs,
        dump_paths=body.dump_paths,
        field_id=body.field_id,
        view=body.view,
        max_offsets=body.max_offsets,
        pcap_max_records=body.pcap_max_records,
        pcap_max_challenges=body.pcap_max_challenges,
    )


class InspectCaptureRequest(BaseModel):
    pcap_path: str
    protocol: str = Field(default="", max_length=64)
    decode_as: str = Field(default="", max_length=24)


@router.post("/inspect-protocols")
def inspect_protocols(body: InspectCaptureRequest):
    """Protocol/session inventory of a capture (the ``pcap.protocols`` capability)."""
    from memdiver.app.tools_pcap_capture import capture_protocols_result

    return capture_protocols_result(body.pcap_path, body.protocol, body.decode_as).payload


class VerifyCaptureRequest(InspectCaptureRequest):
    key_type: str = Field(max_length=64)
    candidate_hex: SecretStr
    resource_type: str = Field(default="", max_length=128)
    use_tshark: bool = False
    frames: list[Annotated[int, Field(ge=1, le=2**32 - 1)]] = Field(default_factory=list, max_length=256)
    metadata: dict = Field(default_factory=dict)


@router.post("/verify")
def verify_pcap(body: VerifyCaptureRequest):
    """Verify one selected candidate against a capture (``pcap.verify_candidate``)."""
    from memdiver.app.tools_pcap_capture import capture_verify_result

    return capture_verify_result(
        body.pcap_path, body.protocol, body.key_type, body.candidate_hex.get_secret_value(),
        frames=body.frames, metadata=body.metadata, decode_as=body.decode_as,
        resource_type=body.resource_type, use_tshark=body.use_tshark,
    ).payload
