"""Convert service results to the dictionaries used by presentation code."""

from __future__ import annotations

import dataclasses
from typing import Any, Callable, Dict

from memdiver.core.discovery import DatasetInfo
from memdiver.core.service_result import ServiceResult
from memdiver.engine.convergence import ConvergenceSweepResult
from memdiver.engine.results import (
    AnalysisResult,
    LibraryReport,
    SecretHit,
    StaticRegion,
)
from memdiver.engine.serializer import (
    serialize_convergence_result,
    serialize_dataset_info,
    serialize_hit,
    serialize_report,
    serialize_result,
    serialize_static_region,
    serialize_verification_result,
)
from memdiver.engine.verification import VerificationResult

# Reserved top-level key under which the status envelope is attached.
STATUS_KEY = "_status"

# Map each concrete payload dataclass type to its existing serializer.
_PAYLOAD_SERIALIZERS: Dict[type, Callable[[Any], Dict[str, Any]]] = {
    AnalysisResult: serialize_result,
    LibraryReport: serialize_report,
    SecretHit: serialize_hit,
    StaticRegion: serialize_static_region,
    ConvergenceSweepResult: serialize_convergence_result,
    VerificationResult: serialize_verification_result,
    DatasetInfo: serialize_dataset_info,
}


def _serialize_payload(payload: Any) -> Dict[str, Any]:
    """Resolve the right serializer for ``payload`` and apply it.

    * A registered dataclass type uses its dedicated serializer.
    * A plain ``dict`` is copied.
    * Any other dataclass falls back to a shallow ``dataclasses`` conversion.
    """
    serializer = _PAYLOAD_SERIALIZERS.get(type(payload))
    if serializer is not None:
        return serializer(payload)
    if isinstance(payload, dict):
        return dict(payload)
    if dataclasses.is_dataclass(payload) and not isinstance(payload, type):
        return {f.name: getattr(payload, f.name) for f in dataclasses.fields(payload)}
    return {"value": payload}


def serialize_envelope(env: ServiceResult, *, include_status: bool = True) -> Dict[str, Any]:
    """Serialize the recognized payload fields and add status when requested.

    Use a registered serializer when available. Other payloads use a
    shallow conversion, so the caller must supply JSON-compatible
    nested values. The status uses the reserved ``_status`` key.
    """
    result = _serialize_payload(env.payload)
    if include_status:
        result[STATUS_KEY] = env.status.to_dict()
    return result
