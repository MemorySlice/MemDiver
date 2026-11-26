"""Use key logs to supply anchors to the object-model tools.

Supply a shared key-log path, inline key-log text, or a mapping from
capture paths to key-log paths. Inline text is limited to 4 MiB.
A key-log file is limited to 64 MiB.

If no anchor label is supplied, prefer ``CLIENT_TRAFFIC_SECRET_0``
when available, otherwise use ``CLIENT_RANDOM``. Related values can
include the other secrets for the selected session and its client
random.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from memdiver.core.service_errors import (
    invalid_input, CapabilityError, ErrorCategory, FileNotFoundServiceError)
from memdiver.engine import keylog_anchors as ka

_MAX_KEYLOG_FILE_BYTES = ka.MAX_KEYLOG_FILE_BYTES
_SPEC_KEYS = ("path", "text", "per_dump")


def _read_text(path: Any) -> str:
    target = Path(str(path)).expanduser()
    if not target.is_file():
        raise FileNotFoundServiceError(f"File not found: {path}")
    if target.stat().st_size > _MAX_KEYLOG_FILE_BYTES:
        raise invalid_input(f"key log {path} exceeds {_MAX_KEYLOG_FILE_BYTES} bytes",
                       "keylog.too_large")
    try:
        return target.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError as exc:
        raise invalid_input(f"key log {path} is not UTF-8 text (binary file?): {exc.reason}",
                       "keylog.not_text") from exc


def read_keylog_file(path: Any) -> str:
    """Read a UTF-8 key-log file of at most 64 MiB."""
    return _read_text(path)


def _parse_text(text: str, extra_labels: Sequence[str] = (), *,
                from_file: bool = False) -> ka.KeylogParse:
    limit = ka.MAX_KEYLOG_FILE_BYTES if from_file else ka.MAX_KEYLOG_BYTES
    if len(text.encode("utf-8")) > limit:
        what = "key log file" if from_file else "inline key log text"
        raise invalid_input(f"{what} exceeds its {limit}-byte limit "
                       f"(inline text: {ka.MAX_KEYLOG_BYTES}, file: {ka.MAX_KEYLOG_FILE_BYTES})",
                       "keylog.too_large")
    return ka.parse_keylog_text(text, extra_labels)


def _validated_spec(spec: Any) -> Mapping[str, Any]:
    if not isinstance(spec, Mapping):
        raise invalid_input("keylog must be an object: {path} | {text} | {per_dump}", "keylog.spec")
    unknown = sorted(set(spec) - set(_SPEC_KEYS))
    given = [k for k in _SPEC_KEYS if spec.get(k) not in (None, "", {})]
    if unknown or len(given) != 1:
        raise invalid_input(f"keylog needs exactly one of {list(_SPEC_KEYS)} "
                       f"(got {given}, unknown {unknown})", "keylog.spec")
    return spec


def _resolved(path: str) -> str:
    return str(Path(path).expanduser().resolve(strict=False))


def load_keylogs(spec: Any, dump_paths: Sequence[str], extra_labels: Sequence[str] = ()):
    """Return parsed sessions by capture path and a parse summary.

    With per-capture paths, include only captures with a supplied key log.
    Use *extra_labels* to accept labels outside the standard set.
    """
    spec = _validated_spec(spec)
    if "per_dump" in spec:
        if not isinstance(spec["per_dump"], Mapping):
            raise invalid_input("keylog.per_dump must be an object {dump path: key log path}",
                           "keylog.spec")
        by_dump = {_resolved(str(k)): str(v) for k, v in spec["per_dump"].items()}
        parsed = {p: _parse_text(_read_text(by_dump[_resolved(p)]), extra_labels, from_file=True)
                  for p in dump_paths if _resolved(p) in by_dump}
        summary = [{"dump_path": p, "path": by_dump[_resolved(p)], **r.to_dict()}
                   for p, r in parsed.items()]
        return {p: r.sessions for p, r in parsed.items()}, summary
    if "path" in spec:
        shared = _parse_text(_read_text(spec["path"]), extra_labels, from_file=True)
        origin = {"path": str(spec["path"])}
    else:
        if not isinstance(spec["text"], str):
            raise invalid_input("keylog.text must be a string", "keylog.spec")
        shared, origin = _parse_text(spec["text"], extra_labels), {"text": "<uploaded>"}
    return ({p: shared.sessions for p in dump_paths}, [{**origin, **shared.to_dict()}])


def merge_related(keylog_related: Mapping[str, Mapping[str, str]],
                  explicit: Optional[Mapping[str, Mapping[str, str]]]) -> Dict[str, Dict[str, str]]:
    """Merge related values with explicit values taking priority by capture."""
    merged = {name: dict(by_path) for name, by_path in keylog_related.items()}
    for name, by_path in (explicit or {}).items():
        merged.setdefault(str(name), {}).update(by_path)
    return merged


@dataclass
class KeylogAnchoring:
    """Hold key-log anchor inputs and the resolution for each capture."""

    spec: Any
    dump_paths: Sequence[str]
    anchor_label: Optional[str] = None
    related_labels: Optional[Sequence[str]] = None
    resolutions: Dict[str, ka.KeylogResolution] = field(default_factory=dict)
    summary: List[Dict[str, Any]] = field(default_factory=list)
    resolved_label: str = ""

    def resolve(self, sources: Mapping[str, Any], view_of) -> None:
        keylogs, self.summary = load_keylogs(self.spec, list(self.dump_paths))
        self.resolved_label = self.anchor_label or ka.default_anchor_label(keylogs)
        self.resolutions = ka.resolve_keylog_anchors(
            sources, keylogs, anchor_label=self.resolved_label,
            related_labels=self.related_labels, view=view_of)
        for path in self.dump_paths:
            self.resolutions.setdefault(path, ka.KeylogResolution(
                path, False, 0, "no key log was given for this dump"))

    @property
    def needles(self) -> Dict[str, str]:
        return {p: r.needle.hex() for p, r in self.resolutions.items() if r.anchored}

    @property
    def related(self) -> Dict[str, Dict[str, str]]:
        out: Dict[str, Dict[str, str]] = {}
        for path, res in self.resolutions.items():
            for name, value in res.related.items():
                out.setdefault(name, {})[path] = value.hex()
        return out

    @property
    def unanchored(self) -> List[Dict[str, Any]]:
        return [{"dump_path": p, "occurrences": 0, "reason": r.reason}
                for p, r in self.resolutions.items() if not r.anchored]

    def payload(self) -> Dict[str, Any]:
        return {
            "keylog_resolution": [r.to_dict() for r in self.resolutions.values()],
            "keylog_anchor_label": self.resolved_label,
            "keylog_summary": self.summary,
            "suggested_meanings": ka.suggest_meanings(self.resolutions.values()),
        }
