"""Return service payloads with explicit status and diagnostics.

Use :class:`Resolution` to distinguish a completed result, a partial
result, and a result with a blocker. Use :class:`KeyStatus` for the
decryption state. These types can cross a worker process boundary when
the payload and diagnostic details can also be pickled.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Generic, Optional, Tuple, TypeVar

from memdiver.msl.enums import TagStatus

P = TypeVar("P")


class Severity(Enum):
    """Severity of a :class:`Diagnostic` attached to a result."""

    INFO = "info"
    WARNING = "warning"


class Resolution(Enum):
    """Indicate how much of the requested operation completed.

    ``OK`` means the operation produced its result. ``PARTIAL`` means
    some work was skipped. ``UNRESOLVED`` reports a blocker, for example
    a dump that needs a decryption key.
    """

    OK = "ok"
    PARTIAL = "partial"
    UNRESOLVED = "unresolved"


@dataclass(frozen=True)
class Diagnostic:
    """A single structured note explaining or qualifying a result."""

    code: str
    message: str
    severity: Severity = Severity.WARNING
    details: dict = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Return the diagnostic fields with severity as its wire string."""
        return {
            "code": self.code,
            "message": self.message,
            "severity": self.severity.value,
            "details": self.details,
        }


@dataclass(frozen=True)
class KeyStatus:
    """Describe whether the source contents are available for reading.

    The tag status distinguishes unencrypted content, successful
    authentication, and a missing or invalid key. The hint explains
    a blocker. Each interface can add its own instructions.
    """

    tag_status: TagStatus = TagStatus.NOT_ENCRYPTED
    decrypted: bool = True
    hint: Optional[str] = None
    backend_blocked: bool = False

    @classmethod
    def from_source(cls, reader_or_source: Any) -> "KeyStatus":
        """Read the tag status, using the unencrypted state when the attribute is absent."""
        status = getattr(reader_or_source, "tag_status", TagStatus.NOT_ENCRYPTED)
        backend_hint = getattr(reader_or_source, "backend_hint", None)
        if backend_hint and status == TagStatus.MISSING_KEY:
            return cls(status, decrypted=False, hint=backend_hint, backend_blocked=True)
        return cls.from_tag_status(status)

    @classmethod
    def from_tag_status(cls, status: TagStatus) -> "KeyStatus":
        """Convert an MSL tag status to key state and an optional hint."""
        if status == TagStatus.MISSING_KEY:
            return cls(
                status,
                decrypted=False,
                hint="dump is encrypted; no valid decryption key was supplied",
            )
        if status == TagStatus.CORRUPTED:
            return cls(
                status,
                decrypted=False,
                hint="AEAD verification failed (wrong key or tampered file)",
            )
        return cls(status, decrypted=True)

    def to_dict(self) -> Dict[str, Any]:
        """Return the tag status string, decryption flag, and hint."""
        return {
            "tag_status": self.tag_status.value,
            "decrypted": self.decrypted,
            "hint": self.hint,
        }

    def locked_error_dict(self) -> Dict[str, Any]:
        """Return the legacy error fields for a locked source.

        Use this when :attr:`decrypted` is false.
        """
        return {"error": self.hint, "tag_status": self.tag_status.value}


def raise_if_source_locked(source: Any, fallback_message: Optional[str] = None) -> None:
    """Raise ``EncryptedDumpLockedError`` when *source* cannot be decrypted.

    The message is the key-status hint, or *fallback_message* when the
    status carries no hint. This is the one locked-source check shared by
    the engine and app surfaces.
    """
    from memdiver.core.service_errors import EncryptedDumpLockedError

    key = KeyStatus.from_source(source)
    if not key.decrypted:
        raise EncryptedDumpLockedError(key.hint or fallback_message)


@dataclass(frozen=True)
class StatusBlock:
    """The complete non-payload status attached to a :class:`ServiceResult`."""

    resolution: Resolution = Resolution.OK
    key: KeyStatus = field(default_factory=KeyStatus)
    diagnostics: Tuple[Diagnostic, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        """Serialize resolution, key state, and diagnostics."""
        return {
            "resolution": self.resolution.value,
            "key": self.key.to_dict(),
            "diagnostics": [d.to_dict() for d in self.diagnostics],
        }


@dataclass(frozen=True)
class ServiceResult(Generic[P]):
    """A payload plus its neutral, picklable status envelope."""

    payload: P
    status: StatusBlock = field(default_factory=StatusBlock)

    @classmethod
    def ok(cls, payload: P) -> "ServiceResult[P]":
        """Wrap ``payload`` with a default (OK / decrypted) status block."""
        return cls(payload, StatusBlock())

    def with_key(self, key: KeyStatus) -> "ServiceResult[P]":
        """Return a copy carrying ``key``, downgrading resolution if undecrypted.

        Existing diagnostics are preserved. Resolution becomes
        :attr:`Resolution.UNRESOLVED` when the key is not decrypted; otherwise
        the current resolution is kept.
        """
        resolution = Resolution.UNRESOLVED if not key.decrypted else self.status.resolution
        return ServiceResult(
            self.payload,
            StatusBlock(
                resolution=resolution,
                key=key,
                diagnostics=self.status.diagnostics,
            ),
        )
