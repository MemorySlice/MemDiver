"""Represent service errors with categories and optional error codes.

The CLI, REST API, MCP server, and Python callers can catch the same
:class:`CapabilityError`. Each interface decides how to present it.
"""

from __future__ import annotations

import enum
from pathlib import Path
from typing import Any, Dict, Optional


class ErrorCategory(enum.Enum):
    """Group service errors by cause, including internal failures."""

    NOT_FOUND = "not_found"
    INVALID_INPUT = "invalid_input"
    PRECONDITION = "precondition"
    UNSUPPORTED = "unsupported"
    INTERNAL = "internal"


# Default HTTP-status hint derived from the category when none is supplied.
_CATEGORY_STATUS: Dict[ErrorCategory, int] = {
    ErrorCategory.NOT_FOUND: 404,
    ErrorCategory.INVALID_INPUT: 400,
    ErrorCategory.PRECONDITION: 400,
    ErrorCategory.UNSUPPORTED: 400,
    ErrorCategory.INTERNAL: 500,
}


class CapabilityError(Exception):
    """Structured, transport-agnostic service error.

    Args:
        message: Human-readable message. ``str(err)`` returns this verbatim.
        category: Coarse :class:`ErrorCategory`. Defaults to ``INVALID_INPUT``.
        status: Explicit HTTP-status hint. When ``None`` it is derived from
            ``category`` (NOT_FOUND→404, INVALID_INPUT→400, PRECONDITION→400,
            UNSUPPORTED→400, INTERNAL→500).
        code: Optional machine-readable error code for structured transports.
        details: Optional free-form mapping with extra context.
    """

    def __init__(
        self,
        message: str,
        *,
        category: ErrorCategory = ErrorCategory.INVALID_INPUT,
        status: Optional[int] = None,
        code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.category = category
        self.status = status if status is not None else _CATEGORY_STATUS[category]
        self.code = code
        self.details = details

    def __str__(self) -> str:
        return self.message

    def to_dict(self) -> Dict[str, Any]:
        """Return the message, error code, and category name."""
        return {
            "error": self.message,
            "code": self.code,
            "category": self.category.name,
        }

    def to_error_body(self) -> Dict[str, Any]:
        """Return the legacy flat error body with details merged at the top level."""
        body: Dict[str, Any] = {"error": self.message}
        if self.details:
            body.update(self.details)
        return body

    def to_coded_error_body(self) -> Dict[str, Any]:
        """Return the flat error body with the error code when available.

        Preserve a ``code`` value already supplied in the details.
        """
        body = self.to_error_body()
        if self.code is not None:
            body.setdefault("code", self.code)
        return body


# ---------------------------------------------------------------------------
# Concrete subclasses with sensible default categories/codes.
#
# Each only pre-fills a default and still forwards ``status``, ``details``,
# and any explicit ``category``/``code`` override through to
# :class:`CapabilityError`. They intentionally add no new behaviour.
# ---------------------------------------------------------------------------


class FileNotFoundServiceError(CapabilityError):
    """A required file (dump, key, dataset) could not be located."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("category", ErrorCategory.NOT_FOUND)
        super().__init__(message, **kwargs)


def require_file(raw: Optional[str], *, param: str, label: str, code: str,
                 resolve: bool = False) -> Path:
    """Return the user-supplied path *raw* (``~`` expanded) of an existing file.

    A missing/blank *raw* raises ``INVALID_INPUT`` ``"<param> is required"``
    (code ``<param>_required``); a path that is not a file raises ``NOT_FOUND``
    ``"<label> not found: <path>"`` with *code*. ``resolve`` returns the
    resolved absolute path instead of the expanded one.
    """
    if not raw or not str(raw).strip():
        raise CapabilityError(f"{param} is required", category=ErrorCategory.INVALID_INPUT,
                              code=f"{param}_required")
    path = Path(raw).expanduser()
    if not path.is_file():
        raise CapabilityError(f"{label} not found: {path}",
                              category=ErrorCategory.NOT_FOUND, code=code)
    return path.resolve() if resolve else path


class OffsetOutOfRangeError(CapabilityError):
    """A requested offset/length falls outside the readable range."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("category", ErrorCategory.INVALID_INPUT)
        super().__init__(message, **kwargs)


class UnknownAlgorithmError(CapabilityError):
    """A referenced algorithm name is not registered."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("category", ErrorCategory.INVALID_INPUT)
        kwargs.setdefault("code", "algo.unknown")
        super().__init__(message, **kwargs)


class UnsupportedFormatError(CapabilityError):
    """The input format/operation is recognised but not supported."""

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("category", ErrorCategory.UNSUPPORTED)
        super().__init__(message, **kwargs)


class EncryptedDumpLockedError(CapabilityError):
    """Report an encrypted dump whose contents remain locked.

    The source can return a zero-length read if the key is missing or
    if authentication fails. Use this error to report the blocker before
    interpreting that read as an empty capture. Callers supply a message,
    usually the key-status hint. The default error code is
    ``encrypted_dump_locked``.
    """

    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("category", ErrorCategory.PRECONDITION)
        kwargs.setdefault("code", "encrypted_dump_locked")
        super().__init__(message, **kwargs)


def invalid_input(message: str, code: Optional[str] = None) -> CapabilityError:
    """Build (not raise) an ``INVALID_INPUT`` :class:`CapabilityError`."""
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT, code=code)
