"""One parser for an address a caller typed: an int, ``0x`` hex text or decimal text."""

from __future__ import annotations

from typing import Any

from memdiver.core.service_errors import CapabilityError, invalid_input


def parse_address(value: Any, code: str, param: str = "address") -> int:
    """*value* as an int; anything else is refused as ``invalid_input`` carrying *code*.

    A ``bool`` is not an address (``True`` would silently be ``1``); strings go
    through ``int(text, 0)`` so ``"0x7f00a000"`` and ``"4096"`` both parse.
    """
    if isinstance(value, bool):
        raise _refusal(value, code, param)
    if isinstance(value, int):
        return value
    try:
        return int(str(value).strip(), 0)
    except ValueError as exc:
        raise _refusal(value, code, param) from exc


def _refusal(value: Any, code: str, param: str) -> CapabilityError:
    return invalid_input(f"{param} must be an address like 0x7f00a000, got {value!r}", code)
