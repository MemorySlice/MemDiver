"""Convert search input to the byte sequence to match.

Automatic mode chooses hexadecimal for whole-byte hex strings and
UTF-8 text for other nonblank input. A string can have more than
one valid interpretation. Use an explicit format for Base64,
UTF-16LE, or a fixed-width integer.
"""

import base64
import binascii
import re
from typing import List, Tuple

from .service_errors import CapabilityError, ErrorCategory

#: Every spelling the search box understands.
#:
#: Integer width and endianness live IN the format name rather than in extra
#: parameters, so the needle stays one ``(text, format)`` pair on all four
#: surfaces instead of growing width/endian fields on each of them.
NEEDLE_FORMATS: Tuple[str, ...] = (
    "auto",
    "hex",
    "text",
    "utf16le",
    "base64",
    "u32le",
    "u32be",
    "u64le",
    "u64be",
)

#: The concrete formats — everything :func:`detect_needle_format` may return.
CONCRETE_FORMATS: Tuple[str, ...] = tuple(
    f for f in NEEDLE_FORMATS if f != "auto"
)

#: ``{format: (byte width, byteorder)}`` for the fixed-width integer formats.
_INT_FORMATS = {
    "u32le": (4, "little"),
    "u32be": (4, "big"),
    "u64le": (8, "little"),
    "u64be": (8, "big"),
}

_HEX_RE = re.compile(r"\A[0-9a-fA-F]+\Z")
_BASE64_RE = re.compile(r"\A[A-Za-z0-9+/]+={0,2}\Z")

#: Shortest input worth offering as a base64 alternative.
#:
#: Short words are far too easy to read as base64 by accident (``dead`` decodes
#: to three bytes), so the hint would fire constantly and mean nothing.
_BASE64_HINT_MIN_CHARS = 16


def _invalid(message: str) -> CapabilityError:
    return CapabilityError(message, category=ErrorCategory.INVALID_INPUT)


def normalize_hex(text: str) -> str:
    """Remove whitespace and a leading hexadecimal prefix."""
    return "".join(text.split()).removeprefix("0x").removeprefix("0X")


def looks_like_hex(text: str) -> bool:
    """Check if the normalized input has an even positive count of hexadecimal digits."""
    cleaned = normalize_hex(text)
    return (
        len(cleaned) >= 2
        and len(cleaned) % 2 == 0
        and bool(_HEX_RE.match(cleaned))
    )


def looks_like_base64(text: str) -> bool:
    """Check whether to offer Base64 as an alternative for this input."""
    cleaned = "".join(text.split())
    return (
        len(cleaned) >= _BASE64_HINT_MIN_CHARS
        and len(cleaned) % 4 == 0
        and bool(_BASE64_RE.match(cleaned))
    )


def detect_needle_format(text: str) -> str:
    """Choose hexadecimal for a whole-byte hex string and text otherwise.

    Reject blank input.
    """
    if not text.strip():
        raise _invalid("Empty byte pattern")
    return "hex" if looks_like_hex(text) else "text"


def plausible_alternatives(text: str) -> List[str]:
    """Suggest alternate formats for nonblank input.

    Include text when automatic mode selects hexadecimal. Include
    Base64 if it passes the hint check.
    """
    if not text.strip():
        return []
    resolved = detect_needle_format(text)
    out: List[str] = []
    if resolved != "hex" and looks_like_hex(text):
        out.append("hex")
    if resolved != "text":
        out.append("text")
    if looks_like_base64(text):
        out.append("base64")
    return out


def parse_needle(text: str, fmt: str = "hex") -> bytes:
    """Decode a nonempty search pattern in a supported format.

    Use automatic detection only when *fmt* is ``auto``. Raise a capability
    error for an invalid format, invalid input, or an empty result.
    """
    if fmt not in NEEDLE_FORMATS:
        raise _invalid(
            f"Unknown pattern format: {fmt!r} "
            f"(expected one of {', '.join(NEEDLE_FORMATS)})")
    if not text.strip():
        raise _invalid("Empty byte pattern")
    if fmt == "auto":
        fmt = detect_needle_format(text)

    needle = _decode(text, fmt)
    if not needle:
        # An empty needle is not a query. `find_all_offsets` already returns []
        # for one (it must -- `mmap.find(b"", ...)` clamps and loops forever),
        # so without this the user would get a confident "0 hits" for an input
        # that was never searchable in the first place.
        raise _invalid(f"Empty byte pattern after decoding as {fmt}")
    return needle


def _decode(text: str, fmt: str) -> bytes:
    """Format-specific decode, assuming *fmt* is concrete and *text* non-blank."""
    if fmt == "hex":
        cleaned = normalize_hex(text)
        if not cleaned:
            raise _invalid("Empty byte pattern")
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            # Name the likeliest cause rather than echoing binascii's wording:
            # an odd digit count is by far the most common way to get here, and
            # "non-hexadecimal number found" does not tell anyone that.
            hint = (
                " (odd number of hex digits — a byte needs two)"
                if len(cleaned) % 2 else ""
            )
            raise _invalid(
                f"Invalid hex byte pattern: {text!r}{hint}") from exc

    if fmt == "text":
        return text.encode("utf-8")

    if fmt == "utf16le":
        # No BOM: a needle is a fragment to find INSIDE a buffer, and a BOM
        # would only ever match at the start of a string the process stored
        # with one -- i.e. it would make the common case fail.
        return text.encode("utf-16-le")

    if fmt == "base64":
        cleaned = "".join(text.split())
        try:
            return base64.b64decode(cleaned, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise _invalid(f"Invalid base64 pattern: {text!r}") from exc

    width, byteorder = _INT_FORMATS[fmt]
    stripped = text.strip()
    try:
        # base=0 so 0x/0o/0b prefixes work and a bare string stays decimal --
        # the same spelling `--offset` already accepts elsewhere in the CLI.
        value = int(stripped, 0)
    except ValueError as exc:
        raise _invalid(f"Invalid integer pattern: {text!r}") from exc
    if value < 0:
        raise _invalid(f"Integer pattern must not be negative: {text!r}")
    try:
        return value.to_bytes(width, byteorder)  # type: ignore[arg-type]
    except OverflowError as exc:
        raise _invalid(
            f"Integer pattern {stripped} does not fit in {width} bytes "
            f"({fmt})") from exc
