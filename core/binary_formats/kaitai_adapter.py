"""Convert Kaitai debug spans into hex-view field overlays."""

from __future__ import annotations

import logging
from enum import IntEnum
from typing import Any

logger = logging.getLogger("memdiver.kaitai_adapter")

_MAX_BYTES_DISPLAY = 8


class KaitaiFieldOverlay:
    """Describe the byte range and display value of one parsed field."""

    __slots__ = (
        "field_name",
        "offset",
        "length",
        "display",
        "description",
        "valid",
        "path",
    )

    def __init__(
        self,
        field_name: str,
        offset: int,
        length: int,
        display: str,
        description: str = "",
        valid: bool = True,
        path: str = "",
    ) -> None:
        self.field_name = field_name
        self.offset = offset
        self.length = length
        self.display = display
        self.description = description
        self.valid = valid
        self.path = path

    def to_dict(self) -> dict[str, Any]:
        """Serialize to plain dict for JSON / overlay consumption."""
        return {
            "field_name": self.field_name,
            "offset": self.offset,
            "length": self.length,
            "display": self.display,
            "description": self.description,
            "valid": self.valid,
            "path": self.path,
        }


def _is_kaitai_struct(obj: Any) -> bool:
    """Recognize a Kaitai object by its type name or debug metadata."""
    return type(obj).__name__ == "KaitaiStruct" or hasattr(obj, "_debug")


def _format_value(value: Any) -> str:
    """Return a human-readable display string for a parsed field value."""
    if isinstance(value, IntEnum):
        return f"{int(value)} ({value.name})"
    if isinstance(value, bytes):
        if len(value) <= _MAX_BYTES_DISPLAY:
            return value.hex()
        return value[:_MAX_BYTES_DISPLAY].hex() + "..."
    if isinstance(value, int):
        return str(value)
    return str(value)


def _build_path(prefix: str, name: str) -> str:
    """Join *prefix* and *name* with a dot separator."""
    return f"{prefix}.{name}" if prefix else name


class KaitaiOverlayAdapter:
    """Converts a Kaitai Struct parsed object tree to a flat overlay list."""

    def walk_fields(
        self,
        obj: Any,
        base_offset: int = 0,
        path_prefix: str = "",
    ) -> list[KaitaiFieldOverlay]:
        """Return field overlays sorted by offset.

        Add *base_offset* to field positions and use *path_prefix* to
        identify fields in nested structures.
        """
        overlays = self._collect_fields(obj, base_offset, path_prefix)
        overlays.sort(key=lambda o: o.offset)
        return overlays

    def _collect_fields(
        self,
        obj: Any,
        base_offset: int,
        path_prefix: str,
    ) -> list[KaitaiFieldOverlay]:
        """Collect overlays from debug entries with positive spans."""
        debug = getattr(obj, "_debug", None)
        if not isinstance(debug, dict):
            return []

        overlays: list[KaitaiFieldOverlay] = []

        for field_name, span in debug.items():
            if not isinstance(span, dict):
                continue
            start = span.get("start")
            end = span.get("end")
            if start is None or end is None:
                continue

            abs_offset = base_offset + int(start)
            length = int(end) - int(start)
            if length <= 0:
                continue

            value = getattr(obj, field_name, None)
            current_path = _build_path(path_prefix, field_name)

            try:
                overlays.extend(
                    self._process_value(
                        field_name, value, abs_offset, length, current_path,
                    ),
                )
            except Exception:  # noqa: BLE001
                logger.warning(
                    "Failed to process field %s at offset %d",
                    current_path,
                    abs_offset,
                )

        return overlays

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _process_value(
        self,
        field_name: str,
        value: Any,
        offset: int,
        length: int,
        path: str,
    ) -> list[KaitaiFieldOverlay]:
        """Dispatch a single field value to the correct handler."""

        # Nested struct -- recurse
        if _is_kaitai_struct(value):
            return self._collect_fields(value, base_offset=offset, path_prefix=path)

        # Array of structs -- iterate with indexed paths
        if isinstance(value, list):
            return self._process_array(field_name, value, offset, length, path)

        # Primitive / enum / bytes -- leaf overlay
        return [
            KaitaiFieldOverlay(
                field_name=field_name,
                offset=offset,
                length=length,
                display=_format_value(value),
                path=path,
            ),
        ]

    def _process_array(
        self,
        field_name: str,
        items: list[Any],
        parent_offset: int,
        parent_length: int,
        path: str,
    ) -> list[KaitaiFieldOverlay]:
        """Collect struct fields and add an overlay for primitive items.

        Struct items use their own debug offsets. Primitive items share a
        single overlay across the parent array's recorded span.
        """
        overlays: list[KaitaiFieldOverlay] = []
        primitive_count = 0
        for idx, item in enumerate(items):
            indexed_path = f"{path}[{idx}]"
            if _is_kaitai_struct(item):
                overlays.extend(
                    self._collect_fields(item, base_offset=0, path_prefix=indexed_path),
                )
            else:
                primitive_count += 1

        if primitive_count:
            overlays.append(
                KaitaiFieldOverlay(
                    field_name=f"{field_name}[{primitive_count}]",
                    offset=parent_offset,
                    length=parent_length,
                    display=f"[{primitive_count} items]",
                    path=path,
                ),
            )
        return overlays
