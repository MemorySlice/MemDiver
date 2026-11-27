"""Translate a hunt's aligned reference offset into capture coordinates."""

import json
from bisect import bisect_right
from pathlib import Path

from memdiver.core.dump_source import MslDumpSource, open_dump, supported_views
from memdiver.core.image.context import file_sha256
from memdiver.core.image.sources import Vol3LayerSource
from memdiver.core.image.view_descriptor import ViewKind, read_view_descriptor
from memdiver.core.path_sandbox import admit
from memdiver.core.service_errors import invalid_input, require_file


def reference_location(layout_path: Path, offset: int, length: int,
                       read_roots: list[Path], view_path: str | None = None) -> dict | None:
    """Resolve an aligned byte range to its saved MSL or process image view.

    Return None if the saved layout cannot map the range to an MSL address.
    Reject a changed capture or an original image view with mismatched
    provenance or missing bytes.
    """
    if not layout_path.is_file():
        return None
    layout = json.loads(layout_path.read_text(encoding="utf-8"))
    ranges = layout["ranges"]
    index = bisect_right(ranges, offset, key=lambda row: row[0]) - 1
    if index < 0:
        return None
    start, size, region, va = ranges[index][:4]
    if offset + length > start + size:
        return None
    address = va + offset - start
    capture = require_file(str(admit(layout["path"], read_roots)), param="capture_path",
                           label="reference capture", code="hunt_capture_not_found")
    stat = capture.stat()
    if (stat.st_size, stat.st_mtime_ns) != (layout["size"], layout["mtime_ns"]):
        raise invalid_input("The reference capture changed since the hunt", "hunt_capture_changed")
    source = open_dump(capture)
    if not isinstance(source, MslDumpSource):
        return None
    with source:
        base = source.va_span_start()
        file_offset = source.va_to_file_offset(address)
        if base is None or address < base or not 0 <= address - base < source.size_for("va"):
            return None
        location = {"capture_path": str(capture), "region": region, "virtual_address": hex(address),
                    "file_block_offset": file_offset, "view_path": str(capture), "view_offset": address - base}
        if not view_path:
            return location
        view, descriptor = read_view_descriptor(str(admit(view_path, read_roots)))
        image = require_file(str(admit(descriptor.image_path(view), read_roots)),
                             param="image_path", label="memory image", code="image_not_found")
        profile = descriptor.isf_path(view)
        if profile is not None:
            require_file(str(admit(profile, read_roots)), param="isf", label="ISF profile",
                         code="isf_not_found")
        provenance = source.get_reader().collect_import_provenance()
        expected = {f"image_sha256={descriptor.image_sha256}", f"pid={descriptor.pid}"}
        if (descriptor.view is not ViewKind.PROCESS
                or not any(expected <= set(entry.note.split("; ")) for entry in provenance if entry.note)
                or descriptor.image_sha256 != file_sha256(image)):
            raise invalid_input("The selected view does not match the extracted capture",
                                "hunt_view_mismatch")
        physical = None
        with open_dump(view) as original:
            base = original.va_span_start()
            if ("va" not in supported_views(original) or base is None
                    or not 0 <= address - base < original.size_for("va")
                    or not original.read_location(address, length).coverage.complete):
                raise invalid_input("The finding address is unavailable in the original image",
                                    "hunt_address_unavailable")
            if isinstance(original, Vol3LayerSource):
                translate = getattr(original.open_adapter, "physical_address", None)
                if translate is not None:
                    physical = translate(address, length)
        return {**location, "capture_path": str(image), "view_path": str(view),
                "view_offset": address - base, "capture_id": descriptor.capture_id,
                "physical_address": hex(physical) if physical is not None else None}
