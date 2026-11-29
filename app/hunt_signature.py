"""Masked signature preview from a persisted hunt result."""

import json
import math
from pathlib import Path

import numpy as np

from memdiver.architect.pattern_generator import PatternGenerator
from memdiver.architect.vol3_recipe import (
    MIN_ANCHOR_DISTINCT_BYTES, MIN_ANCHOR_SHANNON_BITS, high_entropy_static_runs,
)
from memdiver.app.pipeline.escalation_hits import final_hits_path
from memdiver.core.service_errors import CapabilityError, invalid_input

SIGNATURE_WIDTH = 160
MAX_BYTE_VARIANCE = 255**2 / 4


def signature_preview(state_path: Path, offset: int, length: int, threshold: float) -> dict:
    """Return a masked signature window around a saved hunt finding.

    Interpret *offset* and *length* in bytes in the aligned consensus view.
    The threshold is the maximum population variance for an anchor.
    Mask finding bytes and suspected adjacent secrets in the returned cells.
    """
    if (offset < 0 or not 1 <= length <= SIGNATURE_WIDTH
            or not math.isfinite(threshold) or not 0 <= threshold <= MAX_BYTE_VARIANCE):
        raise invalid_input("Invalid signature range or variance threshold", "signature_range")
    # The run's final hit set, so a key only the escalation found is selectable.
    hit_file = final_hits_path(state_path.parent.parent)
    if not hit_file.is_file():
        raise invalid_input("No saved findings are available for this hunt", "signature_missing_hits")
    hits = json.loads(hit_file.read_text())["hits"]
    if not any(int(hit["offset"]) == offset and int(hit["length"]) == length for hit in hits):
        raise invalid_input("Select a saved finding to preview its signature", "signature_unknown_hit")

    state = json.loads(state_path.read_text())
    m2 = np.load(state["m2_path"], mmap_mode="r", allow_pickle=False)
    count = int(state["num_dumps"])
    if count < 2 or offset + length > len(m2):
        raise invalid_input("The saved consensus cannot cover this finding", "signature_coverage")
    start = max(0, min(offset - (SIGNATURE_WIDTH - length) // 2, len(m2) - SIGNATURE_WIDTH))
    end = min(len(m2), start + SIGNATURE_WIDTH)
    variance = m2[start:end].astype(np.float64) / count
    with state_path.with_name("reference.bin").open("rb") as stream:
        stream.seek(start)
        reference = stream.read(end - start)
    if len(reference) != end - start or not np.isfinite(variance).all():
        raise invalid_input("The saved reference does not cover the signature window", "signature_reference")

    keys: set[int] = set()
    for hit in hits:
        lo = int(hit["offset"])
        hi = lo + int(hit["length"])
        keys.update(range(max(lo, start) - start, min(hi, end) - start))
        needle = bytes.fromhex(hit.get("key_hex") or "")
        if needle:
            cursor = reference.find(needle)
            while cursor >= 0:
                keys.update(range(cursor, cursor + len(needle)))
                cursor = reference.find(needle, cursor + 1)

    low_variance = [float(value) <= threshold for value in variance]
    anchors = [low and index not in keys for index, low in enumerate(low_variance)]
    suspicious = {index for begin, size in high_entropy_static_runs(reference, anchors)
                  for index in range(begin, begin + size)}
    mask = [anchor and index not in suspicious for index, anchor in enumerate(anchors)]
    quality = PatternGenerator.anchor_distinctiveness(reference, mask)
    blocked = []
    if any(low_variance[index] for index in keys):
        blocked.append("key_overlap")
    if suspicious:
        blocked.append("adjacent_secret")
    if (quality["distinct_bytes"] < MIN_ANCHOR_DISTINCT_BYTES
            or quality["shannon_bits"] <= MIN_ANCHOR_SHANNON_BITS):
        blocked.append("degenerate_anchor")

    cells = []
    for index, (byte, value) in enumerate(zip(reference, variance)):
        if index in keys or index in suspicious:
            cells.append({"type": "masked", "reference": None, "variance": None})
        else:
            cells.append({"type": "anchor" if mask[index] else "wildcard",
                          "reference": f"{byte:02x}", "variance": float(value)})
    return {"start": start, "cells": cells, "blocked": blocked, "anchors": sum(mask),
            "threshold": threshold, "num_dumps": count}


def signature_matches(state_path: Path, offset: int, length: int, threshold: float,
                      read_roots: list[Path]) -> dict:
    """Compare the accepted anchors at their aligned locations in each capture.

    Reject a blocked preview or missing alignment. Report an unavailable
    capture separately from one that changed on disk or failed the byte
    comparison.
    """
    from bisect import bisect_right

    from memdiver.core.dump_source import MslDumpSource, open_dump
    from memdiver.core.path_sandbox import admit
    from memdiver.core.region_align import build_dump_region_map
    from memdiver.core.region_view_filter import coerce_region_filter

    preview = signature_preview(state_path, offset, length, threshold)
    if preview["blocked"]:
        raise invalid_input("Resolve the signature warnings before testing this pattern", "signature_blocked")
    layout_path = state_path.with_name("reference_locations.json")
    if not layout_path.is_file():
        raise invalid_input("This hunt has no saved capture alignment", "signature_alignment_missing")
    layout = json.loads(layout_path.read_text())
    ranges = layout["ranges"]
    if not layout.get("captures") or not ranges or len(ranges[0]) < 5:
        raise invalid_input("This hunt has no saved capture alignment", "signature_alignment_missing")

    anchors = []
    for index, cell in enumerate(preview["cells"]):
        if cell["type"] != "anchor":
            continue
        position = preview["start"] + index
        row = bisect_right(ranges, position, key=lambda entry: entry[0]) - 1
        if row < 0 or position >= ranges[row][0] + ranges[row][1]:
            raise invalid_input("The pattern crosses an unmapped alignment range", "signature_alignment_gap")
        start, _, region, _, region_offset = ranges[row]
        anchors.append((region, region_offset + position - start, int(cell["reference"], 16)))

    state = json.loads(state_path.read_text())
    selection = coerce_region_filter(state.get("region_filter"))
    outcomes = []
    for saved in layout["captures"]:
        path = admit(saved["path"], read_roots)
        outcome = {"path": str(path), "status": "unavailable", "matched": 0}
        outcomes.append(outcome)
        try:
            stat = path.stat()
            if (stat.st_size, stat.st_mtime_ns) != (saved["size"], saved["mtime_ns"]):
                outcome["status"] = "changed"
                continue
            source = open_dump(path)
            if not isinstance(source, MslDumpSource):
                continue
            with source:
                regions = build_dump_region_map(0, source.get_reader(), metadata_only=True,
                                                region_filter=selection).regions
                for key, relative, expected in anchors:
                    region = regions.get(key)
                    if region is None:
                        break
                    va = region.source_base_addr + relative
                    packed = source.va_to_vas_offset(va)
                    if packed is None:
                        break
                    actual = source.read_range(packed, 1, view="vas")
                    if not actual:
                        break
                    if actual[0] == expected:
                        outcome["matched"] += 1
                else:
                    outcome["status"] = "match" if outcome["matched"] == len(anchors) else "mismatch"
        except (CapabilityError, OSError, ValueError):
            continue
    return {"captures": outcomes, "anchors": len(anchors)}
