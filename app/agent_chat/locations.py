"""Extract navigation locations from JSON tool results.

A location needs a dump path and an integer virtual address or
view offset. Include the view when the result supplies one for an
offset. The traversal has a depth limit and a result count limit.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Iterator, List

MAX_LOCATIONS = 10
_MAX_DEPTH = 8


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _as_location(node: Dict[str, Any]) -> Dict[str, Any] | None:
    dump = node.get("dump_path") or node.get("path")
    if not isinstance(dump, str) or not dump:
        return None
    found: Dict[str, Any] = {"dump_path": dump}
    for key in ("va", "offset"):
        if _is_int(node.get(key)):
            found[key] = node[key]
    if len(found) == 1:
        return None
    # ``offset`` is relative to ``view`` (span-relative for "va"); the browser needs the
    # view to land on the right bytes, so it travels with the location.
    if "offset" in found and isinstance(node.get("view"), str):
        found["view"] = node["view"]
    return found


def _walk(node: Any, depth: int) -> Iterator[Dict[str, Any]]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(node, dict):
        found = _as_location(node)
        if found is not None:
            yield found
        for value in node.values():
            yield from _walk(value, depth + 1)
    elif isinstance(node, list):
        for item in node:
            yield from _walk(item, depth + 1)


def extract_locations(result_text: str) -> List[Dict[str, Any]]:
    """Return up to :data:`MAX_LOCATIONS` locations in document order.

    Accept JSON objects and arrays that start at the first character.
    An unsupported or invalid result returns an empty list.
    """
    if not result_text or result_text[0] not in "{[":
        return []
    try:
        body = json.loads(result_text)
    except ValueError:
        return []
    found: List[Dict[str, Any]] = []
    for location in _walk(body, 0):
        found.append(location)
        if len(found) >= MAX_LOCATIONS:
            break
    return found
