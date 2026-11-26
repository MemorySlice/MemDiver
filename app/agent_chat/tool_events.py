"""Build shared tool call and result fields for assistant backends."""

from __future__ import annotations

import json
from typing import Any, Dict, Mapping, Optional

from memdiver.app.agent_chat import contracts as c
from memdiver.app.agent_chat.locations import extract_locations

#: Characters of a tool result shown as its summary.
SUMMARY_CHARS = 300
#: Marker ``mcp_server.result_budget`` leaves in a result it truncated.
_TRUNCATION_MARKER = "_result_budget"
CASE_DRAFT_TOOLS = frozenset({"isf_draft_create", "isf_draft_set", "isf_draft_import"})


def result_text(content: Any) -> str:
    """Flatten a ``tool_result`` content (str, or list of text blocks) to text."""
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts = []
    for block in content if isinstance(content, list) else [content]:
        parts.append(block.get("text", "") if isinstance(block, dict) else str(block))
    return "".join(parts)


def is_error_payload(text: str) -> bool:
    """Check whether JSON result text has a top-level error field."""
    if not text.startswith("{"):
        return False
    try:
        body = json.loads(text)
    except ValueError:
        return False
    return isinstance(body, dict) and "error" in body


def _case_draft(text: str, tool: str, arguments: Mapping[str, Any]) -> Optional[Dict[str, str]]:
    if tool not in CASE_DRAFT_TOOLS:
        return None
    try:
        body = json.loads(text)
    except ValueError:
        return None
    if not isinstance(body, dict) or body.get("draft") != arguments.get("name"):
        return None
    entry = body.get("entry")
    if not isinstance(entry, dict):
        return None
    name = body.get("draft")
    case_dir = arguments.get("case_dir")
    capture_id = arguments.get("capture_id")
    version = entry.get("entry_id")
    if (isinstance(name, str) and name
            and isinstance(case_dir, str) and case_dir
            and isinstance(capture_id, str) and capture_id
            and isinstance(version, str) and version):
        return {"name": name, "case_dir": case_dir, "capture_id": capture_id, "version": version}
    return None


def tool_result_event(tool_id: str, text: str, is_error: bool, *,
                      tool: str = "", arguments: Optional[Mapping[str, Any]] = None) -> c.ChatEvent:
    """Build a result event with a text summary, byte size, and status.

    Add navigation locations when present. Add draft details only
    when a successful draft tool returns the expected entry.
    """
    data: Dict[str, Any] = {
        "id": tool_id,
        "ok": not is_error and not is_error_payload(text),
        "summary": text[:SUMMARY_CHARS],
        "bytes": len(text.encode("utf-8")),
        "truncated": _TRUNCATION_MARKER in text}
    locations = extract_locations(text)
    if locations:
        data["locations"] = locations
    if data["ok"] and arguments is not None:
        draft = _case_draft(text, tool, arguments)
        if draft:
            data["case_draft"] = draft
    return c.ChatEvent("tool_result", data)


def access_label(tool_access: Mapping[str, str], name: str) -> str:
    """``read`` or ``write`` for a ``tool_call`` event; unknown/``never`` tools are
    labelled ``write`` (fail closed)."""
    access = tool_access.get(name, "write")
    return access if access in ("read", "write") else "write"
